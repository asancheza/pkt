use crate::{packet::decode, store::Shared};
use anyhow::{Context, Result, bail};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

pub fn interfaces() -> Result<Vec<String>> {
    let mut head = std::ptr::null_mut();
    // getifaddrs owns the list until freeifaddrs; names are NUL-terminated.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut names = std::collections::BTreeSet::new();
    let mut entry = head;
    while !entry.is_null() {
        let node = unsafe { &*entry };
        if !node.ifa_name.is_null() {
            names.insert(
                unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        entry = node.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(head);
    }
    Ok(names.into_iter().collect())
}

pub enum Input {
    #[cfg(target_os = "linux")]
    Live(Live),
    Pcap(Pcap),
}

impl Input {
    pub fn live(interface: &str, snaplen: usize) -> Result<Self> {
        #[cfg(target_os = "linux")]
        {
            Ok(Self::Live(Live::open(interface, snaplen)?))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (interface, snaplen);
            bail!(
                "Live capture requires Linux (AF_PACKET). Offline --read works on this platform."
            );
        }
    }

    pub fn run(
        self,
        store: Shared,
        stop: Arc<AtomicBool>,
        web_endpoint: Option<String>,
    ) -> Result<()> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Live(live) => live.run(store, stop, web_endpoint.as_deref()),
            Self::Pcap(mut pcap) => {
                let _ = web_endpoint;
                while !stop.load(Ordering::Relaxed) {
                    let Some((bytes, length, timestamp)) = pcap.next()? else {
                        break;
                    };
                    let packet = decode(&bytes, length, timestamp, pcap.linktype);
                    store.lock().unwrap().push(packet);
                }
                store.lock().unwrap().status = "offline".into();
                Ok(())
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub struct Live {
    fd: std::os::fd::OwnedFd,
    snaplen: usize,
}

#[cfg(target_os = "linux")]
impl Live {
    fn open(interface: &str, snaplen: usize) -> Result<Self> {
        use std::{ffi::CString, os::fd::FromRawFd};
        let name = CString::new(interface)?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            bail!(
                "Unknown interface {interface:?}: {}",
                io::Error::last_os_error()
            );
        }
        // SOCK_RAW preserves the link header. No promiscuous mode or packet injection.
        let raw = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                i32::from(3u16.to_be()),
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error()).context(
                "Cannot open AF_PACKET. Grant CAP_NET_RAW to the built binary, or run with sudo; see README"
            );
        }
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(raw) };
        let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = 3u16.to_be();
        address.sll_ifindex = index as i32;
        if unsafe {
            libc::bind(
                raw,
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error()).context("Cannot bind capture interface");
        }
        Ok(Self { fd, snaplen })
    }

    fn run(self, store: Shared, stop: Arc<AtomicBool>, web_endpoint: Option<&str>) -> Result<()> {
        use std::os::fd::AsRawFd;
        let fd = self.fd.as_raw_fd();
        let mut buffer = vec![0u8; self.snaplen];
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let mut last_stats = std::time::Instant::now();
        while !stop.load(Ordering::Relaxed) {
            let ready = unsafe { libc::poll(&mut poll, 1, 100) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).context("Capture poll failed");
            }
            if poll.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                bail!("Capture interface became unavailable");
            }
            if ready > 0 {
                let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut size = std::mem::size_of_val(&address) as libc::socklen_t;
                let length = unsafe {
                    libc::recvfrom(
                        fd,
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        libc::MSG_TRUNC,
                        (&mut address as *mut libc::sockaddr_ll).cast(),
                        &mut size,
                    )
                };
                if length < 0 {
                    let error = io::Error::last_os_error();
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) {
                        continue;
                    }
                    return Err(error).context("Packet receive failed");
                }
                let captured = (length as usize).min(buffer.len());
                // Linux ARPHRD_ETHER and ARPHRD_LOOPBACK both provide Ethernet-style headers.
                let linktype = match address.sll_hatype {
                    1 | 772 => 1,
                    768 | 769 | 778 | 65534 => 101,
                    _ => 0,
                };
                let packet = decode(
                    &buffer[..captured],
                    length as u32,
                    crate::store::now(),
                    linktype,
                );
                // Exclude the dashboard's own HTTP traffic to prevent loopback feedback.
                if web_endpoint.is_none_or(|endpoint| {
                    packet.source != endpoint && packet.destination != endpoint
                }) {
                    store.lock().unwrap().push(packet);
                }
            }
            if last_stats.elapsed().as_secs() >= 1 {
                let mut stats = [0u32; 2];
                let mut size = std::mem::size_of_val(&stats) as libc::socklen_t;
                if unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_PACKET,
                        libc::PACKET_STATISTICS,
                        stats.as_mut_ptr().cast(),
                        &mut size,
                    )
                } < 0
                {
                    return Err(io::Error::last_os_error())
                        .context("Cannot read kernel drop statistics");
                }
                store.lock().unwrap().kernel_dropped += u64::from(stats[1]);
                last_stats = std::time::Instant::now();
            }
        }
        Ok(())
    }
}

pub struct Pcap {
    file: File,
    little: bool,
    nanos: bool,
    pub linktype: u32,
    snaplen: u32,
}

impl Pcap {
    pub fn open(path: &Path) -> Result<Self> {
        Self::from_file(
            File::open(path).with_context(|| format!("Cannot open {}", path.display()))?,
        )
    }

    fn from_file(mut file: File) -> Result<Self> {
        let mut header = [0u8; 24];
        file.read_exact(&mut header)
            .context("Truncated PCAP global header")?;
        let (little, nanos) = match header[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (true, false),
            [0xa1, 0xb2, 0xc3, 0xd4] => (false, false),
            [0x4d, 0x3c, 0xb2, 0xa1] => (true, true),
            [0xa1, 0xb2, 0x3c, 0x4d] => (false, true),
            _ => bail!("Not a classic PCAP file. PCAPNG is not supported."),
        };
        let word = |offset| read32(&header[offset..offset + 4], little);
        let version = if little { [2, 0, 4, 0] } else { [0, 2, 0, 4] };
        if header[4..8] != version {
            bail!("Unsupported PCAP version (expected 2.4)");
        }
        let linktype = word(20) & 0xffff;
        if !matches!(linktype, 1 | 101 | 113 | 276) {
            bail!("Unsupported PCAP linktype {linktype}");
        }
        let snaplen = word(16);
        if snaplen == 0 || snaplen > 262144 {
            bail!("PCAP snaplen must be 1..262144");
        }
        Ok(Self {
            file,
            little,
            nanos,
            linktype,
            snaplen,
        })
    }

    fn next(&mut self) -> Result<Option<(Vec<u8>, u32, f64)>> {
        let mut header = [0u8; 16];
        loop {
            match self.file.read(&mut header[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        self.file
            .read_exact(&mut header[1..])
            .context("Truncated PCAP record header")?;
        let word = |offset| read32(&header[offset..offset + 4], self.little);
        let (seconds, fraction, captured, original) = (word(0), word(4), word(8), word(12));
        let divisor = if self.nanos { 1_000_000_000 } else { 1_000_000 };
        if captured > self.snaplen || captured > original || fraction >= divisor {
            bail!("Invalid PCAP record length or timestamp");
        }
        let mut data = vec![0; captured as usize];
        self.file
            .read_exact(&mut data)
            .context("Truncated PCAP packet")?;
        Ok(Some((
            data,
            original,
            f64::from(seconds) + f64::from(fraction) / f64::from(divisor),
        )))
    }
}

fn read32(data: &[u8], little: bool) -> u32 {
    let bytes = data.try_into().unwrap();
    if little {
        u32::from_le_bytes(bytes)
    } else {
        u32::from_be_bytes(bytes)
    }
}

pub fn drop_privileges() -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        return clear_capabilities();
    }
    let uid: u32 = std::env::var("SUDO_UID").context(
        "Refusing to run the UI/server as root. Use sudo from a normal account, or grant CAP_NET_RAW"
    )?.parse()?;
    let gid: u32 = std::env::var("SUDO_GID")
        .context("Missing SUDO_GID")?
        .parse()?;
    if uid == 0 || gid == 0 {
        bail!("A non-root sudo account is required");
    }
    if unsafe { libc::setgroups(0, std::ptr::null()) } != 0
        || unsafe { libc::setgid(gid) } != 0
        || unsafe { libc::setuid(uid) } != 0
        || unsafe { libc::geteuid() } == 0
    {
        return Err(io::Error::last_os_error()).context("Cannot drop root privileges");
    }
    clear_capabilities()
}

#[cfg(target_os = "linux")]
fn clear_capabilities() -> Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Caps {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x2008_0522,
        pid: 0,
    };
    let caps = [Caps {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    // Keep only the already-open capture descriptor; parsers and UIs need no capabilities.
    if unsafe { libc::syscall(libc::SYS_capset, &header, caps.as_ptr()) } != 0
        || unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0
    {
        return Err(io::Error::last_os_error()).context("Cannot discard capture capabilities");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn clear_capabilities() -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Write, time::SystemTime};

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires CAP_NET_RAW; only generates and captures isolated loopback traffic"]
    fn captures_native_linux_loopback() {
        let live = Live::open("lo", 256).unwrap();
        let state = crate::store::Store::shared("lo".into());
        let stop = Arc::new(AtomicBool::new(false));
        let worker_state = state.clone();
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || live.run(worker_state, worker_stop, None));
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let destination = receiver.local_addr().unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender.send_to(b"pkt", destination).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut found = false;
        while std::time::Instant::now() < deadline {
            found = state
                .lock()
                .unwrap()
                .snapshot(0, 100)
                .packets
                .iter()
                .any(|p| {
                    p.protocol == "UDP"
                        && p.destination == destination.to_string()
                        && p.hex.contains("pkt")
                });
            if found {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
        worker.join().unwrap().unwrap();
        assert!(
            found,
            "AF_PACKET did not deliver the generated loopback UDP packet"
        );
    }

    fn fixture(bytes: &[u8]) -> File {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pkt-{}-{}-{}.pcap",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0)).unwrap();
        std::fs::remove_file(path).unwrap();
        file
    }

    fn header(little: bool, nanos: bool) -> Vec<u8> {
        let magic: u32 = if nanos { 0xa1b23c4d } else { 0xa1b2c3d4 };
        let mut bytes = if little {
            magic.to_le_bytes()
        } else {
            magic.to_be_bytes()
        }
        .to_vec();
        bytes.extend_from_slice(if little { &[2, 0, 4, 0] } else { &[0, 2, 0, 4] });
        for n in [0u32, 0, 256, 1] {
            bytes.extend_from_slice(&if little {
                n.to_le_bytes()
            } else {
                n.to_be_bytes()
            });
        }
        bytes
    }

    #[test]
    fn reads_both_endians_and_timestamp_resolutions() {
        for little in [true, false] {
            for nanos in [true, false] {
                let mut bytes = header(little, nanos);
                for n in [42u32, if nanos { 500_000_000 } else { 500_000 }, 3, 80] {
                    bytes.extend_from_slice(&if little {
                        n.to_le_bytes()
                    } else {
                        n.to_be_bytes()
                    });
                }
                bytes.extend_from_slice(&[1, 2, 3]);
                let mut pcap = Pcap::from_file(fixture(&bytes)).unwrap();
                let (data, original, timestamp) = pcap.next().unwrap().unwrap();
                assert_eq!(data, [1, 2, 3]);
                assert_eq!(original, 80);
                assert_eq!(timestamp, 42.5);
                assert!(pcap.next().unwrap().is_none());
            }
        }
    }

    #[test]
    fn rejects_partial_records_and_oversized_allocations() {
        let mut bytes = header(true, false);
        bytes.push(1);
        assert!(Pcap::from_file(fixture(&bytes)).unwrap().next().is_err());
        bytes = header(true, false);
        for n in [0u32, 0, u32::MAX, u32::MAX] {
            bytes.extend_from_slice(&n.to_le_bytes());
        }
        assert!(Pcap::from_file(fixture(&bytes)).unwrap().next().is_err());
        assert!(Pcap::from_file(fixture(&[0; 24])).is_err());
    }
}
