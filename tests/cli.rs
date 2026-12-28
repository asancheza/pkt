use serde_json::Value;
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

struct App {
    child: Child,
    _stderr: BufReader<std::process::ChildStderr>,
    address: SocketAddr,
    path: String,
}

impl App {
    fn start(args: &[&str]) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_pkt"));
        command
            .args(args)
            .args(["--web", "--port", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if unsafe { libc::geteuid() } == 0 {
            command.env("SUDO_UID", "1000").env("SUDO_GID", "1000");
        }
        let mut child = command.spawn().unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let mut line = String::new();
        stderr.read_line(&mut line).unwrap();
        let Some(url) = line.trim().strip_prefix("pkt web: http://") else {
            if child.kill().is_ok() {
                let _ = child.wait();
            }
            panic!("pkt did not start its web server: {line}");
        };
        let (address, token) = url.split_once('/').unwrap();
        Self {
            child,
            _stderr: stderr,
            address: address.parse().unwrap(),
            path: format!("/{token}"),
        }
    }

    fn snapshot(&self) -> Value {
        let mut stream = TcpStream::connect_timeout(&self.address, Duration::from_secs(2)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        write!(
            stream,
            "GET {}api/snapshot?after=0 HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            self.path, self.address
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        serde_json::from_str(response.split_once("\r\n\r\n").unwrap().1).unwrap()
    }

    fn shutdown(&mut self) {
        assert_eq!(
            unsafe { libc::kill(self.child.id() as i32, libc::SIGINT) },
            0
        );
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "pkt exited with {status}");
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        panic!("pkt did not shut down after Ctrl-C");
    }
}

impl Drop for App {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() && self.child.kill().is_ok() {
            let _ = self.child.wait();
        }
    }
}

#[test]
fn diagnostics_only_starts_without_capture_privileges_and_has_no_packets() {
    let mut app = App::start(&["--trace", "google.com"]);
    let snapshot = app.snapshot();
    assert_eq!(snapshot["status"], "diagnostics");
    assert_eq!(snapshot["total"], 0);
    assert_eq!(snapshot["packets"].as_array().unwrap().len(), 0);
    app.shutdown();
}

#[test]
fn rejects_non_public_hostname_input_before_probing() {
    let output = Command::new(env!("CARGO_BIN_EXE_pkt"))
        .args(["--trace", "https://google.com/private"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("without a path"));
}

#[test]
fn offline_cli_serves_decoded_packets_and_shuts_down_cleanly() {
    let path = std::env::temp_dir().join(format!(
        "pkt-cli-{}-{}.pcap",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut file = File::create(&path).unwrap();
    file.write_all(&[0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0])
        .unwrap();
    for word in [0u32, 0, 256, 1, 42, 0, 42, 42] {
        file.write_all(&word.to_le_bytes()).unwrap();
    }
    let mut bytes = vec![0u8; 42];
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&28u16.to_be_bytes());
    bytes[23] = 17;
    bytes[26..30].copy_from_slice(&[192, 0, 2, 1]);
    bytes[30..34].copy_from_slice(&[192, 0, 2, 2]);
    bytes[34..36].copy_from_slice(&1234u16.to_be_bytes());
    bytes[36..38].copy_from_slice(&5678u16.to_be_bytes());
    bytes[38..40].copy_from_slice(&8u16.to_be_bytes());
    file.write_all(&bytes).unwrap();
    drop(file);
    let mut app = App::start(&["--read", path.to_str().unwrap()]);
    std::fs::remove_file(&path).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snapshot = app.snapshot();
        if snapshot["status"] == "offline" {
            assert_eq!(snapshot["total"], 1);
            assert_eq!(snapshot["packets"][0]["protocol"], "UDP");
            assert_eq!(snapshot["packets"][0]["destination"], "192.0.2.2:5678");
            break;
        }
        assert!(Instant::now() < deadline, "Offline import did not finish");
        thread::sleep(Duration::from_millis(10));
    }
    app.shutdown();
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires CAP_NET_RAW; run inside an isolated Linux network namespace"]
fn live_cli_drops_privileges_and_excludes_dashboard_loopback_traffic() {
    let mut app = App::start(&["--interface", "lo"]);
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let destination = receiver.local_addr().unwrap().to_string();
    sender.send_to(b"pkt", &destination).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snapshot = app.snapshot();
        if snapshot["packets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["protocol"] == "UDP" && p["destination"] == destination)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Live CLI did not receive loopback packet"
        );
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(100));
    let baseline = app.snapshot()["total"].as_u64().unwrap();
    for _ in 0..5 {
        assert_eq!(
            app.snapshot()["total"].as_u64().unwrap(),
            baseline,
            "The dashboard's own HTTP traffic must not feed back into capture"
        );
    }
    let status = std::fs::read_to_string(format!("/proc/{}/status", app.child.id())).unwrap();
    assert!(
        status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000")
    );
    assert!(
        status
            .lines()
            .any(|line| line == "CapPrm:\t0000000000000000")
    );
    assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
    assert!(!status.lines().any(|line| line.starts_with("Uid:\t0")));
    app.shutdown();
}
