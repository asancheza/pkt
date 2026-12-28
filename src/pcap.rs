//! Bounded capture interchange. Timestamps retain their original clock units;
//! classic PCAP export rejects values it cannot represent without rounding.
//! Name resolution and interface statistics blocks are validated, but their
//! metadata is not rendered, used for DNS lookups, or exposed as packet records.
use anyhow::{Context, Result, bail, ensure};
use std::io::{Read, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    Decimal(u8),
    Binary(u8),
}

impl Resolution {
    fn denominator(self) -> Result<u128> {
        match self {
            Self::Decimal(n) if n <= 19 => Ok(10u128.pow(n.into())),
            Self::Binary(n) if n <= 63 => Ok(1u128 << n),
            _ => bail!("Unsupported capture timestamp resolution"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    pub ticks: u64,
    pub resolution: Resolution,
    pub offset_seconds: i64,
}

impl Timestamp {
    pub fn unix_nanos(self) -> Result<i128> {
        let denominator = self.resolution.denominator()?;
        let numerator = u128::from(self.ticks) * 1_000_000_000;
        ensure!(
            numerator % denominator == 0,
            "Timestamp requires subnanosecond precision"
        );
        Ok((numerator / denominator) as i128 + i128::from(self.offset_seconds) * 1_000_000_000)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interface {
    pub section: u32,
    pub id: u32,
    pub linktype: u32,
    /// Zero means unlimited in PCAPNG, but is invalid in classic PCAP.
    pub snaplen: u32,
    pub resolution: Resolution,
    pub offset_seconds: i64,
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureRecord {
    /// Simple packet blocks do not record a timestamp.
    pub timestamp: Option<Timestamp>,
    pub wire_len: u32,
    pub interface: Interface,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct ReadLimits {
    pub max_block_bytes: usize,
    pub max_record_bytes: usize,
    pub max_interfaces: usize,
    pub max_records: u64,
    pub max_file_bytes: u64,
}

impl Default for ReadLimits {
    fn default() -> Self {
        Self {
            max_block_bytes: 4 * 1024 * 1024,
            max_record_bytes: 1024 * 1024,
            max_interfaces: 256,
            max_records: 1_000_000,
            max_file_bytes: 1024 * 1024 * 1024,
        }
    }
}

impl ReadLimits {
    fn validate(self) -> Result<Self> {
        ensure!(
            (28..=16 * 1024 * 1024).contains(&self.max_block_bytes),
            "Invalid block limit"
        );
        ensure!(
            (1..=4 * 1024 * 1024).contains(&self.max_record_bytes),
            "Invalid record limit"
        );
        ensure!(
            (1..=4096).contains(&self.max_interfaces),
            "Invalid interface limit"
        );
        ensure!(
            (1..=10_000_000).contains(&self.max_records),
            "Invalid record count limit"
        );
        ensure!(
            (24..=1 << 40).contains(&self.max_file_bytes),
            "Invalid file limit"
        );
        Ok(self)
    }
}

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, b: &[u8]) -> u16 {
        let b = [b[0], b[1]];
        match self {
            Self::Little => u16::from_le_bytes(b),
            Self::Big => u16::from_be_bytes(b),
        }
    }
    fn u32(self, b: &[u8]) -> u32 {
        let b = [b[0], b[1], b[2], b[3]];
        match self {
            Self::Little => u32::from_le_bytes(b),
            Self::Big => u32::from_be_bytes(b),
        }
    }
    fn u64(self, b: &[u8]) -> u64 {
        let b: [u8; 8] = b[..8].try_into().expect("checked capture field");
        match self {
            Self::Little => u64::from_le_bytes(b),
            Self::Big => u64::from_be_bytes(b),
        }
    }
}

enum Format {
    Classic(Interface),
    Ng,
}

pub struct CaptureReader<R> {
    input: R,
    limits: ReadLimits,
    consumed: u64,
    records: u64,
    endian: Endian,
    format: Format,
    interfaces: Vec<Interface>,
    section: u32,
    section_end: Option<u64>,
    failed: bool,
}

impl<R: Read> CaptureReader<R> {
    pub fn new(input: R, limits: ReadLimits) -> Result<Self> {
        let limits = limits.validate()?;
        let mut reader = Self {
            input,
            limits,
            consumed: 0,
            records: 0,
            endian: Endian::Little,
            format: Format::Ng,
            interfaces: Vec::new(),
            section: 0,
            section_end: None,
            failed: false,
        };
        let mut magic = [0; 4];
        reader.exact(&mut magic)?;
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            reader.section_header()?;
        } else {
            let (endian, resolution) = match magic {
                [0xd4, 0xc3, 0xb2, 0xa1] => (Endian::Little, Resolution::Decimal(6)),
                [0xa1, 0xb2, 0xc3, 0xd4] => (Endian::Big, Resolution::Decimal(6)),
                [0x4d, 0x3c, 0xb2, 0xa1] => (Endian::Little, Resolution::Decimal(9)),
                [0xa1, 0xb2, 0x3c, 0x4d] => (Endian::Big, Resolution::Decimal(9)),
                _ => bail!("Unsupported capture format"),
            };
            reader.endian = endian;
            let mut header = [0; 20];
            reader.exact(&mut header)?;
            ensure!(
                endian.u16(&header) == 2 && endian.u16(&header[2..]) == 4,
                "Unsupported PCAP version"
            );
            let snaplen = endian.u32(&header[12..]);
            ensure!(snaplen > 0, "Invalid PCAP snaplen");
            let linktype = endian.u32(&header[16..]);
            ensure!(
                linktype <= u16::MAX.into(),
                "Unsupported PCAP linktype flags"
            );
            reader.format = Format::Classic(Interface {
                section: 0,
                id: 0,
                linktype,
                snaplen,
                resolution,
                offset_seconds: 0,
                name: None,
            });
        }
        Ok(reader)
    }

    fn exact(&mut self, bytes: &mut [u8]) -> Result<()> {
        ensure!(
            bytes.len() as u64 <= self.limits.max_file_bytes - self.consumed,
            "Capture file byte limit exceeded"
        );
        self.input.read_exact(bytes).context("Truncated capture")?;
        self.consumed += bytes.len() as u64;
        Ok(())
    }

    fn first_word(&mut self) -> Result<Option<[u8; 4]>> {
        let mut word = [0; 4];
        loop {
            match self.input.read(&mut word[..1]) {
                Ok(0) => return Ok(None),
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        ensure!(
            self.consumed < self.limits.max_file_bytes,
            "Capture file byte limit exceeded"
        );
        self.consumed += 1;
        self.exact(&mut word[1..])?;
        Ok(Some(word))
    }

    fn block_tail(&mut self, length_bytes: [u8; 4], prefix: &[u8]) -> Result<Vec<u8>> {
        let length = self.endian.u32(&length_bytes) as usize;
        ensure!(
            length >= 12 + prefix.len() && length & 3 == 0,
            "Malformed PCAPNG block length"
        );
        ensure!(
            length <= self.limits.max_block_bytes,
            "PCAPNG block limit exceeded"
        );
        let mut body = vec![0; length - 12];
        body[..prefix.len()].copy_from_slice(prefix);
        self.exact(&mut body[prefix.len()..])?;
        let mut trailer = [0; 4];
        self.exact(&mut trailer)?;
        ensure!(
            self.endian.u32(&trailer) as usize == length,
            "PCAPNG block length mismatch"
        );
        Ok(body)
    }

    fn section_header(&mut self) -> Result<()> {
        let mut length = [0; 4];
        let mut bom = [0; 4];
        self.exact(&mut length)?;
        self.exact(&mut bom)?;
        self.endian = match bom {
            [0x4d, 0x3c, 0x2b, 0x1a] => Endian::Little,
            [0x1a, 0x2b, 0x3c, 0x4d] => Endian::Big,
            _ => bail!("Invalid PCAPNG byte order magic"),
        };
        let body = self.block_tail(length, &bom)?;
        ensure!(body.len() >= 16, "Truncated PCAPNG section header");
        ensure!(
            self.endian.u16(&body[4..]) == 1 && self.endian.u16(&body[6..]) == 0,
            "Unsupported PCAPNG version"
        );
        let length = self.endian.u64(&body[8..]) as i64;
        ensure!(
            length == -1 || length >= 0 && length & 3 == 0,
            "Invalid PCAPNG section length"
        );
        self.section_end = if length == -1 {
            None
        } else {
            Some(
                self.consumed
                    .checked_add(length as u64)
                    .context("Section length overflow")?,
            )
        };
        options(&body[16..], self.endian, |_, _| Ok(()))?;
        self.interfaces.clear();
        Ok(())
    }

    /// An error makes the reader terminal; continuing cannot resynchronize safely.
    pub fn next_record(&mut self) -> Result<Option<CaptureRecord>> {
        ensure!(!self.failed, "Capture reader is in a failed state");
        let result = self.read_record();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn read_record(&mut self) -> Result<Option<CaptureRecord>> {
        loop {
            let start = self.consumed;
            let Some(word) = self.first_word()? else {
                ensure!(
                    self.section_end.is_none_or(|end| end == self.consumed),
                    "Truncated PCAPNG section"
                );
                return Ok(None);
            };
            if let Format::Classic(interface) = &self.format {
                let interface = interface.clone();
                let mut header = [0; 12];
                self.exact(&mut header)?;
                let seconds = self.endian.u32(&word);
                let fraction = self.endian.u32(&header);
                let denominator = interface.resolution.denominator()? as u64;
                ensure!(
                    u64::from(fraction) < denominator,
                    "Invalid PCAP timestamp fraction"
                );
                let captured = self.endian.u32(&header[4..]) as usize;
                let wire_len = self.endian.u32(&header[8..]);
                self.check_record(captured, wire_len, &interface)?;
                let mut bytes = vec![0; captured];
                self.exact(&mut bytes)?;
                return Ok(Some(CaptureRecord {
                    timestamp: Some(Timestamp {
                        ticks: u64::from(seconds) * denominator + u64::from(fraction),
                        resolution: interface.resolution,
                        offset_seconds: 0,
                    }),
                    wire_len,
                    interface,
                    bytes,
                }));
            }
            if word == [0x0a, 0x0d, 0x0d, 0x0a] {
                ensure!(
                    self.section_end.is_none_or(|end| end == start),
                    "PCAPNG section length mismatch"
                );
                self.section = self.section.checked_add(1).context("Too many sections")?;
                self.section_header()?;
                continue;
            }
            ensure!(
                self.section_end.is_none_or(|end| start < end),
                "Missing PCAPNG section header"
            );
            let kind = self.endian.u32(&word);
            let mut length = [0; 4];
            self.exact(&mut length)?;
            let body = self.block_tail(length, &[])?;
            ensure!(
                self.section_end.is_none_or(|end| self.consumed <= end),
                "PCAPNG block exceeds section length"
            );
            match kind {
                1 => {
                    ensure!(body.len() >= 8, "Truncated interface block");
                    ensure!(
                        self.interfaces.len() < self.limits.max_interfaces,
                        "PCAPNG interface limit exceeded"
                    );
                    ensure!(
                        self.endian.u16(&body[2..]) == 0,
                        "Invalid interface reserved field"
                    );
                    let mut interface = Interface {
                        section: self.section,
                        id: self.interfaces.len() as u32,
                        linktype: u32::from(self.endian.u16(&body)),
                        snaplen: self.endian.u32(&body[4..]),
                        resolution: Resolution::Decimal(6),
                        offset_seconds: 0,
                        name: None,
                    };
                    let mut resolution_seen = false;
                    let mut offset_seen = false;
                    options(&body[8..], self.endian, |code, bytes| {
                        match code {
                            2 => {
                                ensure!(interface.name.is_none(), "Duplicate interface name");
                                interface.name = Some(
                                    std::str::from_utf8(bytes)
                                        .context("Invalid interface name")?
                                        .into(),
                                );
                            }
                            9 => {
                                ensure!(
                                    !resolution_seen && bytes.len() == 1,
                                    "Invalid timestamp resolution option"
                                );
                                resolution_seen = true;
                                interface.resolution = if bytes[0] & 128 == 0 {
                                    Resolution::Decimal(bytes[0])
                                } else {
                                    Resolution::Binary(bytes[0] & 127)
                                };
                                interface.resolution.denominator()?;
                            }
                            14 => {
                                ensure!(
                                    !offset_seen && bytes.len() == 8,
                                    "Invalid timestamp offset option"
                                );
                                offset_seen = true;
                                interface.offset_seconds = self.endian.u64(bytes) as i64;
                            }
                            _ => {}
                        }
                        Ok(())
                    })?;
                    self.interfaces.push(interface);
                }
                4 => name_resolution(&body, self.endian)?,
                5 => {
                    ensure!(body.len() >= 12, "Truncated interface statistics block");
                    ensure!(
                        (self.endian.u32(&body) as usize) < self.interfaces.len(),
                        "Unknown PCAPNG statistics interface"
                    );
                    let mut seen = [false; 9];
                    options(&body[12..], self.endian, |code, bytes| {
                        if (2..=8).contains(&code) {
                            ensure!(
                                bytes.len() == 8,
                                "Invalid interface statistics option length"
                            );
                            ensure!(
                                !seen[code as usize],
                                "Duplicate interface statistics option"
                            );
                            seen[code as usize] = true;
                        }
                        Ok(())
                    })?;
                }
                6 => {
                    ensure!(body.len() >= 20, "Truncated enhanced packet block");
                    let id = self.endian.u32(&body) as usize;
                    let interface = self
                        .interfaces
                        .get(id)
                        .context("Unknown PCAPNG interface")?
                        .clone();
                    let captured = self.endian.u32(&body[12..]) as usize;
                    let wire_len = self.endian.u32(&body[16..]);
                    self.check_record(captured, wire_len, &interface)?;
                    let end = 20 + padded(captured)?;
                    ensure!(end <= body.len(), "Truncated enhanced packet bytes");
                    options(&body[end..], self.endian, |code, bytes| {
                        ensure!(code != 2 || bytes.len() == 4, "Invalid packet flags option");
                        ensure!(
                            code != 4 || bytes.len() == 8,
                            "Invalid packet drop count option"
                        );
                        Ok(())
                    })?;
                    let ticks = (u64::from(self.endian.u32(&body[4..])) << 32)
                        | u64::from(self.endian.u32(&body[8..]));
                    return Ok(Some(CaptureRecord {
                        timestamp: Some(Timestamp {
                            ticks,
                            resolution: interface.resolution,
                            offset_seconds: interface.offset_seconds,
                        }),
                        wire_len,
                        interface,
                        bytes: body[20..20 + captured].into(),
                    }));
                }
                3 => {
                    ensure!(body.len() >= 4, "Truncated simple packet block");
                    let interface = self
                        .interfaces
                        .first()
                        .context("Simple packet without interface")?
                        .clone();
                    let wire_len = self.endian.u32(&body);
                    let captured = if interface.snaplen == 0 {
                        wire_len
                    } else {
                        wire_len.min(interface.snaplen)
                    } as usize;
                    self.check_record(captured, wire_len, &interface)?;
                    ensure!(
                        body.len() == 4 + padded(captured)?,
                        "Malformed simple packet block"
                    );
                    return Ok(Some(CaptureRecord {
                        timestamp: None,
                        wire_len,
                        interface,
                        bytes: body[4..4 + captured].into(),
                    }));
                }
                _ => bail!("Unsupported PCAPNG block type {kind:#x}"),
            }
        }
    }

    fn check_record(
        &mut self,
        captured: usize,
        wire_len: u32,
        interface: &Interface,
    ) -> Result<()> {
        ensure!(
            captured <= self.limits.max_record_bytes,
            "Capture record byte limit exceeded"
        );
        ensure!(
            captured as u64 <= u64::from(wire_len),
            "Captured length exceeds wire length"
        );
        ensure!(
            interface.snaplen == 0 || captured as u64 <= u64::from(interface.snaplen),
            "Captured length exceeds snaplen"
        );
        ensure!(
            self.records < self.limits.max_records,
            "Capture record count limit exceeded"
        );
        self.records += 1;
        Ok(())
    }
}

fn padded(n: usize) -> Result<usize> {
    Ok(n.checked_add(3).context("Capture length overflow")? & !3)
}

fn name_resolution(mut body: &[u8], endian: Endian) -> Result<()> {
    loop {
        ensure!(body.len() >= 4, "Missing PCAPNG name resolution end record");
        let kind = endian.u16(body);
        let length = endian.u16(&body[2..]) as usize;
        if kind == 0 {
            ensure!(length == 0, "Invalid PCAPNG name resolution end record");
            let mut seen = [false; 5];
            return options(&body[4..], endian, |code, bytes| {
                if (2..=4).contains(&code) {
                    ensure!(!seen[code as usize], "Duplicate name resolution option");
                    seen[code as usize] = true;
                    match code {
                        2 => {
                            std::str::from_utf8(bytes).context("Invalid DNS server name")?;
                        }
                        3 => ensure!(bytes.len() == 4, "Invalid DNS server IPv4 option"),
                        4 => ensure!(bytes.len() == 16, "Invalid DNS server IPv6 option"),
                        _ => unreachable!(),
                    }
                }
                Ok(())
            });
        }
        let end = 4 + padded(length)?;
        ensure!(end <= body.len(), "Truncated PCAPNG name resolution record");
        let address_length = match kind {
            1 => Some(4),
            2 => Some(16),
            3 => Some(6),
            4 => Some(8),
            // Unknown metadata records are skipped by their validated length.
            _ => None,
        };
        if let Some(address_length) = address_length {
            ensure!(
                length >= address_length + 2,
                "Truncated PCAPNG name resolution address/name"
            );
            let names = &body[4 + address_length..4 + length];
            ensure!(
                names.last() == Some(&0),
                "Unterminated PCAPNG resolution name"
            );
            for name in names[..names.len() - 1].split(|byte| *byte == 0) {
                ensure!(!name.is_empty(), "Empty PCAPNG resolution name");
                std::str::from_utf8(name).context("Invalid UTF-8 PCAPNG resolution name")?;
            }
        }
        body = &body[end..];
    }
}

fn options(
    mut bytes: &[u8],
    endian: Endian,
    mut visit: impl FnMut(u16, &[u8]) -> Result<()>,
) -> Result<()> {
    while !bytes.is_empty() {
        ensure!(bytes.len() >= 4, "Truncated PCAPNG option");
        let code = endian.u16(bytes);
        let length = endian.u16(&bytes[2..]) as usize;
        if code == 0 {
            ensure!(
                length == 0 && bytes.len() == 4,
                "Malformed end-of-options marker"
            );
            return Ok(());
        }
        let end = 4 + padded(length)?;
        ensure!(end <= bytes.len(), "Truncated PCAPNG option value");
        visit(code, &bytes[4..4 + length])?;
        bytes = &bytes[end..];
        ensure!(!bytes.is_empty(), "Missing PCAPNG end-of-options marker");
    }
    Ok(())
}

/// Writes nanosecond classic PCAP without changing captured bytes or lengths.
pub struct PcapWriter<W> {
    output: W,
    linktype: u32,
    snaplen: u32,
    failed: bool,
}

impl<W: Write> PcapWriter<W> {
    pub fn new(mut output: W, linktype: u32, snaplen: u32) -> Result<Self> {
        ensure!(
            linktype <= u16::MAX.into() && snaplen > 0,
            "Invalid classic PCAP interface"
        );
        output.write_all(&[0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0])?;
        output.write_all(&[0; 8])?;
        output.write_all(&snaplen.to_le_bytes())?;
        output.write_all(&linktype.to_le_bytes())?;
        Ok(Self {
            output,
            linktype,
            snaplen,
            failed: false,
        })
    }

    fn header(&self, record: &CaptureRecord) -> Result<[u8; 16]> {
        ensure!(
            record.interface.linktype == self.linktype && record.interface.snaplen == self.snaplen,
            "Classic PCAP cannot mix linktypes or snaplens"
        );
        ensure!(
            record.bytes.len() <= self.snaplen as usize
                && record.bytes.len() as u64 <= u64::from(record.wire_len),
            "Invalid captured length"
        );
        let nanos = record
            .timestamp
            .context("Classic PCAP requires a recorded timestamp")?
            .unix_nanos()?;
        ensure!(
            (0..=(i128::from(u32::MAX) * 1_000_000_000 + 999_999_999)).contains(&nanos),
            "Timestamp outside classic PCAP range"
        );
        let mut header = [0; 16];
        header[..4].copy_from_slice(&((nanos / 1_000_000_000) as u32).to_le_bytes());
        header[4..8].copy_from_slice(&((nanos % 1_000_000_000) as u32).to_le_bytes());
        header[8..12].copy_from_slice(&(record.bytes.len() as u32).to_le_bytes());
        header[12..].copy_from_slice(&record.wire_len.to_le_bytes());
        Ok(header)
    }

    pub fn write_record(&mut self, record: &CaptureRecord) -> Result<()> {
        ensure!(!self.failed, "PCAP writer is in a failed state");
        let header = self.header(record)?;
        let result = self
            .output
            .write_all(&header)
            .and_then(|()| self.output.write_all(&record.bytes));
        if result.is_err() {
            self.failed = true;
        }
        result.context("Cannot write PCAP record")
    }

    pub fn flush(&mut self) -> Result<()> {
        ensure!(!self.failed, "PCAP writer is in a failed state");
        if let Err(error) = self.output.flush() {
            self.failed = true;
            return Err(error).context("Cannot flush PCAP");
        }
        Ok(())
    }

    pub fn into_inner(self) -> W {
        self.output
    }

    pub fn get_ref(&self) -> &W {
        &self.output
    }
}

/// Raw packets may contain credentials, cookies and application payloads.
/// Both flags must be set by trusted startup configuration, never a web path.
#[derive(Clone, Debug)]
pub struct RecordingConfig {
    pub enabled: bool,
    pub acknowledge_sensitive_raw_packets: bool,
    pub directory: std::path::PathBuf,
    pub max_files: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_record_bytes: usize,
}

struct Segment {
    name: String,
    file: std::fs::File,
    bytes: u64,
}

pub struct Recorder {
    directory: crate::archive::Directory,
    config: RecordingConfig,
    session: String,
    sequence: u64,
    segments: std::collections::VecDeque<Segment>,
    writer: Option<PcapWriter<std::fs::File>>,
    failed: bool,
}

impl Recorder {
    pub fn open(config: RecordingConfig) -> Result<Self> {
        ensure!(
            config.enabled,
            "Raw recording is disabled; enable it explicitly at startup"
        );
        ensure!(
            config.acknowledge_sensitive_raw_packets,
            "Raw recording contains sensitive packet payloads; explicit disclosure acknowledgment required"
        );
        ensure!(
            (1..=128).contains(&config.max_files),
            "Invalid recording file count limit"
        );
        ensure!(
            (40..=256 * 1024 * 1024).contains(&config.max_file_bytes),
            "Invalid recording file size limit"
        );
        ensure!(
            (config.max_file_bytes..=64 * 1024 * 1024 * 1024).contains(&config.max_total_bytes),
            "Invalid recording total size limit"
        );
        ensure!(
            (1..=4 * 1024 * 1024).contains(&config.max_record_bytes),
            "Invalid recording packet size limit"
        );
        let directory = crate::archive::Directory::open(&config.directory)?;
        Ok(Self {
            directory,
            config,
            session: crate::archive::unique_id()?,
            sequence: 0,
            segments: std::collections::VecDeque::new(),
            writer: None,
            failed: false,
        })
    }

    /// Bounds apply to this recording session only. Files from earlier sessions
    /// or other programs are never adopted or pruned.
    pub fn write_record(&mut self, record: &CaptureRecord) -> Result<()> {
        ensure!(!self.failed, "Raw recorder is in a failed state");
        ensure!(
            record.bytes.len() <= self.config.max_record_bytes,
            "Recording packet size limit exceeded"
        );
        let size = 16 + record.bytes.len() as u64;
        ensure!(
            24 + size <= self.config.max_file_bytes,
            "Packet cannot fit in a recording file"
        );
        // Validate lossless export before any retention deletion.
        PcapWriter::new(
            std::io::sink(),
            record.interface.linktype,
            record.interface.snaplen,
        )?
        .header(record)?;
        let result = self.append(record, size);
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    fn append(&mut self, record: &CaptureRecord, size: u64) -> Result<()> {
        let _lock = self.directory.lock()?;
        let total: u64 = self.segments.iter().map(|s| s.bytes).sum();
        let rotate = self.writer.as_ref().is_none_or(|writer| {
            writer.linktype != record.interface.linktype
                || writer.snaplen != record.interface.snaplen
                || self
                    .segments
                    .back()
                    .is_some_and(|s| s.bytes + size > self.config.max_file_bytes)
                || total + size > self.config.max_total_bytes
        });
        if rotate {
            if let Some(mut writer) = self.writer.take() {
                writer.flush()?;
                writer
                    .get_ref()
                    .sync_all()
                    .context("Cannot sync raw capture")?;
            }
            let mut retained = total;
            while self.segments.len() >= self.config.max_files
                || retained + 24 + size > self.config.max_total_bytes
            {
                let oldest = self
                    .segments
                    .front()
                    .context("Recording retention limits cannot fit packet")?;
                self.directory.remove_owned(&oldest.name, &oldest.file)?;
                retained -= oldest.bytes;
                self.segments.pop_front();
            }
            let name = format!("capture-{}-{:08}.pcap", self.session, self.sequence);
            self.sequence = self
                .sequence
                .checked_add(1)
                .context("Recording sequence exhausted")?;
            let file = self.directory.create(&name)?;
            let owned = file.try_clone()?;
            let writer =
                PcapWriter::new(file, record.interface.linktype, record.interface.snaplen)?;
            self.segments.push_back(Segment {
                name,
                file: owned,
                bytes: 24,
            });
            self.writer = Some(writer);
            self.directory.sync()?;
        }
        self.writer
            .as_mut()
            .context("Missing recording writer")?
            .write_record(record)?;
        self.segments
            .back_mut()
            .context("Missing recording segment")?
            .bytes += size;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<()> {
        ensure!(!self.failed, "Raw recorder is in a failed state");
        let result: Result<()> = (|| {
            if let Some(writer) = &mut self.writer {
                writer.flush()?;
                writer
                    .get_ref()
                    .sync_all()
                    .context("Cannot sync raw capture")?;
            }
            self.directory.sync()
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Call explicitly at shutdown; Drop cannot report disk/write failures.
    pub fn finish(mut self) -> Result<Vec<String>> {
        self.flush()?;
        Ok(self.segments.iter().map(|s| s.name.clone()).collect())
    }
}
