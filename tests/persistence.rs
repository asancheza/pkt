#[path = "../src/archive.rs"]
mod archive;
#[path = "../src/pcap.rs"]
mod pcap;

use archive::{Archive, ArchiveConfig};
use pcap::{
    CaptureReader, CaptureRecord, Interface, PcapWriter, ReadLimits, Recorder, RecordingConfig,
    Resolution, Timestamp,
};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Cursor, Write},
    path::PathBuf,
};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        let path = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("pkt-persistence-{}", archive::unique_id().unwrap()));
        fs::create_dir(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn record() -> CaptureRecord {
    CaptureRecord {
        timestamp: Some(Timestamp {
            ticks: 1_700_000_000_123_456_789,
            resolution: Resolution::Decimal(9),
            offset_seconds: 0,
        }),
        wire_len: 1500,
        interface: Interface {
            section: 0,
            id: 0,
            linktype: 1,
            snaplen: 64,
            resolution: Resolution::Decimal(9),
            offset_seconds: 0,
            name: None,
        },
        bytes: vec![0, 0xff, 3, 5, 0, 7],
    }
}

fn read(bytes: &[u8]) -> anyhow::Result<Vec<CaptureRecord>> {
    let mut reader = CaptureReader::new(Cursor::new(bytes), ReadLimits::default())?;
    let mut records = Vec::new();
    while let Some(record) = reader.next_record()? {
        records.push(record);
    }
    Ok(records)
}

#[test]
fn classic_roundtrip_preserves_exact_bytes_timestamp_wire_length_and_snaplen() {
    let original = record();
    let mut writer = PcapWriter::new(Vec::new(), 1, 64).unwrap();
    writer.write_record(&original).unwrap();
    writer.flush().unwrap();
    let bytes = writer.into_inner();
    assert_eq!(read(&bytes).unwrap(), [original]);
    for length in 0..bytes.len() {
        if length == 24 {
            continue;
        } // A header-only capture is valid.
        assert!(
            read(&bytes[..length]).is_err(),
            "accepted truncation at {length}"
        );
    }
    let mut mixed = record();
    mixed.interface.linktype = 101;
    let mut writer = PcapWriter::new(Vec::new(), 1, 64).unwrap();
    assert!(writer.write_record(&mixed).is_err());
    mixed = record();
    mixed.timestamp = None;
    assert!(writer.write_record(&mixed).is_err());
    mixed.timestamp = Some(Timestamp {
        ticks: 1,
        resolution: Resolution::Binary(10),
        offset_seconds: 0,
    });
    assert!(writer.write_record(&mixed).is_err());
    mixed = record();
    mixed.wire_len = 1;
    assert!(writer.write_record(&mixed).is_err());
}

#[test]
fn classic_reads_both_byte_orders_and_rejects_invalid_timestamps_and_flags() {
    for order in [Order(true), Order(false)] {
        let header = [
            order.u32(0xa1b2c3d4),
            order.u16(2),
            order.u16(4),
            order.u32(0),
            order.u32(0),
            order.u32(64),
            order.u32(1),
        ]
        .concat();
        let bytes = [
            header.clone(),
            order.u32(12),
            order.u32(345_678),
            order.u32(3),
            order.u32(40),
            vec![3, 2, 1],
        ]
        .concat();
        let records = read(&bytes).unwrap();
        assert_eq!(
            records[0].timestamp.unwrap().unix_nanos().unwrap(),
            12_345_678_000
        );
        assert_eq!(records[0].bytes, [3, 2, 1]);
        let invalid = [
            header.clone(),
            order.u32(12),
            order.u32(1_000_000),
            order.u32(0),
            order.u32(0),
        ]
        .concat();
        assert!(read(&invalid).is_err());
        let mut flags = header;
        flags[20..24].copy_from_slice(&order.u32(1 << 26 | 1));
        assert!(read(&flags).is_err());
    }
}

#[derive(Clone, Copy)]
struct Order(bool);
impl Order {
    fn u16(self, n: u16) -> Vec<u8> {
        if self.0 {
            n.to_le_bytes().to_vec()
        } else {
            n.to_be_bytes().to_vec()
        }
    }
    fn u32(self, n: u32) -> Vec<u8> {
        if self.0 {
            n.to_le_bytes().to_vec()
        } else {
            n.to_be_bytes().to_vec()
        }
    }
    fn u64(self, n: u64) -> Vec<u8> {
        if self.0 {
            n.to_le_bytes().to_vec()
        } else {
            n.to_be_bytes().to_vec()
        }
    }
    fn block(self, kind: u32, mut body: Vec<u8>) -> Vec<u8> {
        while body.len() & 3 != 0 {
            body.push(0);
        }
        let length = body.len() as u32 + 12;
        [self.u32(kind), self.u32(length), body, self.u32(length)].concat()
    }
    fn option(self, code: u16, bytes: &[u8]) -> Vec<u8> {
        let mut option = [self.u16(code), self.u16(bytes.len() as u16), bytes.to_vec()].concat();
        while option.len() & 3 != 0 {
            option.push(0);
        }
        option
    }
    fn section(self) -> Vec<u8> {
        self.block(
            0x0a0d0d0a,
            [
                self.u32(0x1a2b3c4d),
                self.u16(1),
                self.u16(0),
                self.u64(u64::MAX),
            ]
            .concat(),
        )
    }
    fn interface(self, linktype: u16, snaplen: u32, resolution: u8, offset: i64) -> Vec<u8> {
        self.block(
            1,
            [
                self.u16(linktype),
                self.u16(0),
                self.u32(snaplen),
                self.option(2, b"interface0"),
                self.option(9, &[resolution]),
                self.option(14, &self.u64(offset as u64)),
                self.option(0, &[]),
            ]
            .concat(),
        )
    }
    fn packet(self, interface: u32, ticks: u64, bytes: &[u8], wire: u32) -> Vec<u8> {
        self.block(
            6,
            [
                self.u32(interface),
                self.u32((ticks >> 32) as u32),
                self.u32(ticks as u32),
                self.u32(bytes.len() as u32),
                self.u32(wire),
                bytes.to_vec(),
            ]
            .concat(),
        )
    }

    fn name_resolution(self) -> Vec<u8> {
        self.block(
            4,
            [
                self.option(1, &[&[127, 0, 0, 1][..], b"localhost\0alias\0"].concat()),
                self.option(2, &[&[0; 16][..], "host-\u{e9}\0".as_bytes()].concat()),
                self.option(3, &[&[0; 6][..], b"ethernet\0"].concat()),
                self.option(4, &[&[0; 8][..], b"interface\0"].concat()),
                self.option(0xffff, &[1, 2, 3]),
                self.option(0, &[]),
                self.option(2, b"dns.example"),
                self.option(3, &[1, 1, 1, 1]),
                self.option(4, &[0; 16]),
                self.option(0, &[]),
            ]
            .concat(),
        )
    }

    fn statistics(self, interface: u32) -> Vec<u8> {
        let mut body = [self.u32(interface), self.u32(1), self.u32(2)].concat();
        for code in 2..=8 {
            body.extend(self.option(code, &self.u64(42)));
        }
        body.extend(self.option(1, b"capture complete"));
        body.extend(self.option(1, b"additional comment"));
        body.extend(self.option(0, &[]));
        self.block(5, body)
    }
}

#[test]
fn pcapng_accepts_name_resolution_and_trailing_interface_statistics_in_both_orders() {
    for o in [Order(true), Order(false)] {
        let packet = o.packet(1, 123, &[1, 2, 3], 90);
        let prefix = [
            o.section(),
            o.name_resolution(),
            o.interface(1, 64, 6, 0),
            o.interface(101, 128, 9, -1),
            o.statistics(0),
            packet,
        ]
        .concat();
        let mut bytes = prefix.clone();
        bytes.extend(o.name_resolution());
        bytes.extend(o.statistics(1));
        bytes.extend(o.block(4, o.option(0, &[])));
        bytes.extend(o.block(5, [o.u32(0), o.u32(0), o.u32(0)].concat()));
        assert_eq!(read(&bytes).unwrap(), read(&prefix).unwrap());
        let mut reader = CaptureReader::new(
            Cursor::new(&bytes),
            ReadLimits {
                max_records: 1,
                ..ReadLimits::default()
            },
        )
        .unwrap();
        let record = reader.next_record().unwrap().unwrap();
        assert_eq!(record.interface.id, 1);
        assert_eq!(record.bytes, [1, 2, 3]);
        assert_eq!(
            record.timestamp.unwrap().unix_nanos().unwrap(),
            -999_999_877
        );
        assert!(reader.next_record().unwrap().is_none());
    }
}

#[test]
fn pcapng_metadata_rejects_all_physical_truncations_and_mismatched_trailers() {
    for o in [Order(true), Order(false)] {
        let prefix = [
            o.section(),
            o.interface(1, 64, 6, 0),
            o.packet(0, 7, &[1], 1),
        ]
        .concat();
        for block in [o.name_resolution(), o.statistics(0)] {
            for cut in 1..block.len() {
                let bytes = [prefix.clone(), block[..cut].to_vec()].concat();
                assert!(
                    read(&bytes).is_err(),
                    "accepted metadata truncation at {cut}"
                );
            }
            let mut corrupted = block.clone();
            *corrupted.last_mut().unwrap() ^= 0xff;
            assert!(read(&[prefix.clone(), corrupted].concat()).is_err());
            let bytes = [prefix.clone(), block].concat();
            let mut reader = CaptureReader::new(
                Cursor::new(&bytes),
                ReadLimits {
                    max_file_bytes: bytes.len() as u64 - 1,
                    ..ReadLimits::default()
                },
            )
            .unwrap();
            assert!(reader.next_record().unwrap().is_some());
            assert!(reader.next_record().is_err());
        }
    }
}

#[test]
fn pcapng_metadata_checks_records_options_interfaces_sections_and_block_limits() {
    for o in [Order(true), Order(false)] {
        let prefix = [o.section(), o.interface(1, 64, 6, 0)].concat();
        let end = o.option(0, &[]);
        let malformed_records = [
            Vec::new(),
            o.option(0, &[0; 4]),
            [o.u16(1), o.u16(20), vec![0; 8]].concat(),
            o.option(1, &[127, 0, 0, 1, b'x', 0]),
            [o.option(1, &[127, 0, 0, 1]), end.clone()].concat(),
            [o.option(1, &[127, 0, 0, 1, b'x', b'y']), end.clone()].concat(),
            [o.option(1, &[127, 0, 0, 1, 0xff, 0]), end.clone()].concat(),
            [o.option(2, &[0; 16]), end.clone()].concat(),
            [o.option(3, &[0; 6]), end.clone()].concat(),
            [o.option(4, &[0; 8]), end.clone()].concat(),
        ];
        for body in malformed_records {
            assert!(read(&[prefix.clone(), o.block(4, body)].concat()).is_err());
        }
        let malformed_options = [
            o.option(3, &[1; 3]),
            o.option(4, &[1; 15]),
            o.option(2, &[0xff]),
            [o.option(3, &[1; 4]), o.option(3, &[1; 4])].concat(),
        ];
        for option in malformed_options {
            let body = [end.clone(), option, end.clone()].concat();
            assert!(read(&[prefix.clone(), o.block(4, body)].concat()).is_err());
        }
        let statistics_header = [o.u32(0), o.u32(0), o.u32(0)].concat();
        for malformed in [
            o.block(5, Vec::new()),
            o.block(5, vec![0; 8]),
            o.statistics(1),
            o.block(
                5,
                [statistics_header.clone(), o.option(4, &[0; 4]), end.clone()].concat(),
            ),
            o.block(
                5,
                [
                    statistics_header.clone(),
                    o.option(4, &[0; 8]),
                    o.option(4, &[0; 8]),
                    end.clone(),
                ]
                .concat(),
            ),
            o.block(
                5,
                [statistics_header.clone(), o.option(4, &[0; 8])].concat(),
            ),
            o.block(
                5,
                [statistics_header.clone(), o.option(0, &[0; 4])].concat(),
            ),
            [o.section(), o.statistics(0)].concat(),
        ] {
            assert!(read(&[prefix.clone(), malformed].concat()).is_err());
        }
        for oversized in [
            o.block(
                4,
                [
                    o.option(1, &[&[127, 0, 0, 1][..], &[b'x'; 200], &[0]].concat()),
                    end.clone(),
                ]
                .concat(),
            ),
            o.block(
                5,
                [statistics_header, o.option(0xffff, &[0; 200]), end].concat(),
            ),
        ] {
            let mut reader = CaptureReader::new(
                Cursor::new([prefix.clone(), oversized].concat()),
                ReadLimits {
                    max_block_bytes: 128,
                    ..ReadLimits::default()
                },
            )
            .unwrap();
            assert!(reader.next_record().is_err());
        }
    }
}

#[test]
fn pcapng_endian_clock_metadata_multiple_interfaces_and_sections() {
    for order in [Order(true), Order(false)] {
        let bytes = [
            order.section(),
            order.interface(1, 64, 9, -3),
            order.interface(101, 128, 128 | 10, 5),
            order.packet(0, 4_000_000_123, &[1, 2, 3], 90),
            order.packet(1, 1024, &[4, 5], 100),
        ]
        .concat();
        let records = read(&bytes).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0].timestamp.unwrap().unix_nanos().unwrap(),
            1_000_000_123
        );
        assert_eq!(records[0].interface.name.as_deref(), Some("interface0"));
        assert_eq!(records[1].interface.id, 1);
        assert_eq!(records[1].interface.linktype, 101);
        assert_eq!(
            records[1].timestamp.unwrap().unix_nanos().unwrap(),
            6_000_000_000
        );
        let opposite = Order(!order.0);
        let bytes = [
            bytes,
            opposite.section(),
            opposite.interface(1, 64, 6, 0),
            opposite.packet(0, 123, &[9], 1),
        ]
        .concat();
        let records = read(&bytes).unwrap();
        assert_eq!(records[2].interface.section, 1);
        assert_eq!(records[2].timestamp.unwrap().unix_nanos().unwrap(), 123_000);
    }
}

#[test]
fn pcapng_simple_packets_have_no_invented_timestamp() {
    let o = Order(true);
    let bytes = [
        o.section(),
        o.interface(1, 3, 6, 0),
        o.block(3, [o.u32(9), vec![1, 2, 3]].concat()),
    ]
    .concat();
    let records = read(&bytes).unwrap();
    assert_eq!(records[0].timestamp, None);
    assert_eq!(records[0].wire_len, 9);
    assert_eq!(records[0].bytes, [1, 2, 3]);
    let malformed = [bytes, o.block(3, [o.u32(1), vec![1; 8]].concat())].concat();
    assert!(read(&malformed).is_err());
}

#[test]
fn pcapng_finite_section_lengths_and_unlimited_snaplen_are_validated() {
    let o = Order(true);
    let content = [o.interface(101, 0, 6, 0), o.packet(0, 1, &[1, 2, 3], 8)].concat();
    let section = |length| {
        o.block(
            0x0a0d0d0a,
            [o.u32(0x1a2b3c4d), o.u16(1), o.u16(0), o.u64(length)].concat(),
        )
    };
    let bytes = [section(content.len() as u64), content.clone()].concat();
    assert_eq!(read(&bytes).unwrap()[0].interface.snaplen, 0);
    for length in [
        content.len() as u64 + 4,
        content.len() as u64 - 4,
        3,
        u64::MAX - 1,
    ] {
        assert!(read(&[section(length), content.clone()].concat()).is_err());
    }
    let bytes = [
        o.section(),
        o.interface(101, 0, 6, 0),
        o.block(3, [o.u32(3), vec![3, 2, 1]].concat()),
    ]
    .concat();
    assert_eq!(read(&bytes).unwrap()[0].bytes, [3, 2, 1]);
    assert!(read(&[o.section(), o.block(3, o.u32(0))].concat()).is_err());
    let mut invalid = [o.section(), o.interface(1, 64, 6, 0)].concat();
    invalid.extend(
        o.block(
            1,
            [
                o.u16(1),
                o.u16(0),
                o.u32(64),
                o.u16(0),
                o.u16(1),
                vec![0; 4],
            ]
            .concat(),
        ),
    );
    assert!(read(&invalid).is_err());
}

#[test]
fn pcapng_rejects_bad_lengths_options_unknown_interfaces_and_unsupported_blocks() {
    let o = Order(true);
    let prefix = [o.section(), o.interface(1, 64, 6, 0)].concat();
    for malformed in [
        o.packet(1, 0, &[1], 1),
        o.packet(0, 0, &[1, 2], 1),
        o.packet(0, 0, &[1; 65], 100),
        o.block(2, vec![0; 20]),
        o.block(6, vec![0; 16]),
        o.block(
            1,
            [
                o.u16(1),
                o.u16(0),
                o.u32(64),
                o.option(9, &[6, 6]),
                o.option(0, &[]),
            ]
            .concat(),
        ),
        o.block(
            1,
            [o.u16(1), o.u16(0), o.u32(64), o.option(9, &[6])].concat(),
        ),
        o.block(
            1,
            [
                o.u16(1),
                o.u16(0),
                o.u32(64),
                o.option(9, &[127]),
                o.option(0, &[]),
            ]
            .concat(),
        ),
        o.block(
            1,
            [
                o.u16(1),
                o.u16(0),
                o.u32(64),
                o.option(14, &[0; 4]),
                o.option(0, &[]),
            ]
            .concat(),
        ),
        o.block(
            1,
            [
                o.u16(1),
                o.u16(0),
                o.u32(64),
                o.option(9, &[6]),
                o.option(9, &[9]),
                o.option(0, &[]),
            ]
            .concat(),
        ),
    ] {
        assert!(read(&[prefix.clone(), malformed].concat()).is_err());
    }
    let bytes = [prefix.clone(), o.packet(0, 7, &[1, 2, 3], 5)].concat();
    for length in 1..bytes.len() {
        if length == o.section().len() || length == prefix.len() {
            continue;
        }
        assert!(
            read(&bytes[..length]).is_err(),
            "accepted truncation {length}"
        );
    }
    let mut mismatch = bytes.clone();
    *mismatch.last_mut().unwrap() = 0xff;
    assert!(read(&mismatch).is_err());
    let mut huge = bytes;
    let start = prefix.len();
    huge[start + 4..start + 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(read(&huge).is_err());
}

#[test]
fn capture_limits_are_enforced_before_allocation_or_extra_record() {
    let o = Order(true);
    let bytes = [
        o.section(),
        o.interface(1, 64, 6, 0),
        o.packet(0, 0, &[1, 2, 3], 3),
        o.packet(0, 0, &[1], 1),
    ]
    .concat();
    let mut reader = CaptureReader::new(
        Cursor::new(&bytes),
        ReadLimits {
            max_record_bytes: 2,
            ..ReadLimits::default()
        },
    )
    .unwrap();
    assert!(reader.next_record().is_err());
    let mut reader = CaptureReader::new(
        Cursor::new(&bytes),
        ReadLimits {
            max_records: 1,
            ..ReadLimits::default()
        },
    )
    .unwrap();
    assert!(reader.next_record().unwrap().is_some());
    assert!(reader.next_record().is_err());
    let mut reader = CaptureReader::new(
        Cursor::new(&bytes),
        ReadLimits {
            max_interfaces: 1,
            max_block_bytes: 28,
            ..ReadLimits::default()
        },
    )
    .unwrap();
    assert!(reader.next_record().is_err());
    let mut reader = CaptureReader::new(
        Cursor::new(&bytes),
        ReadLimits {
            max_file_bytes: bytes.len() as u64 - 1,
            ..ReadLimits::default()
        },
    )
    .unwrap();
    assert!(reader.next_record().unwrap().is_some());
    assert!(reader.next_record().is_err());
    let bytes = [
        o.section(),
        o.interface(1, 64, 6, 0),
        o.interface(1, 64, 6, 0),
    ]
    .concat();
    let mut reader = CaptureReader::new(
        Cursor::new(bytes),
        ReadLimits {
            max_interfaces: 1,
            ..ReadLimits::default()
        },
    )
    .unwrap();
    assert!(reader.next_record().is_err());
}

fn archive_config(temp: &Temp) -> ArchiveConfig {
    ArchiveConfig {
        enabled: true,
        directory: temp.0.join("history"),
        max_reports: 4,
        max_report_bytes: 4096,
        max_total_bytes: 16_384,
    }
}
fn report(ms: f64, ok: bool, target: &str) -> Value {
    json!({
        "domain": "example.com", "addresses": [target], "target": target, "elapsed_ms": ms + 10.0,
        "stages": [{"name": "HTTP", "ms": ms, "ok": ok, "detail": "HTTP/1.1 200 OK",
            "fields": [["Response headers", "Set-Cookie: private-session\r\nX-Secret: hidden"], ["Content-Type", "text/html"]]}],
        "request_error": null, "route_error": null, "route_fields": [], "route_note": "", "hops": []
    })
}

#[test]
fn archive_save_reopen_list_compare_and_redacted_export() {
    let temp = Temp::new();
    let config = archive_config(&temp);
    let mut archive = Archive::open(config.clone()).unwrap();
    let mut a = report(10.0, true, "1.1.1.1");
    a["request_url"] = json!("https://user:password@example.com/path?token=hidden#fragment");
    a["extra"] =
        json!({"Authorization": "Bearer private-bearer", "body": "Authorization: another-secret"});
    a["redirect_url"] =
        json!("//user:relative-password@example.com/path?signature=private-signature");
    let stored = archive.save("first", &a).unwrap();
    assert_eq!(stored.schema_version, 1);
    archive
        .save("second", &report(30.0, false, "8.8.8.8"))
        .unwrap();
    assert!(archive.save("first", &a).is_err());
    let reopened = archive.reopen("first").unwrap();
    assert_eq!(reopened.report["stages"][0]["fields"][1][1], "text/html");
    let export = archive.export("first").unwrap();
    let text = String::from_utf8(export.clone()).unwrap();
    for secret in [
        "private-session",
        "hidden",
        "password@",
        "private-bearer",
        "another-secret",
        "#fragment",
        "relative-password",
        "private-signature",
    ] {
        assert!(!text.contains(secret), "leaked {secret}: {text}");
    }
    assert!(text.contains("[REDACTED]"));
    let list = archive.list().unwrap();
    assert_eq!(list.len(), 2);
    let comparison = archive.compare("first", "second").unwrap();
    assert!(comparison.target_changed);
    assert_eq!(comparison.elapsed_delta_ms, 20.0);
    assert_eq!(comparison.phases[0].delta_ms, Some(20.0));
    assert_eq!(comparison.phases[0].before_ok, Some(true));
    assert_eq!(comparison.phases[0].after_ok, Some(false));
    archive.import("imported", Cursor::new(export)).unwrap();
    drop(archive);
    assert_eq!(Archive::open(config).unwrap().list().unwrap().len(), 3);
}

#[test]
fn comparison_distinguishes_requests_and_discloses_redacted_identity() {
    let temp = Temp::new();
    let mut archive = Archive::open(archive_config(&temp)).unwrap();
    let mut r = report(10.0, true, "1.1.1.1");
    r["request"] = json!({
        "url": "https://example.com:8443/path", "method": "HEAD",
        "options": {"timeout_ms": 1000}, "note": "One request",
    });
    archive.save("a", &r).unwrap();
    let same = archive.compare("a", "a").unwrap();
    assert!(same.timings_comparable);
    assert!(!same.request_changed);
    r["request"]["method"] = json!("GET");
    archive.save("b", &r).unwrap();
    let changed = archive.compare("a", "b").unwrap();
    assert!(changed.request_changed);
    assert!(!changed.timings_comparable);
    assert_eq!(changed.before_request.unwrap()["method"], "HEAD");
    r["request"]["method"] = json!("HEAD");
    r["request"]["options"] = json!({"timeout_ms": 2000});
    archive.save("c", &r).unwrap();
    assert!(archive.compare("a", "c").unwrap().request_changed);
    r["request"]["url"] = json!("https://example.com:8443/path?key=private-value");
    archive.save("d", &r).unwrap();
    let redacted = archive.compare("d", "d").unwrap();
    assert!(!redacted.timings_comparable);
    assert!(redacted.comparison_note.contains("redacted"));
}

fn repeated_phase_report(fallback: bool) -> Value {
    let mut r = report(30.0, true, "1.1.1.1");
    r["request"] = json!({
        "url": "https://example.com/start", "method": "GET",
        "options": {"max_redirects": 1}, "note": "Synthetic redirect/fallback fixture",
    });
    r["redirects"] = json!([
        {"index": 0, "url": "https://example.com/start", "method": "GET"},
        {"index": 1, "url": "https://example.com/finish", "method": "GET"},
    ]);
    r["connection_attempts"] = json!([
        {"leg": 0, "transport": "TCP", "remote_addr": "1.1.1.1:443", "connected": true, "phase": "complete"},
        {"leg": 1, "transport": "TCP", "remote_addr": "1.1.1.1:443", "connected": true, "phase": "complete"},
    ]);
    let mut names = vec![
        "DNS",
        "TCP",
        "TLS",
        "First byte",
        "HTTP",
        "DNS",
        "TCP",
        "TLS",
        "First byte",
        "HTTP",
    ];
    if fallback {
        names.insert(1, "TCP");
        r["connection_attempts"].as_array_mut().unwrap().insert(
            0,
            json!({
                "leg": 0, "transport": "TCP", "remote_addr": "8.8.8.8:443",
                "connected": false, "phase": "TCP",
            }),
        );
    }
    r["stages"] = names
        .into_iter()
        .enumerate()
        .map(|(index, name)| {
            json!({
                "name": name, "ms": index + 1, "ok": !(fallback && index == 1),
                "detail": "Synthetic evidence", "fields": [],
            })
        })
        .collect();
    r
}

#[test]
fn repeated_redirect_and_fallback_phases_roundtrip_and_compare_each_occurrence() {
    for fallback in [false, true] {
        let temp = Temp::new();
        let mut archive = Archive::open(archive_config(&temp)).unwrap();
        let a = repeated_phase_report(fallback);
        let mut b = a.clone();
        b["connection_attempts"][0]["local_addr"] = json!("192.0.2.1:52000");
        b["connection_attempts"][0]["started_at"] = json!(2000000000.0);
        b["connection_attempts"][0]["finished_at"] = json!(2000000001.0);
        for stage in b["stages"].as_array_mut().unwrap() {
            stage["ms"] = json!(stage["ms"].as_f64().unwrap() + 10.0);
        }
        archive.save("a", &a).unwrap();
        archive.save("b", &b).unwrap();
        assert_eq!(archive.reopen("a").unwrap().report, a);
        let imported =
            archive::parse_import(Cursor::new(archive.export("a").unwrap()), 4096).unwrap();
        assert_eq!(imported.report, a);
        let comparison = archive.compare("a", "b").unwrap();
        assert!(comparison.timings_comparable);
        assert!(comparison.phase_layout_comparable);
        assert!(!comparison.phase_layout_changed);
        assert_eq!(
            comparison.phases.len(),
            a["stages"].as_array().unwrap().len()
        );
        for (index, phase) in comparison.phases.iter().enumerate() {
            assert_eq!(phase.before_index, Some(index));
            assert_eq!(phase.after_index, Some(index));
            assert_eq!(phase.before_ms, Some((index + 1) as f64));
            assert_eq!(phase.delta_ms, Some(10.0));
        }
        let http: Vec<_> = comparison
            .phases
            .iter()
            .filter(|p| p.name == "HTTP")
            .collect();
        assert_eq!(http.len(), 2);
        assert_eq!((http[0].occurrence, http[1].occurrence), (1, 2));
        if fallback {
            let tcp: Vec<_> = comparison
                .phases
                .iter()
                .filter(|p| p.name == "TCP")
                .collect();
            assert_eq!(tcp.len(), 3);
            assert_eq!(tcp[0].before_ok, Some(false));
            assert_eq!(tcp[1].before_ok, Some(true));
        }
    }
}

#[test]
fn comparison_never_pairs_different_redirect_fallback_or_phase_layouts() {
    let temp = Temp::new();
    let mut config = archive_config(&temp);
    config.max_reports = 8;
    config.max_total_bytes = 32768;
    let mut archive = Archive::open(config).unwrap();
    let a = repeated_phase_report(true);
    archive.save("a", &a).unwrap();
    let mut variations = Vec::new();
    let mut b = a.clone();
    b["redirects"][1]["url"] = json!("https://example.com/different-leg");
    variations.push(b);
    let mut b = a.clone();
    b["connection_attempts"][0]["remote_addr"] = json!("9.9.9.9:443");
    variations.push(b);
    let mut b = a.clone();
    b["connection_attempts"][1]["leg"] = json!(1);
    variations.push(b);
    let mut b = a.clone();
    b["stages"].as_array_mut().unwrap().remove(1);
    variations.push(b);
    for (index, b) in variations.into_iter().enumerate() {
        let id = format!("changed-{index}");
        archive.save(&id, &b).unwrap();
        let comparison = archive.compare("a", &id).unwrap();
        assert!(!comparison.request_changed);
        assert!(comparison.phase_layout_changed);
        assert!(!comparison.phase_layout_comparable);
        assert!(!comparison.timings_comparable);
        assert_eq!(
            comparison.phases.len(),
            a["stages"].as_array().unwrap().len() + b["stages"].as_array().unwrap().len()
        );
        assert!(
            comparison
                .phases
                .iter()
                .all(|phase| phase.delta_ms.is_none()
                    && phase.before_index.is_some() != phase.after_index.is_some())
        );
    }
}

#[test]
fn ambiguous_legacy_repetitions_are_preserved_but_not_aligned_and_remain_bounded() {
    let temp = Temp::new();
    let mut archive = Archive::open(archive_config(&temp)).unwrap();
    let mut r = repeated_phase_report(false);
    r.as_object_mut().unwrap().remove("redirects");
    r.as_object_mut().unwrap().remove("connection_attempts");
    archive.save("legacy", &r).unwrap();
    let comparison = archive.compare("legacy", "legacy").unwrap();
    assert!(!comparison.phase_layout_comparable);
    assert!(!comparison.timings_comparable);
    assert_eq!(comparison.phases.len(), 20);
    assert!(
        comparison
            .phases
            .iter()
            .all(|phase| phase.delta_ms.is_none())
    );
    let mut changed = r.clone();
    changed["stages"].as_array_mut().unwrap().remove(0);
    archive.save("changed", &changed).unwrap();
    assert!(
        archive
            .compare("legacy", "changed")
            .unwrap()
            .phase_layout_changed
    );
    let mut redacted = repeated_phase_report(false);
    redacted["redirects"][1]["url"] = json!("https://example.com/finish?token=hidden");
    archive.save("redacted", &redacted).unwrap();
    let comparison = archive.compare("redacted", "redacted").unwrap();
    assert!(!comparison.phase_layout_comparable);
    assert!(
        comparison
            .phases
            .iter()
            .all(|phase| phase.delta_ms.is_none())
    );
    r["stages"] = json!(vec![r["stages"][0].clone(); 128]);
    assert!(archive::validate_report(&r, 65536).is_ok());
    let extra = r["stages"][0].clone();
    r["stages"].as_array_mut().unwrap().push(extra);
    assert!(archive::validate_report(&r, 65536).is_err());
}

#[test]
fn archive_rejects_untrusted_paths_schemas_sizes_counts_and_invalid_reports() {
    let temp = Temp::new();
    let mut config = archive_config(&temp);
    config.max_reports = 1;
    let mut archive = Archive::open(config.clone()).unwrap();
    for id in [
        "",
        "../escape",
        "/absolute",
        "a/b",
        "a.json",
        "UPPER",
        "a\0b",
    ] {
        assert!(archive.save(id, &report(1.0, true, "1.1.1.1")).is_err());
        assert!(archive.reopen(id).is_err());
    }
    let mut invalid = report(-1.0, true, "1.1.1.1");
    assert!(archive.save("invalid", &invalid).is_err());
    invalid = report(1.0, true, "not-an-ip");
    assert!(archive.save("invalid", &invalid).is_err());
    invalid = report(1.0, true, "1.1.1.1");
    invalid["stages"][0]["fields"] = json!([["one"]]);
    assert!(archive.save("invalid", &invalid).is_err());
    let mut oversized = report(1.0, true, "1.1.1.1");
    oversized["body"] = json!("x".repeat(4096));
    assert!(archive.save("large", &oversized).is_err());
    assert!(
        archive
            .import("large", Cursor::new(vec![b' '; 4097]))
            .is_err()
    );
    assert!(
        archive
            .import(
                "bad",
                Cursor::new(br#"{"schema_version":2,"id":"bad","saved_at_unix_ms":0,"report":{}}"#)
            )
            .is_err()
    );
    archive.save("only", &report(1.0, true, "1.1.1.1")).unwrap();
    assert!(archive.save("full", &report(1.0, true, "1.1.1.1")).is_err());
    assert_eq!(archive.list().unwrap().len(), 1);
    config.enabled = false;
    assert!(Archive::open(config).is_err());
}

#[test]
fn in_memory_import_validation_redacts_without_creating_history() {
    let temp = Temp::new();
    let mut original = report(1.0, true, "1.1.1.1");
    original["stages"][0]["detail"] =
        json!("HTTP/1.1 302; redirect to /login?access_token=secret (not followed)");
    original["stages"][0]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!(["Location", "/login#private-fragment"]));
    let cleaned = archive::validate_report(&original, 4096).unwrap();
    let stored =
        json!({"schema_version": 1, "id": "safe", "saved_at_unix_ms": 1, "report": original});
    let imported =
        archive::parse_import(Cursor::new(serde_json::to_vec(&stored).unwrap()), 4096).unwrap();
    assert_eq!(imported.report, cleaned);
    assert!(
        !serde_json::to_string(&cleaned)
            .unwrap()
            .contains("access_token")
    );
    assert!(
        !serde_json::to_string(&cleaned)
            .unwrap()
            .contains("private-fragment")
    );
    assert!(fs::read_dir(&temp.0).unwrap().next().is_none());
    for invalid in [
        json!({"domain": "example.com", "stages": [], "elapsed_ms": 0}),
        {
            let mut r = report(1.0, true, "1.1.1.1");
            r["hops"] = json!([{"ttl": 256, "status": "ok"}]);
            r
        },
        {
            let mut r = report(1.0, true, "1.1.1.1");
            r["addresses"] = json!(["not an address"]);
            r
        },
        {
            let mut r = report(1.0, true, "1.1.1.1");
            r["stages"][0]["name"] = json!("");
            r
        },
    ] {
        assert!(archive::validate_report(&invalid, 4096).is_err());
    }
    let mut deep = json!(null);
    for _ in 0..34 {
        deep = json!([deep]);
    }
    let mut r = report(1.0, true, "1.1.1.1");
    r["extra"] = deep;
    assert!(archive::validate_report(&r, 4096).is_err());
    assert!(archive::validate_report(&r, usize::MAX).is_err());
}

#[test]
fn archive_total_byte_limits_corruption_and_modified_file_redaction() {
    let temp = Temp::new();
    let mut config = archive_config(&temp);
    config.max_report_bytes = 1024;
    config.max_total_bytes = 1024;
    let mut archive = Archive::open(config.clone()).unwrap();
    let mut r = report(1.0, true, "1.1.1.1");
    r["padding"] = json!("x".repeat(300));
    archive.save("a", &r).unwrap();
    assert!(archive.save("b", &r).is_err());
    let path = config.directory.join("report-a.json");
    let mut stored: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    stored["report"]["stages"][0]["fields"] = json!([["Authorization", "Bearer injected-secret"]]);
    fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    let exported = archive.export("a").unwrap();
    assert!(
        !String::from_utf8(exported)
            .unwrap()
            .contains("injected-secret")
    );
    stored["id"] = json!("different");
    fs::write(&path, serde_json::to_vec(&stored).unwrap()).unwrap();
    assert!(archive.reopen("a").is_err());
    assert!(archive.list().is_err());
    fs::write(&path, vec![b' '; 1025]).unwrap();
    assert!(Archive::open(config).is_err());
}

#[test]
fn incomplete_archive_writes_consume_quota_without_being_deleted() {
    let temp = Temp::new();
    let mut config = archive_config(&temp);
    config.max_reports = 1;
    let mut archive = Archive::open(config.clone()).unwrap();
    let directory = archive::Directory::open(&config.directory).unwrap();
    let mut pending = directory.create(".pending-interrupted-write").unwrap();
    pending.write_all(b"partial report").unwrap();
    pending.sync_all().unwrap();
    assert!(archive.list().unwrap().is_empty());
    assert!(archive.save("new", &report(1.0, true, "1.1.1.1")).is_err());
    assert_eq!(
        fs::read(config.directory.join(".pending-interrupted-write")).unwrap(),
        b"partial report"
    );
}

#[test]
#[cfg(unix)]
fn persistence_directory_is_anchored_and_cooperating_writers_are_locked() {
    use std::os::unix::fs::symlink;
    let temp = Temp::new();
    let path = temp.0.join("owned");
    let directory = archive::Directory::open(&path).unwrap();
    let other = archive::Directory::open(&path).unwrap();
    let lock = directory.lock().unwrap();
    assert!(other.lock().is_err());
    drop(lock);
    assert!(other.lock().is_ok());
    let moved = temp.0.join("moved");
    fs::rename(&path, &moved).unwrap();
    let unrelated = temp.0.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    symlink(&unrelated, &path).unwrap();
    directory.create("owned-only").unwrap();
    assert!(moved.join("owned-only").exists());
    assert!(!unrelated.join("owned-only").exists());
}

#[test]
#[cfg(unix)]
fn archive_permissions_symlinks_hardlinks_and_unsafe_directories() {
    use std::os::unix::{
        ffi::OsStrExt,
        fs::{PermissionsExt, symlink},
    };
    let temp = Temp::new();
    let config = archive_config(&temp);
    let mut archive = Archive::open(config.clone()).unwrap();
    archive.save("safe", &report(1.0, true, "1.1.1.1")).unwrap();
    assert_eq!(
        fs::metadata(&config.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    let safe = config.directory.join("report-safe.json");
    assert_eq!(
        fs::metadata(&safe).unwrap().permissions().mode() & 0o777,
        0o600
    );
    symlink(&safe, config.directory.join("report-link.json")).unwrap();
    assert!(archive.reopen("link").is_err());
    fs::remove_file(config.directory.join("report-link.json")).unwrap();
    fs::hard_link(&safe, config.directory.join("hard")).unwrap();
    assert!(archive.reopen("safe").is_err());
    fs::remove_file(config.directory.join("hard")).unwrap();
    let alias = temp.0.join("alias");
    symlink(&config.directory, &alias).unwrap();
    let mut other = config.clone();
    other.directory = alias;
    assert!(Archive::open(other).is_err());
    let mut other = config.clone();
    other.directory = temp.0.join("history/../escape");
    assert!(Archive::open(other).is_err());
    let fifo = config.directory.join("report-fifo.json");
    let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    assert!(archive.reopen("fifo").is_err());
    fs::set_permissions(&config.directory, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(Archive::open(config).is_err());
}

fn recording_config(temp: &Temp) -> RecordingConfig {
    RecordingConfig {
        enabled: true,
        acknowledge_sensitive_raw_packets: true,
        directory: temp.0.join("raw"),
        max_files: 2,
        max_file_bytes: 46,
        max_total_bytes: 92,
        max_record_bytes: 64,
    }
}

#[test]
fn recorder_rotates_only_owned_files_with_exact_limits_and_no_overwrite() {
    let temp = Temp::new();
    let config = recording_config(&temp);
    let mut recorder = Recorder::open(config.clone()).unwrap();
    let unrelated = config.directory.join("capture-unrelated.pcap");
    fs::write(&unrelated, b"keep me").unwrap();
    for _ in 0..5 {
        recorder.write_record(&record()).unwrap();
    }
    let files = recorder.finish().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(fs::read(&unrelated).unwrap(), b"keep me");
    for file in &files {
        let bytes = fs::read(config.directory.join(file)).unwrap();
        assert_eq!(bytes.len(), 46);
        assert_eq!(read(&bytes).unwrap(), [record()]);
    }
    let mut next = Recorder::open(config.clone()).unwrap();
    next.write_record(&record()).unwrap();
    let next_files = next.finish().unwrap();
    assert!(!files.contains(&next_files[0]));
    for file in files {
        assert!(config.directory.join(file).exists());
    }
    let mut bounded = Recorder::open(RecordingConfig {
        max_total_bytes: 46,
        ..config.clone()
    })
    .unwrap();
    for _ in 0..3 {
        bounded.write_record(&record()).unwrap();
    }
    assert_eq!(bounded.finish().unwrap().len(), 1);
    let mut off = config.clone();
    off.enabled = false;
    assert!(Recorder::open(off).is_err());
    let mut off = config;
    off.acknowledge_sensitive_raw_packets = false;
    assert!(Recorder::open(off).is_err());
}

#[test]
fn recorder_rejects_oversize_records_and_replaced_rotation_paths() {
    let temp = Temp::new();
    let config = recording_config(&temp);
    let mut recorder = Recorder::open(config.clone()).unwrap();
    let mut oversized = record();
    oversized.bytes.push(9);
    assert!(recorder.write_record(&oversized).is_err());
    oversized.bytes.resize(65, 0);
    assert!(recorder.write_record(&oversized).is_err());
    recorder.write_record(&record()).unwrap();
    recorder.write_record(&record()).unwrap();
    let first = fs::read_dir(&config.directory)
        .unwrap()
        .map(|e| e.unwrap().path())
        .min()
        .unwrap();
    // Keep the original inode alive while replacing its pathname.
    let backup = temp.0.join("owned-backup");
    fs::rename(&first, backup).unwrap();
    fs::write(&first, b"unrelated replacement").unwrap();
    assert!(recorder.write_record(&record()).is_err());
    assert_eq!(fs::read(&first).unwrap(), b"unrelated replacement");
    assert!(recorder.flush().is_err());
}

#[test]
fn recorder_rotates_interface_changes_and_bounds_multiple_records_per_file() {
    let temp = Temp::new();
    let config = RecordingConfig {
        max_file_bytes: 68,
        max_total_bytes: 136,
        ..recording_config(&temp)
    };
    let mut recorder = Recorder::open(config.clone()).unwrap();
    recorder.write_record(&record()).unwrap();
    recorder.write_record(&record()).unwrap();
    let mut raw = record();
    raw.interface.linktype = 101;
    raw.interface.snaplen = 128;
    recorder.write_record(&raw).unwrap();
    let files = recorder.finish().unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(
        read(&fs::read(config.directory.join(&files[0])).unwrap())
            .unwrap()
            .len(),
        2
    );
    let records = read(&fs::read(config.directory.join(&files[1])).unwrap()).unwrap();
    assert_eq!(records[0].interface.linktype, 101);
    assert_eq!(records[0].interface.snaplen, 128);
}

#[test]
fn writers_propagate_io_failures_and_remain_terminal_after_partial_writes() {
    struct Fails {
        remaining: usize,
    }
    impl Write for Fails {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.remaining == 0 {
                return Err(std::io::Error::other("disk full"));
            }
            let count = self.remaining.min(bytes.len());
            self.remaining -= count;
            Ok(count)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("flush failed"))
        }
    }
    assert!(PcapWriter::new(Fails { remaining: 10 }, 1, 64).is_err());
    let mut writer = PcapWriter::new(Fails { remaining: 42 }, 1, 64).unwrap();
    assert!(writer.write_record(&record()).is_err());
    assert!(writer.write_record(&record()).is_err());
    assert!(writer.flush().is_err());
}
