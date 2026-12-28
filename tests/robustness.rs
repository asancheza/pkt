#[allow(dead_code)]
#[path = "../src/archive.rs"]
mod archive;
#[allow(dead_code)]
#[path = "../src/flow.rs"]
mod flow;
#[allow(dead_code)]
#[path = "../src/packet.rs"]
mod packet;
#[allow(dead_code)]
#[path = "../src/pcap.rs"]
mod pcap;
#[allow(dead_code)]
#[path = "../src/store.rs"]
mod store;

#[test]
fn deterministic_bounded_decoder_corpus_never_panics() {
    let mut seed = 0x504b_5404u32;
    for length in 0..=512 {
        let bytes: Vec<_> = (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect();
        for linktype in [0, 1, 101, 113, 276, u32::MAX] {
            let decoded = packet::decode(&bytes, length as u32 + 17, 1.25, linktype);
            assert_eq!(decoded.captured, length);
            assert_eq!(decoded.length, length as u32 + 17);
        }
    }
}

#[test]
fn every_truncated_ipv4_tcp_prefix_is_bounded() {
    let mut bytes = [0xffu8; 128];
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&114u16.to_be_bytes());
    bytes[23] = 6;
    bytes[46] = 0xf0;
    for length in 0..bytes.len() {
        let decoded = packet::decode(&bytes[..length], 128, 1.0, 1);
        assert_eq!(decoded.captured, length);
        assert!(decoded.hex.len() <= length * 90);
    }
}

fn exercise_reader(bytes: &[u8]) {
    let limits = pcap::ReadLimits {
        max_block_bytes: 4096,
        max_record_bytes: 4096,
        max_interfaces: 8,
        max_records: 16,
        max_file_bytes: 65536,
    };
    if let Ok(mut reader) = pcap::CaptureReader::new(bytes, limits) {
        for _ in 0..=16 {
            match reader.next_record() {
                Ok(Some(record)) => {
                    assert!(record.bytes.len() <= 4096);
                    let _ = record.timestamp.map(|time| time.unix_nanos());
                }
                Ok(None) | Err(_) => return,
            }
        }
        panic!("Reader exceeded its configured record limit");
    }
}

#[test]
fn deterministic_classic_and_pcapng_mutation_corpus_is_bounded() {
    let mut classic = vec![0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0];
    for word in [0u32, 0, 256, 1, 42, 123, 4, 4] {
        classic.extend(word.to_le_bytes());
    }
    classic.extend([0x12, 0x34, 0x56, 0x78]);
    let mut ng = Vec::new();
    for word in [
        0x0a0d0d0au32,
        28,
        0x1a2b3c4d,
        1,
        u32::MAX,
        u32::MAX,
        28,
        1,
        20,
        1,
        256,
        20,
        6,
        36,
        0,
        0,
        42,
        4,
        4,
        0x78563412,
        36,
    ] {
        ng.extend(word.to_le_bytes());
    }
    for seed in [classic, ng] {
        exercise_reader(&seed);
        for length in 0..seed.len() {
            exercise_reader(&seed[..length]);
        }
        for offset in 0..seed.len() {
            for byte in [0, 0xff, 0x80] {
                let mut mutation = seed.clone();
                mutation[offset] = byte;
                exercise_reader(&mutation);
            }
        }
    }
    let mut random = 0x5043_4150u32;
    for length in 0..512 {
        let bytes: Vec<_> = (0..length)
            .map(|_| {
                random = random.wrapping_mul(1664525).wrapping_add(1013904223);
                (random >> 24) as u8
            })
            .collect();
        exercise_reader(&bytes);
    }
}
