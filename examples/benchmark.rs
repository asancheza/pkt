//! Synthetic decoder/store benchmark; deliberately not a kernel-capture benchmark.
#[allow(dead_code)]
#[path = "../src/flow.rs"]
mod flow;
#[allow(dead_code)]
#[path = "../src/packet.rs"]
mod packet;
#[allow(dead_code)]
#[path = "../src/store.rs"]
mod store;

use anyhow::{Result, bail};
use std::{hint::black_box, time::Instant};

fn usage() -> Result<libc::rusage> {
    let mut value = std::mem::MaybeUninit::uninit();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, value.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(unsafe { value.assume_init() })
}

fn seconds(value: libc::timeval) -> f64 {
    value.tv_sec as f64 + value.tv_usec as f64 / 1_000_000.0
}

fn main() -> Result<()> {
    if cfg!(debug_assertions) {
        bail!("Run with cargo run --release --example benchmark -- [10000..1000000]");
    }
    let count = std::env::args()
        .nth(1)
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(100_000);
    if !(10_000..=1_000_000).contains(&count) {
        bail!("Packet count must be between 10000 and 1000000");
    }
    let mut bytes = vec![0u8; 256];
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&242u16.to_be_bytes());
    bytes[23] = 6;
    bytes[26..30].copy_from_slice(&[192, 0, 2, 1]);
    bytes[30..34].copy_from_slice(&[198, 51, 100, 1]);
    bytes[34..36].copy_from_slice(&40000u16.to_be_bytes());
    bytes[36..38].copy_from_slice(&443u16.to_be_bytes());
    bytes[46] = 0x50;
    bytes[47] = 0x10;
    let state = store::Store::shared("synthetic benchmark".into());
    let before = usage()?;
    let start = Instant::now();
    for sequence in 0..count {
        bytes[38..42].copy_from_slice(&(sequence as u32 * 202).to_be_bytes());
        let decoded = packet::decode(black_box(&bytes), 256, sequence as f64 / 1000.0, 1);
        state.lock().unwrap().push(decoded);
    }
    let elapsed = start.elapsed().as_secs_f64();
    let after = usage()?;
    let retained = state.lock().unwrap().packets.len();
    assert!(retained <= store::CAPACITY);
    let peak_rss_bytes = if cfg!(target_os = "macos") {
        after.ru_maxrss as u64
    } else {
        after.ru_maxrss as u64 * 1024
    };
    println!(
        "{}",
        serde_json::json!({
            "scope": "synthetic Ethernet/IPv4/TCP decode + bounded store; no socket capture, live drops, or network throughput measured",
            "build": "release",
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "packets": count,
            "captured_bytes_per_packet": bytes.len(),
            "wall_seconds": elapsed,
            "packets_per_second": count as f64 / elapsed,
            "user_cpu_seconds": seconds(after.ru_utime) - seconds(before.ru_utime),
            "system_cpu_seconds": seconds(after.ru_stime) - seconds(before.ru_stime),
            "peak_rss_bytes": peak_rss_bytes,
            "retained_packets": retained,
        })
    );
    Ok(())
}
