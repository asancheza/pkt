use crate::{packet::Packet, pcap};
use anyhow::{Context, Result};
use std::{fs::File, path::Path};

pub struct CaptureFile {
    reader: pcap::CaptureReader<File>,
}

impl CaptureFile {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
        Ok(Self {
            reader: pcap::CaptureReader::new(
                file,
                pcap::ReadLimits {
                    max_record_bytes: 65535,
                    ..Default::default()
                },
            )?,
        })
    }

    pub fn next_packet(&mut self) -> Result<Option<Packet>> {
        self.reader
            .next_record()?
            .map(packet_from_record)
            .transpose()
    }
}

fn packet_from_record(record: pcap::CaptureRecord) -> Result<Packet> {
    let (timestamp_ns, timestamp_note) = match record.timestamp {
        Some(timestamp) => match timestamp.unix_nanos().and_then(|value| {
            u64::try_from(value).context("Capture timestamp outside u64 epoch nanoseconds")
        }) {
            Ok(value) => (Some(value), None),
            Err(error) => (
                None,
                Some(format!(
                    "{error:#}; exact original ticks retained; floating seconds are approximate and classic export must be lossless"
                )),
            ),
        },
        None => (
            None,
            Some("Capture timestamp unavailable in this record".into()),
        ),
    };
    let seconds = record.timestamp.map_or(f64::NAN, |timestamp| {
        let denominator = match timestamp.resolution {
            pcap::Resolution::Decimal(exponent) => 10f64.powi(i32::from(exponent)),
            pcap::Resolution::Binary(exponent) => 2f64.powi(i32::from(exponent)),
        };
        timestamp.ticks as f64 / denominator + timestamp.offset_seconds as f64
    });
    let mut packet = crate::packet::decode(
        &record.bytes,
        record.wire_len,
        seconds,
        record.interface.linktype,
    );
    packet.timestamp_ns = timestamp_ns;
    packet.timestamp_source = "pcap".into();
    packet.capture_metadata = Some(crate::packet::CaptureMetadata {
        section: record.interface.section,
        interface_id: record.interface.id,
        name: record.interface.name.clone(),
        snaplen: record.interface.snaplen,
        timestamp_resolution: match record.interface.resolution {
            pcap::Resolution::Decimal(value) => crate::packet::CaptureResolution::Decimal(value),
            pcap::Resolution::Binary(value) => crate::packet::CaptureResolution::Binary(value),
        },
        timestamp_ticks: record.timestamp.map(|time| time.ticks),
        timestamp_offset_seconds: record.interface.offset_seconds,
        timestamp_note: timestamp_note.clone(),
    });
    packet.layers.push((
        "Capture interface".into(),
        format!(
            "section={} interface={} name={} linktype={} snaplen={} timestamp_resolution={:?} offset_seconds={}",
            record.interface.section,
            record.interface.id,
            record.interface.name.as_deref().unwrap_or("(unnamed)"),
            record.interface.linktype,
            record.interface.snaplen,
            record.interface.resolution,
            record.interface.offset_seconds,
        ),
    ));
    if let Some(note) = timestamp_note {
        packet.layers.push(("Capture timestamp".into(), note));
    }
    Ok(packet)
}

pub fn record(packet: &Packet) -> pcap::CaptureRecord {
    let original = packet.capture_metadata.as_ref();
    let resolution = original.map_or(pcap::Resolution::Decimal(9), |metadata| {
        match metadata.timestamp_resolution {
            crate::packet::CaptureResolution::Decimal(value) => pcap::Resolution::Decimal(value),
            crate::packet::CaptureResolution::Binary(value) => pcap::Resolution::Binary(value),
        }
    });
    pcap::CaptureRecord {
        timestamp: if let Some(metadata) = original {
            metadata.timestamp_ticks.map(|ticks| pcap::Timestamp {
                ticks,
                resolution,
                offset_seconds: metadata.timestamp_offset_seconds,
            })
        } else {
            packet.timestamp_ns.map(|ticks| pcap::Timestamp {
                ticks,
                resolution,
                offset_seconds: 0,
            })
        },
        wire_len: packet.length,
        interface: pcap::Interface {
            section: original.map_or(0, |metadata| metadata.section),
            id: original.map_or(0, |metadata| metadata.interface_id),
            linktype: packet.linktype,
            snaplen: packet
                .capture_metadata
                .as_ref()
                .map_or(65535, |metadata| metadata.snaplen),
            resolution,
            offset_seconds: original.map_or(0, |metadata| metadata.timestamp_offset_seconds),
            name: original.and_then(|metadata| metadata.name.clone()),
        },
        bytes: packet.raw.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(timestamp: Option<pcap::Timestamp>) -> pcap::CaptureRecord {
        let mut bytes = vec![0u8; 54];
        bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        bytes[14] = 0x45;
        bytes[16..18].copy_from_slice(&40u16.to_be_bytes());
        bytes[23] = 6;
        bytes[26..30].copy_from_slice(&[192, 0, 2, 1]);
        bytes[30..34].copy_from_slice(&[198, 51, 100, 1]);
        bytes[34..36].copy_from_slice(&40000u16.to_be_bytes());
        bytes[36..38].copy_from_slice(&443u16.to_be_bytes());
        bytes[46] = 0x50;
        bytes[47] = 0x02;
        pcap::CaptureRecord {
            timestamp,
            wire_len: 54,
            bytes,
            interface: pcap::Interface {
                section: 2,
                id: 3,
                linktype: 1,
                snaplen: 256,
                resolution: pcap::Resolution::Decimal(9),
                offset_seconds: 0,
                name: Some("fixture".into()),
            },
        }
    }

    #[test]
    fn timestamp_less_records_remain_unavailable_and_cannot_time_match() {
        let packet = packet_from_record(fixture(None)).unwrap();
        assert!(packet.timestamp.is_nan());
        assert_eq!(packet.timestamp_ns, None);
        let source = packet.source_socket.unwrap();
        let destination = packet.destination_socket.unwrap();
        let state = crate::store::Store::shared("PCAPNG fixture".into());
        state.lock().unwrap().push(packet);
        let store = state.lock().unwrap();
        assert!(
            store
                .correlate(source, destination, "TCP", 0.0, f64::MAX)
                .unwrap()
                .packet_ids
                .is_empty()
        );
        assert!(store.sessions()[0].partial);
        let json = serde_json::to_value(store.snapshot(0, 1)).unwrap();
        assert!(json["packets"][0]["timestamp"].is_null());
        assert!(json["packets"][0]["timestamp_ns"].is_null());
    }

    #[test]
    fn exact_timestamps_and_interface_metadata_survive_the_adapter() {
        let timestamp = pcap::Timestamp {
            ticks: 1_799_999_999_123_456_789,
            resolution: pcap::Resolution::Decimal(9),
            offset_seconds: 0,
        };
        let packet = packet_from_record(fixture(Some(timestamp))).unwrap();
        assert_eq!(packet.timestamp_ns, Some(timestamp.ticks));
        let metadata = packet.capture_metadata.as_ref().unwrap();
        assert_eq!(metadata.section, 2);
        assert_eq!(metadata.interface_id, 3);
        assert_eq!(metadata.name.as_deref(), Some("fixture"));
        let exported = record(&packet);
        assert_eq!(exported.interface.snaplen, 256);
        assert_eq!(
            exported.timestamp.unwrap().unix_nanos().unwrap(),
            timestamp.unix_nanos().unwrap()
        );
    }

    #[test]
    fn subnanosecond_ticks_remain_importable_without_lossy_classic_export() {
        let timestamp = pcap::Timestamp {
            ticks: 1,
            resolution: pcap::Resolution::Decimal(10),
            offset_seconds: 0,
        };
        let mut input = fixture(Some(timestamp));
        input.interface.resolution = timestamp.resolution;
        let packet = packet_from_record(input).unwrap();
        assert_eq!(packet.timestamp_ns, None);
        assert!(packet.timestamp.is_finite());
        assert_eq!(
            packet.capture_metadata.as_ref().unwrap().timestamp_ticks,
            Some(1)
        );
        let record = record(&packet);
        assert_eq!(record.timestamp, Some(timestamp));
        let mut writer = pcap::PcapWriter::new(Vec::new(), 1, 256).unwrap();
        assert!(writer.write_record(&record).is_err());
    }
}
