use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Debug, Serialize)]
pub struct TcpMetadata {
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: u16,
    pub payload_len: Option<u32>,
    pub truncated: bool,
}

impl TcpMetadata {
    pub fn has_flag(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub enum CaptureResolution {
    Decimal(u8),
    Binary(u8),
}

#[derive(Clone, Debug, Serialize)]
pub struct CaptureMetadata {
    pub section: u32,
    pub interface_id: u32,
    pub name: Option<String>,
    pub snaplen: u32,
    pub timestamp_resolution: CaptureResolution,
    #[serde(serialize_with = "serialize_timestamp_ns")]
    pub timestamp_ticks: Option<u64>,
    pub timestamp_offset_seconds: i64,
    pub timestamp_note: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Packet {
    pub id: u64,
    pub timestamp: f64,
    #[serde(serialize_with = "serialize_timestamp_ns")]
    pub timestamp_ns: Option<u64>,
    pub timestamp_source: String,
    pub ingested_at: f64,
    #[serde(skip_serializing)]
    pub raw: Vec<u8>,
    pub linktype: u32,
    pub capture_metadata: Option<CaptureMetadata>,
    pub source_socket: Option<SocketAddr>,
    pub destination_socket: Option<SocketAddr>,
    pub tcp: Option<TcpMetadata>,
    pub fragmented: bool,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub length: u32,
    pub captured: usize,
    pub info: String,
    pub layers: Vec<(String, String)>,
    pub hex: String,
}

fn serialize_timestamp_ns<S: serde::Serializer>(
    value: &Option<u64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match value {
        Some(value) => serializer.serialize_some(&value.to_string()),
        None => serializer.serialize_none(),
    }
}

impl Packet {
    pub fn matches(&self, query: &str) -> bool {
        let text = format!(
            "{} {} {} {}",
            self.source, self.destination, self.protocol, self.info
        )
        .to_lowercase();
        query
            .to_lowercase()
            .split_whitespace()
            .all(|word| text.contains(word))
    }
}

fn u16be(data: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([data[offset], data[offset + 1]])
}

fn mac(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn decode(data: &[u8], length: u32, timestamp: f64, linktype: u32) -> Packet {
    let hex = data
        .chunks(16)
        .enumerate()
        .map(|(row, bytes)| {
            let digits = bytes
                .iter()
                .map(|b| format!("{b:02x} "))
                .collect::<String>();
            let ascii = bytes
                .iter()
                .map(|&b| {
                    if (32..127).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect::<String>();
            format!("{:04x}  {:48}  {ascii}", row * 16, digits)
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut packet = Packet {
        id: 0,
        timestamp,
        timestamp_ns: None,
        timestamp_source: "provided".into(),
        ingested_at: 0.0,
        raw: data.to_vec(),
        linktype,
        capture_metadata: None,
        source_socket: None,
        destination_socket: None,
        tcp: None,
        fragmented: false,
        source: "-".into(),
        destination: "-".into(),
        protocol: "OTHER".into(),
        length,
        captured: data.len(),
        info: String::new(),
        layers: Vec::new(),
        hex,
    };
    if let Err(message) = decode_layers(data, linktype, &mut packet) {
        if !packet.info.is_empty() {
            packet.info.push_str(" | ");
        }
        packet.info.push_str(message);
    }
    if data.len() < length as usize {
        packet.layers.push((
            "Capture".into(),
            format!("{} of {length} bytes retained", data.len()),
        ));
    }
    packet
}

fn decode_layers(data: &[u8], linktype: u32, p: &mut Packet) -> Result<(), &'static str> {
    let (mut offset, mut ether) = match linktype {
        1 => {
            if data.len() < 14 {
                return Err("Truncated Ethernet header");
            }
            p.source = mac(&data[6..12]);
            p.destination = mac(&data[..6]);
            p.layers.push((
                "Ethernet".into(),
                format!("{} -> {}", p.source, p.destination),
            ));
            (14, u16be(data, 12))
        }
        113 => {
            if data.len() < 16 {
                return Err("Truncated Linux cooked header");
            }
            (16, u16be(data, 14))
        }
        276 => {
            if data.len() < 20 {
                return Err("Truncated Linux cooked v2 header");
            }
            (20, u16be(data, 0))
        }
        101 => (
            0,
            match data.first().map(|b| b >> 4) {
                Some(4) => 0x0800,
                Some(6) => 0x86dd,
                _ => return Err("Unknown raw IP version"),
            },
        ),
        _ => return Err("Unsupported link-layer format"),
    };
    for _ in 0..4 {
        if !matches!(ether, 0x8100 | 0x88a8 | 0x9100) {
            break;
        }
        if data.len() < offset + 4 {
            return Err("Truncated VLAN header");
        }
        p.layers.push((
            "VLAN".into(),
            format!("ID {}", u16be(data, offset) & 0x0fff),
        ));
        ether = u16be(data, offset + 2);
        offset += 4;
    }
    let mut bytes = &data[offset..];
    let next;
    let (source_ip, destination_ip);
    let mut transport_len;
    match ether {
        0x0806 => {
            p.protocol = "ARP".into();
            if bytes.len() < 8 {
                return Err("Truncated ARP header");
            }
            if u16be(bytes, 2) == 0x0800 && bytes[4] == 6 && bytes[5] == 4 && bytes.len() >= 28 {
                p.source = Ipv4Addr::new(bytes[14], bytes[15], bytes[16], bytes[17]).to_string();
                p.destination =
                    Ipv4Addr::new(bytes[24], bytes[25], bytes[26], bytes[27]).to_string();
                p.info = match u16be(bytes, 6) {
                    1 => format!("Who has {}? Tell {}", p.destination, p.source),
                    2 => format!("{} is at {}", p.source, mac(&bytes[8..14])),
                    op => format!("Operation {op}"),
                };
            } else {
                p.info = "ARP (unrecognized or truncated address format)".into();
            }
            p.layers.push(("ARP".into(), p.info.clone()));
            return Ok(());
        }
        0x0800 => {
            p.protocol = "IPv4".into();
            if bytes.len() < 20 {
                return Err("Truncated IPv4 header");
            }
            let header = usize::from(bytes[0] & 15) * 4;
            let total = usize::from(u16be(bytes, 2));
            if bytes[0] >> 4 != 4 || header < 20 || total < header {
                return Err("Invalid IPv4 header");
            }
            if bytes.len() < header {
                return Err("Truncated IPv4 options");
            }
            bytes = &bytes[..bytes.len().min(total)];
            source_ip = IpAddr::V4(Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]));
            destination_ip = IpAddr::V4(Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]));
            p.source = source_ip.to_string();
            p.destination = destination_ip.to_string();
            p.layers.push((
                "IPv4".into(),
                format!(
                    "TTL {} | ID {} | total length {total}",
                    bytes[8],
                    u16be(bytes, 4)
                ),
            ));
            p.fragmented = u16be(bytes, 6) & 0x3fff != 0;
            if u16be(bytes, 6) & 0x1fff != 0 {
                p.info = format!("Fragment offset {}", (u16be(bytes, 6) & 0x1fff) * 8);
                return Ok(());
            }
            next = bytes[9];
            transport_len = total - header;
            bytes = &bytes[header..];
        }
        0x86dd => {
            p.protocol = "IPv6".into();
            if bytes.len() < 40 {
                return Err("Truncated IPv6 header");
            }
            if bytes[0] >> 4 != 6 {
                return Err("Invalid IPv6 version");
            }
            source_ip = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap()));
            destination_ip = IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&bytes[24..40]).unwrap(),
            ));
            p.source = source_ip.to_string();
            p.destination = destination_ip.to_string();
            p.layers.push((
                "IPv6".into(),
                format!(
                    "Hop limit {} | payload length {}",
                    bytes[7],
                    u16be(bytes, 4)
                ),
            ));
            let mut proto = bytes[6];
            transport_len = usize::from(u16be(bytes, 4));
            let end = bytes.len().min(40 + usize::from(u16be(bytes, 4)));
            bytes = &bytes[40..end];
            for _ in 0..16 {
                if !matches!(proto, 0 | 43 | 44 | 51 | 60) {
                    break;
                }
                if bytes.len() < 2 {
                    return Err("Truncated IPv6 extension");
                }
                let size = match proto {
                    44 => 8,
                    51 => (usize::from(bytes[1]) + 2) * 4,
                    _ => (usize::from(bytes[1]) + 1) * 8,
                };
                if bytes.len() < size {
                    return Err("Truncated IPv6 extension");
                }
                if proto == 44 {
                    p.fragmented = u16be(bytes, 2) & 0xfff9 != 0;
                    if u16be(bytes, 2) & 0xfff8 != 0 {
                        p.info = "IPv6 non-initial fragment".into();
                        return Ok(());
                    }
                }
                p.layers.push((
                    "IPv6 extension".into(),
                    format!("Type {proto} | {size} bytes"),
                ));
                proto = bytes[0];
                transport_len -= size;
                bytes = &bytes[size..];
            }
            next = proto;
        }
        other => {
            p.info = format!("EtherType 0x{other:04x}");
            return Ok(());
        }
    }
    match next {
        6 => {
            p.protocol = "TCP".into();
            if bytes.len() < 20 {
                return Err("Truncated TCP header");
            }
            let header = usize::from(bytes[12] >> 4) * 4;
            if header < 20 {
                return Err("Invalid TCP header length");
            }
            ports(
                p,
                source_ip,
                destination_ip,
                u16be(bytes, 0),
                u16be(bytes, 2),
            );
            let flags = [
                (0x01, "FIN"),
                (0x02, "SYN"),
                (0x04, "RST"),
                (0x08, "PSH"),
                (0x10, "ACK"),
                (0x20, "URG"),
                (0x40, "ECE"),
                (0x80, "CWR"),
            ];
            let flags = flags
                .iter()
                .filter(|(bit, _)| bytes[13] & bit != 0)
                .map(|(_, name)| *name)
                .collect::<Vec<_>>()
                .join(", ");
            let seq = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
            let ack = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
            p.tcp = Some(TcpMetadata {
                sequence: seq,
                acknowledgment: ack,
                flags: u16::from(bytes[13]) | (u16::from(bytes[12] & 1) << 8),
                payload_len: (!p.fragmented)
                    .then(|| transport_len.checked_sub(header).map(|len| len as u32))
                    .flatten(),
                truncated: bytes.len() < transport_len || bytes.len() < header,
            });
            p.info = format!("[{flags}] Seq={seq} Ack={ack} Win={}", u16be(bytes, 14));
            p.layers.push(("TCP".into(), p.info.clone()));
            if bytes.len() < header {
                return Err("Truncated TCP options");
            }
        }
        17 => {
            p.protocol = "UDP".into();
            if bytes.len() < 8 {
                return Err("Truncated UDP header");
            }
            let (src, dst, len) = (
                u16be(bytes, 0),
                u16be(bytes, 2),
                usize::from(u16be(bytes, 4)),
            );
            if len < 8 {
                return Err("Invalid UDP length");
            }
            ports(p, source_ip, destination_ip, src, dst);
            p.info = format!("UDP length {len}");
            p.layers.push(("UDP".into(), p.info.clone()));
            let payload = &bytes[8..bytes.len().min(len)];
            if (src == 53 || dst == 53) && payload.len() >= 12 {
                p.protocol = "DNS".into();
                p.info = format!(
                    "{} 0x{:04x} | {} questions, {} answers",
                    if payload[2] & 0x80 == 0 {
                        "Query"
                    } else {
                        "Response"
                    },
                    u16be(payload, 0),
                    u16be(payload, 4),
                    u16be(payload, 6)
                );
                p.layers.push(("DNS".into(), p.info.clone()));
            }
        }
        1 | 58 => {
            p.protocol = if next == 1 { "ICMP" } else { "ICMPv6" }.into();
            if bytes.len() < 4 {
                return Err("Truncated ICMP header");
            }
            p.info = format!("Type {} | Code {}", bytes[0], bytes[1]);
            p.layers.push((p.protocol.clone(), p.info.clone()));
        }
        50 => p.info = "ESP encrypted payload (not decoded)".into(),
        59 => p.info = "No next header".into(),
        proto => p.info = format!("IP protocol {proto} (not decoded)"),
    }
    Ok(())
}

fn ports(p: &mut Packet, source: IpAddr, destination: IpAddr, src: u16, dst: u16) {
    let source = SocketAddr::new(source, src);
    let destination = SocketAddr::new(destination, dst);
    p.source_socket = Some(source);
    p.destination_socket = Some(destination);
    p.source = source.to_string();
    p.destination = destination.to_string();
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn dns_frame() -> Vec<u8> {
        let mut frame = vec![0; 14 + 20 + 8 + 12];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip = &mut frame[14..];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&40u16.to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&[192, 0, 2, 1]);
        ip[16..20].copy_from_slice(&[192, 0, 2, 53]);
        ip[20..22].copy_from_slice(&50000u16.to_be_bytes());
        ip[22..24].copy_from_slice(&53u16.to_be_bytes());
        ip[24..26].copy_from_slice(&20u16.to_be_bytes());
        ip[28..30].copy_from_slice(&0x1234u16.to_be_bytes());
        ip[32..34].copy_from_slice(&1u16.to_be_bytes());
        frame
    }

    #[test]
    fn decodes_dns_and_respects_ip_length_over_ethernet_padding() {
        let mut data = dns_frame();
        data.extend_from_slice(&[255; 20]);
        let p = decode(&data, data.len() as u32, 0.0, 1);
        assert_eq!(p.protocol, "DNS");
        assert_eq!(p.source, "192.0.2.1:50000");
        assert_eq!(p.destination, "192.0.2.53:53");
        assert!(p.info.contains("0x1234"));
        assert!(p.matches("dns 192.0.2.53"));
        assert!(!p.matches("tcp"));
        assert_eq!(p.source_socket, Some("192.0.2.1:50000".parse().unwrap()));
        assert_eq!(p.destination_socket, Some("192.0.2.53:53".parse().unwrap()));
        assert_eq!(p.raw, data);
        assert_eq!(p.linktype, 1);
        assert_eq!(p.timestamp_source, "provided");
        let json = serde_json::to_value(&p).unwrap();
        assert!(json.get("raw").is_none());
        assert_eq!(json["source_socket"], "192.0.2.1:50000");
    }

    #[test]
    fn every_truncation_is_safe_and_fragments_are_not_ports() {
        let mut frame = dns_frame();
        for n in 0..frame.len() {
            decode(&frame[..n], frame.len() as u32, 0.0, 1);
        }
        frame[20..22].copy_from_slice(&1u16.to_be_bytes());
        let p = decode(&frame, frame.len() as u32, 0.0, 1);
        assert_eq!(p.protocol, "IPv4");
        assert_eq!(p.source, "192.0.2.1");
        assert!(p.info.contains("Fragment"));
        assert!(p.fragmented);
        assert!(p.source_socket.is_none());
        assert!(p.tcp.is_none());
    }

    #[test]
    fn serializes_nanoseconds_as_lossless_decimal_string_or_null() {
        let mut packet = decode(&[], 0, 0.0, 101);
        assert!(serde_json::to_value(&packet).unwrap()["timestamp_ns"].is_null());
        packet.timestamp_ns = Some(1_700_000_000_123_456_789);
        assert_eq!(
            serde_json::to_value(&packet).unwrap()["timestamp_ns"],
            "1700000000123456789"
        );
    }

    #[test]
    fn decodes_vlan_and_ipv6_extensions_without_guessing_encryption() {
        let original = dns_frame();
        let mut vlan = original[..12].to_vec();
        vlan.extend_from_slice(&[0x81, 0, 0, 42, 8, 0]);
        vlan.extend_from_slice(&original[14..]);
        let p = decode(&vlan, vlan.len() as u32, 0.0, 1);
        assert_eq!(p.protocol, "DNS");
        assert!(
            p.layers
                .iter()
                .any(|(name, value)| name == "VLAN" && value == "ID 42")
        );

        let mut v6 = vec![0; 40 + 8 + 20];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&28u16.to_be_bytes());
        v6[6] = 0;
        v6[23] = 1;
        v6[39] = 2;
        v6[40] = 6;
        v6[48..50].copy_from_slice(&443u16.to_be_bytes());
        v6[50..52].copy_from_slice(&1234u16.to_be_bytes());
        v6[60] = 0x50;
        v6[61] = 0x12;
        let p = decode(&v6, v6.len() as u32, 0.0, 101);
        assert_eq!(p.protocol, "TCP");
        assert_eq!(p.source, "[::1]:443");
        assert!(p.info.contains("SYN, ACK"));
        assert_eq!(p.source_socket, Some("[::1]:443".parse().unwrap()));
        let tcp = p.tcp.unwrap();
        assert_eq!(tcp.flags, 0x12);
        assert_eq!(tcp.payload_len, Some(0));
        assert!(!tcp.truncated);
    }

    #[test]
    fn tcp_metadata_respects_truncation_options_padding_and_fragment_boundaries() {
        let original = crate::flow::tests::tcp(u32::MAX, 0x19, 8);
        let mut bytes = original.raw;
        bytes[28..32].copy_from_slice(&123u32.to_be_bytes());
        for n in 0..bytes.len() {
            let p = decode(&bytes[..n], bytes.len() as u32, 1.0, 101);
            if n < 40 {
                assert!(p.tcp.is_none());
                assert!(p.source_socket.is_none());
            } else {
                let tcp = p.tcp.unwrap();
                assert_eq!(tcp.sequence, u32::MAX);
                assert_eq!(tcp.acknowledgment, 123);
                assert_eq!(tcp.payload_len, Some(8));
                assert!(tcp.truncated);
            }
        }
        bytes.extend_from_slice(&[0; 20]);
        let p = decode(&bytes, bytes.len() as u32, 1.0, 101);
        assert_eq!(p.tcp.as_ref().unwrap().payload_len, Some(8));
        assert!(!p.tcp.unwrap().truncated);
        bytes[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        let p = decode(&bytes, bytes.len() as u32, 1.0, 101);
        assert!(p.fragmented);
        assert_eq!(p.tcp.unwrap().payload_len, None);
        bytes[6..8].fill(0);
        bytes[32] = 0xf0;
        let p = decode(&bytes, bytes.len() as u32, 1.0, 101);
        assert!(p.tcp.as_ref().unwrap().truncated);
        assert_eq!(p.tcp.unwrap().payload_len, None);
        assert!(p.info.contains("Truncated TCP options"));
    }

    #[test]
    fn ipv6_noninitial_and_first_fragments_do_not_invent_complete_payloads() {
        let original = crate::flow::tests::tcp(10, 0x10, 0);
        let mut bytes = vec![0; 48];
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&28u16.to_be_bytes());
        bytes[6] = 44;
        bytes[23] = 1;
        bytes[39] = 2;
        bytes[40] = 6;
        bytes.extend_from_slice(&original.raw[20..]);
        bytes[43] = 1;
        let p = decode(&bytes, bytes.len() as u32, 0.0, 101);
        assert!(p.fragmented);
        assert_eq!(p.tcp.unwrap().payload_len, None);
        bytes[43] = 8;
        let p = decode(&bytes, bytes.len() as u32, 0.0, 101);
        assert!(p.fragmented);
        assert!(p.tcp.is_none());
        assert!(p.source_socket.is_none());
        bytes[43] = 0;
        let p = decode(&bytes, bytes.len() as u32, 0.0, 101);
        assert!(!p.fragmented);
        assert_eq!(p.tcp.unwrap().payload_len, Some(0));
    }
}
