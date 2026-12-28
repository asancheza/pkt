use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Serialize)]
pub struct Packet {
    pub id: u64,
    pub timestamp: f64,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub length: u32,
    pub captured: usize,
    pub info: String,
    pub layers: Vec<(String, String)>,
    pub hex: String,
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
            p.source = Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]).to_string();
            p.destination = Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]).to_string();
            p.layers.push((
                "IPv4".into(),
                format!(
                    "TTL {} | ID {} | total length {total}",
                    bytes[8],
                    u16be(bytes, 4)
                ),
            ));
            if u16be(bytes, 6) & 0x1fff != 0 {
                p.info = format!("Fragment offset {}", (u16be(bytes, 6) & 0x1fff) * 8);
                return Ok(());
            }
            next = bytes[9];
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
            p.source = Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap()).to_string();
            p.destination =
                Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[24..40]).unwrap()).to_string();
            p.layers.push((
                "IPv6".into(),
                format!(
                    "Hop limit {} | payload length {}",
                    bytes[7],
                    u16be(bytes, 4)
                ),
            ));
            let mut proto = bytes[6];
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
                if proto == 44 && u16be(bytes, 2) & 0xfff8 != 0 {
                    p.info = "IPv6 non-initial fragment".into();
                    return Ok(());
                }
                p.layers.push((
                    "IPv6 extension".into(),
                    format!("Type {proto} | {size} bytes"),
                ));
                proto = bytes[0];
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
            ports(p, u16be(bytes, 0), u16be(bytes, 2));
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
            ports(p, src, dst);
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

fn ports(p: &mut Packet, src: u16, dst: u16) {
    for (address, port) in [(&mut p.source, src), (&mut p.destination, dst)] {
        *address = if address.contains(':') {
            format!("[{address}]:{port}")
        } else {
            format!("{address}:{port}")
        };
    }
}

#[cfg(test)]
mod tests {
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
    }
}
