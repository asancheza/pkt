use crate::packet::Packet;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};

#[derive(Serialize)]
pub struct Flow {
    pub id: String,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub first: f64,
    pub last: f64,
    pub packets: u64,
    pub bytes: u64,
    pub state: String,
    pub packet_ids: Vec<u64>,
}

pub fn summarize(packets: &VecDeque<Packet>) -> Vec<Flow> {
    let mut flows = BTreeMap::<String, Flow>::new();
    for packet in packets {
        let protocol = match packet.protocol.as_str() {
            "TCP" => "TCP",
            "UDP" | "DNS" => "UDP",
            _ => continue,
        };
        if packet.source.parse::<std::net::SocketAddr>().is_err()
            || packet.destination.parse::<std::net::SocketAddr>().is_err()
        {
            continue;
        }
        let (a, b) = if packet.source < packet.destination {
            (&packet.source, &packet.destination)
        } else {
            (&packet.destination, &packet.source)
        };
        let id = format!("{protocol}|{a}|{b}");
        let flow = flows.entry(id.clone()).or_insert_with(|| Flow {
            id,
            protocol: protocol.into(),
            source: packet.source.clone(),
            destination: packet.destination.clone(),
            first: packet.timestamp,
            last: packet.timestamp,
            packets: 0,
            bytes: 0,
            state: "traffic observed".into(),
            packet_ids: Vec::new(),
        });
        flow.first = flow.first.min(packet.timestamp);
        flow.last = flow.last.max(packet.timestamp);
        flow.packets += 1;
        flow.bytes += u64::from(packet.length);
        flow.packet_ids.push(packet.id);
        if protocol == "TCP" {
            if packet.info.contains("RST") {
                flow.state = "RST observed".into();
            } else if packet.info.contains("FIN") && flow.state != "RST observed" {
                flow.state = "FIN observed".into();
            } else if packet.info.contains("SYN") && flow.state == "traffic observed" {
                flow.state = "SYN observed".into();
            } else if packet.info.contains("ACK") && flow.state == "SYN observed" {
                flow.state = "ACK after SYN observed".into();
            }
        }
    }
    let mut result: Vec<_> = flows.into_values().collect();
    result.sort_by(|a, b| b.last.total_cmp(&a.last));
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups_both_directions_but_not_different_transports() {
        let mut a = crate::packet::decode(&[], 64, 2.0, 1);
        a.source = "192.0.2.1:1234".into();
        a.destination = "192.0.2.2:443".into();
        a.protocol = "TCP".into();
        a.info = "[SYN]".into();
        a.id = 1;
        let mut b = a.clone();
        std::mem::swap(&mut b.source, &mut b.destination);
        b.info = "[RST]".into();
        b.id = 2;
        b.timestamp = 1.0;
        let mut c = a.clone();
        c.protocol = "UDP".into();
        c.id = 3;
        let flows = summarize(&VecDeque::from([a, b, c]));
        assert_eq!(flows.len(), 2);
        let tcp = flows.iter().find(|f| f.protocol == "TCP").unwrap();
        assert_eq!(tcp.packet_ids, [1, 2]);
        assert_eq!(tcp.bytes, 128);
        assert_eq!(tcp.first, 1.0);
        assert_eq!(tcp.state, "RST observed");
    }
}
