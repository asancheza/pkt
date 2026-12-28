use crate::packet::{Packet, TcpMetadata};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
};

pub const SESSION_CAPACITY: usize = 1024;
const SEQUENCE_HISTORY: usize = 128;
const IDLE_SECONDS: f64 = 120.0;
pub const EVIDENCE_CAVEAT: &str = "Passive observations only: missing capture times, capture drops, duplication, offload, reordering and midstream capture limit conclusions and can resemble retransmissions; no network loss is proven.";

#[derive(Clone, Debug, Serialize)]
pub struct Flow {
    pub id: String,
    pub protocol: String,
    pub source: String,
    pub destination: String,
    pub source_socket: SocketAddr,
    pub destination_socket: SocketAddr,
    pub first: f64,
    pub last: f64,
    pub packets: u64,
    pub bytes: u64,
    pub state: String,
    pub packet_ids: Vec<u64>,
    pub unavailable_packet_ids: u64,
    pub partial: bool,
    pub possible_retransmissions: u64,
    pub possible_out_of_order: u64,
    pub sequence_history_limited: bool,
    pub evidence_caveat: &'static str,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key {
    protocol: &'static str,
    a: SocketAddr,
    b: SocketAddr,
}

impl Key {
    fn of(packet: &Packet) -> Option<Self> {
        let protocol = match packet.protocol.as_str() {
            "TCP" => "TCP",
            "UDP" | "DNS" => "UDP",
            _ => return None,
        };
        let (source, destination) = (packet.source_socket?, packet.destination_socket?);
        Some(Self {
            protocol,
            a: source.min(destination),
            b: source.max(destination),
        })
    }
}

#[derive(Default)]
struct Direction {
    initial_syn: Option<u32>,
    fin: bool,
    high: Option<u32>,
    segments: VecDeque<(u32, u32)>,
}

impl Direction {
    fn observe(&mut self, tcp: &TcpMetadata, flow: &mut Flow) {
        if tcp.truncated {
            flow.sequence_history_limited = true;
            return;
        }
        let Some(payload) = tcp.payload_len else {
            flow.sequence_history_limited = true;
            return;
        };
        let length = payload + u32::from(tcp.has_flag(0x02)) + u32::from(tcp.has_flag(0x01));
        if length == 0 {
            return;
        }
        let end = tcp.sequence.wrapping_add(length);
        // Serial comparisons are meaningful only within half the sequence space.
        let before = |a: u32, b: u32| (a.wrapping_sub(b) as i32) < 0;
        let overlaps = self
            .segments
            .iter()
            .any(|&(start, stop)| before(tcp.sequence, stop) && before(start, end));
        if overlaps {
            flow.possible_retransmissions += 1;
        } else if self.high.is_some_and(|high| before(tcp.sequence, high)) {
            flow.possible_out_of_order += 1;
        }
        if self.high.is_none_or(|high| before(high, end)) {
            self.high = Some(end);
        }
        if self.segments.len() == SEQUENCE_HISTORY {
            self.segments.pop_front();
            flow.sequence_history_limited = true;
        }
        self.segments.push_back((tcp.sequence, end));
    }
}

struct Session {
    key: Key,
    flow: Flow,
    directions: [Direction; 2],
    reset: bool,
    last_ingested: f64,
}

impl Session {
    fn closing(&self) -> bool {
        self.reset || self.directions.iter().any(|d| d.fin)
    }

    fn needs_new(&self, packet: &Packet, direction: usize) -> bool {
        if packet.timestamp - self.flow.last > IDLE_SECONDS
            || packet.ingested_at - self.last_ingested > IDLE_SECONDS
        {
            return true;
        }
        let Some(tcp) = &packet.tcp else {
            return false;
        };
        if !tcp.has_flag(0x02) {
            return false;
        }
        self.closing()
            || self.directions[direction]
                .initial_syn
                .is_some_and(|seq| seq != tcp.sequence)
            || self.directions.iter().all(|d| d.initial_syn.is_none())
    }

    fn observe(&mut self, packet: &Packet, direction: usize) {
        self.flow.partial |= !packet.timestamp.is_finite();
        self.flow.first = self.flow.first.min(packet.timestamp);
        self.flow.last = self.flow.last.max(packet.timestamp);
        self.last_ingested = self.last_ingested.max(packet.ingested_at);
        self.flow.packets += 1;
        self.flow.bytes += u64::from(packet.length);
        if self.flow.packet_ids.len() == crate::store::CAPACITY {
            self.flow.packet_ids.remove(0);
            self.flow.unavailable_packet_ids += 1;
        }
        self.flow.packet_ids.push(packet.id);
        if let Some(tcp) = &packet.tcp {
            let d = &mut self.directions[direction];
            d.observe(tcp, &mut self.flow);
            if tcp.has_flag(0x02) {
                d.initial_syn = Some(tcp.sequence);
                if self.flow.state == "traffic observed" {
                    self.flow.state = if tcp.has_flag(0x10) {
                        "SYN-ACK observed (partial)"
                    } else {
                        "SYN observed"
                    }
                    .into();
                }
            }
            if tcp.has_flag(0x10) && !tcp.has_flag(0x02) && self.flow.state == "SYN observed" {
                self.flow.state = "ACK after SYN observed".into();
            }
            if tcp.has_flag(0x01) {
                d.fin = true;
                if !self.reset {
                    self.flow.state = "FIN observed".into();
                }
            }
            if tcp.has_flag(0x04) {
                self.reset = true;
                self.flow.state = "RST observed".into();
            } else if !self.reset && self.directions.iter().all(|d| d.fin) {
                self.flow.state = "FIN in both directions observed".into();
            }
        }
    }
}

#[derive(Default)]
pub struct Sessions {
    current: BTreeMap<Key, u64>,
    sessions: BTreeMap<u64, Session>,
    next_id: u64,
    pub evicted: u64,
}

impl Sessions {
    pub fn observe(&mut self, packet: &Packet) {
        let Some(key) = Key::of(packet) else {
            return;
        };
        let direction = usize::from(packet.source_socket != Some(key.a));
        let current = self.current.get(&key).copied();
        let new = current.is_none_or(|id| self.sessions[&id].needs_new(packet, direction));
        let id = if new {
            if self.sessions.len() == SESSION_CAPACITY {
                let (old_id, old) = self.sessions.pop_first().unwrap();
                if self.current.get(&old.key) == Some(&old_id) {
                    self.current.remove(&old.key);
                }
                self.evicted += 1;
            }
            self.next_id += 1;
            let id = self.next_id;
            let (source, destination) = (
                packet.source_socket.unwrap(),
                packet.destination_socket.unwrap(),
            );
            self.sessions.insert(
                id,
                Session {
                    key: key.clone(),
                    flow: Flow {
                        id: format!("{}|{}|{}|{id}", key.protocol, key.a, key.b),
                        protocol: key.protocol.into(),
                        source: source.to_string(),
                        destination: destination.to_string(),
                        source_socket: source,
                        destination_socket: destination,
                        first: packet.timestamp,
                        last: packet.timestamp,
                        packets: 0,
                        bytes: 0,
                        state: "traffic observed".into(),
                        packet_ids: Vec::new(),
                        unavailable_packet_ids: 0,
                        partial: key.protocol == "TCP"
                            && packet
                                .tcp
                                .as_ref()
                                .is_none_or(|tcp| !tcp.has_flag(0x02) || tcp.has_flag(0x10)),
                        possible_retransmissions: 0,
                        possible_out_of_order: 0,
                        sequence_history_limited: false,
                        evidence_caveat: EVIDENCE_CAVEAT,
                    },
                    directions: Default::default(),
                    reset: false,
                    last_ingested: packet.ingested_at,
                },
            );
            self.current.insert(key, id);
            id
        } else {
            current.unwrap()
        };
        self.sessions
            .get_mut(&id)
            .unwrap()
            .observe(packet, direction);
    }

    pub fn summaries(&self, oldest_packet_id: u64) -> Vec<Flow> {
        let mut flows: Vec<_> = self
            .sessions
            .values()
            .map(|session| {
                let mut flow = session.flow.clone();
                let before = flow.packet_ids.len();
                flow.packet_ids.retain(|&id| id >= oldest_packet_id);
                flow.unavailable_packet_ids += (before - flow.packet_ids.len()) as u64;
                flow
            })
            .collect();
        flows.sort_by(|a, b| b.last.total_cmp(&a.last).then_with(|| a.id.cmp(&b.id)));
        flows
    }
}

// Compatibility wrapper: unlike Store::sessions, this only sees retained packets.
#[allow(dead_code)] // Compatibility wrapper; APIs use the persistent session table.
pub fn summarize(packets: &VecDeque<Packet>) -> Vec<Flow> {
    let mut sessions = Sessions::default();
    for packet in packets {
        sessions.observe(packet);
    }
    sessions.summaries(packets.front().map_or(0, |p| p.id))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tcp(sequence: u32, flags: u8, payload: usize) -> Packet {
        let mut bytes = vec![0; 40 + payload];
        bytes[0] = 0x45;
        let len = bytes.len() as u16;
        bytes[2..4].copy_from_slice(&len.to_be_bytes());
        bytes[9] = 6;
        bytes[12..16].copy_from_slice(&[192, 0, 2, 1]);
        bytes[16..20].copy_from_slice(&[192, 0, 2, 2]);
        bytes[20..22].copy_from_slice(&1234u16.to_be_bytes());
        bytes[22..24].copy_from_slice(&443u16.to_be_bytes());
        bytes[24..28].copy_from_slice(&sequence.to_be_bytes());
        bytes[32] = 0x50;
        bytes[33] = flags;
        crate::packet::decode(&bytes, bytes.len() as u32, 2.0, 101)
    }

    fn reverse(mut packet: Packet) -> Packet {
        std::mem::swap(&mut packet.source_socket, &mut packet.destination_socket);
        packet
    }

    #[test]
    fn syn_retries_reuse_reset_and_midstream_are_distinct() {
        let mut sessions = Sessions::default();
        sessions.observe(&tcp(1, 2, 0));
        sessions.observe(&tcp(1, 2, 0));
        assert_eq!(sessions.summaries(0).len(), 1);
        sessions.observe(&tcp(10, 2, 0));
        sessions.observe(&reverse(tcp(20, 4, 0)));
        sessions.observe(&tcp(10, 2, 0));
        let flows = sessions.summaries(0);
        assert_eq!(flows.len(), 3);
        assert!(flows.iter().any(|f| f.state == "RST observed"));
        assert_eq!(flows.iter().map(|f| f.packets).sum::<u64>(), 5);
        let mut sessions = Sessions::default();
        sessions.observe(&tcp(100, 0x10, 4));
        assert!(sessions.summaries(0)[0].partial);
        sessions.observe(&tcp(200, 2, 0));
        assert_eq!(sessions.summaries(0).len(), 2);
    }

    #[test]
    fn syn_ack_retries_and_changed_server_sequence_are_distinct() {
        let mut sessions = Sessions::default();
        sessions.observe(&tcp(1, 0x12, 0));
        sessions.observe(&tcp(1, 0x12, 0));
        assert_eq!(sessions.summaries(0).len(), 1);
        assert!(sessions.summaries(0)[0].partial);
        sessions.observe(&tcp(10, 0x12, 0));
        assert_eq!(sessions.summaries(0).len(), 2);
    }

    #[test]
    fn sequence_history_is_bounded_and_ack_only_does_not_imply_loss() {
        let mut sessions = Sessions::default();
        for sequence in 0..SEQUENCE_HISTORY + 2 {
            sessions.observe(&tcp(sequence as u32, 0x10, 1));
        }
        sessions.observe(&tcp(0, 0x10, 0));
        let flows = sessions.summaries(0);
        assert_eq!(flows[0].possible_retransmissions, 0);
        assert_eq!(flows[0].possible_out_of_order, 0);
        assert!(flows[0].sequence_history_limited);
        assert!(
            sessions
                .sessions
                .values()
                .all(|session| session.directions[0].segments.len() <= SEQUENCE_HISTORY)
        );
    }

    #[test]
    fn half_close_allows_data_but_both_fins_then_syn_split() {
        let mut sessions = Sessions::default();
        for packet in [
            tcp(1, 2, 0),
            tcp(2, 0x11, 0),
            reverse(tcp(10, 0x10, 3)),
            reverse(tcp(13, 0x11, 0)),
            tcp(3, 0x10, 0),
        ] {
            sessions.observe(&packet);
        }
        assert_eq!(sessions.summaries(0).len(), 1);
        assert_eq!(
            sessions.summaries(0)[0].state,
            "FIN in both directions observed"
        );
        sessions.observe(&tcp(1, 2, 0));
        assert_eq!(sessions.summaries(0).len(), 2);
        let mut sessions = Sessions::default();
        sessions.observe(&tcp(1, 2, 0));
        sessions.observe(&tcp(2, 0x11, 0));
        sessions.observe(&tcp(1, 2, 0));
        assert_eq!(sessions.summaries(0).len(), 2);
    }

    #[test]
    fn serial_wrap_reordering_and_truncation_are_cautious() {
        let mut sessions = Sessions::default();
        sessions.observe(&tcp(u32::MAX - 2, 0x10, 4));
        sessions.observe(&tcp(1, 0x10, 3));
        sessions.observe(&tcp(1, 0x10, 3));
        sessions.observe(&tcp(u32::MAX - 5, 0x10, 3));
        let packet = tcp(1, 0x10, 3);
        sessions.observe(&crate::packet::decode(&packet.raw[..40], 43, 0.0, 101));
        let flows = sessions.summaries(0);
        assert_eq!(flows[0].possible_retransmissions, 1);
        assert_eq!(flows[0].possible_out_of_order, 1);
        assert!(flows[0].sequence_history_limited);
        assert!(
            flows[0]
                .evidence_caveat
                .contains("no network loss is proven")
        );
    }

    #[test]
    fn mixed_time_order_and_udp_dns_grouping() {
        let mut a = crate::packet::decode(&crate::packet::tests::dns_frame(), 54, 2.0, 1);
        a.id = 1;
        let mut b = reverse(a.clone());
        b.timestamp = 1.0;
        b.protocol = "UDP".into();
        b.id = 2;
        let flows = summarize(&VecDeque::from([a, b]));
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].first, 1.0);
        assert_eq!(flows[0].last, 2.0);
        assert_eq!(flows[0].packet_ids, [1, 2]);
    }

    #[test]
    fn bounds_sessions_and_splits_idle_tuples() {
        let mut sessions = Sessions::default();
        let mut packet = tcp(1, 2, 0);
        for sequence in 0..SESSION_CAPACITY + 1 {
            packet.tcp.as_mut().unwrap().sequence = sequence as u32;
            sessions.observe(&packet);
        }
        assert_eq!(sessions.summaries(0).len(), SESSION_CAPACITY);
        assert_eq!(sessions.evicted, 1);
        packet.timestamp += IDLE_SECONDS + 1.0;
        sessions.observe(&packet);
        assert_eq!(sessions.evicted, 2);
    }
}
