use crate::{
    flow::{Flow, Sessions},
    packet::Packet,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

pub const CAPACITY: usize = 2000;
pub type Shared = Arc<Mutex<Store>>;

#[derive(Clone, Serialize)]
pub struct Rate {
    pub second: u64,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Serialize)]
pub struct Snapshot {
    pub source: String,
    pub status: String,
    pub error: Option<String>,
    pub total: u64,
    pub bytes: u64,
    pub retained: usize,
    pub capacity: usize,
    pub oldest_id: u64,
    pub cursor: u64,
    pub has_more: bool,
    pub kernel_dropped: u64,
    pub sessions_evicted: u64,
    pub protocols: BTreeMap<String, u64>,
    pub rates: Vec<Rate>,
    pub packets: Vec<Packet>,
}

#[derive(Debug, Serialize)]
#[allow(dead_code)] // Integration API; the legacy web endpoint still uses flow::summarize.
pub struct Correlation {
    pub packet_ids: Vec<u64>,
    pub candidate_session_ids: Vec<String>,
    pub evidence_incomplete: bool,
    pub kernel_dropped: u64,
}

pub struct Store {
    pub source: String,
    pub status: String,
    pub error: Option<String>,
    pub packets: VecDeque<Packet>,
    total: u64,
    bytes: u64,
    protocols: BTreeMap<String, u64>,
    rates: VecDeque<Rate>,
    pub kernel_dropped: u64,
    sessions: Sessions,
}

pub fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

impl Store {
    pub fn shared(source: String) -> Shared {
        Arc::new(Mutex::new(Self {
            source,
            status: "capturing".into(),
            error: None,
            packets: VecDeque::new(),
            total: 0,
            bytes: 0,
            protocols: BTreeMap::new(),
            rates: VecDeque::new(),
            kernel_dropped: 0,
            sessions: Sessions::default(),
        }))
    }

    pub fn push(&mut self, mut packet: Packet) {
        self.total += 1;
        self.bytes += u64::from(packet.length);
        packet.id = self.total;
        packet.ingested_at = now();
        self.sessions.observe(&packet);
        *self.protocols.entry(packet.protocol.clone()).or_default() += 1;
        // Use ingestion time: offline capture timestamps need not be current or ordered.
        let second = packet.ingested_at as u64;
        if self.rates.back().is_none_or(|r| r.second != second) {
            self.rates.push_back(Rate {
                second,
                packets: 0,
                bytes: 0,
            });
        }
        let rate = self.rates.back_mut().unwrap();
        rate.packets += 1;
        rate.bytes += u64::from(packet.length);
        while self.rates.front().is_some_and(|r| r.second + 60 <= second) {
            self.rates.pop_front();
        }
        if self.packets.len() == CAPACITY {
            self.packets.pop_front();
        }
        self.packets.push_back(packet);
    }

    #[allow(dead_code)] // Integration API; kept independent of retained-packet summaries.
    /// Session totals survive packet-ring eviction; unavailable IDs are counted, not returned.
    pub fn sessions(&self) -> Vec<Flow> {
        self.sessions
            .summaries(self.packets.front().map_or(self.total + 1, |p| p.id))
    }

    #[allow(dead_code)] // Used by active socket investigations after integration.
    /// Exact bidirectional sockets and inclusive capture-time seconds, never loose IP matching.
    /// Summary time overlaps are only candidates; packet_ids identifies retained evidence.
    pub fn correlate(
        &self,
        source: SocketAddr,
        destination: SocketAddr,
        protocol: &str,
        start: f64,
        end: f64,
    ) -> Result<Correlation, &'static str> {
        if !start.is_finite() || !end.is_finite() || start > end {
            return Err("Correlation requires a finite, ordered capture-time range");
        }
        let protocol = match protocol {
            "TCP" => "TCP",
            "UDP" | "DNS" => "UDP",
            _ => return Err("Correlation protocol must be TCP, UDP or DNS"),
        };
        let endpoints =
            |a, b| (a == source && b == destination) || (a == destination && b == source);
        let packet_ids = self
            .packets
            .iter()
            .filter(|packet| {
                let transport = if packet.protocol == "DNS" {
                    "UDP"
                } else {
                    &packet.protocol
                };
                transport == protocol
                    && packet
                        .source_socket
                        .zip(packet.destination_socket)
                        .is_some_and(|(a, b)| endpoints(a, b))
                    && packet.timestamp >= start
                    && packet.timestamp <= end
            })
            .map(|packet| packet.id)
            .collect();
        let candidates: Vec<_> = self
            .sessions()
            .into_iter()
            .filter(|flow| {
                flow.protocol == protocol
                    && endpoints(flow.source_socket, flow.destination_socket)
                    && flow.first <= end
                    && flow.last >= start
            })
            .collect();
        Ok(Correlation {
            packet_ids,
            candidate_session_ids: candidates.iter().map(|flow| flow.id.clone()).collect(),
            // A summary overlap is a candidate, not proof of a packet in the requested interval.
            evidence_incomplete: self.kernel_dropped > 0
                || self.sessions.evicted > 0
                || self.total > self.packets.len() as u64
                || candidates
                    .iter()
                    .any(|flow| flow.partial || flow.unavailable_packet_ids > 0),
            kernel_dropped: self.kernel_dropped,
        })
    }

    pub fn snapshot(&self, after: u64, limit: usize) -> Snapshot {
        let packets: Vec<_> = self
            .packets
            .iter()
            .filter(|p| p.id > after)
            .take(limit)
            .cloned()
            .collect();
        let cursor = packets.last().map_or(after.min(self.total), |p| p.id);
        Snapshot {
            source: self.source.clone(),
            status: self.status.clone(),
            error: self.error.clone(),
            total: self.total,
            bytes: self.bytes,
            retained: self.packets.len(),
            capacity: CAPACITY,
            oldest_id: self.packets.front().map_or(0, |p| p.id),
            cursor,
            has_more: cursor < self.total,
            kernel_dropped: self.kernel_dropped,
            sessions_evicted: self.sessions.evicted,
            protocols: self.protocols.clone(),
            rates: self
                .rates
                .iter()
                .filter(|r| r.second + 60 > now() as u64)
                .cloned()
                .collect(),
            packets,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounds_memory_and_pages_without_losing_cursor() {
        let shared = Store::shared("test".into());
        let mut store = shared.lock().unwrap();
        for _ in 0..CAPACITY + 7 {
            store.push(crate::packet::decode(&[], 64, 0.0, 1));
        }
        let first = store.snapshot(0, 500);
        assert_eq!(first.retained, CAPACITY);
        assert_eq!(first.oldest_id, 8);
        assert_eq!(first.cursor, 507);
        assert!(first.has_more);
        let next = store.snapshot(first.cursor, 500);
        assert_eq!(next.packets[0].id, 508);
        assert_eq!(next.total, (CAPACITY + 7) as u64);
        assert_eq!(next.bytes, ((CAPACITY + 7) * 64) as u64);
    }

    #[test]
    fn sessions_survive_ring_eviction_and_report_missing_ids() {
        let shared = Store::shared("test".into());
        let mut store = shared.lock().unwrap();
        store.push(crate::flow::tests::tcp(1, 2, 0));
        for _ in 0..CAPACITY + 7 {
            store.push(crate::flow::tests::tcp(2, 0x10, 0));
        }
        let flows = store.sessions();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].packets, (CAPACITY + 8) as u64);
        assert_eq!(flows[0].packet_ids.len(), CAPACITY);
        assert_eq!(flows[0].unavailable_packet_ids, 8);
        assert!(!flows[0].partial);
        for _ in 0..CAPACITY {
            store.push(crate::packet::decode(&[], 64, 0.0, 1));
        }
        let flows = store.sessions();
        assert_eq!(flows[0].unavailable_packet_ids, flows[0].packets);
        assert!(flows[0].packet_ids.is_empty());
    }

    #[test]
    fn correlates_exact_bidirectional_sockets_transport_and_capture_time() {
        let shared = Store::shared("test".into());
        let mut store = shared.lock().unwrap();
        let mut packet = crate::flow::tests::tcp(1, 2, 0);
        let source = packet.source_socket.unwrap();
        let destination = packet.destination_socket.unwrap();
        store.push(packet.clone());
        std::mem::swap(&mut packet.source_socket, &mut packet.destination_socket);
        packet.timestamp = 1.0;
        store.push(packet.clone());
        packet.timestamp = 3.0;
        store.push(packet.clone());
        packet.source_socket.as_mut().unwrap().set_port(8443);
        packet.timestamp = 1.0;
        store.push(packet.clone());
        packet.source_socket = Some(destination);
        packet.protocol = "UDP".into();
        packet.tcp = None;
        store.push(packet);
        let evidence = store
            .correlate(source, destination, "TCP", 1.0, 2.0)
            .unwrap();
        assert_eq!(evidence.packet_ids, [1, 2]);
        assert_eq!(evidence.candidate_session_ids.len(), 1);
        assert!(!evidence.evidence_incomplete);
        let evidence = store
            .correlate(destination, source, "TCP", 1.0, 1.0)
            .unwrap();
        assert_eq!(evidence.packet_ids, [2]);
        assert_eq!(
            store
                .correlate(source, destination, "DNS", 0.0, 2.0)
                .unwrap()
                .packet_ids,
            [5]
        );
        assert!(
            store
                .correlate(source, destination, "TCP", 2.0, 1.0)
                .is_err()
        );
        assert!(
            store
                .correlate(source, destination, "TCP", f64::NAN, 1.0)
                .is_err()
        );
        assert!(
            store
                .correlate(source, destination, "IP", 0.0, 1.0)
                .is_err()
        );
        store.kernel_dropped = 2;
        let evidence = store
            .correlate(source, destination, "TCP", 0.0, 3.0)
            .unwrap();
        assert!(evidence.evidence_incomplete);
        assert_eq!(evidence.kernel_dropped, 2);
        assert!(store.packets[0].ingested_at > store.packets[0].timestamp);
    }
}
