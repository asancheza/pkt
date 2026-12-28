use crate::packet::Packet;
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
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
    pub protocols: BTreeMap<String, u64>,
    pub rates: Vec<Rate>,
    pub packets: Vec<Packet>,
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
        }))
    }

    pub fn push(&mut self, mut packet: Packet) {
        self.total += 1;
        self.bytes += u64::from(packet.length);
        packet.id = self.total;
        *self.protocols.entry(packet.protocol.clone()).or_default() += 1;
        // Use ingestion time: offline capture timestamps need not be current or ordered.
        let second = now() as u64;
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
}
