//! In-memory connection statistics over a rolling 24-hour window.
//!
//! Each LDN keeps up to 24 hourly buckets. The counters live in RAM only: they
//! reset when the gateway restarts. The browser dashboard reads them on demand
//! over the WebSocket endpoint (see [`crate::dashboard`]), so no file is
//! generated.

use std::collections::HashMap;

use crate::registry::Ldn;

const HOUR_SECS: u64 = 3600;
const WINDOW_HOURS: u64 = 24;

#[derive(Debug, Default, Clone, Copy)]
struct Bucket {
    hour: u64,
    connects: u64,
}

#[derive(Debug, Default, Clone)]
struct MeterStats {
    buckets: Vec<Bucket>,
}

impl MeterStats {
    fn bump(&mut self, hour: u64) {
        if let Some(bucket) = self.buckets.iter_mut().find(|b| b.hour == hour) {
            bucket.connects += 1;
            return;
        }
        self.prune(hour);
        self.buckets.push(Bucket { hour, connects: 1 });
        self.buckets.sort_by_key(|b| b.hour);
    }

    fn prune(&mut self, current_hour: u64) {
        let first = current_hour.saturating_sub(WINDOW_HOURS - 1);
        self.buckets
            .retain(|b| b.hour >= first && b.hour <= current_hour);
    }

    fn counts(&self) -> u64 {
        self.buckets.iter().map(|b| b.connects).sum()
    }
}

/// Last known traffic totals for one meter connection.
///
/// Saved when a meter disconnects so the dashboard can keep showing the
/// counters while the meter is offline, and carried into a new connection on
/// reconnect.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Traffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

/// Rolling 24-hour connection statistics table (in memory).
#[derive(Debug, Default)]
pub struct StatsTable {
    data: HashMap<Ldn, MeterStats>,
    traffic: HashMap<Ldn, Traffic>,
}

impl StatsTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_connect(&mut self, ldn: Ldn) {
        self.bump(ldn, current_hour());
    }

    /// Remember the final `rx`/`tx` counters of a meter connection.
    pub fn record_traffic(&mut self, ldn: Ldn, traffic: Traffic) {
        self.traffic.insert(ldn, traffic);
    }

    /// Drop all statistics for a removed LDN.
    pub fn remove(&mut self, ldn: &Ldn) {
        self.data.remove(ldn);
        self.traffic.remove(ldn);
    }

    /// Last known traffic totals for `ldn` (zero if the meter never connected).
    pub fn traffic(&self, ldn: &Ldn) -> Traffic {
        self.traffic.get(ldn).copied().unwrap_or_default()
    }

    /// Last known traffic totals for every LDN.
    pub fn traffic_snapshot(&self) -> Vec<(Ldn, Traffic)> {
        self.traffic
            .iter()
            .map(|(ldn, traffic)| (*ldn, *traffic))
            .collect()
    }

    /// Total connects in the current rolling 24-hour window.
    pub fn counts(&self, ldn: &Ldn) -> u64 {
        self.data.get(ldn).map(MeterStats::counts).unwrap_or(0)
    }

    /// Connects for every LDN, after dropping buckets outside the window.
    pub fn snapshot(&mut self) -> Vec<(Ldn, u64)> {
        self.prune_current();
        self.data
            .iter()
            .map(|(ldn, stats)| (*ldn, stats.counts()))
            .collect()
    }

    fn bump(&mut self, ldn: Ldn, hour: u64) {
        self.data.entry(ldn).or_default().bump(hour);
    }

    fn prune_current(&mut self) {
        let hour = current_hour();
        self.data.retain(|_, stats| {
            stats.prune(hour);
            !stats.buckets.is_empty()
        });
    }
}

fn current_hour() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() / HOUR_SECS)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_connects_in_memory() {
        let mut table = StatsTable::new();
        let ldn = Ldn::try_new(b"METER").unwrap();
        table.record_connect(ldn);
        table.record_connect(ldn);

        assert_eq!(table.counts(&ldn), 2);
        let snapshot = table.snapshot();
        assert_eq!(snapshot, vec![(ldn, 2)]);
    }

    #[test]
    fn unknown_ldn_has_zero_counts() {
        let table = StatsTable::new();
        let ldn = Ldn::try_new(b"UNKNOWN").unwrap();
        assert_eq!(table.counts(&ldn), 0);
        assert_eq!(table.traffic(&ldn), Traffic::default());
    }

    #[test]
    fn keeps_last_traffic() {
        let mut table = StatsTable::new();
        let ldn = Ldn::try_new(b"METER").unwrap();
        table.record_connect(ldn);
        let traffic = Traffic {
            rx_bytes: 100,
            tx_bytes: 200,
        };
        table.record_traffic(ldn, traffic);

        assert_eq!(table.traffic(&ldn), traffic);
        assert_eq!(table.traffic_snapshot(), vec![(ldn, traffic)]);
    }
}
