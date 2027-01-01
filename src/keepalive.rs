//! KeepAlive handling: active keepalives sent by the proxy to detect dead
//! connections, and interception of backend keepalives during server switches.
//!
//! In the play state (protocol 779):
//! - Clientbound KeepAlive (S→C): ID 46, payload = i64 keepalive id
//! - Serverbound KeepAlive (C→S): ID 28, payload = i64 keepalive id
//!
//! In the configuration state:
//! - Clientbound KeepAlive (S→C): ID 4, payload = i64 keepalive id
//! - Serverbound KeepAlive (C→S): ID 4, payload = i64 keepalive id

use crate::proto;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Tracks outstanding keepalives and detects timeouts.
pub struct KeepAliveTracker {
    /// Outstanding keepalive IDs we sent, with the time they were sent.
    outstanding: HashMap<i64, Instant>,
    /// The last time we received any packet from the remote.
    last_received: Instant,
    /// How often to send keepalives.
    interval: Duration,
    /// How long to wait for a response before considering the connection dead.
    timeout: Duration,
    /// Counter for generating unique keepalive IDs.
    next_id: i64,
}

impl KeepAliveTracker {
    pub fn new(interval: Duration, timeout: Duration) -> Self {
        Self {
            outstanding: HashMap::new(),
            last_received: Instant::now(),
            interval,
            timeout,
            next_id: rand::random(),
        }
    }

    /// Record that a packet was received from the remote.
    pub fn record_received(&mut self) {
        self.last_received = Instant::now();
    }

    /// Record that a keepalive response was received. Returns true if it
    /// matched an outstanding keepalive.
    pub fn record_keepalive_response(&mut self, id: i64) -> bool {
        self.record_received();
        self.outstanding.remove(&id).is_some()
    }

    /// Check if it's time to send a new keepalive. Returns the ID to send.
    pub fn poll_send(&mut self) -> Option<i64> {
        let now = Instant::now();
        // Find the oldest outstanding keepalive
        if let Some((&oldest_id, &oldest_time)) = self.outstanding.iter().min_by_key(|(_, t)| *t) {
            if now.duration_since(oldest_time) > self.timeout {
                // Timed out
                return None;
            }
            // If we have an outstanding keepalive that's still within timeout,
            // don't send another yet
            if now.duration_since(oldest_time) < self.interval {
                return None;
            }
            let _ = oldest_id;
        }

        // Check if we should send a new one based on last activity
        if now.duration_since(self.last_received) < self.interval
            && !self.outstanding.is_empty()
        {
            return None;
        }

        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.outstanding.insert(id, now);
        Some(id)
    }

    /// Check if the connection has timed out.
    pub fn is_timed_out(&self) -> bool {
        let now = Instant::now();
        // Check outstanding keepalives
        for (_, sent_at) in &self.outstanding {
            if now.duration_since(*sent_at) > self.timeout {
                return true;
            }
        }
        // Check overall inactivity
        now.duration_since(self.last_received) > self.timeout * 2
    }

    /// Get the number of outstanding (unanswered) keepalives.
    pub fn outstanding_count(&self) -> usize {
        self.outstanding.len()
    }
}

/// Build a clientbound KeepAlive packet payload (i64 ID).
pub fn build_keepalive_payload(id: i64) -> Vec<u8> {
    id.to_be_bytes().to_vec()
}

/// Parse a keepalive packet payload to extract the ID.
pub fn parse_keepalive_payload(payload: &[u8]) -> Option<i64> {
    if payload.len() >= 8 {
        Some(i64::from_be_bytes(payload[..8].try_into().ok()?))
    } else {
        None
    }
}

/// Get the clientbound keepalive packet ID for a connection state.
pub fn clientbound_keepalive_id(state: ConnectionState) -> i32 {
    match state {
        ConnectionState::Configuration => proto::configuration::clientbound::KEEP_ALIVE,
        ConnectionState::Play => proto::play::clientbound::KEEP_ALIVE,
    }
}

/// Get the serverbound keepalive packet ID for a connection state.
pub fn serverbound_keepalive_id(state: ConnectionState) -> i32 {
    match state {
        ConnectionState::Configuration => proto::configuration::serverbound::KEEP_ALIVE,
        ConnectionState::Play => proto::play::serverbound::KEEP_ALIVE,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionState {
    Configuration,
    Play,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepalive_payload_round_trip() {
        for id in [0i64, 1, -1, 123456789, i64::MAX, i64::MIN] {
            let payload = build_keepalive_payload(id);
            assert_eq!(parse_keepalive_payload(&payload), Some(id));
        }
    }

    #[test]
    fn tracker_sends_keepalive_after_interval() {
        let mut tracker = KeepAliveTracker::new(Duration::from_millis(100), Duration::from_secs(30));
        // First poll: enough time hasn't passed since creation
        std::thread::sleep(Duration::from_millis(150));
        let id = tracker.poll_send();
        assert!(id.is_some());
        assert_eq!(tracker.outstanding_count(), 1);
    }

    #[test]
    fn tracker_response_clears_outstanding() {
        let mut tracker = KeepAliveTracker::new(Duration::from_millis(10), Duration::from_secs(30));
        std::thread::sleep(Duration::from_millis(20));
        let id = tracker.poll_send().unwrap();
        assert_eq!(tracker.outstanding_count(), 1);
        assert!(tracker.record_keepalive_response(id));
        assert_eq!(tracker.outstanding_count(), 0);
        // Wrong ID doesn't match
        assert!(!tracker.record_keepalive_response(id + 999));
    }

    #[test]
    fn tracker_timeout_detection() {
        let mut tracker = KeepAliveTracker::new(Duration::from_millis(10), Duration::from_millis(50));
        std::thread::sleep(Duration::from_millis(20));
        tracker.poll_send();
        assert!(!tracker.is_timed_out());
        std::thread::sleep(Duration::from_millis(100));
        assert!(tracker.is_timed_out());
    }

    #[test]
    fn keepalive_packet_ids() {
        assert_eq!(clientbound_keepalive_id(ConnectionState::Play), 46);
        assert_eq!(serverbound_keepalive_id(ConnectionState::Play), 28);
        assert_eq!(clientbound_keepalive_id(ConnectionState::Configuration), 4);
        assert_eq!(serverbound_keepalive_id(ConnectionState::Configuration), 4);
    }
}
