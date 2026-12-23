//! Bounded fixed-window limiter to be invoked on the real socket peer before
//! expensive TLS/login work. NAT-shared IPs may share their configured limit.
//! A trusted proxy adapter may supply verified addresses; never use a client
//! packet or unauthenticated forwarded address.
use std::{
    collections::HashMap,
    net::IpAddr,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    InvalidConfiguration,
    Global,
    Peer,
    Capacity,
    Clock,
}
pub struct LoginLimiter {
    window: Duration,
    started: Instant,
    global_max: u32,
    peer_max: u32,
    peer_capacity: usize,
    global: u32,
    peers: HashMap<IpAddr, u32>,
}
impl LoginLimiter {
    pub fn new(
        now: Instant,
        window: Duration,
        global_max: u32,
        peer_max: u32,
        peer_capacity: usize,
    ) -> Result<Self, Limit> {
        if window.is_zero() || global_max == 0 || peer_max == 0 || peer_capacity == 0 {
            return Err(Limit::InvalidConfiguration);
        }
        Ok(Self {
            window,
            started: now,
            global_max,
            peer_max,
            peer_capacity,
            global: 0,
            peers: HashMap::new(),
        })
    }
    /// A single physical connection consumes one attempt, including refusal.
    /// Reject on a full peer table rather than evicting a rate-limited IP.
    pub fn check(&mut self, peer: IpAddr, now: Instant) -> Result<(), Limit> {
        let elapsed = now
            .checked_duration_since(self.started)
            .ok_or(Limit::Clock)?;
        if elapsed >= self.window {
            self.started = now;
            self.global = 0;
            self.peers.clear();
        }
        if self.global >= self.global_max {
            return Err(Limit::Global);
        }
        self.global += 1;
        let peer = peer.to_canonical(); // IPv4 mapped IPv6 cannot evade IPv4 limits.
        if !self.peers.contains_key(&peer) && self.peers.len() >= self.peer_capacity {
            return Err(Limit::Capacity);
        }
        let count = self.peers.entry(peer).or_insert(0);
        if *count >= self.peer_max {
            return Err(Limit::Peer);
        }
        *count += 1;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mapped_ip_and_bounded_global() {
        let now = Instant::now();
        let mut lim = LoginLimiter::new(now, Duration::from_secs(30), 5, 2, 2).unwrap();
        let a = "192.0.2.1".parse().unwrap();
        let mapped = "::ffff:192.0.2.1".parse().unwrap();
        assert_eq!(lim.check(a, now), Ok(()));
        assert_eq!(lim.check(mapped, now), Ok(()));
        assert_eq!(lim.check(a, now), Err(Limit::Peer));
        assert_eq!(lim.check("192.0.2.2".parse().unwrap(), now), Ok(()));
        assert_eq!(
            lim.check("192.0.2.3".parse().unwrap(), now),
            Err(Limit::Capacity)
        );
        assert_eq!(lim.check(a, now), Err(Limit::Global));
        assert_eq!(lim.check(a, now + Duration::from_secs(30)), Ok(()));
    }
    #[test]
    fn invalid_configuration_and_clock_deny() {
        let now = Instant::now();
        assert!(LoginLimiter::new(now, Duration::ZERO, 1, 1, 1).is_err());
        let mut lim = LoginLimiter::new(now, Duration::from_secs(1), 1, 1, 1).unwrap();
        assert_eq!(
            lim.check("127.0.0.1".parse().unwrap(), now - Duration::from_millis(1)),
            Err(Limit::Clock)
        );
    }
}
