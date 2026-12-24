//! Login-before-world adapter for the Horizon host.
use crate::{Challenge, ConnectionId, Error, Proof, ServerGate, TransportBinding};
use std::{collections::HashMap, time::Instant};

pub const AUTH_CHANNEL: &str = "lecauth:device_proof";
const MAGIC: &[u8; 8] = b"LECAUTH\0";
const TRANSACTION: u32 = 0x4c45_4341;
const MAX_QUERY: usize = 8 + 1 + 4 + 2 + crate::MAX_CHALLENGE;
const RESPONSE_LEN: usize = 8 + 1 + 4 + 32 + 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateError {
    Core(Error),
    MalformedQuery,
    MalformedResponse,
    WrongTransaction,
    NoLogin,
    AlreadyStarted,
    Rejected,
}
impl From<Error> for GateError {
    fn from(e: Error) -> Self {
        Self::Core(e)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthQuery {
    pub transaction: u32,
    pub challenge: Vec<u8>,
}
impl AuthQuery {
    fn from_challenge(c: &Challenge) -> Self {
        Self {
            transaction: TRANSACTION,
            challenge: c.encode(),
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, GateError> {
        if self.transaction != TRANSACTION
            || self.challenge.is_empty()
            || self.challenge.len() > crate::MAX_CHALLENGE
        {
            return Err(GateError::MalformedQuery);
        }
        let mut b = Vec::with_capacity(15 + self.challenge.len());
        b.extend(MAGIC);
        b.push(crate::VERSION);
        b.extend(self.transaction.to_be_bytes());
        b.extend((self.challenge.len() as u16).to_be_bytes());
        b.extend(&self.challenge);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self, GateError> {
        if b.len() < 15 || b.len() > MAX_QUERY || &b[..8] != MAGIC || b[8] != crate::VERSION {
            return Err(GateError::MalformedQuery);
        }
        let tx = u32::from_be_bytes(b[9..13].try_into().unwrap());
        let n = u16::from_be_bytes(b[13..15].try_into().unwrap()) as usize;
        if tx != TRANSACTION || n == 0 || 15 + n != b.len() {
            return Err(GateError::MalformedQuery);
        }
        Challenge::decode(&b[15..]).map_err(|_| GateError::MalformedQuery)?;
        Ok(Self {
            transaction: tx,
            challenge: b[15..].to_vec(),
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthResponse {
    pub transaction: u32,
    pub public_key: crate::PublicKey,
    pub proof: Proof,
}
impl AuthResponse {
    pub fn new(public_key: crate::PublicKey, proof: Proof) -> Self {
        Self {
            transaction: TRANSACTION,
            public_key,
            proof,
        }
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(RESPONSE_LEN);
        b.extend(MAGIC);
        b.push(crate::VERSION);
        b.extend(self.transaction.to_be_bytes());
        b.extend(self.public_key);
        b.extend(self.proof);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self, GateError> {
        if b.len() != RESPONSE_LEN || &b[..8] != MAGIC || b[8] != crate::VERSION {
            return Err(GateError::MalformedResponse);
        }
        let tx = u32::from_be_bytes(b[9..13].try_into().unwrap());
        if tx != TRANSACTION {
            return Err(GateError::WrongTransaction);
        }
        Ok(Self {
            transaction: tx,
            public_key: b[13..45].try_into().unwrap(),
            proof: b[45..].try_into().unwrap(),
        })
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    AwaitingProof,
    Admitted,
}
/// Host calls this on the login/configuration thread and must close on error.
/// Call begin after trusted Hello + TLS exporter, before try_admit/world entry.
pub struct LoginGate {
    core: ServerGate,
    phases: HashMap<ConnectionId, Phase>,
}
impl LoginGate {
    pub fn new(core: ServerGate) -> Self {
        Self {
            core,
            phases: HashMap::new(),
        }
    }
    pub fn begin(
        &mut self,
        c: ConnectionId,
        account: &str,
        binding: Option<TransportBinding>,
        now: Instant,
    ) -> Result<AuthQuery, GateError> {
        if self.phases.contains_key(&c) {
            return Err(GateError::AlreadyStarted);
        }
        let challenge = self.core.begin_open(c, account, binding, now)?;
        self.phases.insert(c, Phase::AwaitingProof);
        Ok(AuthQuery::from_challenge(&challenge))
    }
    /// Start an open-admission login on the fixed offline-mode transport.
    pub fn begin_offline(
        &mut self,
        c: ConnectionId,
        account: &str,
        now: Instant,
    ) -> Result<AuthQuery, GateError> {
        let binding = TransportBinding::from_offline_parts(self.core.server, c)?;
        self.begin(c, account, Some(binding), now)
    }
    /// Consumes the pending proof exactly once. Any failure removes the session.
    pub fn answer(
        &mut self,
        c: ConnectionId,
        tx: u32,
        payload: &[u8],
        now: Instant,
    ) -> Result<(), GateError> {
        if self.phases.get(&c) != Some(&Phase::AwaitingProof) {
            return Err(GateError::NoLogin);
        }
        if tx != TRANSACTION {
            self.reject(c);
            return Err(GateError::WrongTransaction);
        }
        let r = match AuthResponse::decode(payload) {
            Ok(r) => r,
            Err(e) => {
                self.reject(c);
                return Err(e);
            }
        };
        if let Err(e) = self.core.finish_with_key(c, r.public_key, &r.proof, now) {
            self.reject(c);
            return Err(e.into());
        }
        self.phases.insert(c, Phase::Admitted);
        Ok(())
    }
    pub fn is_admitted(&self, c: ConnectionId) -> bool {
        self.phases.get(&c) == Some(&Phase::Admitted) && self.core.is_admitted(c)
    }
    /// Host calls this after a successful answer and atomically stores the
    /// returned key in the durable device-binding table.
    pub fn bound_key(&self, account: &str) -> Result<Option<crate::PublicKey>, GateError> {
        self.core.bound_key(account).map_err(GateError::Core)
    }
    pub fn disconnect(&mut self, c: ConnectionId) {
        self.phases.remove(&c);
        self.core.disconnect(c)
    }
    fn reject(&mut self, c: ConnectionId) {
        self.phases.remove(&c);
        self.core.disconnect(c)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceKey, ServerId};
    const S: ServerId = [7; 32];
    const C: ConnectionId = [1; 16];
    fn bind(n: u8) -> TransportBinding {
        TransportBinding::from_verified_exporter([n; 32]).unwrap()
    }
    fn setup() -> (LoginGate, DeviceKey) {
        let mut g = ServerGate::new(S, 4, 4).unwrap();
        let k = DeviceKey::from_seed(&mut [9; 32]);
        g.authorize("Alice", k.public_key()).unwrap();
        (LoginGate::new(g), k)
    }
    #[test]
    fn strict_roundtrip_and_admit() {
        let (g, k) = setup();
        let mut g = g;
        let now = Instant::now();
        let q = g.begin(C, "Alice", Some(bind(3)), now).unwrap();
        let raw = q.encode().unwrap();
        assert_eq!(AuthQuery::decode(&raw).unwrap(), q);
        let ch = Challenge::decode(&q.challenge).unwrap();
        let r = AuthResponse::new(k.public_key(), k.sign(&ch, S, "Alice", &bind(3)).unwrap());
        assert!(!g.is_admitted(C));
        g.answer(C, TRANSACTION, &r.encode(), now).unwrap();
        assert!(g.is_admitted(C))
    }
    #[test]
    fn bad_tx_closes_without_retry() {
        let (g, k) = setup();
        let mut g = g;
        let now = Instant::now();
        let q = g.begin(C, "Alice", Some(bind(3)), now).unwrap();
        let ch = Challenge::decode(&q.challenge).unwrap();
        let r = AuthResponse::new(k.public_key(), k.sign(&ch, S, "Alice", &bind(3)).unwrap());
        assert_eq!(
            g.answer(C, TRANSACTION + 1, &r.encode(), now),
            Err(GateError::WrongTransaction)
        );
        assert_eq!(
            g.answer(C, TRANSACTION, &r.encode(), now),
            Err(GateError::NoLogin)
        );
        assert!(!g.is_admitted(C))
    }
    #[test]
    fn malformed_closes() {
        let (g, _) = setup();
        let mut g = g;
        let now = Instant::now();
        g.begin(C, "Alice", Some(bind(3)), now).unwrap();
        assert_eq!(
            g.answer(C, TRANSACTION, &[], now),
            Err(GateError::MalformedResponse)
        );
        assert_eq!(g.answer(C, TRANSACTION, &[], now), Err(GateError::NoLogin))
    }
    #[test]
    fn missing_binding_and_duplicate_fail_closed() {
        let (g, _) = setup();
        let mut g = g;
        let now = Instant::now();
        assert_eq!(
            g.begin(C, "Alice", None, now),
            Err(GateError::Core(Error::MissingBinding))
        );
        g.begin(C, "Alice", Some(bind(3)), now).unwrap();
        assert_eq!(
            g.begin(C, "Alice", Some(bind(3)), now),
            Err(GateError::AlreadyStarted)
        )
    }
    #[test]
    fn wrong_connection_proof_rejected() {
        let (g, k) = setup();
        let mut g = g;
        let now = Instant::now();
        let q1 = g.begin(C, "Alice", Some(bind(3)), now).unwrap();
        let c2 = [2; 16];
        g.begin(c2, "Alice", Some(bind(3)), now).unwrap();
        let ch = Challenge::decode(&q1.challenge).unwrap();
        let r = AuthResponse::new(k.public_key(), k.sign(&ch, S, "Alice", &bind(3)).unwrap());
        assert!(g.answer(c2, TRANSACTION, &r.encode(), now).is_err());
        assert!(g.answer(C, TRANSACTION, &r.encode(), now).is_ok());
        assert!(!g.is_admitted(c2))
    }
}
