//! LECAuth protocol core. This is NOT a complete server authentication mod.
//! The host MUST authenticate the encrypted transport, obtain the exporter from
//! that same live connection, and gate admission and gameplay on this core.
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use zeroize::Zeroize;
pub mod allowlist;
pub mod host_gate;
pub mod limiter;
#[cfg(unix)]
pub mod transport;

const DOMAIN: &[u8] = b"LECAuth\0device-proof\0v1\0";
pub const VERSION: u8 = 1;
pub const CHALLENGE_TTL: Duration = Duration::from_secs(30);
pub const MAX_CHALLENGE: usize = 1 + 32 + 16 + 32 + 1 + 16;
pub type ServerId = [u8; 32];
pub type ConnectionId = [u8; 16];
pub type PublicKey = [u8; 32];
pub type Proof = [u8; 64];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidAccount,
    InvalidKey,
    InvalidChallenge,
    WrongServer,
    WrongAccount,
    MissingBinding,
    RandomFailure,
    Capacity,
    NotAuthorized,
    DuplicateConnection,
    NoPending,
    Expired,
    InvalidProof,
    DuplicateKey,
    AlreadyAdmitted,
}

/// Only the trusted transport adapter may construct this from a verified
/// encrypted connection's exporter (e.g. TLS exporter with a dedicated label).
/// Never construct from a packet, nickname, IP, public nonce or plain TCP.
/// The identical value must be independently obtained at both endpoints.
pub struct TransportBinding([u8; 32]);
const EXPORTER_LABEL: &[u8] = b"EXPORTER-LECAuth-device-proof-v1";
impl TransportBinding {
    /// Must be a completed TLS 1.3 connection created using standard rustls
    /// server certificate validation, with the owner's trusted server certificate
    /// (or CA) and expected DNS name. A custom permissive verifier is forbidden.
    pub fn from_client_tls(c: &rustls::ClientConnection) -> Result<Self, Error> {
        if c.is_handshaking() || c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(Error::MissingBinding);
        }
        let exporter = c
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .map_err(|_| Error::MissingBinding)?;
        Self::from_verified_exporter(exporter)
    }
    /// Use the TLS session that carries this player's entire game traffic.
    pub fn from_server_tls(c: &rustls::ServerConnection) -> Result<Self, Error> {
        if c.is_handshaking() || c.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
            return Err(Error::MissingBinding);
        }
        let exporter = c
            .export_keying_material([0; 32], EXPORTER_LABEL, None)
            .map_err(|_| Error::MissingBinding)?;
        Self::from_verified_exporter(exporter)
    }
    /// Bind to the 16-byte Minecraft online-mode AES session secret. This is
    /// only valid after the host has completed the normal authenticated
    /// online-mode RSA/session exchange; it MUST NOT be used for offline-mode,
    /// proxy-forwarded or plaintext connections. It is a compatibility bridge
    /// for fixed Horizon, not a replacement for TLS 1.3.
    pub fn from_minecraft_session_secret(
        mut secret: [u8; 16],
        server: ServerId,
    ) -> Result<Self, Error> {
        if secret == [0; 16] || server == [0; 32] {
            return Err(Error::MissingBinding);
        }
        let mut h = Sha256::new();
        h.update(b"LECAuth\0minecraft-online-session-binding\0v1\0");
        h.update(server);
        h.update(secret);
        secret.zeroize();
        let exporter: [u8; 32] = h.finalize().into();
        Self::from_verified_exporter(exporter)
    }
    /// Compatibility binding for the fixed offline-mode Horizon transport.
    /// This binds the proof to this server challenge and connection, but it is
    /// not a replacement for TLS or Minecraft online-mode encryption.
    pub fn from_offline_parts(
        server: ServerId,
        connection: ConnectionId,
    ) -> Result<Self, Error> {
        if server == [0; 32] || connection == [0; 16] {
            return Err(Error::MissingBinding);
        }
        let mut h = Sha256::new();
        h.update(b"LECAuth\0offline-binding\0v1\0");
        h.update(server);
        h.update(connection);
        Self::from_verified_exporter(h.finalize().into())
    }

    pub fn from_offline_challenge(challenge: &[u8]) -> Result<Self, Error> {
        let challenge = Challenge::decode(challenge)?;
        Self::from_offline_parts(challenge.server, challenge.connection)
    }
    fn from_verified_exporter(mut exporter: [u8; 32]) -> Result<Self, Error> {
        if exporter == [0; 32] {
            return Err(Error::MissingBinding);
        }
        let result = Self(exporter);
        exporter.zeroize();
        Ok(result)
    }
}
impl Drop for TransportBinding {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn normalize_account(name: &str) -> Result<String, Error> {
    if !(1..=16).contains(&name.len())
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::InvalidAccount);
    }
    Ok(name.to_ascii_lowercase())
}
fn random<const N: usize>() -> Result<[u8; N], Error> {
    let mut result = [0; N];
    getrandom::fill(&mut result).map_err(|_| Error::RandomFailure)?;
    if result == [0; N] {
        return Err(Error::RandomFailure);
    }
    Ok(result)
}
pub fn new_server_id() -> Result<ServerId, Error> {
    random()
}
pub fn new_connection_id() -> Result<ConnectionId, Error> {
    random()
}

/// Installed per server in the client's OS protected key store. The game
/// never sends the private key. The host generates/stores the 32-byte seed in
/// secure storage, then imports it, zeroing this provided buffer.
pub struct DeviceKey(SigningKey);
impl DeviceKey {
    pub fn from_seed(seed: &mut [u8; 32]) -> Self {
        let key = Self(SigningKey::from_bytes(seed));
        seed.zeroize();
        key
    }
    pub fn generate_ephemeral() -> Result<Self, Error> {
        Ok(Self::from_seed(&mut random()?))
    }
    pub fn public_key(&self) -> PublicKey {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign(
        &self,
        challenge: &Challenge,
        expected_server: ServerId,
        expected_account: &str,
        binding: &TransportBinding,
    ) -> Result<Proof, Error> {
        if challenge.server != expected_server {
            return Err(Error::WrongServer);
        }
        if challenge.account != normalize_account(expected_account)? {
            return Err(Error::WrongAccount);
        }
        let mut message = challenge.transcript(binding);
        let proof = self.0.sign(&message).to_bytes();
        message.zeroize();
        Ok(proof)
    }
}

/// Wire challenge: version, fixed-length server and connection IDs, a nonce,
/// ASCII account length and canonical account. Exact length; no trailing data.
/// Transport binding is deliberately NOT transmitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    server: ServerId,
    connection: ConnectionId,
    nonce: [u8; 32],
    account: String,
}
impl Challenge {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_CHALLENGE);
        out.push(VERSION);
        out.extend(self.server);
        out.extend(self.connection);
        out.extend(self.nonce);
        out.push(self.account.len() as u8);
        out.extend(self.account.as_bytes());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        const PREFIX: usize = 82;
        if bytes.len() <= PREFIX
            || bytes.len() > MAX_CHALLENGE
            || bytes[0] != VERSION
            || bytes.len() != PREFIX + bytes[81] as usize
        {
            return Err(Error::InvalidChallenge);
        }
        let server = bytes[1..33]
            .try_into()
            .map_err(|_| Error::InvalidChallenge)?;
        let connection = bytes[33..49]
            .try_into()
            .map_err(|_| Error::InvalidChallenge)?;
        let nonce = bytes[49..81]
            .try_into()
            .map_err(|_| Error::InvalidChallenge)?;
        if server == [0; 32] || connection == [0; 16] || nonce == [0; 32] {
            return Err(Error::InvalidChallenge);
        }
        let account = std::str::from_utf8(&bytes[PREFIX..]).map_err(|_| Error::InvalidAccount)?;
        if normalize_account(account)? != account {
            return Err(Error::InvalidAccount);
        }
        Ok(Self {
            server,
            connection,
            nonce,
            account: account.to_owned(),
        })
    }
    fn transcript(&self, binding: &TransportBinding) -> Vec<u8> {
        let mut out = Vec::with_capacity(DOMAIN.len() + MAX_CHALLENGE + 32);
        out.extend(DOMAIN);
        out.extend(self.encode());
        out.extend(binding.0);
        out
    }
}

struct Pending {
    challenge: Challenge,
    binding: TransportBinding,
    key: Option<PublicKey>,
    expires: Instant,
}
struct Admission {
    account: String,
    key: PublicKey,
}

/// In-memory server gate. The host loads a validated durable device-binding
/// table before enabling the protected endpoint. New trusted names may bind
/// their first device after a successful proof; this is not fail-open.
/// All state transitions must be serialized under the host's single gate lock.
/// IP/global rate limiting, encrypted transport, durable atomic writes,
/// connection shutdown on denial/revocation and UI are host responsibilities.
pub struct ServerGate {
    server: ServerId,
    keys: HashMap<String, VerifyingKey>,
    pending: HashMap<ConnectionId, Pending>,
    admitted: HashMap<ConnectionId, Admission>,
    max_pending: usize,
    max_admitted: usize,
}
impl ServerGate {
    pub fn new(server: ServerId, max_pending: usize, max_admitted: usize) -> Result<Self, Error> {
        if server == [0; 32] || max_pending == 0 || max_admitted == 0 {
            return Err(Error::InvalidChallenge);
        }
        Ok(Self {
            server,
            keys: HashMap::new(),
            pending: HashMap::new(),
            admitted: HashMap::new(),
            max_pending,
            max_admitted,
        })
    }

    /// Trusted administrator only. Store the new allowlist atomically before
    /// publishing it to the live gate. Same key cannot represent two accounts.
    /// Replacing the key immediately invalidates pending and admitted sessions.
    pub fn authorize(&mut self, account: &str, key: PublicKey) -> Result<(), Error> {
        let name = normalize_account(account)?;
        let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        if self.keys.iter().any(|(n, k)| *n != name && *k == key) {
            return Err(Error::DuplicateKey);
        }
        if self.keys.get(&name) == Some(&key) {
            return Ok(());
        }
        self.invalidate(&name);
        self.keys.insert(name, key);
        Ok(())
    }
    /// Trusted administrator only. Active sessions must be disconnected by the host.
    pub fn revoke(&mut self, account: &str) -> Result<(), Error> {
        let name = normalize_account(account)?;
        self.keys.remove(&name);
        self.invalidate(&name);
        Ok(())
    }
    fn invalidate(&mut self, name: &str) {
        self.pending.retain(|_, p| p.challenge.account != name);
        self.admitted.retain(|_, a| a.account != name);
    }
    pub fn expire(&mut self, now: Instant) {
        self.pending.retain(|_, p| now < p.expires);
    }

    /// Called after a fresh protected transport is established, prior to any
    /// world admission. Account and connection ID must come from trusted host
    /// connection metadata. Never accept either from the client's auth payload.
    pub fn begin(
        &mut self,
        connection: ConnectionId,
        account: &str,
        binding: Option<TransportBinding>,
        now: Instant,
    ) -> Result<Challenge, Error> {
        let binding = binding.ok_or(Error::MissingBinding)?;
        let account = normalize_account(account)?;
        if connection == [0; 16] {
            return Err(Error::InvalidChallenge);
        }
        self.expire(now);
        if self.pending.contains_key(&connection) || self.admitted.contains_key(&connection) {
            return Err(Error::DuplicateConnection);
        }
        if self.pending.len() >= self.max_pending || self.admitted.len() >= self.max_admitted {
            return Err(Error::Capacity);
        }
        let key = self
            .keys
            .get(&account)
            .ok_or(Error::NotAuthorized)?
            .to_bytes();
        let challenge = Challenge {
            server: self.server,
            connection,
            nonce: random()?,
            account,
        };
        let expires = now.checked_add(CHALLENGE_TTL).ok_or(Error::Expired)?;
        self.pending.insert(
            connection,
            Pending {
                challenge: challenge.clone(),
                binding,
                key: Some(key),
                expires,
            },
        );
        Ok(challenge)
    }

    /// Open admission variant. A new account is bound to the first device key
    /// that completes the proof. The host must provide a trusted account name
    /// (online-mode identity or an equivalent authenticated launcher identity)
    /// and persist the returned binding before admitting the player.
    pub fn begin_open(
        &mut self,
        connection: ConnectionId,
        account: &str,
        binding: Option<TransportBinding>,
        now: Instant,
    ) -> Result<Challenge, Error> {
        let binding = binding.ok_or(Error::MissingBinding)?;
        let account = normalize_account(account)?;
        if connection == [0; 16] {
            return Err(Error::InvalidChallenge);
        }
        self.expire(now);
        if self.pending.contains_key(&connection) || self.admitted.contains_key(&connection) {
            return Err(Error::DuplicateConnection);
        }
        if self.pending.len() >= self.max_pending || self.admitted.len() >= self.max_admitted {
            return Err(Error::Capacity);
        }
        let challenge = Challenge {
            server: self.server,
            connection,
            nonce: random()?,
            account,
        };
        let expires = now.checked_add(CHALLENGE_TTL).ok_or(Error::Expired)?;
        self.pending.insert(
            connection,
            Pending {
                challenge: challenge.clone(),
                binding,
                key: self.keys.get(&challenge.account).map(|key| key.to_bytes()),
                expires,
            },
        );
        Ok(challenge)
    }

    /// Open-admission variant for fixed offline-mode Horizon.
    pub fn begin_open_offline(
        &mut self,
        connection: ConnectionId,
        account: &str,
        now: Instant,
    ) -> Result<Challenge, Error> {
        let binding = TransportBinding::from_offline_parts(self.server, connection)?;
        self.begin_open(connection, account, Some(binding), now)
    }

    /// One proof attempt per challenge, whether malformed, expired, invalid
    /// or successful. Any error is terminal for this connection at the host.
    pub fn finish(
        &mut self,
        connection: ConnectionId,
        proof: &[u8],
        now: Instant,
    ) -> Result<(), Error> {
        let pending = self.pending.remove(&connection).ok_or(Error::NoPending)?;
        if now >= pending.expires {
            return Err(Error::Expired);
        }
        if self.admitted.len() >= self.max_admitted {
            return Err(Error::Capacity);
        }
        self.finish_pending(connection, pending, None, proof)
    }

    /// Completes an open-admission proof. On the first successful login the
    /// presented device key is bound to the trusted account name. Later logins
    /// must present the same key; a different device is rejected.
    pub fn finish_with_key(
        &mut self,
        connection: ConnectionId,
        public_key: PublicKey,
        proof: &[u8],
        now: Instant,
    ) -> Result<(), Error> {
        let pending = self.pending.remove(&connection).ok_or(Error::NoPending)?;
        if now >= pending.expires {
            return Err(Error::Expired);
        }
        self.finish_pending(connection, pending, Some(public_key), proof)
    }

    fn finish_pending(
        &mut self,
        connection: ConnectionId,
        pending: Pending,
        presented: Option<PublicKey>,
        proof: &[u8],
    ) -> Result<(), Error> {
        if self
            .admitted
            .values()
            .any(|a| a.account == pending.challenge.account)
        {
            return Err(Error::AlreadyAdmitted);
        }
        let key_bytes = pending.key.or(presented).ok_or(Error::NotAuthorized)?;
        if let Some(presented) = presented {
            if pending.key.is_some_and(|bound| bound != presented) {
                return Err(Error::NotAuthorized);
            }
            if self.keys.iter().any(|(name, key)| {
                name != &pending.challenge.account && key.to_bytes() == presented
            }) {
                return Err(Error::DuplicateKey);
            }
        }
        let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| Error::InvalidKey)?;
        if key.is_weak() {
            return Err(Error::InvalidKey);
        }
        let signature = Signature::from_slice(proof).map_err(|_| Error::InvalidProof)?;
        let mut message = pending.challenge.transcript(&pending.binding);
        let result = key.verify_strict(&message, &signature);
        message.zeroize();
        result.map_err(|_| Error::InvalidProof)?;
        if pending.key.is_none() {
            self.keys.insert(pending.challenge.account.clone(), key);
        }
        self.admitted.insert(
            connection,
            Admission {
                account: pending.challenge.account,
                key: key_bytes,
            },
        );
        Ok(())
    }
    /// Mandatory before joining the world and on privileged/gameplay actions.
    /// Never infer authorization from name, player UUID, chat or game mode.
    pub fn is_admitted(&self, connection: ConnectionId) -> bool {
        self.admitted.get(&connection).is_some_and(|a| {
            self.keys
                .get(&a.account)
                .is_some_and(|k| k.to_bytes() == a.key)
        })
    }
    /// Returns the current device binding so the trusted host can persist a
    /// first-login binding atomically. Never expose this to the game client.
    pub fn bound_key(&self, account: &str) -> Result<Option<PublicKey>, Error> {
        let account = normalize_account(account)?;
        Ok(self.keys.get(&account).map(|key| key.to_bytes()))
    }
    /// Invoke on every close (including error paths); new physical connections
    /// always receive new random IDs.
    pub fn disconnect(&mut self, connection: ConnectionId) {
        self.pending.remove(&connection);
        self.admitted.remove(&connection);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const SERVER: ServerId = [9; 32];
    const CONN: ConnectionId = [1; 16];
    const OTHER: ConnectionId = [2; 16];
    fn binding(n: u8) -> TransportBinding {
        TransportBinding::from_verified_exporter([n; 32]).unwrap()
    }
    fn key(n: u8) -> DeviceKey {
        DeviceKey::from_seed(&mut [n; 32])
    }
    fn setup() -> (ServerGate, DeviceKey) {
        let mut server = ServerGate::new(SERVER, 2, 2).unwrap();
        let key = key(7);
        server.authorize("Alice", key.public_key()).unwrap();
        (server, key)
    }
    fn prove(key: &DeviceKey, c: &Challenge, b: u8) -> Proof {
        key.sign(c, SERVER, "Alice", &binding(b)).unwrap()
    }

    #[test]
    fn normal_and_reconnect() {
        let (mut gate, key) = setup();
        let now = Instant::now();
        assert!(!gate.is_admitted(CONN));
        let c = gate.begin(CONN, "ALICE", Some(binding(4)), now).unwrap();
        assert_eq!(Challenge::decode(&c.encode()), Ok(c.clone()));
        assert!(!gate.is_admitted(CONN));
        let p = prove(&key, &c, 4);
        assert_eq!(gate.finish(CONN, &p, now), Ok(()));
        assert!(gate.is_admitted(CONN));
        assert_eq!(gate.finish(CONN, &p, now), Err(Error::NoPending));
        gate.disconnect(CONN);
        assert!(!gate.is_admitted(CONN));
        let c2 = gate.begin(OTHER, "Alice", Some(binding(5)), now).unwrap();
        assert_ne!(c, c2);
        assert_eq!(gate.finish(OTHER, &p, now), Err(Error::InvalidProof));
        assert!(!gate.is_admitted(OTHER));
    }
    #[test]
    fn no_plaintext_or_unapproved_account() {
        let (mut gate, _) = setup();
        let now = Instant::now();
        assert_eq!(
            gate.begin(CONN, "Alice", None, now),
            Err(Error::MissingBinding)
        );
        assert!(TransportBinding::from_verified_exporter([0; 32]).is_err());
        gate.begin_open(CONN, "Bob", Some(binding(4)), now).unwrap();
        assert_eq!(gate.finish(CONN, &[1; 64], now), Err(Error::NotAuthorized));
        assert_eq!(
            gate.begin(CONN, "bad name", Some(binding(4)), now),
            Err(Error::InvalidAccount)
        );
        assert!(!gate.is_admitted(CONN));
    }
    #[test]
    fn invalid_and_malformed_proof_are_consumed() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let c = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        let p = prove(&key(8), &c, 4);
        assert_eq!(gate.finish(CONN, &p, now), Err(Error::InvalidProof));
        assert_eq!(
            gate.finish(CONN, &prove(&k, &c, 4), now),
            Err(Error::NoPending)
        );
        let c = gate.begin(OTHER, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(gate.finish(OTHER, &[1; 63], now), Err(Error::InvalidProof));
        assert_eq!(
            gate.finish(OTHER, &prove(&k, &c, 4), now),
            Err(Error::NoPending)
        );
    }
    #[test]
    fn cross_transport_relay_rejected() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let c = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(
            gate.finish(CONN, &prove(&k, &c, 5), now),
            Err(Error::InvalidProof)
        );
    }
    #[test]
    fn cross_connection_and_server_rejected() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let a = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        let b = gate.begin(OTHER, "Alice", Some(binding(4)), now).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            gate.finish(OTHER, &prove(&k, &a, 4), now),
            Err(Error::InvalidProof)
        );
        assert_eq!(
            k.sign(&a, [10; 32], "Alice", &binding(4)),
            Err(Error::WrongServer)
        );
        assert_eq!(
            k.sign(&a, SERVER, "Bob", &binding(4)),
            Err(Error::WrongAccount)
        );
        let mut alt = ServerGate::new([10; 32], 2, 2).unwrap();
        alt.authorize("Alice", k.public_key()).unwrap();
        alt.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(
            alt.finish(CONN, &prove(&k, &a, 4), now),
            Err(Error::InvalidProof)
        );
    }
    #[test]
    fn timeout_capacity_and_duplicate_connection() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let c = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(
            gate.begin(CONN, "Alice", Some(binding(4)), now),
            Err(Error::DuplicateConnection)
        );
        gate.begin(OTHER, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(
            gate.begin([3; 16], "Alice", Some(binding(4)), now),
            Err(Error::Capacity)
        );
        assert_eq!(
            gate.finish(CONN, &prove(&k, &c, 4), now + CHALLENGE_TTL),
            Err(Error::Expired)
        );
        gate.expire(now + CHALLENGE_TTL);
        assert!(
            gate.begin([3; 16], "Alice", Some(binding(4)), now + CHALLENGE_TTL)
                .is_ok()
        );
    }
    #[test]
    fn revoke_replace_and_duplicate_key() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        assert_eq!(
            gate.authorize("Bob", k.public_key()),
            Err(Error::DuplicateKey)
        );
        let c = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        gate.finish(CONN, &prove(&k, &c, 4), now).unwrap();
        let d = gate.begin(OTHER, "Alice", Some(binding(4)), now).unwrap();
        gate.authorize("alice", key(9).public_key()).unwrap();
        assert!(!gate.is_admitted(CONN));
        assert_eq!(
            gate.finish(OTHER, &prove(&k, &d, 4), now),
            Err(Error::NoPending)
        );
        gate.revoke("ALICE").unwrap();
        gate.begin_open(CONN, "Alice", Some(binding(4)), now)
            .unwrap();
    }
    #[test]
    fn account_only_one_active_connection() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let a = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        let b = gate.begin(OTHER, "Alice", Some(binding(5)), now).unwrap();
        gate.finish(CONN, &prove(&k, &a, 4), now).unwrap();
        assert_eq!(
            gate.finish(OTHER, &prove(&k, &b, 5), now),
            Err(Error::AlreadyAdmitted)
        );
        assert!(!gate.is_admitted(OTHER));
    }
    #[test]
    fn restart_defaults_deny_and_old_response() {
        let (mut gate, k) = setup();
        let now = Instant::now();
        let c = gate.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        let mut after = ServerGate::new(SERVER, 2, 2).unwrap();
        assert!(!after.is_admitted(CONN));
        after
            .begin_open(CONN, "Alice", Some(binding(4)), now)
            .unwrap();
        after.authorize("Alice", k.public_key()).unwrap();
        after.begin(CONN, "Alice", Some(binding(4)), now).unwrap();
        assert_eq!(
            after.finish(CONN, &prove(&k, &c, 4), now),
            Err(Error::InvalidProof)
        );
    }
    #[test]
    fn strict_wire_validation() {
        let (mut gate, _) = setup();
        let now = Instant::now();
        let c = gate
            .begin(CONN, "Alice", Some(binding(4)), now)
            .unwrap()
            .encode();
        for n in 0..c.len() {
            assert!(Challenge::decode(&c[..n]).is_err());
        }
        let mut extra = c.clone();
        extra.push(0);
        assert!(Challenge::decode(&extra).is_err());
        let mut bad = c.clone();
        bad[0] = 2;
        assert!(Challenge::decode(&bad).is_err());
        let mut bad = c.clone();
        bad[81] = 255;
        assert!(Challenge::decode(&bad).is_err());
        let mut bad = c.clone();
        bad[82] = b'A';
        assert!(Challenge::decode(&bad).is_err());
        let mut bad = c.clone();
        bad[82] = 255;
        assert!(Challenge::decode(&bad).is_err());
        let mut bad = c.clone();
        bad[49..81].fill(0);
        assert!(Challenge::decode(&bad).is_err());
    }

    #[test]
    fn open_admission_binds_name_to_first_device() {
        let mut gate = ServerGate::new(SERVER, 4, 4).unwrap();
        let first = key(7);
        let second = key(8);
        let now = Instant::now();
        let first_challenge = gate
            .begin_open(CONN, "Alice", Some(binding(4)), now)
            .unwrap();
        let first_proof = first
            .sign(&first_challenge, SERVER, "Alice", &binding(4))
            .unwrap();
        gate.finish_with_key(CONN, first.public_key(), &first_proof, now)
            .unwrap();
        gate.disconnect(CONN);

        let next = [3; 16];
        let next_challenge = gate
            .begin_open(next, "Alice", Some(binding(5)), now)
            .unwrap();
        let wrong = second
            .sign(&next_challenge, SERVER, "Alice", &binding(5))
            .unwrap();
        assert_eq!(
            gate.finish_with_key(next, second.public_key(), &wrong, now),
            Err(Error::NotAuthorized)
        );
    }
    #[test]
    fn seed_buffer_zeroed_and_os_random_ids() {
        let mut seed = [7; 32];
        let k = DeviceKey::from_seed(&mut seed);
        assert_eq!(seed, [0; 32]);
        assert_eq!(k.public_key(), key(7).public_key());
        assert_ne!(new_connection_id().unwrap(), new_connection_id().unwrap());
        assert_ne!(new_server_id().unwrap(), new_server_id().unwrap());
    }

    #[test]
    fn offline_binding_matches_client_derivation() {
        let mut gate = ServerGate::new(SERVER, 4, 4).unwrap();
        let now = Instant::now();
        let challenge = gate.begin_open_offline(CONN, "Alice", now).unwrap();
        let binding = TransportBinding::from_offline_challenge(&challenge.encode()).unwrap();
        let key = key(12);
        let proof = key.sign(&challenge, SERVER, "Alice", &binding).unwrap();
        gate.finish_with_key(CONN, key.public_key(), &proof, now).unwrap();
        assert!(gate.is_admitted(CONN));
    }

}
