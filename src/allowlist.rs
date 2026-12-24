//! Server-side durable device-binding table. Contains public keys only; never device
//! seeds, TLS private keys or player secrets. The trusted admin must serialize
//! writes; do not let a network player choose the path or trigger these methods.
use crate::{Error, PublicKey, ServerGate, ServerId, new_server_id, normalize_account};
use ed25519_dalek::VerifyingKey;
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

const MAGIC: &[u8; 8] = b"LECAUTH\x01";
const MAX_ACCOUNTS: usize = 10_000;
const MAX_FILE: usize = 44 + MAX_ACCOUNTS * (1 + 16 + 32);

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Invalid,
    Auth(Error),
}
impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<Error> for StoreError {
    fn from(e: Error) -> Self {
        Self::Auth(e)
    }
}

pub struct Allowlist {
    server: ServerId,
    accounts: BTreeMap<String, PublicKey>,
}
impl Allowlist {
    /// Explicit administrator initialization, NEVER called on a failed load.
    pub fn initialize() -> Result<Self, StoreError> {
        Ok(Self {
            server: new_server_id()?,
            accounts: BTreeMap::new(),
        })
    }
    pub fn server_id(&self) -> ServerId {
        self.server
    }
    pub fn authorize(&mut self, name: &str, key: PublicKey) -> Result<(), StoreError> {
        let name = normalize_account(name)?;
        validate_key(key)?;
        if self.accounts.iter().any(|(n, k)| n != &name && *k == key) {
            return Err(Error::DuplicateKey.into());
        }
        if !self.accounts.contains_key(&name) && self.accounts.len() >= MAX_ACCOUNTS {
            return Err(Error::Capacity.into());
        }
        self.accounts.insert(name, key);
        Ok(())
    }
    pub fn revoke(&mut self, name: &str) -> Result<(), StoreError> {
        self.accounts.remove(&normalize_account(name)?);
        Ok(())
    }
    pub fn make_gate(&self, pending: usize, active: usize) -> Result<ServerGate, StoreError> {
        let mut gate = ServerGate::new(self.server, pending, active)?;
        for (name, key) in &self.accounts {
            gate.authorize(name, *key)?;
        }
        Ok(gate)
    }
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(MAGIC);
        out.extend(self.server);
        out.extend((self.accounts.len() as u32).to_be_bytes());
        for (name, key) in &self.accounts {
            out.push(name.len() as u8);
            out.extend(name.as_bytes());
            out.extend(key);
        }
        out
    }
    fn parse(data: &[u8]) -> Result<Self, StoreError> {
        if !(44..=MAX_FILE).contains(&data.len()) || &data[..8] != MAGIC {
            return Err(StoreError::Invalid);
        }
        let server = data[8..40].try_into().map_err(|_| StoreError::Invalid)?;
        if server == [0; 32] {
            return Err(StoreError::Invalid);
        }
        let count =
            u32::from_be_bytes(data[40..44].try_into().map_err(|_| StoreError::Invalid)?) as usize;
        if count > MAX_ACCOUNTS {
            return Err(StoreError::Invalid);
        }
        let mut data = &data[44..];
        let mut accounts = BTreeMap::new();
        let mut keys = HashSet::new();
        for _ in 0..count {
            let n = *data.first().ok_or(StoreError::Invalid)? as usize;
            if !(1..=16).contains(&n) || data.len() < 1 + n + 32 {
                return Err(StoreError::Invalid);
            }
            let name = std::str::from_utf8(&data[1..1 + n]).map_err(|_| StoreError::Invalid)?;
            if normalize_account(name)? != name {
                return Err(StoreError::Invalid);
            }
            let key = data[1 + n..1 + n + 32]
                .try_into()
                .map_err(|_| StoreError::Invalid)?;
            validate_key(key)?;
            if !keys.insert(key) || accounts.insert(name.to_owned(), key).is_some() {
                return Err(StoreError::Invalid);
            }
            data = &data[1 + n + 32..];
        }
        if !data.is_empty() {
            return Err(StoreError::Invalid);
        }
        Ok(Self { server, accounts })
    }
    /// A missing, unreadable or invalid file is an error. No auto-create,
    /// backup rollback or silent empty fallback at startup.
    pub fn load(path: &Path) -> Result<Self, StoreError> {
        let mut data = Vec::new();
        File::open(path)?
            .take(MAX_FILE as u64 + 1)
            .read_to_end(&mut data)?;
        Self::parse(&data)
    }
    /// Linux/Unix server filesystem, private administrator-controlled directory.
    /// create_new + fsync + atomic rename + directory fsync. If directory fsync
    /// fails, treat outcome as uncertain; reload/verify and stop admission until
    /// reconciled. Caller must serialize changes and publish live state only
    /// after success. Does not protect against privileged filesystem rollback.
    #[cfg(unix)]
    pub fn save_atomic(&self, path: &Path) -> Result<(), StoreError> {
        use std::os::unix::fs::OpenOptionsExt;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path.file_name().ok_or(StoreError::Invalid)?;
        let mut suffix = [0u8; 16];
        getrandom::fill(&mut suffix).map_err(|_| Error::RandomFailure)?;
        let mut tempname = std::ffi::OsString::from(".");
        tempname.push(name);
        tempname.push(format!(".{:032x}.tmp", u128::from_be_bytes(suffix)));
        let temp = parent.join(tempname);
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let written = (|| -> Result<(), io::Error> {
            f.write_all(&self.bytes())?;
            f.sync_all()?;
            drop(f);
            fs::rename(&temp, path)?;
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written.map_err(StoreError::Io)
    }
}
fn validate_key(key: PublicKey) -> Result<(), StoreError> {
    let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::InvalidKey)?;
    if key.is_weak() {
        return Err(Error::InvalidKey.into());
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{DeviceKey, new_connection_id};
    #[test]
    fn strict_roundtrip_and_no_implicit_registration() {
        let mut list = Allowlist::initialize().unwrap();
        let key = DeviceKey::generate_ephemeral().unwrap().public_key();
        list.authorize("Alice", key).unwrap();
        assert!(list.authorize("Other", key).is_err());
        let original = list.bytes();
        let restored = Allowlist::parse(&original).unwrap();
        assert_eq!(original, restored.bytes());
        assert_eq!(restored.server_id(), list.server_id());
        for i in 0..original.len() {
            assert!(Allowlist::parse(&original[..i]).is_err());
        }
        let mut bad = original.clone();
        bad.push(0);
        assert!(Allowlist::parse(&bad).is_err());
        let mut bad = original.clone();
        bad[7] = 2;
        assert!(Allowlist::parse(&bad).is_err());
        let mut bad = original.clone();
        bad[40..44].fill(255);
        assert!(Allowlist::parse(&bad).is_err());
        assert!(
            !restored
                .make_gate(4, 4)
                .unwrap()
                .is_admitted(new_connection_id().unwrap())
        );
    }
    #[cfg(unix)]
    #[test]
    fn disk_restart_and_revocation() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!(
            "lecauth-test-{:032x}",
            u128::from_be_bytes(new_connection_id().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        let file = path.join("allowlist.bin");
        assert!(Allowlist::load(&file).is_err());
        let mut list = Allowlist::initialize().unwrap();
        list.authorize(
            "alice",
            DeviceKey::generate_ephemeral().unwrap().public_key(),
        )
        .unwrap();
        list.save_atomic(&file).unwrap();
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut restored = Allowlist::load(&file).unwrap();
        assert_eq!(restored.accounts.len(), 1);
        restored.revoke("Alice").unwrap();
        restored.save_atomic(&file).unwrap();
        assert!(Allowlist::load(&file).unwrap().accounts.is_empty());
        assert_eq!(fs::read_dir(&path).unwrap().count(), 1);
        fs::write(&file, b"corrupt").unwrap();
        assert!(Allowlist::load(&file).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn first_device_binding_can_be_persisted_and_reloaded() {
        let path = std::env::temp_dir().join(format!(
            "lecauth-binding-{:032x}",
            u128::from_be_bytes(new_connection_id().unwrap())
        ));
        fs::create_dir(&path).unwrap();
        let file = path.join("bindings.bin");
        let mut list = Allowlist::initialize().unwrap();
        let first = DeviceKey::from_seed(&mut [3; 32]);
        let second = DeviceKey::from_seed(&mut [4; 32]);
        let now = std::time::Instant::now();
        let mut gate = ServerGate::new(list.server_id(), 4, 4).unwrap();
        let challenge = gate
            .begin_open(
                new_connection_id().unwrap(),
                "Alice",
                Some(crate::TransportBinding::from_verified_exporter([7; 32]).unwrap()),
                now,
            )
            .unwrap();
        let connection = challenge.connection;
        let binding = crate::TransportBinding::from_verified_exporter([7; 32]).unwrap();
        let proof = first
            .sign(&challenge, list.server_id(), "Alice", &binding)
            .unwrap();
        gate.finish_with_key(connection, first.public_key(), &proof, now)
            .unwrap();
        list.authorize("Alice", gate.bound_key("Alice").unwrap().unwrap())
            .unwrap();
        list.save_atomic(&file).unwrap();

        let restored = Allowlist::load(&file).unwrap();
        let mut after = restored.make_gate(4, 4).unwrap();
        let next = crate::new_connection_id().unwrap();
        let challenge = after
            .begin(
                next,
                "Alice",
                Some(crate::TransportBinding::from_verified_exporter([8; 32]).unwrap()),
                now,
            )
            .unwrap();
        let wrong = second
            .sign(
                &challenge,
                restored.server_id(),
                "Alice",
                &crate::TransportBinding::from_verified_exporter([8; 32]).unwrap(),
            )
            .unwrap();
        assert_eq!(
            after.finish_with_key(next, second.public_key(), &wrong, now),
            Err(Error::NotAuthorized)
        );
        fs::remove_dir_all(path).unwrap();
    }
}
