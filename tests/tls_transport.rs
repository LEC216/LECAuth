//! Real rustls TLS 1.3 handshake through in-memory byte pipes. No test key is
//! used outside this process, and no insecure certificate verifier is used.
use lecauth_core::*;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};
use std::{io::Cursor, sync::Arc, time::Instant};

#[allow(deprecated)] // Classical ring provider; no post-quantum claim.
fn configs(trusted: bool) -> (Arc<ClientConfig>, Arc<ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["lecauth.test".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    if trusted {
        roots.add(der.clone()).unwrap();
    }
    let client =
        ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
    let server =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key.into())
            .unwrap();
    (Arc::new(client), Arc::new(server))
}

fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: &str,
) -> Result<(ClientConnection, ServerConnection), String> {
    let mut c =
        ClientConnection::new(client, ServerName::try_from(name.to_owned()).unwrap()).unwrap();
    let mut s = ServerConnection::new(server).unwrap();
    assert!(TransportBinding::from_client_tls(&c).is_err());
    assert!(TransportBinding::from_server_tls(&s).is_err());
    for _ in 0..16 {
        let mut out = Vec::new();
        if c.wants_write() {
            c.write_tls(&mut out).map_err(|e| e.to_string())?;
            s.read_tls(&mut Cursor::new(&out))
                .map_err(|e| e.to_string())?;
            s.process_new_packets().map_err(|e| e.to_string())?;
        }
        out.clear();
        if s.wants_write() {
            s.write_tls(&mut out).map_err(|e| e.to_string())?;
            c.read_tls(&mut Cursor::new(&out))
                .map_err(|e| e.to_string())?;
            c.process_new_packets().map_err(|e| e.to_string())?;
        }
        if !c.is_handshaking() && !s.is_handshaking() && !c.wants_write() {
            return Ok((c, s));
        }
    }
    Err("handshake did not complete".into())
}

#[test]
fn real_tls_exporter_and_relay_rejection() {
    let (cc, sc) = configs(true);
    let (client, server) = handshake(cc.clone(), sc.clone(), "lecauth.test").unwrap();
    let (relay_client, relay_server) = handshake(cc, sc, "lecauth.test").unwrap();
    let server_id = new_server_id().unwrap();
    let mut gate = ServerGate::new(server_id, 8, 4).unwrap();
    let key = DeviceKey::generate_ephemeral().unwrap();
    gate.authorize("Alice", key.public_key()).unwrap();
    let id = new_connection_id().unwrap();
    let now = Instant::now();
    let msg = gate
        .begin(
            id,
            "Alice",
            Some(TransportBinding::from_server_tls(&server).unwrap()),
            now,
        )
        .unwrap();
    let challenge = Challenge::decode(&msg.encode()).unwrap();
    let proof = key
        .sign(
            &challenge,
            server_id,
            "Alice",
            &TransportBinding::from_client_tls(&client).unwrap(),
        )
        .unwrap();
    gate.finish(id, &proof, now).unwrap();
    assert!(gate.is_admitted(id));
    gate.disconnect(id);

    // Adversary relays this second connection's challenge to a legitimate
    // device on a DIFFERENT TLS connection. Both verify the same server
    // certificate but the exporter values differ.
    let id = new_connection_id().unwrap();
    let msg = gate
        .begin(
            id,
            "Alice",
            Some(TransportBinding::from_server_tls(&relay_server).unwrap()),
            now,
        )
        .unwrap();
    let relay_proof = key
        .sign(
            &msg,
            server_id,
            "Alice",
            &TransportBinding::from_client_tls(&client).unwrap(),
        )
        .unwrap();
    assert_eq!(gate.finish(id, &relay_proof, now), Err(Error::InvalidProof));
    assert!(!gate.is_admitted(id));
    let id = new_connection_id().unwrap();
    let msg = gate
        .begin(
            id,
            "Alice",
            Some(TransportBinding::from_server_tls(&relay_server).unwrap()),
            now,
        )
        .unwrap();
    let correct = key
        .sign(
            &msg,
            server_id,
            "Alice",
            &TransportBinding::from_client_tls(&relay_client).unwrap(),
        )
        .unwrap();
    gate.finish(id, &correct, now).unwrap();
    assert!(gate.is_admitted(id));
}

#[test]
fn wrong_certificate_or_hostname_never_authenticates() {
    let (cc, sc) = configs(false);
    assert!(handshake(cc, sc, "lecauth.test").is_err());
    let (cc, sc) = configs(true);
    assert!(handshake(cc, sc, "wrong.test").is_err());
}
