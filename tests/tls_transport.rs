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

#[cfg(unix)]
#[test]
fn real_tcp_private_pipe_full_duplex_and_proof() {
    use lecauth_core::transport::SecureConnection;
    use std::{
        io::{Read, Write},
        net::{Shutdown, TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let (cc, sc) = configs(true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let serverid = new_server_id().unwrap();
    let key = DeviceKey::generate_ephemeral().unwrap();
    let pk = key.public_key();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let (mut io, binding) = SecureConnection::server(
            tcp,
            ServerConnection::new(sc).unwrap(),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap()
        .into_parts();
        io.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        io.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut gate = ServerGate::new(serverid, 4, 4).unwrap();
        gate.authorize("Alice", pk).unwrap();
        let id = new_connection_id().unwrap();
        assert!(!gate.is_admitted(id));
        let challenge = gate
            .begin(id, "Alice", Some(binding), Instant::now())
            .unwrap()
            .encode();
        io.write_all(&[challenge.len() as u8]).unwrap();
        io.write_all(&challenge).unwrap();
        let mut proof = [0; 64];
        io.read_exact(&mut proof).unwrap();
        gate.finish(id, &proof, Instant::now()).unwrap();
        assert!(gate.is_admitted(id));
        io.write_all(&[1]).unwrap();
        let mut writer = io.try_clone().unwrap();
        let sent = thread::spawn(move || writer.write_all(&vec![0x5a; 512 * 1024]).unwrap());
        let mut received = vec![0; 512 * 1024];
        io.read_exact(&mut received).unwrap();
        assert!(received.iter().all(|&b| b == 0xa5));
        sent.join().unwrap();
        let mut ack = [0; 1];
        io.read_exact(&mut ack).unwrap();
        assert_eq!(ack, [0x66]);
        gate.disconnect(id);
        io.shutdown(Shutdown::Both).unwrap();
        assert!(!gate.is_admitted(id));
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let (mut io, binding) = SecureConnection::client(
        tcp,
        ClientConnection::new(cc, ServerName::try_from("lecauth.test").unwrap()).unwrap(),
        Instant::now() + Duration::from_secs(5),
    )
    .unwrap()
    .into_parts();
    io.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    io.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut len = [0; 1];
    io.read_exact(&mut len).unwrap();
    let mut bytes = vec![0; len[0] as usize];
    io.read_exact(&mut bytes).unwrap();
    let challenge = Challenge::decode(&bytes).unwrap();
    let proof = key.sign(&challenge, serverid, "Alice", &binding).unwrap();
    io.write_all(&proof).unwrap();
    let mut ok = [0; 1];
    io.read_exact(&mut ok).unwrap();
    assert_eq!(ok, [1]);
    let mut writer = io.try_clone().unwrap();
    let sent = thread::spawn(move || writer.write_all(&vec![0xa5; 512 * 1024]).unwrap());
    let mut received = vec![0; 512 * 1024];
    io.read_exact(&mut received).unwrap();
    assert!(received.iter().all(|&b| b == 0x5a));
    sent.join().unwrap();
    io.write_all(&[0x66]).unwrap();
    server.join().unwrap();
    let mut tail = [0; 1];
    assert_eq!(io.read(&mut tail).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn actual_socket_tls_deadline_and_plain_peer_refused() {
    use lecauth_core::transport::SecureConnection;
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    let (_, sc) = configs(true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let start = Instant::now();
        let result = SecureConnection::server(
            tcp,
            ServerConnection::new(sc).unwrap(),
            start + Duration::from_millis(150),
        );
        assert!(result.is_err());
        assert!(start.elapsed() < Duration::from_secs(2));
    });
    let tcp = TcpStream::connect(addr).unwrap();
    server.join().unwrap();
    drop(tcp);

    let (_, sc) = configs(true);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        assert!(
            SecureConnection::server(
                tcp,
                ServerConnection::new(sc).unwrap(),
                Instant::now() + Duration::from_secs(1)
            )
            .is_err()
        );
    });
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.write_all(b"plain minecraft connection").unwrap();
    server.join().unwrap();
}

#[test]
fn minecraft_online_binding_is_not_offline_binding() {
    use lecauth_core::{DeviceKey, ServerGate};
    let server_id = [0x55; 32];
    let key = DeviceKey::from_seed(&mut [0x33; 32]);
    let mut gate = ServerGate::new(server_id, 4, 4).unwrap();
    gate.authorize("Alice", key.public_key()).unwrap();
    let now = Instant::now();
    let binding =
        lecauth_core::TransportBinding::from_minecraft_session_secret([7; 16], server_id).unwrap();
    let challenge = gate.begin([3; 16], "Alice", Some(binding), now).unwrap();
    let different =
        lecauth_core::TransportBinding::from_minecraft_session_secret([8; 16], server_id).unwrap();
    let proof = key
        .sign(&challenge, server_id, "Alice", &different)
        .unwrap();
    assert_eq!(
        gate.finish([3; 16], &proof, now),
        Err(lecauth_core::Error::InvalidProof)
    );
    assert!(
        lecauth_core::TransportBinding::from_minecraft_session_secret([0; 16], server_id).is_err()
    );
    assert!(
        lecauth_core::TransportBinding::from_minecraft_session_secret([7; 16], [0; 32]).is_err()
    );
}
