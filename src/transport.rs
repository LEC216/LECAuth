//! Unix host transport prototype. A single worker owns a TLS session. The
//! engine receives a private OS socket pair endpoint, preserving its blocking,
//! cloneable reader/writer interface without exposing a cleartext listener.
//! No world access is granted by the transport itself.
use crate::{Error, TransportBinding};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustls::{ClientConnection, Connection, ServerConnection};
use std::{
    io::{self, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::net::UnixStream,
    thread,
    time::{Duration, Instant},
};

const BUFFER: usize = 64 * 1024;
const CHUNK: usize = 16 * 1024;

fn invalid(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}
fn auth_err(e: Error) -> io::Error {
    invalid(format!("LECAuth TLS: {e:?}"))
}
fn timeout() -> io::Error {
    io::ErrorKind::TimedOut.into()
}
fn would(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
fn poll_timeout(d: Duration) -> Timespec {
    Timespec {
        tv_sec: d.as_secs().min(i64::MAX as u64) as _,
        tv_nsec: d.subsec_nanos() as _,
    }
}

/// Construct the client connection with the administrator-provided trust root
/// and expected DNS name. No custom verifier, no default plaintext fallback,
/// TLS 1.3 only and early data disabled.
#[allow(deprecated)] // ring uses classical secure TLS algorithms.
pub fn trusted_client(
    trusted_der: rustls::pki_types::CertificateDer<'static>,
    expected_name: rustls::pki_types::ServerName<'static>,
) -> io::Result<ClientConnection> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trusted_der).map_err(invalid)?;
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(invalid)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    ClientConnection::new(std::sync::Arc::new(cfg), expected_name).map_err(invalid)
}

pub struct SecureConnection {
    stream: UnixStream,
    binding: TransportBinding,
}
impl SecureConnection {
    /// Connect with a rustls ClientConnection whose config uses standard
    /// server certificate and hostname verification, TLS 1.3, no early data.
    /// The socket must be exclusively owned.
    pub fn client(
        socket: TcpStream,
        client: ClientConnection,
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::open(socket, Connection::Client(client), deadline)
    }
    /// Accept with a rustls ServerConnection configured for TLS 1.3. Call
    /// only after IP rate limit and an outer concurrent handshakes bound.
    pub fn server(
        socket: TcpStream,
        server: ServerConnection,
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::open(socket, Connection::Server(server), deadline)
    }
    fn open(mut socket: TcpStream, mut tls: Connection, deadline: Instant) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        tls.set_buffer_limit(Some(BUFFER));
        // Absolute deadline covers slow trickle, not just individual reads.
        loop {
            let left = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(timeout)?;
            if left.is_zero() {
                return Err(timeout());
            }
            if !tls.is_handshaking() && !tls.wants_write() {
                break;
            }
            let mut event = PollFlags::empty();
            if tls.wants_read() {
                event |= PollFlags::IN;
            }
            if tls.wants_write() {
                event |= PollFlags::OUT;
            }
            let flags = {
                let mut fds = [PollFd::new(&socket, event)];
                match poll(&mut fds, Some(&poll_timeout(left))) {
                    Ok(0) => return Err(timeout()),
                    Ok(_) => {}
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
                fds[0].revents()
            };
            if flags.intersects(PollFlags::ERR | PollFlags::NVAL) {
                return Err(invalid("TLS socket error"));
            }
            if flags.contains(PollFlags::OUT) {
                match tls.write_tls(&mut socket) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(_) => {}
                    Err(e) if would(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            if flags.intersects(PollFlags::IN | PollFlags::HUP) {
                match tls.read_tls(&mut socket) {
                    Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                    Ok(_) => {
                        tls.process_new_packets().map_err(invalid)?;
                    }
                    Err(e) if would(&e) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        let binding = match &tls {
            Connection::Client(c) => TransportBinding::from_client_tls(c),
            Connection::Server(s) => TransportBinding::from_server_tls(s),
        }
        .map_err(auth_err)?;
        let (stream, local) = UnixStream::pair()?;
        local.set_nonblocking(true)?;
        // App side remains blocking exactly like original TCP connection.
        thread::Builder::new()
            .name("lecauth-tls-io".into())
            .spawn(move || {
                let _ = pump(&mut socket, tls, local);
                let _ = socket.shutdown(Shutdown::Both);
            })?;
        Ok(Self { stream, binding })
    }
    /// Keep both values tied to this one physical connection in host state.
    /// No port is opened: this plaintext endpoint is a private socket pair.
    pub fn into_parts(self) -> (UnixStream, TransportBinding) {
        (self.stream, self.binding)
    }
}

fn pump(net: &mut TcpStream, mut tls: Connection, mut app: UnixStream) -> io::Result<()> {
    let mut towards_tls = Vec::with_capacity(CHUNK);
    let mut towards_app = Vec::with_capacity(CHUNK);
    let mut net_eof = false;
    let mut remote_closed = false;
    let mut closing: Option<Instant> = None;
    loop {
        // Drain the TLS plaintext first. read_tls is forbidden while the
        // plaintext queue cannot accept more, preventing unbounded buffering.
        if towards_app.is_empty() && !remote_closed {
            let mut bytes = [0u8; CHUNK];
            match tls.reader().read(&mut bytes) {
                Ok(0) => remote_closed = true,
                Ok(n) => towards_app.extend_from_slice(&bytes[..n]),
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if !towards_tls.is_empty() {
            match tls.writer().write(&towards_tls) {
                Ok(n) => {
                    towards_tls.drain(..n);
                }
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if remote_closed && towards_app.is_empty() {
            return Ok(());
        }
        if net_eof && towards_app.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(began) = closing {
            if towards_tls.is_empty() && !tls.wants_write() {
                return Ok(());
            }
            if began.elapsed() >= Duration::from_secs(2) {
                return Err(timeout());
            }
        }
        let mut net_events = PollFlags::empty();
        let mut app_events = PollFlags::empty();
        if !net_eof && !remote_closed && towards_app.is_empty() && tls.wants_read() {
            net_events |= PollFlags::IN;
        }
        if tls.wants_write() {
            net_events |= PollFlags::OUT;
        }
        if closing.is_none() && towards_tls.is_empty() && !tls.wants_write() {
            app_events |= PollFlags::IN;
        }
        if !towards_app.is_empty() {
            app_events |= PollFlags::OUT;
        }
        let close_timeout =
            closing.map(|b| poll_timeout(Duration::from_secs(2).saturating_sub(b.elapsed())));
        let (nf, af) = {
            let mut fds = [
                PollFd::new(&*net, net_events),
                PollFd::new(&app, app_events),
            ];
            match poll(&mut fds, close_timeout.as_ref()) {
                Ok(0) => return Err(timeout()),
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(e) => return Err(e.into()),
            }
            (fds[0].revents(), fds[1].revents())
        };
        if nf.intersects(PollFlags::ERR | PollFlags::NVAL)
            || af.intersects(PollFlags::ERR | PollFlags::NVAL)
        {
            return Err(invalid("TLS transport socket error"));
        }
        if af.contains(PollFlags::OUT) && !towards_app.is_empty() {
            match app.write(&towards_app) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    towards_app.drain(..n);
                }
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if af.intersects(PollFlags::IN | PollFlags::HUP)
            && closing.is_none()
            && towards_tls.is_empty()
        {
            let mut bytes = [0u8; CHUNK];
            match app.read(&mut bytes) {
                Ok(0) => {
                    tls.send_close_notify();
                    closing = Some(Instant::now());
                }
                Ok(n) => towards_tls.extend_from_slice(&bytes[..n]),
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        } else if af.contains(PollFlags::HUP) && closing.is_none() {
            // The entire application endpoint was closed. Do not spin on HUP
            // while the remote is stalled and buffers cannot be drained.
            return Ok(());
        }
        if nf.contains(PollFlags::OUT) && tls.wants_write() {
            match tls.write_tls(net) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(_) => {}
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        }
        if nf.intersects(PollFlags::IN | PollFlags::HUP)
            && !net_eof
            && !remote_closed
            && towards_app.is_empty()
        {
            match tls.read_tls(net) {
                Ok(0) => net_eof = true,
                Ok(_) => {
                    tls.process_new_packets().map_err(invalid)?;
                }
                Err(e) if would(&e) => {}
                Err(e) => return Err(e),
            }
        } else if nf.contains(PollFlags::HUP) {
            // Preserve already decrypted data but stop reading the closed peer.
            net_eof = true;
        }
    }
}
