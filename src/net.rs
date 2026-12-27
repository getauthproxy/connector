//! TCP and TLS streams that a reader thread and a writer thread can use at the same time.
//!
//! The relay connection (a WebSocket) and every local connection (HTTP/1.1, one per stream) are
//! read on one thread while another writes: a request body uploads while the response streams
//! back, and frames go out while frames come in. A rustls connection is one state machine, so
//! [`split`] wraps it:
//!   - the reader reads ciphertext from its own `TcpStream` clone, feeds it under the state lock,
//!     and returns plaintext;
//!   - the writer encrypts under the state lock, then writes the records to the socket holding
//!     only the *write-order* lock, so a writer blocked on a full TCP window never stops the
//!     reader (which would deadlock against an app that answers before reading the whole body).
//!
//! Every path that emits TLS records takes the write-order lock first, so records reach the
//! socket in sequence order.
//!
//! TLS to AuthProxy is always verified, against the Mozilla roots compiled into the binary
//! (webpki-roots); [`crate::trust`] says when the system's roots may be added. The local leg
//! verifies against the built-in roots too, unless `--local-insecure-tls` (local only: a self-signed
//! development certificate).

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, Once, OnceLock};
use std::time::{Duration, Instant};

fn ensure_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// The verified client config (Mozilla roots), shared by every connection.
pub fn verified_config(alpn_http1: bool) -> Arc<ClientConfig> {
    static PLAIN: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    static HTTP1: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    let cell = if alpn_http1 { &HTTP1 } else { &PLAIN };
    cell.get_or_init(|| {
        ensure_crypto_provider();
        let mut cfg = ClientConfig::builder()
            .with_root_certificates(builtin_roots())
            .with_no_client_auth();
        if alpn_http1 {
            cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        }
        Arc::new(cfg)
    })
    .clone()
}

fn builtin_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    roots
}

/// The built-in roots plus `extra` ([`crate::trust`] decides when). Never cached, so nothing
/// accepted with it (a resumable session included) outlives the connection.
pub fn config_with_extra_roots(extra: Vec<CertificateDer<'static>>) -> Arc<ClientConfig> {
    ensure_crypto_provider();
    let mut roots = builtin_roots();
    roots.add_parsable_certificates(extra);
    Arc::new(
        ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// How many of `certs` can serve as roots.
pub fn usable_roots(certs: &[CertificateDer<'static>]) -> usize {
    rustls::RootCertStore::empty()
        .add_parsable_certificates(certs.iter().cloned())
        .0
}

/// A config that accepts any certificate: `--local-insecure-tls`, for the LOCAL leg only.
pub fn insecure_local_config() -> Arc<ClientConfig> {
    static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CFG.get_or_init(|| {
        ensure_crypto_provider();
        let provider = rustls::crypto::ring::default_provider();
        let schemes = provider
            .signature_verification_algorithms
            .supported_schemes();
        let mut cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert { schemes }))
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Arc::new(cfg)
    })
    .clone()
}

#[derive(Debug)]
struct AcceptAnyCert {
    schemes: Vec<SignatureScheme>,
}

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Why a connection could not be set up; the local leg maps these to RESET codes.
#[derive(Debug)]
pub enum ConnectError {
    /// DNS, refused, unreachable.
    Connect(io::Error),
    Timeout,
    Tls(String),
    /// The certificate chains to no root we accept (nothing else is known to be wrong with it).
    UnknownIssuer,
    /// The same, explained for the user by [`crate::trust`] (or its CA file can't be read).
    Untrusted(String),
    /// The outbound proxy didn't open the connection, explained by [`crate::proxy`].
    Proxy(String),
}

impl std::fmt::Display for ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnectError::Connect(e) => write!(f, "{e}"),
            ConnectError::Timeout => write!(f, "timed out"),
            ConnectError::Tls(e) => write!(f, "TLS: {e}"),
            ConnectError::UnknownIssuer => {
                write!(f, "the certificate is from an unknown issuer")
            }
            ConnectError::Untrusted(why) | ConnectError::Proxy(why) => write!(f, "{why}"),
        }
    }
}

/// Resolve and connect with a timeout, trying each address in turn.
pub fn connect_tcp(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, ConnectError> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(ConnectError::Connect)?
        .collect();
    if addrs.is_empty() {
        return Err(ConnectError::Connect(io::Error::new(
            io::ErrorKind::NotFound,
            "no address",
        )));
    }
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                last = Some(ConnectError::Timeout)
            }
            Err(e) => last = Some(ConnectError::Connect(e)),
        }
    }
    Err(last.unwrap_or(ConnectError::Timeout))
}

/// The reading half.
pub type ReadHalf = Box<dyn Read + Send>;
/// The writing half.
pub type WriteHalf = Box<dyn Write + Send>;

/// Closes the underlying socket from any thread (a RESET, or giving up): blocked reads and
/// writes on both halves return at once.
#[derive(Clone)]
pub struct Closer(Arc<TcpStream>);

impl Closer {
    pub fn close(&self) {
        let _ = self.0.shutdown(Shutdown::Both);
    }
    pub fn set_read_timeout(&self, t: Option<Duration>) {
        let _ = self.0.set_read_timeout(t);
    }
}

/// A plain TCP stream as two halves.
pub fn split_plain(tcp: TcpStream) -> io::Result<(ReadHalf, WriteHalf, Closer)> {
    let w = tcp.try_clone()?;
    let c = tcp.try_clone()?;
    Ok((Box::new(tcp), Box::new(w), Closer(Arc::new(c))))
}

fn is_unknown_issuer(e: &io::Error) -> bool {
    matches!(
        e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    )
}

/// A whole handshake: one that comes byte by byte passes every timeout of the socket.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

/// A socket that gives up at a fixed moment, however busy it is.
struct Until(TcpStream, Instant);

impl Until {
    fn check(&self) -> io::Result<()> {
        if Instant::now() < self.1 {
            return Ok(());
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"))
    }
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        self.0.read(buf)
    }
}

impl Write for Until {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Performs the TLS handshake with `host` on `tcp`, bounded by its timeouts and [`HANDSHAKE_TIMEOUT`].
pub fn handshake(
    tcp: &TcpStream,
    host: &str,
    config: Arc<ClientConfig>,
) -> Result<ClientConnection, ConnectError> {
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| ConnectError::Tls(format!("invalid TLS server name {host:?}")))?;
    let mut conn =
        ClientConnection::new(config, name).map_err(|e| ConnectError::Tls(e.to_string()))?;
    let mut hs = Until(
        tcp.try_clone().map_err(ConnectError::Connect)?,
        Instant::now() + HANDSHAKE_TIMEOUT,
    );
    while conn.is_handshaking() {
        match conn.complete_io(&mut hs) {
            Ok(_) => {}
            Err(e) if is_timeout(&e) => return Err(ConnectError::Timeout),
            Err(e) if is_unknown_issuer(&e) => return Err(ConnectError::UnknownIssuer),
            Err(e) => {
                // rustls reports certificate and protocol failures as InvalidData.
                return Err(if e.kind() == io::ErrorKind::InvalidData {
                    ConnectError::Tls(e.to_string())
                } else {
                    ConnectError::Connect(e)
                });
            }
        }
    }
    Ok(conn)
}

/// Performs the TLS handshake on `tcp` (bounded by its timeouts), then splits it.
pub fn split_tls(
    tcp: TcpStream,
    host: &str,
    config: Arc<ClientConfig>,
) -> Result<(ReadHalf, WriteHalf, Closer), ConnectError> {
    let conn = handshake(&tcp, host, config)?;
    let shared = Arc::new(TlsShared {
        conn: Mutex::new(conn),
        write_order: Mutex::new(tcp.try_clone().map_err(ConnectError::Connect)?),
    });
    let closer = Closer(Arc::new(tcp.try_clone().map_err(ConnectError::Connect)?));
    let reader = TlsReader {
        shared: shared.clone(),
        tcp,
        raw: vec![0u8; 64 * 1024],
        start: 0,
        end: 0,
    };
    let writer = TlsWriter { shared };
    Ok((Box::new(reader), Box::new(writer), closer))
}

pub fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

struct TlsShared {
    conn: Mutex<ClientConnection>,
    /// Held while TLS records are produced AND written, so they reach the socket in order.
    write_order: Mutex<TcpStream>,
}

impl TlsShared {
    fn lock_conn(&self) -> std::sync::MutexGuard<'_, ClientConnection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes whatever records the connection has queued. Caller holds no lock.
    fn flush_records(&self) -> io::Result<()> {
        let mut sock = self.write_order.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        {
            let mut c = self.lock_conn();
            while c.wants_write() {
                c.write_tls(&mut out)?;
            }
        }
        if !out.is_empty() {
            sock.write_all(&out)?;
        }
        Ok(())
    }
}

struct TlsReader {
    shared: Arc<TlsShared>,
    tcp: TcpStream,
    raw: Vec<u8>,
    /// Ciphertext read from the socket but not yet fed to rustls: `raw[start..end]`.
    start: usize,
    end: usize,
}

impl Read for TlsReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let fed_more = {
                let mut c = self.shared.lock_conn();
                match c.reader().read(buf) {
                    Ok(n) => return Ok(n), // 0 = close_notify
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e),
                }
                // rustls decrypts at most 16 KiB of plaintext ahead and leaves the rest of the
                // records it holds undecrypted: process them before reading more from the socket.
                let state = c
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if state.plaintext_bytes_to_read() > 0 || state.peer_has_closed() {
                    continue;
                }
                if self.start < self.end {
                    // It also refuses input while that plaintext is unread: feed only now that
                    // it is empty, then go round to hand back what this produced.
                    let mut slice = &self.raw[self.start..self.end];
                    let fed = c.read_tls(&mut slice)?;
                    if fed == 0 {
                        return Err(io::Error::other("TLS: input refused"));
                    }
                    self.start += fed;
                    c.process_new_packets()
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    true
                } else {
                    false
                }
            };
            if fed_more {
                if self.shared.lock_conn().wants_write() {
                    self.shared.flush_records()?;
                }
                continue;
            }
            let n = self.tcp.read(&mut self.raw)?;
            if n == 0 {
                // TCP EOF without close_notify: callers treat it as the end of the stream.
                return Ok(0);
            }
            self.start = 0;
            self.end = n;
        }
    }
}

struct TlsWriter {
    shared: Arc<TlsShared>,
}

impl Write for TlsWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut sock = self
            .shared
            .write_order
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::with_capacity(buf.len() + 256);
        {
            let mut c = self.shared.lock_conn();
            // rustls queues at most 64 KiB of ciphertext and then accepts no more plaintext
            // (`write` returns 0): encrypt piece by piece, draining the records in between.
            let mut rest = buf;
            while !rest.is_empty() {
                let n = c.writer().write(rest)?;
                rest = &rest[n..];
                let mut drained = false;
                while c.wants_write() {
                    c.write_tls(&mut out)?;
                    drained = true;
                }
                if n == 0 && !drained {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "TLS: write refused",
                    ));
                }
            }
        }
        sock.write_all(&out)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn plain_split_reads_and_writes_concurrently() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        });
        let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        let (mut r, mut w, closer) = split_plain(tcp).unwrap();
        w.write_all(b"hello").unwrap();
        let mut got = [0u8; 5];
        r.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"hello");
        srv.join().unwrap();
        closer.close();
    }

    fn test_server_config() -> Arc<rustls::ServerConfig> {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        ensure_crypto_provider();
        let cert = CertificateDer::from(
            include_bytes!("../tests/fixtures/test-only-localhost.cert.der").to_vec(),
        );
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            include_bytes!("../tests/fixtures/test-only-localhost.key.der").to_vec(),
        ));
        Arc::new(
            rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap(),
        )
    }

    /// A deterministic rustls test server: explicit I/O loops (rustls's `Stream` helpers may
    /// leave records unwritten), then a graceful close (unread bytes at close make the kernel
    /// send an RST, which discards data the client hasn't read yet).
    fn tls_server(
        l: TcpListener,
        read_len: usize,
        reply: Vec<u8>,
    ) -> std::thread::JoinHandle<Vec<u8>> {
        let cfg = test_server_config();
        std::thread::spawn(move || {
            let (mut sock, _) = l.accept().unwrap();
            let mut conn = rustls::ServerConnection::new(cfg).unwrap();
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return Vec::new();
                }
            }
            let mut got = vec![0u8; read_len];
            rustls::Stream::new(&mut conn, &mut sock)
                .read_exact(&mut got)
                .unwrap();
            for piece in reply.chunks(8 * 1024) {
                conn.writer().write_all(piece).unwrap();
                while conn.wants_write() {
                    conn.write_tls(&mut sock).unwrap();
                }
            }
            conn.send_close_notify();
            while conn.wants_write() {
                conn.write_tls(&mut sock).unwrap();
            }
            let _ = sock.shutdown(Shutdown::Write);
            let mut sink = [0u8; 4096];
            while sock.read(&mut sink).map(|n| n > 0).unwrap_or(false) {}
            got
        })
    }

    fn test_ca_config() -> Arc<ClientConfig> {
        ensure_crypto_provider();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(
                include_bytes!("../tests/fixtures/test-only-ca.cert.der").to_vec(),
            ))
            .unwrap();
        Arc::new(
            ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// 256 KiB each way in single writes: one TCP read holds several TLS records (rustls keeps at
    /// most 16 KiB of plaintext) and one write exceeds its 64 KiB ciphertext queue. Both used to
    /// fail.
    #[test]
    fn tls_split_moves_large_writes_both_ways() {
        let big: Vec<u8> = (0..256 * 1024).map(|i| (i * 7 % 251) as u8).collect();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tls_server(l, big.len(), big.clone());
        let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let (mut r, mut w, closer) = split_tls(tcp, "localhost", test_ca_config()).ok().unwrap();
        w.write_all(&big).unwrap();
        let mut back = Vec::new();
        r.read_to_end(&mut back).unwrap();
        assert!(
            back == big,
            "client received {} bytes, corrupted or short",
            back.len()
        );
        // Drop every handle: the server waits for our close (shutdown() alone can fail with
        // ENOTCONN on macOS once the peer has closed its side).
        drop((r, w, closer));
        assert!(srv.join().unwrap() == big, "server received corrupted data");
    }

    #[test]
    fn tls_split_verifies_unless_insecure_local() {
        // The Mozilla roots don't include a test CA.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tls_server(l, 0, Vec::new());
        let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        assert!(matches!(
            split_tls(tcp, "localhost", verified_config(true)),
            Err(ConnectError::UnknownIssuer)
        ));
        let _ = srv.join();
        // `--local-insecure-tls` accepts it.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = tls_server(l, 0, b"ok".to_vec());
        let tcp = connect_tcp("127.0.0.1", port, Duration::from_secs(5)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let (mut r, _w, c) = split_tls(tcp, "localhost", insecure_local_config())
            .ok()
            .unwrap();
        let mut got = Vec::new();
        r.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"ok");
        drop((r, _w, c));
        srv.join().unwrap();
    }

    #[test]
    fn connect_refused_is_a_connect_error() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        match connect_tcp("127.0.0.1", port, Duration::from_secs(2)) {
            Err(ConnectError::Connect(_)) => {}
            // Windows retries a refused SYN and reports the timeout instead.
            Err(ConnectError::Timeout) if cfg!(windows) => {}
            other => panic!("expected a connect error, got {:?}", other.map(|_| ())),
        }
    }
}
