//! End-to-end integration tests for multi-account governance across HTTP/2 and HTTP/3.

use std::net::{Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::mpsc as std_mpsc;
use std::time::{Duration, Instant};

use argon2::password_hash::{PasswordHasher as _, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use boring::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode};
use bytes::Bytes;
use http::{Method, Request, StatusCode};
use quiche::h3::NameValue as _;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::oneshot;

use masque::capsule::decoder::CapsuleDecoder;
use masque::capsule::{CapsuleFrame, IpAddress, IpAddressRange};
use masque::config::{
    AuthMode, AuthSection, BasicUser, ClientEntry, IpTargetRestrictionSection, ListenerSection,
    ListenerTransport, ServerConfig, TargetRestrictionSection,
};
use masque::datagram::DatagramHeader;
use masque::server::Server;

#[path = "support/mod.rs"]
mod support;

const MAX_DATAGRAM_SIZE: usize = 1350;

#[cfg(unix)]
static SIGHUP_TEST_LOCK: LazyLock<tokio::sync::Mutex<()>> =
    LazyLock::new(|| tokio::sync::Mutex::new(()));

static ALICE_HASH: LazyLock<String> =
    LazyLock::new(|| support::fast_test_password_hash(b"alice-secret"));
static BOB_HASH: LazyLock<String> =
    LazyLock::new(|| support::fast_test_password_hash(b"bob-secret"));
static ALT_HASH: LazyLock<String> =
    LazyLock::new(|| support::fast_test_password_hash(b"new-secret"));
static SLOW_HASH: LazyLock<String> = LazyLock::new(|| {
    let salt = SaltString::encode_b64(b"multi-acct-toctou").unwrap();
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(65_536, 4, 1, None).unwrap(),
    )
    .hash_password(b"slow-secret", &salt)
    .unwrap()
    .to_string()
});

fn basic_header(user: &str, password: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
}

struct RunningServer {
    addrs: Vec<SocketAddr>,
    observability: Option<SocketAddr>,
    runtime: tokio::runtime::Handle,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn spawn_server(config: ServerConfig, config_path: Option<PathBuf>) -> RunningServer {
    let (bound_tx, bound_rx) = std_mpsc::channel();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let has_reload = config_path.is_some();

    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("multi-thread runtime");
        let handle = rt.handle().clone();
        rt.block_on(async move {
            let mut server = if has_reload {
                Server::bind_with_reload(config, config_path)
                    .await
                    .expect("bind_with_reload")
            } else {
                Server::bind(config).await.expect("bind")
            };
            let addrs = server.listen_addrs();
            if bound_tx
                .send((addrs, handle, server.observability_addr()))
                .is_err()
            {
                return;
            }
            tokio::select! {
                _ = server.run() => {}
                _ = stop_rx => {}
            }
        });
    });

    let (addrs, runtime, observability) = bound_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("server bind timeout");
    if has_reload {
        std::thread::sleep(Duration::from_millis(100));
    }
    RunningServer {
        addrs,
        observability,
        runtime,
        stop: Some(stop_tx),
        thread: Some(thread),
    }
}

#[cfg(unix)]
fn raise_sighup() {
    let status = std::process::Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status()
        .expect("failed to execute kill -HUP");
    assert!(status.success(), "kill -HUP failed");
}

struct IdentityFiles {
    _dir: support::TempDir,
    server_cert: PathBuf,
    server_key: PathBuf,
    config_path: PathBuf,
    certs: Vec<(PathBuf, PathBuf, String)>,
}

impl IdentityFiles {
    fn new(client_count: usize) -> Self {
        let dir = support::TempDir::new("masque-multi-acct");
        let (server_cert, server_key, _) =
            support::write_ec_identity(dir.path(), "server", Some("localhost"), true);
        let mut certs = Vec::with_capacity(client_count);
        for i in 0..client_count {
            let (cert, key, pkey) =
                support::write_ec_identity(dir.path(), &format!("client-{i}"), None, false);
            certs.push((cert, key, support::public_key_b64(&pkey)));
        }
        let config_path = dir.join("masque.toml");
        Self {
            _dir: dir,
            server_cert,
            server_key,
            config_path,
            certs,
        }
    }
}

fn base_config(files: &IdentityFiles, listeners: Vec<ListenerSection>) -> ServerConfig {
    let mut cfg = ServerConfig::default();
    cfg.tls.cert_path = files.server_cert.clone();
    cfg.tls.key_path = files.server_key.clone();
    cfg.listeners = listeners;
    cfg.tcp_proxy.enabled = true;
    cfg.tcp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    cfg.tcp_proxy.deny_targets.clear();
    cfg.udp_proxy.enabled = true;
    cfg.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    cfg.udp_proxy.deny_targets.clear();
    cfg.ip_proxy.enabled = true;
    cfg.ip_proxy.require_tun = false;
    cfg.ip_proxy.tun_name = "invalid/tun/name".into();
    cfg.ip_proxy.ipv4_pool = "192.0.2.0/29".into();
    cfg.ip_proxy.ipv6_pool.clear();
    cfg.ip_proxy.allow_targets = vec!["192.0.2.0/24".into(), "198.51.100.0/24".into()];
    cfg.ip_proxy.deny_targets.clear();
    cfg
}

fn listener(transport: ListenerTransport, auth: AuthSection) -> ListenerSection {
    ListenerSection {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        transport,
        shards: 1,
        max_datagram_size: None,
        tcp_targets: None,
        udp_targets: None,
        auth,
    }
}

fn basic_auth(users: Vec<BasicUser>) -> AuthSection {
    AuthSection {
        enabled: true,
        mode: AuthMode::Basic,
        stealth: true,
        username: String::new(),
        password_hash: String::new(),
        users,
    }
}

fn cert_auth() -> AuthSection {
    AuthSection {
        enabled: true,
        mode: AuthMode::ClientCert,
        ..AuthSection::default()
    }
}

// ── HTTP/2 Helpers ───────────────────────────────────────────────────────────

async fn h2_try_connect(
    addr: SocketAddr,
    identity: Option<(&Path, &Path)>,
) -> anyhow::Result<(
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
)> {
    let mut connector = SslConnector::builder(SslMethod::tls())?;
    connector.set_verify(SslVerifyMode::NONE);
    connector.set_alpn_protos(b"\x02h2")?;
    if let Some((cert, key)) = identity {
        connector.set_certificate_chain_file(cert)?;
        connector.set_private_key_file(key, SslFiletype::PEM)?;
        connector.check_private_key()?;
    }
    let config = connector.build().configure()?;
    let tcp = TcpStream::connect(addr).await?;
    let tls = tokio_boring::connect(config, "localhost", tcp)
        .await
        .map_err(|e| anyhow::anyhow!("TLS connect failed: {e}"))?;
    let (client, connection) = h2::client::Builder::new().handshake(tls).await?;
    let driver = tokio::spawn(connection);
    Ok((client, driver))
}

async fn h2_connect(
    addr: SocketAddr,
    identity: Option<(&Path, &Path)>,
) -> (
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    h2_try_connect(addr, identity).await.unwrap()
}

fn h2_tcp_req(target: SocketAddr, auth: Option<&str>) -> Request<()> {
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(target.to_string())
        .body(())
        .unwrap();
    if let Some(auth) = auth {
        req.headers_mut()
            .insert("proxy-authorization", auth.parse().unwrap());
    }
    req
}

fn h2_udp_req(target: SocketAddr, auth: Option<&str>) -> Request<()> {
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "https://localhost/.well-known/masque/udp/{}/{}/",
            target.ip(),
            target.port()
        ))
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    if let Some(auth) = auth {
        req.headers_mut()
            .insert("proxy-authorization", auth.parse().unwrap());
    }
    req
}

fn h2_ip_req(path: &str, auth: Option<&str>) -> Request<()> {
    let mut req = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost{path}"))
        .header("capsule-protocol", "?1")
        .body(())
        .unwrap();
    req.extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-ip"));
    if let Some(auth) = auth {
        req.headers_mut()
            .insert("proxy-authorization", auth.parse().unwrap());
    }
    req
}

async fn h2_read_ip_setup(
    resp: http::Response<h2::RecvStream>,
) -> (Vec<CapsuleFrame>, h2::RecvStream) {
    assert_eq!(resp.status(), StatusCode::OK);
    let mut body = resp.into_body();
    let mut decoder = CapsuleDecoder::new();
    let mut frames = Vec::new();
    while frames.len() < 2 {
        let data = tokio::time::timeout(Duration::from_secs(3), body.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        body.flow_control().release_capacity(data.len()).unwrap();
        frames.extend(decoder.decode(&data).unwrap());
    }
    (frames, body)
}

async fn h2_udp_echo(
    send: &mut h2::SendStream<Bytes>,
    recv: &mut h2::RecvStream,
    payload: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let mut capsule = Vec::new();
    masque::capsule::encoder::encode_datagram_context_zero(payload, &mut capsule);
    send.send_data(Bytes::from(capsule), false)?;
    let mut decoder = CapsuleDecoder::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let Some(chunk) = tokio::time::timeout(Duration::from_secs(3), recv.data()).await? else {
            anyhow::bail!("H2 UDP response stream ended");
        };
        let chunk = chunk?;
        recv.flow_control().release_capacity(chunk.len())?;
        for frame in decoder.decode(&chunk)? {
            if let CapsuleFrame::Datagram(inner) = frame
                && let Ok((0, off)) = masque::varint::decode(&inner)
            {
                return Ok(inner[off..].to_vec());
            }
        }
    }
    anyhow::bail!("timed out waiting for H2 UDP capsule")
}

// ── HTTP/3 Helpers ───────────────────────────────────────────────────────────

struct H3Client {
    socket: StdUdpSocket,
    quic: quiche::Connection,
    h3: Option<quiche::h3::Connection>,
    statuses: std::collections::HashMap<u64, u16>,
}

impl H3Client {
    fn connect(peer: SocketAddr, identity: Option<(&Path, &Path)>) -> anyhow::Result<Self> {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
        config.verify_peer(false);
        if let Some((cert, key)) = identity {
            config.load_cert_chain_from_pem_file(cert.to_str().unwrap())?;
            config.load_priv_key_from_pem_file(key.to_str().unwrap())?;
        }
        config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
        config.set_max_idle_timeout(30_000);
        config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
        config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
        config.set_initial_max_data(1_048_576);
        config.set_initial_max_stream_data_bidi_local(262_144);
        config.set_initial_max_stream_data_bidi_remote(262_144);
        config.set_initial_max_stream_data_uni(262_144);
        config.set_initial_max_streams_bidi(32);
        config.set_initial_max_streams_uni(16);
        config.enable_dgram(true, 256, 256);

        let socket = StdUdpSocket::bind("127.0.0.1:0")?;
        socket.connect(peer)?;
        socket.set_read_timeout(Some(Duration::from_millis(25)))?;
        let local = socket.local_addr()?;
        let mut scid = [0u8; quiche::MAX_CONN_ID_LEN];
        boring::rand::rand_bytes(&mut scid).map_err(|_| anyhow::anyhow!("RNG failed"))?;
        let quic = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&scid),
            local,
            peer,
            &mut config,
        )?;
        Ok(Self {
            socket,
            quic,
            h3: None,
            statuses: std::collections::HashMap::new(),
        })
    }

    fn flush(&mut self) -> anyhow::Result<()> {
        let mut out = [0u8; MAX_DATAGRAM_SIZE];
        loop {
            match self.quic.send(&mut out) {
                Ok((len, _)) => {
                    let _ = self.socket.send(&out[..len]);
                }
                Err(quiche::Error::Done) => return Ok(()),
                Err(e) => anyhow::bail!("QUIC send: {e}"),
            }
        }
    }

    fn drive(&mut self) -> anyhow::Result<()> {
        if self.quic.timeout() == Some(Duration::ZERO) {
            self.quic.on_timeout();
        }
        self.flush()?;
        let mut buf = [0u8; 65535];
        match self.socket.recv(&mut buf) {
            Ok(len) => {
                let info = quiche::RecvInfo {
                    from: self.socket.peer_addr()?,
                    to: self.socket.local_addr()?,
                };
                match self.quic.recv(&mut buf[..len], info) {
                    Ok(_) | Err(quiche::Error::Done) => {}
                    Err(e) => anyhow::bail!("QUIC recv: {e}"),
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e.into()),
        }
        self.flush()
    }

    fn handshake(&mut self) -> anyhow::Result<()> {
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            self.drive()?;
            if self.quic.is_established() {
                let mut h3_cfg = quiche::h3::Config::new()?;
                h3_cfg.enable_extended_connect(true);
                self.h3 = Some(quiche::h3::Connection::with_transport(
                    &mut self.quic,
                    &h3_cfg,
                )?);
                self.drive()?;
                return Ok(());
            }
            if self.quic.is_closed() {
                anyhow::bail!("QUIC connection closed during handshake");
            }
        }
        anyhow::bail!("QUIC handshake timed out")
    }

    fn send_connect_tcp(&mut self, target: SocketAddr, auth: Option<&str>) -> u64 {
        let auth_hdr = auth.map(|v| ("proxy-authorization", v));
        let authority = target.to_string();
        let mut headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":authority", authority.as_bytes()),
        ];
        if let Some((n, v)) = auth_hdr {
            headers.push(quiche::h3::Header::new(n.as_bytes(), v.as_bytes()));
        }
        let sid = self
            .h3
            .as_mut()
            .unwrap()
            .send_request(&mut self.quic, &headers, false)
            .unwrap();
        self.flush().unwrap();
        sid
    }

    fn send_connect_udp(&mut self, target: SocketAddr, auth: Option<&str>) -> u64 {
        let path = format!("/.well-known/masque/udp/{}/{}/", target.ip(), target.port());
        self.send_extended_connect("connect-udp", &path, auth)
    }

    fn send_connect_ip(&mut self, path: &str, auth: Option<&str>) -> u64 {
        self.send_extended_connect("connect-ip", path, auth)
    }

    fn send_extended_connect(&mut self, proto: &str, path: &str, auth: Option<&str>) -> u64 {
        let mut headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":protocol", proto.as_bytes()),
            quiche::h3::Header::new(b":scheme", b"https"),
            quiche::h3::Header::new(b":authority", b"localhost"),
            quiche::h3::Header::new(b":path", path.as_bytes()),
            quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        ];
        if let Some(auth) = auth {
            headers.push(quiche::h3::Header::new(
                b"proxy-authorization",
                auth.as_bytes(),
            ));
        }
        let sid = self
            .h3
            .as_mut()
            .unwrap()
            .send_request(&mut self.quic, &headers, false)
            .unwrap();
        self.flush().unwrap();
        sid
    }

    fn wait_status(&mut self, stream_id: u64) -> anyhow::Result<u16> {
        self.wait_status_with_timeout(stream_id, Duration::from_secs(4))
    }

    fn wait_status_with_timeout(
        &mut self,
        stream_id: u64,
        timeout: Duration,
    ) -> anyhow::Result<u16> {
        if let Some(status) = self.statuses.remove(&stream_id) {
            return Ok(status);
        }
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            loop {
                match self.h3.as_mut().unwrap().poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Headers { list, .. })) => {
                        let status = list
                            .iter()
                            .find(|h| h.name() == b":status")
                            .expect(":status header")
                            .value();
                        let code: u16 = std::str::from_utf8(status)?.parse()?;
                        if sid == stream_id {
                            return Ok(code);
                        }
                        self.statuses.insert(sid, code);
                    }
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => anyhow::bail!("H3 poll: {e}"),
                }
            }
            self.drive()?;
            if self.quic.is_closed() || self.quic.peer_error().is_some() {
                anyhow::bail!("QUIC closed before status");
            }
        }
        anyhow::bail!("status timed out on stream {stream_id}")
    }

    fn read_ip_capsules(&mut self, stream_id: u64, count: usize) -> Vec<CapsuleFrame> {
        let deadline = Instant::now() + Duration::from_secs(4);
        let mut decoder = CapsuleDecoder::new();
        let mut frames = Vec::new();
        let mut buf = [0u8; 4096];
        while frames.len() < count && Instant::now() < deadline {
            loop {
                match self.h3.as_mut().unwrap().poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Data)) if sid == stream_id => {
                        while let Ok(n) =
                            self.h3
                                .as_mut()
                                .unwrap()
                                .recv_body(&mut self.quic, stream_id, &mut buf)
                        {
                            frames.extend(decoder.decode(&buf[..n]).unwrap());
                        }
                    }
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => panic!("H3 capsule poll: {e}"),
                }
            }
            self.drive().unwrap();
        }
        assert!(
            frames.len() >= count,
            "expected {count} capsules, got {}",
            frames.len()
        );
        frames
    }

    fn tcp_echo(&mut self, stream_id: u64, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.h3
            .as_mut()
            .unwrap()
            .send_body(&mut self.quic, stream_id, payload, false)?;
        self.flush()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut out = Vec::new();
        let mut buf = [0u8; 256];
        while out.len() < payload.len() && Instant::now() < deadline {
            loop {
                match self.h3.as_mut().unwrap().poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Data)) if sid == stream_id => {
                        while let Ok(n) =
                            self.h3
                                .as_mut()
                                .unwrap()
                                .recv_body(&mut self.quic, stream_id, &mut buf)
                        {
                            out.extend_from_slice(&buf[..n]);
                        }
                    }
                    Ok((sid, quiche::h3::Event::Reset(c))) if sid == stream_id => {
                        anyhow::bail!("stream {sid} reset ({c})");
                    }
                    Ok((sid, quiche::h3::Event::Finished)) if sid == stream_id => {
                        anyhow::bail!("stream {sid} finished early");
                    }
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => anyhow::bail!("H3 poll: {e}"),
                }
            }
            self.drive()?;
            if self.quic.is_closed() {
                anyhow::bail!("QUIC closed");
            }
        }
        anyhow::ensure!(out == payload, "TCP echo mismatch");
        Ok(out)
    }

    fn udp_echo(&mut self, stream_id: u64, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let hdr = DatagramHeader::new(stream_id)?;
        let framed = hdr.encode(payload);
        self.quic.dgram_send(&framed)?;
        self.flush()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut buf = [0u8; 2048];
        while Instant::now() < deadline {
            self.drive()?;
            while let Ok(len) = self.quic.dgram_recv(&mut buf) {
                if let Ok(dgram) = masque::datagram::decode_ref(&buf[..len])
                    && dgram.stream_id == stream_id
                {
                    return Ok(dgram.payload.to_vec());
                }
            }
            if self.quic.is_closed() {
                anyhow::bail!("QUIC closed");
            }
        }
        anyhow::bail!("UDP echo timed out")
    }

    fn wait_streams_terminated(&mut self, streams: &[u64], timeout: Duration) -> bool {
        let mut closed = vec![false; streams.len()];
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            loop {
                match self.h3.as_mut().unwrap().poll(&mut self.quic) {
                    Ok((sid, quiche::h3::Event::Reset(_) | quiche::h3::Event::Finished)) => {
                        for (idx, &target) in streams.iter().enumerate() {
                            if sid == target {
                                closed[idx] = true;
                            }
                        }
                    }
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(_) => return closed.iter().all(|c| *c),
                }
            }
            if closed.iter().all(|c| *c) {
                return true;
            }
            if self.drive().is_err() || self.quic.is_closed() {
                return false;
            }
        }
        closed.iter().all(|c| *c)
    }

    fn wait_for_close(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.quic.is_closed() || self.quic.peer_error().is_some() {
                return true;
            }
            if self.drive().is_err() {
                return true;
            }
        }
        false
    }
}

// ── Local Echo Servers ───────────────────────────────────────────────────────

fn spawn_tcp_echo(rt: &tokio::runtime::Handle) -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    rt.spawn(async move {
        let listener = TcpListener::from_std(listener).unwrap();
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn spawn_udp_echo(rt: &tokio::runtime::Handle) -> SocketAddr {
    let sock = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    sock.set_nonblocking(true).unwrap();
    rt.spawn(async move {
        let sock = UdpSocket::from_std(sock).unwrap();
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn ipv4_range(start: &str, end: &str) -> IpAddressRange {
    IpAddressRange {
        start: IpAddress::V4(start.parse::<Ipv4Addr>().unwrap()),
        end: IpAddress::V4(end.parse::<Ipv4Addr>().unwrap()),
        ip_protocol: 0,
    }
}

fn toml_for_basic_users(
    files: &IdentityFiles,
    tcp_allow: &str,
    udp_allow: &str,
    users_toml: &str,
) -> String {
    format!(
        "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
         [tcp_proxy]\nenabled = true\nallow_targets = [{tcp_allow:?}]\ndeny_targets = []\n\n\
         [udp_proxy]\nenabled = true\nallow_targets = [{udp_allow:?}]\ndeny_targets = []\n\n\
         [ip_proxy]\nenabled = true\nrequire_tun = false\ntun_name = \"invalid/tun/name\"\n\
         ipv4_pool = \"192.0.2.0/29\"\nallow_targets = [\"192.0.2.0/24\"]\ndeny_targets = []\n\n\
         [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
         [listeners.auth]\nenabled = true\nmode = \"basic\"\n{users_toml}\n\n\
         [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
         [listeners.auth]\nenabled = true\nmode = \"basic\"\n{users_toml}\n",
        cert = files.server_cert,
        key = files.server_key,
    )
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[test]
fn disabled_basic_and_client_cert_accounts_are_rejected_and_keep_reservations() {
    let files = IdentityFiles::new(2);
    let mut cfg = base_config(
        &files,
        vec![
            listener(
                ListenerTransport::Http2,
                basic_auth(vec![
                    BasicUser {
                        username: "alice".into(),
                        password_hash: ALICE_HASH.clone(),
                        enabled: false,
                        ..BasicUser::default()
                    },
                    BasicUser {
                        username: "bob".into(),
                        password_hash: BOB_HASH.clone(),
                        ..BasicUser::default()
                    },
                ]),
            ),
            listener(
                ListenerTransport::Http3,
                basic_auth(vec![
                    BasicUser {
                        username: "alice".into(),
                        password_hash: ALICE_HASH.clone(),
                        enabled: false,
                        ..BasicUser::default()
                    },
                    BasicUser {
                        username: "bob".into(),
                        password_hash: BOB_HASH.clone(),
                        ..BasicUser::default()
                    },
                ]),
            ),
            listener(ListenerTransport::Http2, cert_auth()),
            listener(ListenerTransport::Http3, cert_auth()),
        ],
    );
    cfg.clients = vec![
        ClientEntry {
            name: "disabled-pinned".into(),
            public_key: files.certs[0].2.clone(),
            ipv4: Some("192.0.2.2".into()),
            enabled: false,
            ..ClientEntry::default()
        },
        ClientEntry {
            name: "active-dynamic".into(),
            public_key: files.certs[1].2.clone(),
            ..ClientEntry::default()
        },
    ];

    let srv = spawn_server(cfg, None);
    let echo_addr = spawn_tcp_echo(&srv.runtime);
    let alice_auth = basic_header("alice", "alice-secret");
    let bob_auth = basic_header("bob", "bob-secret");

    // Basic H2 & H3: disabled gets empty 404; enabled gets 200.
    srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (r, _) = c
            .send_request(h2_tcp_req(echo_addr, Some(&alice_auth)), true)
            .unwrap();
        let resp = r.await.unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert!(resp.headers().get("proxy-authenticate").is_none());

        c = c.ready().await.unwrap();
        let (r, _) = c
            .send_request(h2_tcp_req(echo_addr, Some(&bob_auth)), true)
            .unwrap();
        assert_eq!(r.await.unwrap().status(), StatusCode::OK);
        d.abort();
    });

    let mut h3_basic = H3Client::connect(srv.addrs[1], None).unwrap();
    h3_basic.handshake().unwrap();
    let s_dis = h3_basic.send_connect_tcp(echo_addr, Some(&alice_auth));
    assert_eq!(h3_basic.wait_status(s_dis).unwrap(), 404);
    let s_ok = h3_basic.send_connect_tcp(echo_addr, Some(&bob_auth));
    assert_eq!(h3_basic.wait_status(s_ok).unwrap(), 200);

    // ClientCert H2 & H3: disabled is rejected at TLS; dynamic leases skip pinned 192.0.2.2
    // and exhaust all 4 remaining /29 addresses (.3..=.6) before returning 503 on the 5th.
    let extract_v4 = |frames: &[CapsuleFrame]| -> Ipv4Addr {
        frames
            .iter()
            .find_map(|f| match f {
                CapsuleFrame::AddressAssign(addrs) => match addrs.first()?.ip {
                    IpAddress::V4(ip) => Some(ip),
                    IpAddress::V6(_) => None,
                },
                _ => None,
            })
            .expect("AddressAssign IPv4")
    };

    let (held_h2, held_drv, held_req_body, held_resp_body, mut leased) =
        srv.runtime.block_on(async {
            if let Ok((c, d)) =
                h2_try_connect(srv.addrs[2], Some((&files.certs[0].0, &files.certs[0].1))).await
            {
                if let Ok(mut ready) = c.ready().await
                    && let Ok((resp, _)) = ready.send_request(h2_tcp_req(echo_addr, None), true)
                {
                    assert!(
                        tokio::time::timeout(Duration::from_secs(2), resp)
                            .await
                            .unwrap()
                            .is_err(),
                        "disabled H2 client cert must not complete requests"
                    );
                }
                d.abort();
            }
            let (mut c, d) =
                h2_connect(srv.addrs[2], Some((&files.certs[1].0, &files.certs[1].1))).await;
            let (r, rb) = c
                .send_request(h2_ip_req("/.well-known/masque/ip/*/*/", None), false)
                .unwrap();
            let (frames, body) = h2_read_ip_setup(r.await.unwrap()).await;
            let first_ip = extract_v4(&frames);
            (c, d, rb, body, vec![first_ip])
        });

    let mut h3_dis =
        H3Client::connect(srv.addrs[3], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
    let _ = h3_dis.handshake();
    assert!(
        h3_dis.wait_for_close(Duration::from_secs(2)),
        "disabled H3 client cert must be rejected"
    );
    assert_eq!(
        h3_dis.quic.peer_error().map(|e| (e.is_app, e.error_code)),
        Some((false, 0x100 + 49)),
        "expected CRYPTO_ERROR carrying TLS access_denied"
    );

    let mut h3_ok =
        H3Client::connect(srv.addrs[3], Some((&files.certs[1].0, &files.certs[1].1))).unwrap();
    h3_ok.handshake().unwrap();
    for _ in 0..3 {
        let ip_sid = h3_ok.send_connect_ip("/.well-known/masque/ip/*/*/", None);
        assert_eq!(h3_ok.wait_status(ip_sid).unwrap(), 200);
        let caps = h3_ok.read_ip_capsules(ip_sid, 2);
        leased.push(extract_v4(&caps));
    }
    // 5th dynamic lease must fail with 503 because .2 remains reserved for disabled-pinned.
    let exhausted_sid = h3_ok.send_connect_ip("/.well-known/masque/ip/*/*/", None);
    assert_eq!(h3_ok.wait_status(exhausted_sid).unwrap(), 503);

    let reserved: Ipv4Addr = "192.0.2.2".parse().unwrap();
    assert_eq!(leased.len(), 4);
    assert!(
        !leased.contains(&reserved),
        "disabled client static IP was leased: {leased:?}"
    );

    drop((held_req_body, held_resp_body, held_h2));
    held_drv.abort();
}

#[test]
fn per_account_protocol_gates_reject_with_403_and_never_widen_global() {
    let files = IdentityFiles::new(1);
    let gated_user = BasicUser {
        username: "alice".into(),
        password_hash: ALICE_HASH.clone(),
        allow_tcp: Some(false),
        allow_udp: Some(true),
        allow_ip: Some(false),
        ..BasicUser::default()
    };
    let mut cfg = base_config(
        &files,
        vec![
            listener(
                ListenerTransport::Http2,
                basic_auth(vec![gated_user.clone()]),
            ),
            listener(ListenerTransport::Http3, basic_auth(vec![gated_user])),
            listener(ListenerTransport::Http2, cert_auth()),
            listener(ListenerTransport::Http3, cert_auth()),
        ],
    );
    cfg.clients = vec![ClientEntry {
        name: "cert-alice".into(),
        public_key: files.certs[0].2.clone(),
        allow_tcp: Some(false),
        allow_udp: Some(true),
        allow_ip: Some(false),
        ..ClientEntry::default()
    }];
    let srv = spawn_server(cfg, None);
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let udp_addr = spawn_udp_echo(&srv.runtime);
    let auth = basic_header("alice", "alice-secret");

    srv.runtime.block_on(async {
        for (addr, cred, id) in [
            (srv.addrs[0], Some(auth.as_str()), None),
            (
                srv.addrs[2],
                None,
                Some((files.certs[0].0.as_path(), files.certs[0].1.as_path())),
            ),
        ] {
            let (mut c, d) = h2_connect(addr, id).await;
            let (r, _) = c.send_request(h2_tcp_req(tcp_addr, cred), true).unwrap();
            assert_eq!(r.await.unwrap().status(), StatusCode::FORBIDDEN);
            c = c.ready().await.unwrap();
            let (r, _) = c
                .send_request(h2_ip_req("/.well-known/masque/ip/*/*/", cred), true)
                .unwrap();
            assert_eq!(r.await.unwrap().status(), StatusCode::FORBIDDEN);
            c = c.ready().await.unwrap();
            let (r, _) = c.send_request(h2_udp_req(udp_addr, cred), false).unwrap();
            assert_eq!(r.await.unwrap().status(), StatusCode::OK);
            d.abort();
        }
    });

    for (addr, cred, id) in [
        (srv.addrs[1], Some(auth.as_str()), None),
        (
            srv.addrs[3],
            None,
            Some((files.certs[0].0.as_path(), files.certs[0].1.as_path())),
        ),
    ] {
        let mut h3 = H3Client::connect(addr, id).unwrap();
        h3.handshake().unwrap();
        let st = h3.send_connect_tcp(tcp_addr, cred);
        assert_eq!(h3.wait_status(st).unwrap(), 403);
        let si = h3.send_connect_ip("/.well-known/masque/ip/*/*/", cred);
        assert_eq!(h3.wait_status(si).unwrap(), 403);
        let su = h3.send_connect_udp(udp_addr, cred);
        assert_eq!(h3.wait_status(su).unwrap(), 200);
    }

    // Global udp_proxy.enabled = false cannot be widened by allow_udp = Some(true).
    let mut disabled_global = base_config(
        &files,
        vec![
            listener(
                ListenerTransport::Http2,
                basic_auth(vec![BasicUser {
                    username: "alice".into(),
                    password_hash: ALICE_HASH.clone(),
                    allow_udp: Some(true),
                    ..BasicUser::default()
                }]),
            ),
            listener(
                ListenerTransport::Http3,
                basic_auth(vec![BasicUser {
                    username: "alice".into(),
                    password_hash: ALICE_HASH.clone(),
                    allow_udp: Some(true),
                    ..BasicUser::default()
                }]),
            ),
        ],
    );
    disabled_global.udp_proxy.enabled = false;
    let srv2 = spawn_server(disabled_global, None);
    srv2.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv2.addrs[0], None).await;
        let (r, _) = c
            .send_request(h2_udp_req(udp_addr, Some(&auth)), true)
            .unwrap();
        assert_eq!(r.await.unwrap().status(), StatusCode::NOT_FOUND);
        d.abort();
    });
    let mut h3 = H3Client::connect(srv2.addrs[1], None).unwrap();
    h3.handshake().unwrap();
    let su = h3.send_connect_udp(udp_addr, Some(&auth));
    assert_eq!(h3.wait_status(su).unwrap(), 404);
}

#[test]
fn three_layer_tcp_and_udp_narrowing_blocks_widening_on_both_transports() {
    let files = IdentityFiles::new(0);
    let rt_probe = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let tcp_ok = StdTcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    drop(rt_probe);

    // Reserve two distinct TCP ports and two distinct UDP ports from loopback.
    let srv_setup = spawn_server(
        base_config(
            &files,
            vec![listener(
                ListenerTransport::Http2,
                basic_auth(vec![BasicUser {
                    username: "tmp".into(),
                    password_hash: ALICE_HASH.clone(),
                    ..BasicUser::default()
                }]),
            )],
        ),
        None,
    );
    let _ = tcp_ok;
    let tcp_a = spawn_tcp_echo(&srv_setup.runtime);
    let tcp_b = spawn_tcp_echo(&srv_setup.runtime);
    let udp_a = spawn_udp_echo(&srv_setup.runtime);
    let udp_b = spawn_udp_echo(&srv_setup.runtime);

    let alice = BasicUser {
        username: "alice".into(),
        password_hash: ALICE_HASH.clone(),
        tcp_targets: Some(TargetRestrictionSection {
            // Attempts to widen to 127.0.0.2 and 198.51.100.1/32 + extra port 65001
            allow_targets: Some(vec![
                "127.0.0.1/32".into(),
                "127.0.0.2/32".into(),
                "198.51.100.1/32".into(),
            ]),
            deny_targets: Vec::new(),
            allow_ports: Some(vec![tcp_a.port(), 65001]),
        }),
        udp_targets: Some(TargetRestrictionSection {
            allow_targets: Some(vec![
                "127.0.0.1/32".into(),
                "127.0.0.2/32".into(),
                "198.51.100.1/32".into(),
            ]),
            deny_targets: Vec::new(),
            allow_ports: Some(vec![udp_a.port(), 65002]),
        }),
        ..BasicUser::default()
    };
    let bob = BasicUser {
        username: "bob".into(),
        password_hash: BOB_HASH.clone(),
        ..BasicUser::default()
    };
    let mut l_h2 = listener(
        ListenerTransport::Http2,
        basic_auth(vec![alice.clone(), bob.clone()]),
    );
    l_h2.tcp_targets = Some(TargetRestrictionSection {
        allow_targets: Some(vec!["127.0.0.0/8".into(), "198.51.100.0/24".into()]),
        deny_targets: vec!["127.0.0.2/32".into()],
        allow_ports: Some(vec![tcp_a.port(), tcp_b.port()]),
    });
    l_h2.udp_targets = Some(TargetRestrictionSection {
        allow_targets: Some(vec!["127.0.0.0/8".into(), "198.51.100.0/24".into()]),
        deny_targets: vec!["127.0.0.2/32".into()],
        allow_ports: Some(vec![udp_a.port(), udp_b.port()]),
    });
    let mut l_h3 = l_h2.clone();
    l_h3.transport = ListenerTransport::Http3;

    let mut cfg = base_config(&files, vec![l_h2, l_h3]);
    // Global echo servers bound to srv_setup runtime remain alive for cfg tests!
    cfg.tcp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    cfg.udp_proxy.allow_targets = vec!["127.0.0.0/8".into()];
    let srv = spawn_server(cfg, None);

    let alice_auth = basic_header("alice", "alice-secret");
    let bob_auth = basic_header("bob", "bob-secret");
    let denied_v4_listen: SocketAddr = format!("127.0.0.2:{}", tcp_a.port()).parse().unwrap();
    let denied_global: SocketAddr = format!("198.51.100.1:{}", tcp_a.port()).parse().unwrap();
    let denied_v4_udp: SocketAddr = format!("127.0.0.2:{}", udp_a.port()).parse().unwrap();
    let denied_global_udp: SocketAddr = format!("198.51.100.1:{}", udp_a.port()).parse().unwrap();
    let outside_listener_tcp: SocketAddr = "127.0.0.1:65001".parse().unwrap();
    let outside_listener_udp: SocketAddr = "127.0.0.1:65002".parse().unwrap();

    // HTTP/2 checks
    srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        for (req, expected) in [
            (h2_tcp_req(tcp_a, Some(&alice_auth)), StatusCode::OK),
            (h2_tcp_req(tcp_b, Some(&alice_auth)), StatusCode::FORBIDDEN),
            (
                h2_tcp_req(denied_v4_listen, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (
                h2_tcp_req(denied_global, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (
                h2_tcp_req(outside_listener_tcp, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (h2_tcp_req(tcp_b, Some(&bob_auth)), StatusCode::OK),
            (h2_udp_req(udp_a, Some(&alice_auth)), StatusCode::OK),
            (h2_udp_req(udp_b, Some(&alice_auth)), StatusCode::FORBIDDEN),
            (
                h2_udp_req(denied_v4_udp, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (
                h2_udp_req(denied_global_udp, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (
                h2_udp_req(outside_listener_udp, Some(&alice_auth)),
                StatusCode::FORBIDDEN,
            ),
            (h2_udp_req(udp_b, Some(&bob_auth)), StatusCode::OK),
        ] {
            c = c.ready().await.unwrap();
            let (r, _) = c.send_request(req, true).unwrap();
            assert_eq!(r.await.unwrap().status(), expected);
        }
        c = c.ready().await.unwrap();
        let (r, mut us) = c
            .send_request(h2_udp_req(udp_a, Some(&alice_auth)), false)
            .unwrap();
        let resp_u = r.await.unwrap();
        assert_eq!(resp_u.status(), StatusCode::OK);
        let mut ur = resp_u.into_body();
        assert_eq!(
            h2_udp_echo(&mut us, &mut ur, b"h2-udp").await.unwrap(),
            b"h2-udp"
        );
        drop((us, ur));
        d.abort();
    });

    // HTTP/3 checks (drive each request before queuing the next so cold auth stays within connection pending cap)
    let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
    h3.handshake().unwrap();
    for (is_udp, target, auth_hdr, expected) in [
        (false, tcp_a, alice_auth.as_str(), 200u16),
        (false, tcp_b, alice_auth.as_str(), 403),
        (false, denied_v4_listen, alice_auth.as_str(), 403),
        (false, denied_global, alice_auth.as_str(), 403),
        (false, outside_listener_tcp, alice_auth.as_str(), 403),
        (false, tcp_b, bob_auth.as_str(), 200),
        (true, udp_a, alice_auth.as_str(), 200),
        (true, udp_b, alice_auth.as_str(), 403),
        (true, denied_v4_udp, alice_auth.as_str(), 403),
        (true, denied_global_udp, alice_auth.as_str(), 403),
        (true, outside_listener_udp, alice_auth.as_str(), 403),
        (true, udp_b, bob_auth.as_str(), 200),
    ] {
        let sid = if is_udp {
            h3.send_connect_udp(target, Some(auth_hdr))
        } else {
            h3.send_connect_tcp(target, Some(auth_hdr))
        };
        assert_eq!(h3.wait_status(sid).unwrap(), expected);
    }
    drop(srv);
    drop(srv_setup);
}

#[test]
fn per_account_ip_targets_narrow_routes_and_scoped_connect_ip() {
    let files = IdentityFiles::new(2);
    let ip_restricted = IpTargetRestrictionSection {
        allow_targets: Some(vec!["192.0.2.0/25".into(), "203.0.113.0/24".into()]),
        deny_targets: vec!["192.0.2.64/32".into()],
    };
    let ip_disjoint = IpTargetRestrictionSection {
        allow_targets: Some(vec!["203.0.113.0/24".into()]),
        deny_targets: Vec::new(),
    };
    let alice = BasicUser {
        username: "alice".into(),
        password_hash: ALICE_HASH.clone(),
        ip_targets: Some(ip_restricted.clone()),
        ..BasicUser::default()
    };
    let bob = BasicUser {
        username: "bob".into(),
        password_hash: BOB_HASH.clone(),
        ..BasicUser::default()
    };
    let disjoint = BasicUser {
        username: "disjoint".into(),
        password_hash: ALT_HASH.clone(),
        ip_targets: Some(ip_disjoint.clone()),
        ..BasicUser::default()
    };
    let mut cfg = base_config(
        &files,
        vec![
            listener(
                ListenerTransport::Http2,
                basic_auth(vec![alice.clone(), bob.clone(), disjoint.clone()]),
            ),
            listener(
                ListenerTransport::Http3,
                basic_auth(vec![alice, bob, disjoint]),
            ),
            listener(ListenerTransport::Http2, cert_auth()),
            listener(ListenerTransport::Http3, cert_auth()),
        ],
    );
    cfg.ip_proxy.ipv4_pool = "192.0.2.0/28".into();
    cfg.ip_proxy.ipv6_pool = "fd00:1234::/64".into();
    cfg.ip_proxy.allow_targets = vec![
        "192.0.2.0/24".into(),
        "198.51.100.0/24".into(),
        "2001:db8::/32".into(),
    ];
    cfg.clients = vec![
        ClientEntry {
            name: "cert-alice".into(),
            public_key: files.certs[0].2.clone(),
            ip_targets: Some(ip_restricted),
            ..ClientEntry::default()
        },
        ClientEntry {
            name: "cert-disjoint".into(),
            public_key: files.certs[1].2.clone(),
            ip_targets: Some(ip_disjoint),
            ..ClientEntry::default()
        },
    ];
    let srv = spawn_server(cfg, None);
    let alice_auth = basic_header("alice", "alice-secret");
    let bob_auth = basic_header("bob", "bob-secret");
    let disjoint_auth = basic_header("disjoint", "new-secret");
    let expected_alice_routes = CapsuleFrame::RouteAdvertisement(vec![
        ipv4_range("192.0.2.0", "192.0.2.63"),
        ipv4_range("192.0.2.65", "192.0.2.127"),
    ]);
    let expected_alice_unscoped_routes = CapsuleFrame::RouteAdvertisement(vec![
        ipv4_range("192.0.2.0", "192.0.2.63"),
        ipv4_range("192.0.2.65", "192.0.2.127"),
        IpAddressRange {
            start: IpAddress::V6("::ffff:192.0.2.0".parse().unwrap()),
            end: IpAddress::V6("::ffff:192.0.2.63".parse().unwrap()),
            ip_protocol: 0,
        },
        IpAddressRange {
            start: IpAddress::V6("::ffff:192.0.2.65".parse().unwrap()),
            end: IpAddress::V6("::ffff:192.0.2.127".parse().unwrap()),
            ip_protocol: 0,
        },
    ]);
    let expected_bob_routes =
        CapsuleFrame::RouteAdvertisement(vec![ipv4_range("192.0.2.0", "192.0.2.255")]);
    let expected_default_routes = CapsuleFrame::RouteAdvertisement(vec![
        ipv4_range("0.0.0.0", "255.255.255.255"),
        IpAddressRange {
            start: IpAddress::V6(std::net::Ipv6Addr::UNSPECIFIED),
            end: IpAddress::V6(std::net::Ipv6Addr::new(
                0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
            )),
            ip_protocol: 0,
        },
    ]);

    // HTTP/2 Basic + ClientCert
    srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (r, _) = c
            .send_request(
                h2_ip_req(
                    "/.well-known/masque/ip/198.51.100.0%2F24/*/",
                    Some(&alice_auth),
                ),
                true,
            )
            .unwrap();
        assert_eq!(r.await.unwrap().status(), StatusCode::FORBIDDEN);

        c = c.ready().await.unwrap();
        let (r, _b1) = c
            .send_request(
                h2_ip_req(
                    "/.well-known/masque/ip/192.0.2.0%2F24/*/",
                    Some(&alice_auth),
                ),
                false,
            )
            .unwrap();
        let (frames_a, _) = h2_read_ip_setup(r.await.unwrap()).await;
        assert_eq!(frames_a.get(1), Some(&expected_alice_routes));

        c = c.ready().await.unwrap();
        let (r, mut _b2) = c
            .send_request(
                h2_ip_req("/.well-known/masque/ip/192.0.2.0%2F24/*/", Some(&bob_auth)),
                false,
            )
            .unwrap();
        let (frames_b, _) = h2_read_ip_setup(r.await.unwrap()).await;
        assert_eq!(frames_b.get(1), Some(&expected_bob_routes));

        // Unscoped */* checks on HTTP/2 Basic: alice gets narrowed routes (not 0.0.0.0/0 + ::/0),
        // bob gets dual-stack default routes, disjoint gets 403.
        c = c.ready().await.unwrap();
        let (r_unscoped_a, _ua) = c
            .send_request(
                h2_ip_req("/.well-known/masque/ip/*/*/", Some(&alice_auth)),
                false,
            )
            .unwrap();
        let (frames_ua, _) = h2_read_ip_setup(r_unscoped_a.await.unwrap()).await;
        assert_eq!(frames_ua.get(1), Some(&expected_alice_unscoped_routes));

        c = c.ready().await.unwrap();
        let (r_unscoped_b, _ub) = c
            .send_request(
                h2_ip_req("/.well-known/masque/ip/*/*/", Some(&bob_auth)),
                false,
            )
            .unwrap();
        let (frames_ub, _) = h2_read_ip_setup(r_unscoped_b.await.unwrap()).await;
        assert!(matches!(
            frames_ub.first(),
            Some(CapsuleFrame::AddressAssign(addrs))
                if addrs.iter().any(|a| matches!(a.ip, IpAddress::V4(_)))
                    && addrs.iter().any(|a| matches!(a.ip, IpAddress::V6(_)))
        ));
        assert_eq!(frames_ub.get(1), Some(&expected_default_routes));

        c = c.ready().await.unwrap();
        let (r_disjoint, _) = c
            .send_request(
                h2_ip_req("/.well-known/masque/ip/*/*/", Some(&disjoint_auth)),
                true,
            )
            .unwrap();
        assert_eq!(r_disjoint.await.unwrap().status(), StatusCode::FORBIDDEN);
        d.abort();

        let (mut cc, cd) =
            h2_connect(srv.addrs[2], Some((&files.certs[0].0, &files.certs[0].1))).await;
        let (r, _) = cc
            .send_request(
                h2_ip_req("/.well-known/masque/ip/203.0.113.0%2F24/*/", None),
                true,
            )
            .unwrap();
        assert_eq!(r.await.unwrap().status(), StatusCode::FORBIDDEN);
        cc = cc.ready().await.unwrap();
        let (r, _bc) = cc
            .send_request(
                h2_ip_req("/.well-known/masque/ip/192.0.2.0%2F24/*/", None),
                false,
            )
            .unwrap();
        let (frames_c, _) = h2_read_ip_setup(r.await.unwrap()).await;
        assert_eq!(frames_c.get(1), Some(&expected_alice_routes));
        cc = cc.ready().await.unwrap();
        let (r_unscoped_c, _uc) = cc
            .send_request(h2_ip_req("/.well-known/masque/ip/*/*/", None), false)
            .unwrap();
        let (frames_uc, _) = h2_read_ip_setup(r_unscoped_c.await.unwrap()).await;
        assert_eq!(frames_uc.get(1), Some(&expected_alice_unscoped_routes));
        cd.abort();

        let (mut cdj, cdj_drv) =
            h2_connect(srv.addrs[2], Some((&files.certs[1].0, &files.certs[1].1))).await;
        let (r_cdj, _) = cdj
            .send_request(h2_ip_req("/.well-known/masque/ip/*/*/", None), true)
            .unwrap();
        assert_eq!(r_cdj.await.unwrap().status(), StatusCode::FORBIDDEN);
        cdj_drv.abort();
    });

    // HTTP/3 Basic + ClientCert
    let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
    h3.handshake().unwrap();
    let s_forb = h3.send_connect_ip(
        "/.well-known/masque/ip/198.51.100.0%2F24/*/",
        Some(&alice_auth),
    );
    assert_eq!(h3.wait_status(s_forb).unwrap(), 403);
    let s_alice = h3.send_connect_ip(
        "/.well-known/masque/ip/192.0.2.0%2F24/*/",
        Some(&alice_auth),
    );
    assert_eq!(h3.wait_status(s_alice).unwrap(), 200);
    assert_eq!(
        h3.read_ip_capsules(s_alice, 2).get(1),
        Some(&expected_alice_routes)
    );
    let s_bob = h3.send_connect_ip("/.well-known/masque/ip/192.0.2.0%2F24/*/", Some(&bob_auth));
    assert_eq!(h3.wait_status(s_bob).unwrap(), 200);
    assert_eq!(
        h3.read_ip_capsules(s_bob, 2).get(1),
        Some(&expected_bob_routes)
    );
    let s_unscoped_alice = h3.send_connect_ip("/.well-known/masque/ip/*/*/", Some(&alice_auth));
    assert_eq!(h3.wait_status(s_unscoped_alice).unwrap(), 200);
    assert_eq!(
        h3.read_ip_capsules(s_unscoped_alice, 2).get(1),
        Some(&expected_alice_unscoped_routes)
    );
    let s_unscoped_bob = h3.send_connect_ip("/.well-known/masque/ip/*/*/", Some(&bob_auth));
    assert_eq!(h3.wait_status(s_unscoped_bob).unwrap(), 200);
    assert_eq!(
        h3.read_ip_capsules(s_unscoped_bob, 2).get(1),
        Some(&expected_default_routes)
    );
    let s_disjoint = h3.send_connect_ip("/.well-known/masque/ip/*/*/", Some(&disjoint_auth));
    assert_eq!(h3.wait_status(s_disjoint).unwrap(), 403);

    let mut h3c =
        H3Client::connect(srv.addrs[3], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
    h3c.handshake().unwrap();
    let sc_forb = h3c.send_connect_ip("/.well-known/masque/ip/203.0.113.0%2F24/*/", None);
    assert_eq!(h3c.wait_status(sc_forb).unwrap(), 403);
    let sc_ok = h3c.send_connect_ip("/.well-known/masque/ip/192.0.2.0%2F24/*/", None);
    assert_eq!(h3c.wait_status(sc_ok).unwrap(), 200);
    assert_eq!(
        h3c.read_ip_capsules(sc_ok, 2).get(1),
        Some(&expected_alice_routes)
    );
    let sc_unscoped = h3c.send_connect_ip("/.well-known/masque/ip/*/*/", None);
    assert_eq!(h3c.wait_status(sc_unscoped).unwrap(), 200);
    assert_eq!(
        h3c.read_ip_capsules(sc_unscoped, 2).get(1),
        Some(&expected_alice_unscoped_routes)
    );
    let mut h3_disjoint =
        H3Client::connect(srv.addrs[3], Some((&files.certs[1].0, &files.certs[1].1))).unwrap();
    h3_disjoint.handshake().unwrap();
    let sc_disjoint = h3_disjoint.send_connect_ip("/.well-known/masque/ip/*/*/", None);
    assert_eq!(h3_disjoint.wait_status(sc_disjoint).unwrap(), 403);
}

#[cfg(unix)]
#[test]
fn account_tunnel_quotas_enforce_cross_transport_caps_reclaim_and_survive_sighup() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(2);
    let toml_initial = format!(
        "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
         [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
         [udp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
         [ip_proxy]\nenabled = true\nrequire_tun = false\ntun_name = \"invalid/tun/name\"\n\
         ipv4_pool = \"192.0.2.0/29\"\nallow_targets = [\"192.0.2.0/24\"]\ndeny_targets = []\n\n\
         [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
         [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
         [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
         [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
         [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
         [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
         [[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {alice_hash:?}\nmax_tunnels = 2\n\n\
         [[clients]]\nname = \"cert-alice\"\npublic_key = {pk0:?}\nmax_tunnels = 2\n",
        cert = files.server_cert,
        key = files.server_key,
        alice_hash = ALICE_HASH.as_str(),
        pk0 = files.certs[0].2,
    );
    std::fs::write(&files.config_path, &toml_initial).unwrap();
    let cfg: ServerConfig = toml::from_str(&toml_initial).unwrap();
    let srv = spawn_server(cfg, Some(files.config_path.clone()));
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let udp_addr = spawn_udp_echo(&srv.runtime);

    // ClientCert: 1st on H2 (TCP), 2nd on H3 (UDP), 3rd rejected 503 on H2 & H3.
    let (h2_c, h2_drv, mut h2_s1, mut h2_r1) = srv.runtime.block_on(async {
        let (mut c, d) =
            h2_connect(srv.addrs[0], Some((&files.certs[0].0, &files.certs[0].1))).await;
        let (r1, s1) = c.send_request(h2_tcp_req(tcp_addr, None), false).unwrap();
        let resp1 = r1.await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);
        (c, d, s1, resp1.into_body())
    });

    let mut h3_c =
        H3Client::connect(srv.addrs[1], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
    h3_c.handshake().unwrap();
    let h3_s1 = h3_c.send_connect_udp(udp_addr, None);
    assert_eq!(h3_c.wait_status(h3_s1).unwrap(), 200);

    srv.runtime.block_on(async {
        let mut c = h2_c.clone().ready().await.unwrap();
        let (r3, _) = c
            .send_request(h2_ip_req("/.well-known/masque/ip/*/*/", None), true)
            .unwrap();
        assert_eq!(r3.await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
    });
    let h3_s2 = h3_c.send_connect_tcp(tcp_addr, None);
    assert_eq!(h3_c.wait_status(h3_s2).unwrap(), 503);

    // SIGHUP adds unrelated client cert-bob; cert-alice stays connected and STILL capped at 2!
    let toml_updated = format!(
        "{toml_initial}\n[[clients]]\nname = \"cert-bob\"\npublic_key = {:?}\n",
        files.certs[1].2
    );
    std::fs::write(&files.config_path, toml_updated).unwrap();
    raise_sighup();
    std::thread::sleep(Duration::from_millis(1200));

    // Existing live tunnels still work and quota was preserved across reload.
    srv.runtime.block_on(async {
        h2_s1
            .send_data(Bytes::from_static(b"alive"), false)
            .unwrap();
        let d = tokio::time::timeout(Duration::from_secs(2), h2_r1.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&d[..], b"alive");
        let mut c = h2_c.clone().ready().await.unwrap();
        let (r_cap, _) = c.send_request(h2_tcp_req(tcp_addr, None), true).unwrap();
        assert_eq!(
            r_cap.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    });
    assert_eq!(h3_c.udp_echo(h3_s1, b"udp-alive").unwrap(), b"udp-alive");

    // Closing H2 tunnel frees one slot so H3 can open a new one.
    drop(h2_s1);
    drop(h2_r1);
    srv.runtime.block_on(async {
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    let h3_reclaimed = h3_c.send_connect_tcp(tcp_addr, None);
    assert_eq!(h3_c.wait_status(h3_reclaimed).unwrap(), 200);

    // Basic alice: max_tunnels = 2 across separate H2 connections -> 3rd returns 503, reclaim works.
    let alice_auth = basic_header("alice", "alice-secret");
    srv.runtime.block_on(async {
        let (mut c1, d1) = h2_connect(srv.addrs[2], None).await;
        let (mut c2, d2) = h2_connect(srv.addrs[2], None).await;
        let (r1, _s1) = c1
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), false)
            .unwrap();
        assert_eq!(r1.await.unwrap().status(), StatusCode::OK);
        let (r2, s2) = c2
            .send_request(h2_udp_req(udp_addr, Some(&alice_auth)), false)
            .unwrap();
        let r2 = r2.await.unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        c1 = c1.ready().await.unwrap();
        let (r3, _) = c1
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), true)
            .unwrap();
        assert_eq!(r3.await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);

        drop(s2);
        drop(r2);
        tokio::time::sleep(Duration::from_millis(150)).await;
        c1 = c1.ready().await.unwrap();
        let (r4, _) = c1
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), true)
            .unwrap();
        assert_eq!(r4.await.unwrap().status(), StatusCode::OK);
        d1.abort();
        d2.abort();
    });

    drop(h2_c);
    h2_drv.abort();
}

#[cfg(unix)]
#[test]
fn sighup_tears_down_revoked_and_policy_edited_basic_tunnels_while_sparing_siblings() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let alice_init = format!(
        "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\n\
         [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
        ALICE_HASH.as_str(),
        BOB_HASH.as_str()
    );
    let mutations: &[(&str, String)] = &[
        (
            "disabled",
            format!(
                "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\nenabled = false\n\
                 [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
                ALICE_HASH.as_str(),
                BOB_HASH.as_str()
            ),
        ),
        (
            "removed",
            format!(
                "[[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
                BOB_HASH.as_str()
            ),
        ),
        (
            "password_rotated",
            format!(
                "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\n\
                 [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
                ALT_HASH.as_str(),
                BOB_HASH.as_str()
            ),
        ),
        (
            "policy_changed",
            format!(
                "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\nmax_tunnels = 1\n\
                 [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
                ALICE_HASH.as_str(),
                BOB_HASH.as_str()
            ),
        ),
    ];

    let alice_auth = basic_header("alice", "alice-secret");
    let bob_auth = basic_header("bob", "bob-secret");

    for (label, replacement_users) in mutations {
        let files = IdentityFiles::new(0);
        let init_toml = toml_for_basic_users(&files, "127.0.0.0/8", "127.0.0.0/8", &alice_init);
        std::fs::write(&files.config_path, &init_toml).unwrap();
        let srv = spawn_server(
            toml::from_str(&init_toml).unwrap(),
            Some(files.config_path.clone()),
        );
        let tcp_addr = spawn_tcp_echo(&srv.runtime);
        let udp_addr = spawn_udp_echo(&srv.runtime);

        // Single HTTP/2 connection carrying alice TCP/UDP/IP + bob TCP.
        let (
            h2_client,
            h2_drv,
            a_tcp_s,
            a_tcp_r,
            a_udp_s,
            a_udp_r,
            a_ip_s,
            a_ip_r,
            mut b_tcp_s,
            mut b_tcp_r,
        ) = srv.runtime.block_on(async {
            let (mut c, d) = h2_connect(srv.addrs[0], None).await;
            let (rt, st) = c
                .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), false)
                .unwrap();
            let resp_t = rt.await.unwrap();
            assert_eq!(resp_t.status(), StatusCode::OK);
            c = c.ready().await.unwrap();
            let (ru, su) = c
                .send_request(h2_udp_req(udp_addr, Some(&alice_auth)), false)
                .unwrap();
            let resp_u = ru.await.unwrap();
            assert_eq!(resp_u.status(), StatusCode::OK);
            c = c.ready().await.unwrap();
            let (ri, si) = c
                .send_request(
                    h2_ip_req("/.well-known/masque/ip/*/*/", Some(&alice_auth)),
                    false,
                )
                .unwrap();
            let (_frames, body_i) = h2_read_ip_setup(ri.await.unwrap()).await;
            c = c.ready().await.unwrap();
            let (rb, sb) = c
                .send_request(h2_tcp_req(tcp_addr, Some(&bob_auth)), false)
                .unwrap();
            let resp_b = rb.await.unwrap();
            assert_eq!(resp_b.status(), StatusCode::OK);
            (
                c,
                d,
                st,
                resp_t.into_body(),
                su,
                resp_u.into_body(),
                si,
                body_i,
                sb,
                resp_b.into_body(),
            )
        });

        // Single HTTP/3 connection carrying alice TCP/UDP/IP + bob TCP.
        let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
        h3.handshake().unwrap();
        let h3_a_tcp = h3.send_connect_tcp(tcp_addr, Some(&alice_auth));
        assert_eq!(h3.wait_status(h3_a_tcp).unwrap(), 200);
        let h3_a_udp = h3.send_connect_udp(udp_addr, Some(&alice_auth));
        assert_eq!(h3.wait_status(h3_a_udp).unwrap(), 200);
        let h3_a_ip = h3.send_connect_ip("/.well-known/masque/ip/*/*/", Some(&alice_auth));
        assert_eq!(h3.wait_status(h3_a_ip).unwrap(), 200);
        let _ = h3.read_ip_capsules(h3_a_ip, 2);
        let h3_b_tcp = h3.send_connect_tcp(tcp_addr, Some(&bob_auth));
        assert_eq!(h3.wait_status(h3_b_tcp).unwrap(), 200);

        assert_eq!(h3.tcp_echo(h3_b_tcp, b"bob-pre").unwrap(), b"bob-pre");

        // Trigger SIGHUP mutating alice while leaving bob intact.
        let next_toml =
            toml_for_basic_users(&files, "127.0.0.0/8", "127.0.0.0/8", replacement_users);
        std::fs::write(&files.config_path, next_toml).unwrap();
        raise_sighup();

        // H2: all three alice streams terminate promptly; bob keeps working on the SAME connection.
        srv.runtime.block_on(async {
            for (kind, mut body) in [("tcp", a_tcp_r), ("udp", a_udp_r), ("ip", a_ip_r)] {
                let res = tokio::time::timeout(Duration::from_secs(3), body.data())
                    .await
                    .unwrap_or_else(|_| panic!("{label}: H2 {kind} did not terminate"));
                assert!(
                    !matches!(res, Some(Ok(ref b)) if !b.is_empty()),
                    "{label}: H2 {kind} unexpectedly stayed open"
                );
            }
            drop((a_tcp_s, a_udp_s, a_ip_s));

            b_tcp_s
                .send_data(Bytes::from_static(b"bob-h2-ok"), false)
                .unwrap();
            let echoed = tokio::time::timeout(Duration::from_secs(2), b_tcp_r.data())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(&echoed[..], b"bob-h2-ok", "{label}: H2 sibling bob broken");
            drop((b_tcp_s, b_tcp_r, h2_client));
            h2_drv.abort();
        });

        // H3: alice streams terminate within IDLE_SWEEP_INTERVAL; bob stays alive on SAME H3 conn.
        assert!(
            h3.wait_streams_terminated(&[h3_a_tcp, h3_a_udp, h3_a_ip], Duration::from_secs(4)),
            "{label}: H3 alice streams did not terminate"
        );
        assert_eq!(
            h3.tcp_echo(h3_b_tcp, b"bob-h3-ok").unwrap(),
            b"bob-h3-ok",
            "{label}: H3 sibling bob broken"
        );
    }
}

#[cfg(unix)]
#[test]
fn sighup_tears_down_disabled_and_policy_edited_client_cert_tunnels() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(2);
    let make_toml = |a_enabled: bool, b_max: Option<usize>| {
        let mut s = format!(
            "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
             [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
             [udp_proxy]\nenabled = false\n\n\
             [ip_proxy]\nenabled = true\nrequire_tun = false\ntun_name = \"invalid/tun/name\"\n\
             ipv4_pool = \"192.0.2.0/29\"\nallow_targets = [\"192.0.2.0/24\"]\ndeny_targets = []\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
             [[clients]]\nname = \"client-a\"\npublic_key = {pk0:?}\nenabled = {a_enabled}\n\n\
             [[clients]]\nname = \"client-b\"\npublic_key = {pk1:?}\n",
            cert = files.server_cert,
            key = files.server_key,
            pk0 = files.certs[0].2,
            pk1 = files.certs[1].2,
        );
        if let Some(max) = b_max {
            s.push_str(&format!("max_tunnels = {max}\n"));
        }
        s
    };

    let init = make_toml(true, None);
    std::fs::write(&files.config_path, &init).unwrap();
    let srv = spawn_server(
        toml::from_str(&init).unwrap(),
        Some(files.config_path.clone()),
    );
    let tcp_addr = spawn_tcp_echo(&srv.runtime);

    // Connect H2 & H3 for both client-a and client-b.
    let (h2_a, h2_a_drv, a_s, mut a_r, h2_b, h2_b_drv, mut b_s, mut b_r) =
        srv.runtime.block_on(async {
            let (mut ca, da) =
                h2_connect(srv.addrs[0], Some((&files.certs[0].0, &files.certs[0].1))).await;
            let (ra, sa) = ca.send_request(h2_tcp_req(tcp_addr, None), false).unwrap();
            let ra = ra.await.unwrap();
            assert_eq!(ra.status(), StatusCode::OK);

            let (mut cb, db) =
                h2_connect(srv.addrs[0], Some((&files.certs[1].0, &files.certs[1].1))).await;
            let (rb, sb) = cb.send_request(h2_tcp_req(tcp_addr, None), false).unwrap();
            let rb = rb.await.unwrap();
            assert_eq!(rb.status(), StatusCode::OK);

            (ca, da, sa, ra.into_body(), cb, db, sb, rb.into_body())
        });

    let mut h3_a =
        H3Client::connect(srv.addrs[1], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
    h3_a.handshake().unwrap();
    let h3_as = h3_a.send_connect_tcp(tcp_addr, None);
    assert_eq!(h3_a.wait_status(h3_as).unwrap(), 200);

    let mut h3_b =
        H3Client::connect(srv.addrs[1], Some((&files.certs[1].0, &files.certs[1].1))).unwrap();
    h3_b.handshake().unwrap();
    let h3_bs = h3_b.send_connect_tcp(tcp_addr, None);
    assert_eq!(h3_b.wait_status(h3_bs).unwrap(), 200);

    // Phase 1: disable client-a -> client-a closes on H2 & H3, client-b keeps working.
    std::fs::write(&files.config_path, make_toml(false, None)).unwrap();
    raise_sighup();

    srv.runtime.block_on(async {
        let a_res = tokio::time::timeout(Duration::from_secs(3), a_r.data())
            .await
            .expect("H2 client-a did not disconnect");
        assert!(!matches!(a_res, Some(Ok(ref b)) if !b.is_empty()));
        b_s.send_data(Bytes::from_static(b"b-alive"), false)
            .unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), b_r.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&echoed[..], b"b-alive");
    });

    assert!(
        h3_a.wait_for_close(Duration::from_secs(4)),
        "H3 disabled client-a stayed open"
    );
    assert_eq!(h3_b.tcp_echo(h3_bs, b"h3-b-ok").unwrap(), b"h3-b-ok");

    // Phase 2: change client-b's account policy -> client-b also disconnects on H2 & H3.
    std::fs::write(&files.config_path, make_toml(false, Some(1))).unwrap();
    raise_sighup();

    srv.runtime.block_on(async {
        let b_res = tokio::time::timeout(Duration::from_secs(3), b_r.data())
            .await
            .expect("H2 policy-modified client-b did not disconnect");
        assert!(!matches!(b_res, Some(Ok(ref b)) if !b.is_empty()));
        drop((a_s, a_r, b_s, b_r, h2_a, h2_b));
        h2_a_drv.abort();
        h2_b_drv.abort();
    });

    assert!(
        h3_b.wait_for_close(Duration::from_secs(4)),
        "H3 policy-edited client-b stayed open"
    );
}

#[cfg(unix)]
#[test]
fn mid_argon2_sighup_toctou_and_transactional_invalid_disabled_reload() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(0);
    let users_initial = format!(
        "[[listeners.auth.users]]\nusername = \"slow\"\npassword_hash = {:?}\n\
         [[listeners.auth.users]]\nusername = \"steady\"\npassword_hash = {:?}\n",
        SLOW_HASH.as_str(),
        BOB_HASH.as_str()
    );
    let init_toml = toml_for_basic_users(&files, "127.0.0.0/8", "127.0.0.0/8", &users_initial);
    std::fs::write(&files.config_path, &init_toml).unwrap();
    let srv = spawn_server(
        toml::from_str(&init_toml).unwrap(),
        Some(files.config_path.clone()),
    );
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let slow_auth = basic_header("slow", "slow-secret");
    let steady_auth = basic_header("steady", "bob-secret");

    // Disable `slow` while Argon2 (~200ms+) is in flight for H2 and H3 simultaneously.
    let disabled_toml = toml_for_basic_users(
        &files,
        "127.0.0.0/8",
        "127.0.0.0/8",
        &format!(
            "[[listeners.auth.users]]\nusername = \"slow\"\npassword_hash = {:?}\nenabled = false\n\
             [[listeners.auth.users]]\nusername = \"steady\"\npassword_hash = {:?}\n",
            SLOW_HASH.as_str(),
            BOB_HASH.as_str()
        ),
    );

    let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
    h3.handshake().unwrap();

    let mut h3 = srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (r_h2, _) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&slow_auth)), true)
            .unwrap();
        let s_h3 = h3.send_connect_tcp(tcp_addr, Some(&slow_auth));
        let h3_wait = tokio::task::spawn_blocking(move || {
            let status = h3.wait_status_with_timeout(s_h3, Duration::from_secs(20))?;
            Ok::<_, anyhow::Error>((h3, status))
        });

        tokio::time::sleep(Duration::from_millis(30)).await;
        std::fs::write(&files.config_path, &disabled_toml).unwrap();
        raise_sighup();

        assert_eq!(r_h2.await.unwrap().status(), StatusCode::NOT_FOUND);
        let (h3, h3_status) = h3_wait.await.unwrap().unwrap();
        assert_eq!(h3_status, 404);
        d.abort();
        h3
    });

    // Invalid disabled entry (`max_tunnels = 0`) fails reload transactionally; `steady` stays active!
    let bad_disabled = toml_for_basic_users(
        &files,
        "127.0.0.0/8",
        "127.0.0.0/8",
        &format!(
            "[[listeners.auth.users]]\nusername = \"bad\"\npassword_hash = {:?}\nenabled = false\nmax_tunnels = 0\n\
             [[listeners.auth.users]]\nusername = \"steady\"\npassword_hash = {:?}\n",
            BOB_HASH.as_str(),
            BOB_HASH.as_str()
        ),
    );
    std::fs::write(&files.config_path, bad_disabled).unwrap();
    raise_sighup();
    std::thread::sleep(Duration::from_millis(200));

    srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (r, _) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&steady_auth)), true)
            .unwrap();
        assert_eq!(r.await.unwrap().status(), StatusCode::OK);
        d.abort();
    });
    let s_ok = h3.send_connect_tcp(tcp_addr, Some(&steady_auth));
    assert_eq!(h3.wait_status(s_ok).unwrap(), 200);
}

#[cfg(unix)]
#[test]
fn basic_account_id_controls_cross_listener_quota_sharing_and_isolation() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(0);
    let make_toml = |extra_user: bool| {
        let extra = if extra_user {
            format!(
                "[[listeners.auth.users]]\nusername = \"extra\"\npassword_hash = {:?}\n",
                ALT_HASH.as_str()
            )
        } else {
            String::new()
        };
        format!(
            "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
             [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
             [udp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             [[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {alice_hash:?}\nmax_tunnels = 2\n\
             [[listeners.auth.users]]\nusername = \"shared\"\naccount_id = \"shared-basic\"\npassword_hash = {bob_hash:?}\nmax_tunnels = 2\n\
             {extra}\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             [[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {alice_hash:?}\nmax_tunnels = 2\n\
             [[listeners.auth.users]]\nusername = \"shared\"\naccount_id = \"shared-basic\"\npassword_hash = {bob_hash:?}\nmax_tunnels = 2\n",
            cert = files.server_cert,
            key = files.server_key,
            alice_hash = ALICE_HASH.as_str(),
            bob_hash = BOB_HASH.as_str(),
        )
    };

    let init = make_toml(false);
    std::fs::write(&files.config_path, &init).unwrap();
    let srv = spawn_server(
        toml::from_str(&init).unwrap(),
        Some(files.config_path.clone()),
    );
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let udp_addr = spawn_udp_echo(&srv.runtime);
    let alice_auth = basic_header("alice", "alice-secret");
    let shared_auth = basic_header("shared", "bob-secret");

    // 1. Without account_id: identical Basic username on H2 and H3 keeps independent per-listener caps.
    let (_h2_c, h2_drv, _iso1, _iso2, mut sh_s1, mut sh_r1) = srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (ra1, sa1) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), false)
            .unwrap();
        assert_eq!(ra1.await.unwrap().status(), StatusCode::OK);
        c = c.ready().await.unwrap();
        let (ra2, sa2) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), false)
            .unwrap();
        assert_eq!(ra2.await.unwrap().status(), StatusCode::OK);
        c = c.ready().await.unwrap();
        let (ra3, _) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), true)
            .unwrap();
        assert_eq!(ra3.await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);

        // Shared user takes 1st slot on H2.
        c = c.ready().await.unwrap();
        let (rs1, ss1) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&shared_auth)), false)
            .unwrap();
        let rs1_resp = rs1.await.unwrap();
        assert_eq!(rs1_resp.status(), StatusCode::OK);

        (c, d, sa1, sa2, ss1, rs1_resp.into_body())
    });

    // H3 isolated `alice` STILL succeeds despite H2 `alice` being at cap 2.
    let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
    h3.handshake().unwrap();
    let h3_iso = h3.send_connect_udp(udp_addr, Some(&alice_auth));
    assert_eq!(h3.wait_status(h3_iso).unwrap(), 200);

    // 2. With shared account_id: 2nd slot on H3 hits combined cap 2 across H2 + H3.
    let h3_sh2 = h3.send_connect_udp(udp_addr, Some(&shared_auth));
    assert_eq!(h3.wait_status(h3_sh2).unwrap(), 200);
    let h3_sh3 = h3.send_connect_tcp(tcp_addr, Some(&shared_auth));
    assert_eq!(h3.wait_status(h3_sh3).unwrap(), 503);
    srv.runtime.block_on(async {
        let mut c = _h2_c.clone().ready().await.unwrap();
        let (r_h2_cap, _) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&shared_auth)), true)
            .unwrap();
        assert_eq!(
            r_h2_cap.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    });

    // 3. SIGHUP adds unrelated user: unchanged shared account keeps live tunnels & combined quota.
    std::fs::write(&files.config_path, make_toml(true)).unwrap();
    raise_sighup();
    std::thread::sleep(Duration::from_millis(1200));

    srv.runtime.block_on(async {
        sh_s1
            .send_data(Bytes::from_static(b"shared-alive"), false)
            .unwrap();
        let d = tokio::time::timeout(Duration::from_secs(2), sh_r1.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&d[..], b"shared-alive");
    });
    assert_eq!(h3.udp_echo(h3_sh2, b"h3-shared").unwrap(), b"h3-shared");
    let h3_still_full = h3.send_connect_tcp(tcp_addr, Some(&shared_auth));
    assert_eq!(h3.wait_status(h3_still_full).unwrap(), 503);

    // 4. Closing H2 shared tunnel frees slot for H3.
    drop(sh_s1);
    drop(sh_r1);
    srv.runtime.block_on(async {
        tokio::time::sleep(Duration::from_millis(150)).await;
    });
    let h3_reclaimed = h3.send_connect_tcp(tcp_addr, Some(&shared_auth));
    assert_eq!(h3.wait_status(h3_reclaimed).unwrap(), 200);

    drop(_h2_c);
    h2_drv.abort();
}

#[cfg(unix)]
#[test]
fn sighup_back_to_back_disable_or_remove_then_restore_permanently_revokes_sessions() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(2);

    #[derive(Clone, Copy)]
    enum TargetState {
        Enabled,
        Disabled,
        Removed,
    }

    let make_toml = |state: TargetState| {
        let basic_alice = match state {
            TargetState::Enabled => format!(
                "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\n",
                ALICE_HASH.as_str()
            ),
            TargetState::Disabled => format!(
                "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\nenabled = false\n",
                ALICE_HASH.as_str()
            ),
            TargetState::Removed => String::new(),
        };
        let cert_alice = match state {
            TargetState::Enabled => format!(
                "[[clients]]\nname = \"client-a\"\npublic_key = {:?}\n",
                files.certs[0].2
            ),
            TargetState::Disabled => format!(
                "[[clients]]\nname = \"client-a\"\npublic_key = {:?}\nenabled = false\n",
                files.certs[0].2
            ),
            TargetState::Removed => String::new(),
        };
        format!(
            "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
             [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             {basic_alice}\
             [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {bob_hash:?}\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             {basic_alice}\
             [[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {bob_hash:?}\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
             {cert_alice}\
             [[clients]]\nname = \"client-b\"\npublic_key = {pk1:?}\n",
            cert = files.server_cert,
            key = files.server_key,
            bob_hash = BOB_HASH.as_str(),
            pk1 = files.certs[1].2,
        )
    };

    let init = make_toml(TargetState::Enabled);
    std::fs::write(&files.config_path, &init).unwrap();
    let srv = spawn_server(
        toml::from_str(&init).unwrap(),
        Some(files.config_path.clone()),
    );
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let alice_auth = basic_header("alice", "alice-secret");
    let bob_auth = basic_header("bob", "bob-secret");

    for (label, mid_state) in [
        ("disable_then_restore", TargetState::Disabled),
        ("remove_then_restore", TargetState::Removed),
    ] {
        // Open Basic H2 (alice + bob) and Basic H3 (alice + bob).
        let (h2_basic, h2_basic_drv, a_h2_s, mut a_h2_r, mut b_h2_s, mut b_h2_r) =
            srv.runtime.block_on(async {
                let (mut c, d) = h2_connect(srv.addrs[0], None).await;
                let (ra, sa) = c
                    .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), false)
                    .unwrap();
                let ra = ra.await.unwrap();
                assert_eq!(ra.status(), StatusCode::OK);
                c = c.ready().await.unwrap();
                let (rb, sb) = c
                    .send_request(h2_tcp_req(tcp_addr, Some(&bob_auth)), false)
                    .unwrap();
                let rb = rb.await.unwrap();
                assert_eq!(rb.status(), StatusCode::OK);
                (c, d, sa, ra.into_body(), sb, rb.into_body())
            });

        let mut h3_basic = H3Client::connect(srv.addrs[1], None).unwrap();
        h3_basic.handshake().unwrap();
        let h3_a = h3_basic.send_connect_tcp(tcp_addr, Some(&alice_auth));
        assert_eq!(h3_basic.wait_status(h3_a).unwrap(), 200);
        let h3_b = h3_basic.send_connect_tcp(tcp_addr, Some(&bob_auth));
        assert_eq!(h3_basic.wait_status(h3_b).unwrap(), 200);

        // Open ClientCert H2 & H3 (client-a + client-b).
        let (h2_ca, h2_ca_drv, ca_s, mut ca_r, h2_cb, h2_cb_drv, mut cb_s, mut cb_r) =
            srv.runtime.block_on(async {
                let (mut ca, da) =
                    h2_connect(srv.addrs[2], Some((&files.certs[0].0, &files.certs[0].1))).await;
                let (ra, sa) = ca.send_request(h2_tcp_req(tcp_addr, None), false).unwrap();
                let ra = ra.await.unwrap();
                assert_eq!(ra.status(), StatusCode::OK);

                let (mut cb, db) =
                    h2_connect(srv.addrs[2], Some((&files.certs[1].0, &files.certs[1].1))).await;
                let (rb, sb) = cb.send_request(h2_tcp_req(tcp_addr, None), false).unwrap();
                let rb = rb.await.unwrap();
                assert_eq!(rb.status(), StatusCode::OK);

                (ca, da, sa, ra.into_body(), cb, db, sb, rb.into_body())
            });

        let mut h3_ca =
            H3Client::connect(srv.addrs[3], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
        h3_ca.handshake().unwrap();
        let h3_ca_s = h3_ca.send_connect_tcp(tcp_addr, None);
        assert_eq!(h3_ca.wait_status(h3_ca_s).unwrap(), 200);

        let mut h3_cb =
            H3Client::connect(srv.addrs[3], Some((&files.certs[1].0, &files.certs[1].1))).unwrap();
        h3_cb.handshake().unwrap();
        let h3_cb_s = h3_cb.send_connect_tcp(tcp_addr, None);
        assert_eq!(h3_cb.wait_status(h3_cb_s).unwrap(), 200);

        // Reload 1: disable/remove alice & client-a and confirm the intermediate snapshot is active
        // before the 1s H3 sweep catches up, then immediately issue Reload 2 restoring identical configs.
        std::fs::write(&files.config_path, make_toml(mid_state)).unwrap();
        raise_sighup();
        srv.runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let (mut c, d) = h2_connect(srv.addrs[0], None).await;
                let (r, _) = c
                    .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), true)
                    .unwrap();
                let res = r.await;
                d.abort();
                match res {
                    Ok(resp) if resp.status() == StatusCode::NOT_FOUND => break,
                    Ok(_) => {}
                    Err(error) if error.reason() == Some(h2::Reason::CANCEL) => {}
                    Err(error) => {
                        panic!("{label}: unexpected HTTP/2 poll error after reload 1: {error}")
                    }
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: reload 1 did not reject alice"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        // Reload 2: restore identical enabled config right away.
        std::fs::write(&files.config_path, &init).unwrap();
        raise_sighup();
        srv.runtime.block_on(async {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let (mut c, d) = h2_connect(srv.addrs[0], None).await;
                let (r, _) = c
                    .send_request(h2_tcp_req(tcp_addr, Some(&alice_auth)), true)
                    .unwrap();
                let status = r.await.unwrap().status();
                d.abort();
                if status == StatusCode::OK {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{label}: reload 2 did not restore alice"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });

        // Every pre-revocation alice & client-a tunnel must terminate permanently, while siblings survive.
        srv.runtime.block_on(async {
            let a_res = tokio::time::timeout(Duration::from_secs(3), a_h2_r.data())
                .await
                .unwrap_or_else(|_| panic!("{label}: H2 Basic alice stayed open"));
            assert!(!matches!(a_res, Some(Ok(ref b)) if !b.is_empty()));

            let ca_res = tokio::time::timeout(Duration::from_secs(3), ca_r.data())
                .await
                .unwrap_or_else(|_| panic!("{label}: H2 ClientCert client-a stayed open"));
            assert!(!matches!(ca_res, Some(Ok(ref b)) if !b.is_empty()));

            b_h2_s
                .send_data(Bytes::from_static(b"bob-ok"), false)
                .unwrap();
            let b_echo = tokio::time::timeout(Duration::from_secs(2), b_h2_r.data())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(&b_echo[..], b"bob-ok");

            cb_s.send_data(Bytes::from_static(b"cb-ok"), false).unwrap();
            let cb_echo = tokio::time::timeout(Duration::from_secs(2), cb_r.data())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            assert_eq!(&cb_echo[..], b"cb-ok");

            drop((
                a_h2_s, a_h2_r, b_h2_s, b_h2_r, h2_basic, ca_s, ca_r, h2_ca, cb_s, cb_r, h2_cb,
            ));
            h2_basic_drv.abort();
            h2_ca_drv.abort();
            h2_cb_drv.abort();
        });

        assert!(
            h3_basic.wait_streams_terminated(&[h3_a], Duration::from_secs(4)),
            "{label}: H3 Basic alice stayed open"
        );
        assert_eq!(h3_basic.tcp_echo(h3_b, b"h3-bob-ok").unwrap(), b"h3-bob-ok");
        assert!(
            h3_ca.wait_for_close(Duration::from_secs(4)),
            "{label}: H3 ClientCert client-a stayed open"
        );
        assert_eq!(h3_cb.tcp_echo(h3_cb_s, b"h3-cb-ok").unwrap(), b"h3-cb-ok");
    }
}

#[cfg(unix)]
#[test]
fn shared_account_id_rejects_mismatched_max_tunnels_on_startup_and_sighup() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let files = IdentityFiles::new(0);
    let make_toml = |h2_cap: Option<usize>, h3_cap: Option<usize>, h3_enabled: bool| {
        let h2_max = h2_cap.map_or(String::new(), |n| format!("max_tunnels = {n}\n"));
        let h3_max = h3_cap.map_or(String::new(), |n| format!("max_tunnels = {n}\n"));
        format!(
            "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
             [observability]\nlisten_addr = \"127.0.0.1:0\"\n\n\
             [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http2\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             [[listeners.auth.users]]\nusername = \"alice\"\naccount_id = \"shared-ops\"\npassword_hash = {alice_hash:?}\n{h2_max}\n\
             [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
             [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
             [[listeners.auth.users]]\nusername = \"alice-h3\"\naccount_id = \"shared-ops\"\npassword_hash = {bob_hash:?}\nenabled = {h3_enabled}\n{h3_max}",
            cert = files.server_cert,
            key = files.server_key,
            alice_hash = ALICE_HASH.as_str(),
            bob_hash = BOB_HASH.as_str(),
        )
    };

    // Startup validation accepts matching caps (or both omitted) and rejects mismatches.
    for (h2_cap, h3_cap, h3_enabled, valid) in [
        (Some(2), Some(2), true, true),
        (None, None, true, true),
        (Some(2), Some(3), true, false),
        (Some(2), None, true, false),
        (None, Some(2), true, false),
        (Some(2), Some(3), false, false),
    ] {
        let cfg: ServerConfig = toml::from_str(&make_toml(h2_cap, h3_cap, h3_enabled)).unwrap();
        assert_eq!(
            masque::server::validate_config(&cfg).is_ok(),
            valid,
            "h2={h2_cap:?} h3={h3_cap:?} h3_enabled={h3_enabled}"
        );
    }

    // Live server starts with matching cap = 2 across H2 and H3.
    let init = make_toml(Some(2), Some(2), true);
    std::fs::write(&files.config_path, &init).unwrap();
    let srv = spawn_server(
        toml::from_str(&init).unwrap(),
        Some(files.config_path.clone()),
    );
    let tcp_addr = spawn_tcp_echo(&srv.runtime);
    let h2_auth = basic_header("alice", "alice-secret");
    let h3_auth = basic_header("alice-h3", "bob-secret");

    // Fill 2 shared slots (1 on H2, 1 on H3).
    let (h2_c, h2_drv, mut h2_s1, mut h2_r1) = srv.runtime.block_on(async {
        let (mut c, d) = h2_connect(srv.addrs[0], None).await;
        let (r, s) = c
            .send_request(h2_tcp_req(tcp_addr, Some(&h2_auth)), false)
            .unwrap();
        let resp = r.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        (c, d, s, resp.into_body())
    });
    let mut h3 = H3Client::connect(srv.addrs[1], None).unwrap();
    h3.handshake().unwrap();
    let h3_s1 = h3.send_connect_tcp(tcp_addr, Some(&h3_auth));
    assert_eq!(h3.wait_status(h3_s1).unwrap(), 200);

    // Attempt conflicting SIGHUP reloads: (2 vs 3) and (2 vs None). Both must fail
    // transactionally, preserving active tunnels and enforcing the original cap = 2.
    let metrics_addr = srv.observability.unwrap();
    let reload_counts = || {
        let metrics = support::scrape_metrics(metrics_addr);
        let count = |result: &str| {
            let prefix = format!("masque_tls_reloads_total{{result=\"{result}\"}} ");
            metrics
                .lines()
                .find_map(|line| line.strip_prefix(&prefix))
                .expect("missing reload counter")
                .parse::<u64>()
                .unwrap()
        };
        (count("success"), count("failure"))
    };
    for bad_h3_cap in [Some(3), None] {
        let (successes, failures) = reload_counts();
        std::fs::write(&files.config_path, make_toml(Some(2), bad_h3_cap, true)).unwrap();
        raise_sighup();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let (ok, failed) = reload_counts();
            assert_eq!(ok, successes, "accepted conflicting cap {bad_h3_cap:?}");
            if failed == failures + 1 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "no rejection recorded for cap {bad_h3_cap:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        let h3_third = h3.send_connect_tcp(tcp_addr, Some(&h3_auth));
        assert_eq!(h3.wait_status(h3_third).unwrap(), 503);
        srv.runtime.block_on(async {
            let mut c = h2_c.clone().ready().await.unwrap();
            let (r, _) = c
                .send_request(h2_tcp_req(tcp_addr, Some(&h2_auth)), true)
                .unwrap();
            assert_eq!(r.await.unwrap().status(), StatusCode::SERVICE_UNAVAILABLE);
        });
    }

    // Existing tunnels remained undisturbed throughout failed reloads.
    srv.runtime.block_on(async {
        h2_s1
            .send_data(Bytes::from_static(b"still-up"), false)
            .unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), h2_r1.data())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(&echoed[..], b"still-up");
    });
    assert_eq!(h3.tcp_echo(h3_s1, b"h3-still-up").unwrap(), b"h3-still-up");

    drop((h2_s1, h2_r1, h2_c));
    h2_drv.abort();
}

#[cfg(unix)]
#[test]
fn sighup_revokes_http3_tunnels_promptly_without_waiting_for_idle_sweep() {
    let _guard = SIGHUP_TEST_LOCK.blocking_lock();
    let backends: Vec<bool> = {
        #[cfg(target_os = "linux")]
        {
            if Server::io_uring_supported_for_test() {
                vec![false, true]
            } else {
                vec![false]
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            vec![false]
        }
    };

    for enable_io_uring in backends {
        let files = IdentityFiles::new(2);

        #[derive(Clone, Copy)]
        enum Mutation {
            Active,
            Disabled,
            Removed,
        }

        let make_toml = |alice_state: Mutation, bob_state: Mutation| {
            let basic_alice = match alice_state {
                Mutation::Active => format!(
                    "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\n",
                    ALICE_HASH.as_str()
                ),
                Mutation::Disabled => format!(
                    "[[listeners.auth.users]]\nusername = \"alice\"\npassword_hash = {:?}\nenabled = false\n",
                    ALICE_HASH.as_str()
                ),
                Mutation::Removed => String::new(),
            };
            let basic_bob = match bob_state {
                Mutation::Active => format!(
                    "[[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\n",
                    BOB_HASH.as_str()
                ),
                Mutation::Disabled => format!(
                    "[[listeners.auth.users]]\nusername = \"bob\"\npassword_hash = {:?}\nenabled = false\n",
                    BOB_HASH.as_str()
                ),
                Mutation::Removed => String::new(),
            };
            let cert_alice = match alice_state {
                Mutation::Active => format!(
                    "[[clients]]\nname = \"client-a\"\npublic_key = {:?}\n",
                    files.certs[0].2
                ),
                Mutation::Disabled => format!(
                    "[[clients]]\nname = \"client-a\"\npublic_key = {:?}\nenabled = false\n",
                    files.certs[0].2
                ),
                Mutation::Removed => String::new(),
            };
            let cert_bob = match bob_state {
                Mutation::Active => format!(
                    "[[clients]]\nname = \"client-b\"\npublic_key = {:?}\n",
                    files.certs[1].2
                ),
                Mutation::Disabled => format!(
                    "[[clients]]\nname = \"client-b\"\npublic_key = {:?}\nenabled = false\n",
                    files.certs[1].2
                ),
                Mutation::Removed => String::new(),
            };
            format!(
                "[tls]\ncert_path = {cert:?}\nkey_path = {key:?}\n\n\
                 [quic]\nenable_io_uring = {enable_io_uring}\n\n\
                 [observability]\nlisten_addr = \"127.0.0.1:0\"\n\n\
                 [tcp_proxy]\nenabled = true\nallow_targets = [\"127.0.0.0/8\"]\ndeny_targets = []\n\n\
                 [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
                 [listeners.auth]\nenabled = true\nmode = \"basic\"\n\
                 {basic_alice}{basic_bob}\
                 [[listeners.auth.users]]\nusername = \"anchor\"\npassword_hash = {alt_hash:?}\n\n\
                 [[listeners]]\nlisten_addr = \"127.0.0.1:0\"\ntransport = \"http3\"\nshards = 1\n\
                 [listeners.auth]\nenabled = true\nmode = \"client_cert\"\n\n\
                 {cert_alice}{cert_bob}\
                 [[clients]]\nname = \"cert-anchor\"\npublic_key = {pk0:?}\n",
                cert = files.server_cert,
                key = files.server_key,
                alt_hash = ALT_HASH.as_str(),
                pk0 = files.certs[0].2,
            )
        };

        // Wait — use certs[0] for client-a, certs[1] for client-b, and keep anchor separate?
        // Reuse an unused EC key so cert-anchor never shares SPKI with client-a.
        let (_, _, anchor_key) =
            support::write_ec_identity(files._dir.path(), "cert-anchor", None, false);
        let anchor_b64 = support::public_key_b64(&anchor_key);
        let make_toml = |alice_state: Mutation, bob_state: Mutation| {
            make_toml(alice_state, bob_state).replace(
                &format!(
                    "name = \"cert-anchor\"\npublic_key = {:?}",
                    files.certs[0].2
                ),
                &format!("name = \"cert-anchor\"\npublic_key = {anchor_b64:?}"),
            )
        };

        let init = make_toml(Mutation::Active, Mutation::Active);
        std::fs::write(&files.config_path, &init).unwrap();
        let srv = spawn_server(
            toml::from_str(&init).unwrap(),
            Some(files.config_path.clone()),
        );
        let tcp_addr = spawn_tcp_echo(&srv.runtime);
        let alice_auth = basic_header("alice", "alice-secret");
        let bob_auth = basic_header("bob", "bob-secret");
        let anchor_auth = basic_header("anchor", "new-secret");

        let mut h3_basic = H3Client::connect(srv.addrs[0], None).unwrap();
        h3_basic.handshake().unwrap();
        let h3_a = h3_basic.send_connect_tcp(tcp_addr, Some(&alice_auth));
        assert_eq!(h3_basic.wait_status(h3_a).unwrap(), 200);
        let h3_b = h3_basic.send_connect_tcp(tcp_addr, Some(&bob_auth));
        assert_eq!(h3_basic.wait_status(h3_b).unwrap(), 200);
        let h3_anchor = h3_basic.send_connect_tcp(tcp_addr, Some(&anchor_auth));
        assert_eq!(h3_basic.wait_status(h3_anchor).unwrap(), 200);

        let mut h3_ca =
            H3Client::connect(srv.addrs[1], Some((&files.certs[0].0, &files.certs[0].1))).unwrap();
        h3_ca.handshake().unwrap();
        let h3_ca_s = h3_ca.send_connect_tcp(tcp_addr, None);
        assert_eq!(h3_ca.wait_status(h3_ca_s).unwrap(), 200);

        let mut h3_cb =
            H3Client::connect(srv.addrs[1], Some((&files.certs[1].0, &files.certs[1].1))).unwrap();
        h3_cb.handshake().unwrap();
        let h3_cb_s = h3_cb.send_connect_tcp(tcp_addr, None);
        assert_eq!(h3_cb.wait_status(h3_cb_s).unwrap(), 200);

        // Each H3 listener has one shard. A kernel probe alone cannot rule out
        // fallback to Tokio while initializing either shard.
        let metrics = support::scrape_metrics(srv.observability.unwrap());
        let active: Vec<u64> = metrics
            .lines()
            .filter(|line| line.starts_with("masque_quic_io_uring_shards{"))
            .map(|line| line.rsplit_once(' ').unwrap().1.parse().unwrap())
            .collect();
        assert_eq!(
            active,
            [u64::from(enable_io_uring); 2],
            "unexpected H3 backend"
        );

        // Two revocations separated by ~450ms cannot both coincide with a 1s periodic sweep tick.
        // Phase 1: disable alice & client-a -> both H3 tunnels close within 450ms!
        let t1 = Instant::now();
        std::fs::write(
            &files.config_path,
            make_toml(Mutation::Disabled, Mutation::Active),
        )
        .unwrap();
        raise_sighup();
        assert!(
            h3_basic.wait_streams_terminated(&[h3_a], Duration::from_millis(450)),
            "io_uring={enable_io_uring}: H3 Basic disabled alice waited for idle sweep"
        );
        assert!(
            h3_ca.wait_for_close(Duration::from_millis(450)),
            "io_uring={enable_io_uring}: H3 ClientCert disabled client-a waited for idle sweep"
        );
        assert!(
            t1.elapsed() < Duration::from_millis(450),
            "io_uring={enable_io_uring}: phase 1 took {:?}",
            t1.elapsed()
        );
        assert_eq!(h3_basic.tcp_echo(h3_b, b"bob-p1").unwrap(), b"bob-p1");
        assert_eq!(h3_cb.tcp_echo(h3_cb_s, b"cb-p1").unwrap(), b"cb-p1");

        std::thread::sleep(Duration::from_millis(450));

        // Phase 2: remove bob & client-b -> both H3 tunnels also close within 450ms!
        let t2 = Instant::now();
        std::fs::write(
            &files.config_path,
            make_toml(Mutation::Disabled, Mutation::Removed),
        )
        .unwrap();
        raise_sighup();
        assert!(
            h3_basic.wait_streams_terminated(&[h3_b], Duration::from_millis(450)),
            "io_uring={enable_io_uring}: H3 Basic removed bob waited for idle sweep"
        );
        assert!(
            h3_cb.wait_for_close(Duration::from_millis(450)),
            "io_uring={enable_io_uring}: H3 ClientCert removed client-b waited for idle sweep"
        );
        assert!(
            t2.elapsed() < Duration::from_millis(450),
            "io_uring={enable_io_uring}: phase 2 took {:?}",
            t2.elapsed()
        );
        assert_eq!(
            h3_basic.tcp_echo(h3_anchor, b"anchor-ok").unwrap(),
            b"anchor-ok"
        );
    }
}
