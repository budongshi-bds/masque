//! Correlate DATAGRAM admission, serialized packet retention and UDP receipt.

use super::*;
use crate::connection::{ServerBufFactory, ServerQuic};
use crate::net::quic::{QuicUdpSocket, SendPacketBatch, UdpSocketBuffers};
use crate::test_support::{TempDir, write_ec_identity};
use quiche::test_utils::Pipe;

fn admit(quic: &mut ServerQuic, stream: u64, id: u8) {
    let wire = crate::datagram::encode_payload(stream, &[id]).unwrap();
    quic.dgram_send_buf(wire.into()).unwrap();
}

fn handshake(response_credit: u64) -> Pipe<ServerBufFactory> {
    let dir = TempDir::new("datagram-serialization");
    let (cert, key, _) = write_ec_identity(dir.path(), "server", Some("localhost"), true);
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    config
        .load_cert_chain_from_pem_file(cert.to_str().unwrap())
        .unwrap();
    config
        .load_priv_key_from_pem_file(key.to_str().unwrap())
        .unwrap();
    config.set_application_protos(&[b"h3"]).unwrap();
    config.verify_peer(false);
    config.set_initial_max_streams_bidi(8);
    config.set_initial_max_streams_uni(8);
    config.set_initial_max_stream_data_bidi_remote(4096);
    config.set_initial_max_stream_data_bidi_local(response_credit);
    config.set_initial_max_stream_data_uni(4096);
    config.set_initial_max_data(65536);
    config.enable_dgram(true, 8, 8);
    let mut pipe = Pipe::<ServerBufFactory>::with_config_and_buf(&mut config).unwrap();
    pipe.handshake().unwrap();
    pipe.advance().unwrap();
    pipe
}

#[test]
fn ordinary_open_request_aborts_with_unread_h3_data() {
    use crate::connection::datagram_input::Input;
    use crate::tunnel::tcp::PendingTcpTunnel;

    let mut pipe = handshake(4096);
    let h3_config = quiche::h3::Config::new().unwrap();
    let mut client_h3 =
        quiche::h3::Connection::with_transport(&mut pipe.client, &h3_config).unwrap();
    let mut server_h3 =
        quiche::h3::Connection::with_transport(&mut pipe.server, &h3_config).unwrap();
    let headers = [
        quiche::h3::Header::new(b":method", b"CONNECT"),
        quiche::h3::Header::new(b":authority", b"example.org:443"),
    ];
    let id = client_h3
        .send_request(&mut pipe.client, &headers, false)
        .unwrap();
    client_h3
        .send_body(&mut pipe.client, id, b"body", false)
        .unwrap();
    pipe.advance().unwrap();
    assert!(
        matches!(server_h3.poll(&mut pipe.server), Ok((stream, quiche::h3::Event::Headers { .. })) if stream == id)
    );
    assert!(
        matches!(server_h3.poll(&mut pipe.server), Ok((stream, quiche::h3::Event::Data)) if stream == id)
    );
    let mut connection = super::tests::client();
    connection.quic = pipe.server;
    connection.request_datagrams.insert(id, false);
    connection.streams.insert(id, PendingTcpTunnel::staging(id));
    assert!(connection.quic.stream_readable(id));
    assert_eq!(connection.native_input(id), Input::AbortRequest);
    let mut body = [0; 4];
    assert_eq!(
        server_h3.recv_body(&mut connection.quic, id, &mut body),
        Ok(4)
    );
    assert_eq!(&body, b"body");

    // Local read shutdown does not set peer FIN. Removing the owner still
    // makes an old association ineligible for pending datagrams.
    connection
        .quic
        .stream_shutdown(id, quiche::Shutdown::Read, 0)
        .unwrap();
    connection.streams.remove::<PendingTcpTunnel>(&id);
    connection.request_datagrams.insert(id, true);
    assert_eq!(connection.native_input(id), Input::Drop);
}

#[test]
fn blocked_error_response_owns_the_datagram_decision() {
    use crate::connection::datagram_input::Input;

    let mut pipe = handshake(0);
    let config = quiche::h3::Config::new().unwrap();
    let mut sender = quiche::h3::Connection::with_transport(&mut pipe.client, &config).unwrap();
    let mut receiver = quiche::h3::Connection::with_transport(&mut pipe.server, &config).unwrap();
    let id = sender
        .send_request(
            &mut pipe.client,
            &[
                quiche::h3::Header::new(b":method", b"CONNECT"),
                quiche::h3::Header::new(b":authority", b"example.org:443"),
            ],
            false,
        )
        .unwrap();
    pipe.advance().unwrap();
    assert!(
        matches!(receiver.poll(&mut pipe.server), Ok((stream, quiche::h3::Event::Headers { .. })) if stream == id)
    );
    let mut connection = super::tests::client();
    connection.quic = pipe.server;
    // Our test peer grants zero response-stream credit. Record a real blocked
    // response before varying the cached request classification.
    connection
        .pending_error_responses
        .send(&mut receiver, &mut connection.quic, id, 404);
    assert!(connection.pending_error_responses.contains(id));
    for supports_datagrams in [false, true] {
        connection.request_datagrams.insert(id, supports_datagrams);
        assert_eq!(connection.native_input(id), Input::AbortRequest);
    }
    connection.pending_error_responses.remove(id);
    assert_eq!(connection.native_input(id), Input::Drop);
}

#[test]
fn serialized_response_fin_distinguishes_stop_from_request_reset() {
    use quiche::test_utils::{emit_flight, process_flight};
    for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
        let mut pipe = handshake(4096);
        pipe.client.stream_send(0, b"request", false).unwrap();
        pipe.advance().unwrap();
        let mut request = [0; 7];
        assert_eq!(pipe.server.stream_recv(0, &mut request), Ok((7, false)));
        assert_eq!(pipe.server.stream_send(0, b"reply", true), Ok(5));
        // Hold every serialized server packet. No response FIN can have
        // been acknowledged when the peer's independent cancellation arrives.
        let response = emit_flight(&mut pipe.server).unwrap();
        let stopped = matches!(direction, quiche::Shutdown::Read);
        pipe.client.stream_shutdown(0, direction, 42).unwrap();
        let cancel = emit_flight(&mut pipe.client).unwrap();
        process_flight(&mut pipe.server, cancel).unwrap();
        if stopped {
            assert_eq!(
                pipe.server.stream_capacity(0),
                Err(quiche::Error::StreamStopped(42))
            );
            assert_eq!(
                pipe.server.stream_recv(0, &mut request),
                Err(quiche::Error::Done)
            );
        } else {
            assert_eq!(
                pipe.server.stream_recv(0, &mut request),
                Err(quiche::Error::StreamReset(42))
            );
            process_flight(&mut pipe.client, response).unwrap();
            let mut reply = [0; 5];
            assert_eq!(pipe.client.stream_recv(0, &mut reply), Ok((5, true)));
            assert_eq!(&reply, b"reply");
        }
    }
}

#[tokio::test]
async fn shard_request_reset_preserves_unacknowledged_tcp_response_fin() {
    use crate::config::ServerConfig;
    use crate::server::Server;
    use crate::tunnel::tcp::TcpTunnel;
    use quiche::h3::{Event, Header};
    use quiche::test_utils::{emit_flight, process_flight};
    use tokio::net::{TcpListener, TcpStream};

    let dir = TempDir::new("tcp-response-fin");
    let (cert, key, _) = write_ec_identity(dir.path(), "server", Some("localhost"), true);
    let mut config = ServerConfig::default();
    config.tls.cert_path = cert;
    config.tls.key_path = key;
    config.listeners[0].listen_addr = "127.0.0.1:0".parse().unwrap();
    config.listeners[0].auth.enabled = false;
    config.listeners[0].shards = 1;
    config.ip_proxy.enabled = false;
    let mut server = Server::bind(config).await.unwrap();
    let shard = &mut server.shards[0];

    let mut pipe = handshake(4096);
    let h3 = quiche::h3::Config::new().unwrap();
    let mut peer = quiche::h3::Connection::with_transport(&mut pipe.client, &h3).unwrap();
    let mut local = quiche::h3::Connection::with_transport(&mut pipe.server, &h3).unwrap();
    let id = peer
        .send_request(
            &mut pipe.client,
            &[
                Header::new(b":method", b"CONNECT"),
                Header::new(b":authority", b"example.org:443"),
            ],
            false,
        )
        .unwrap();
    pipe.advance().unwrap();
    assert!(
        matches!(local.poll(&mut pipe.server), Ok((stream, Event::Headers { .. })) if stream == id)
    );
    local
        .send_response(
            &mut pipe.server,
            id,
            &[Header::new(b":status", b"200")],
            false,
        )
        .unwrap();
    pipe.advance().unwrap();
    assert!(
        matches!(peer.poll(&mut pipe.client), Ok((stream, Event::Headers { .. })) if stream == id)
    );

    let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = target.local_addr().unwrap();
    let socket = TcpStream::connect(addr).await.unwrap();
    let (_upstream, _) = target.accept().await.unwrap();
    let mut tunnel = TcpTunnel::from_stream_with_wake(
        0,
        id,
        addr,
        socket,
        shard.tcp_event_tx.clone(),
        shard.shared.tcp_read_retention.clone(),
    );
    assert!(tunnel.queue_response(bytes::Bytes::from_static(b"reply"), false));
    tunnel.upstream_finished = true;
    let mut conn = super::tests::client();
    conn.quic = pipe.server;
    conn.h3 = Some(local);
    conn.streams.insert(id, tunnel);
    shard.connections.insert(0, conn);
    shard.flush_tcp_responses(&[0]);
    let conn = shard.connections.get_mut(&0).unwrap();
    assert!(
        conn.streams
            .get::<TcpTunnel>(&id)
            .unwrap()
            .response_finished
    );
    let held = emit_flight(&mut conn.quic).unwrap();
    pipe.client
        .stream_shutdown(id, quiche::Shutdown::Write, 42)
        .unwrap();
    process_flight(&mut conn.quic, emit_flight(&mut pipe.client).unwrap()).unwrap();

    shard.poll_http3_events(0);
    let conn = shard.connections.get_mut(&0).unwrap();
    assert!(conn.streams.get::<TcpTunnel>(&id).is_none());
    // Deliver post-reset traffic first so an erroneous RESET_STREAM cannot
    // hide behind delivery of the earlier DATA and FIN.
    match emit_flight(&mut conn.quic) {
        Ok(packets) => process_flight(&mut pipe.client, packets).unwrap(),
        Err(quiche::Error::Done) => (),
        Err(e) => panic!("failed to serialize post-reset traffic: {e}"),
    }
    process_flight(&mut pipe.client, held).unwrap();
    assert!(matches!(peer.poll(&mut pipe.client), Ok((stream, Event::Data)) if stream == id));
    let mut body = [0; 5];
    assert_eq!(peer.recv_body(&mut pipe.client, id, &mut body), Ok(5));
    assert_eq!(&body, b"reply");
    assert!(matches!(peer.poll(&mut pipe.client), Ok((stream, Event::Finished)) if stream == id));
}

#[tokio::test]
async fn close_purges_only_unserialized_ids_and_preserves_sibling_delivery() {
    let mut pipe = handshake(4096);
    let mut connection = super::tests::client();
    std::mem::swap(&mut connection.quic, &mut pipe.server);
    for stream in [0, 4] {
        connection
            .capsule_streams
            .insert(stream, CapsuleStream::new(1280));
    }
    admit(&mut connection.quic, 0, 1);
    let mut buf = [0u8; 1500];
    let (len, first) = connection.quic.send(&mut buf).unwrap();
    assert_eq!(connection.quic.dgram_send_queue_len(), 0);
    connection.deferred_send.schedule(&buf[..len], first);
    admit(&mut connection.quic, 0, 2);
    admit(&mut connection.quic, 4, 3);
    connection.remove_capsule_stream(0);
    assert_eq!(connection.quic.dgram_send_queue_len(), 1);

    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = receiver.local_addr().unwrap();
    let mut socket = QuicUdpSocket::bind_shared(
        "127.0.0.1:0".parse().unwrap(),
        1350,
        false,
        false,
        1,
        UdpSocketBuffers::default(),
    )
    .await
    .unwrap();
    let mut batch = SendPacketBatch::new();
    let due = connection.deferred_send.deadline().unwrap();
    let (retained, mut info) = connection.deferred_send.take_if_due(due).unwrap();
    let path = quiche::RecvInfo {
        to: info.to,
        from: info.from,
    };
    info.to = addr;
    batch.push(&retained, info, false, 1350);
    #[cfg(target_os = "linux")]
    {
        // A bad middle destination on this IPv4 socket forces sendmmsg to
        // report a partial prefix. The production fallback sends the suffix.
        batch.start_group();
        let mut invalid = info;
        invalid.to = "[::1]:9".parse().unwrap();
        batch.push(b"unrelated group", invalid, false, 1350);
        batch.start_group();
    }
    let (len, mut last) = connection.quic.send(&mut buf).unwrap();
    last.to = addr;
    batch.push(&buf[..len], last, false, 1350);
    let result = socket.send_batch(&batch).await;
    assert_eq!(result.is_err(), cfg!(target_os = "linux"));

    // Decrypt each packet independently. A successful send() could contain
    // only control frames and cannot identify the serialized DATAGRAM.
    for (stream, id) in [(0, 1), (4, 3)] {
        let len = tokio::time::timeout(Duration::from_secs(2), receiver.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        pipe.client.recv(&mut buf[..len], path).unwrap();
        let wire = pipe.client.dgram_recv_buf().unwrap();
        let decoded = crate::datagram::decode_ref(&wire).unwrap();
        assert_eq!((decoded.stream_id, decoded.payload), (stream, &[id][..]));
        assert_eq!(pipe.client.dgram_recv_queue_len(), 0);
    }
    assert_eq!(connection.quic.dgram_send_queue_len(), 0);
}
