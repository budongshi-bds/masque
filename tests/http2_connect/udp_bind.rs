//! HTTP/2 CONNECT-UDP Bind (`draft-ietf-masque-connect-udp-listen`) integration tests.

use std::net::SocketAddr;

use super::*;
use masque::capsule::{CompressionAssign, CompressionTarget};
use masque::config::{IpTargetRestrictionSection, TargetRestrictionSection};
use masque::varint;
use masque::wire_udp_bind::{
    decode_uncompressed_payload, encode_bound_datagram_payload, parse_proxy_public_address,
};

const H2_TIMEOUT: Duration = Duration::from_secs(5);

fn compression_target(addr: SocketAddr) -> CompressionTarget {
    match addr {
        SocketAddr::V4(v4) => CompressionTarget::V4(*v4.ip(), v4.port()),
        SocketAddr::V6(v6) => CompressionTarget::V6(*v6.ip(), v6.port()),
    }
}

fn h2_bind_config(files: &TestFiles, enable_bind: bool, bind_max_contexts: usize) -> ServerConfig {
    let mut config = http2_config(files);
    config.udp_proxy.enabled = true;
    config.udp_proxy.enable_bind = enable_bind;
    config.udp_proxy.bind_max_contexts = bind_max_contexts;
    config.observability.listen_addr = Some("127.0.0.1:0".parse().unwrap());
    config
}

async fn spawn_h2_with_obs(
    config: ServerConfig,
) -> (SocketAddr, SocketAddr, tokio::task::JoinHandle<()>) {
    let mut server = Server::bind(config).await.unwrap();
    let addr = server.listen_addrs()[0];
    let obs = server.observability_addr().unwrap();
    let task = tokio::spawn(async move {
        server.run().await.unwrap();
    });
    (addr, obs, task)
}

async fn scrape_metrics_async(obs: SocketAddr) -> String {
    let mut stream = TcpStream::connect(obs).await.unwrap();
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\n\r\n")
        .await
        .unwrap();
    let mut text = String::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut text))
        .await
        .unwrap()
        .unwrap();
    text
}

async fn wait_for_metric_at_least(obs: SocketAddr, metric: &str, expected: u64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let scraped = scrape_metrics_async(obs).await;
        if support::metric_total(&scraped, metric) >= expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {metric} >= {expected}:\n{scraped}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn udp_bind_request(
    path: &str,
    bind_hdrs: &[&str],
    capsule_hdrs: &[&str],
    authorization: Option<&str>,
) -> Request<()> {
    let mut builder = Request::builder()
        .method(Method::CONNECT)
        .uri(format!("https://localhost{path}"));
    for val in bind_hdrs {
        builder = builder.header("connect-udp-bind", *val);
    }
    for val in capsule_hdrs {
        builder = builder.header("capsule-protocol", *val);
    }
    if let Some(auth) = authorization {
        builder = builder.header("proxy-authorization", auth);
    }
    let mut request = builder.body(()).unwrap();
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    request
}

fn bound_datagram_capsule(context_id: u64, peer: Option<SocketAddr>, payload: &[u8]) -> Vec<u8> {
    let mut dgram_payload = Vec::with_capacity(32 + payload.len());
    encode_bound_datagram_payload(context_id, peer, payload, &mut dgram_payload).unwrap();
    let mut wire = Vec::with_capacity(8 + dgram_payload.len());
    encoder::encode_datagram(&dgram_payload, &mut wire);
    wire
}

async fn recv_h2_capsules(
    body: &mut h2::RecvStream,
    decoder: &mut CapsuleDecoder,
    wanted: usize,
) -> Vec<CapsuleFrame> {
    let mut frames = Vec::new();
    tokio::time::timeout(H2_TIMEOUT, async {
        while frames.len() < wanted {
            let chunk = body
                .data()
                .await
                .expect("stream closed before receiving expected capsules")
                .unwrap();
            body.flow_control().release_capacity(chunk.len()).unwrap();
            frames.extend(decoder.decode(&chunk).unwrap());
        }
    })
    .await
    .unwrap();
    frames
}

async fn recv_h2_bound_datagram(
    body: &mut h2::RecvStream,
    decoder: &mut CapsuleDecoder,
    uncompressed_contexts: &[u64],
) -> (u64, Option<SocketAddr>, Vec<u8>) {
    let frame = recv_h2_capsules(body, decoder, 1).await.pop().unwrap();
    let CapsuleFrame::Datagram(raw) = frame else {
        panic!("expected Datagram capsule, got {frame:?}");
    };
    let (context_id, cid_len) = varint::decode(&raw).unwrap();
    let tail = &raw[cid_len..];
    if uncompressed_contexts.contains(&context_id) {
        let (peer, udp_payload) = decode_uncompressed_payload(tail).unwrap();
        (context_id, Some(peer), udp_payload.to_vec())
    } else {
        (context_id, None, tail.to_vec())
    }
}

async fn wait_for_h2_reset(body: &mut h2::RecvStream) -> h2::Reason {
    tokio::time::timeout(H2_TIMEOUT, async {
        loop {
            match body.data().await {
                Some(Ok(chunk)) => {
                    let _ = body.flow_control().release_capacity(chunk.len());
                }
                Some(Err(err)) => {
                    return err
                        .reason()
                        .unwrap_or_else(|| panic!("stream error without reset reason: {err}"));
                }
                None => panic!("stream ended cleanly instead of resetting"),
            }
        }
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_udp_bind_wildcard_uncompressed_and_compressed_multiplexing() {
    let files = TestFiles::new();
    let (server_addr, obs, server_task) = spawn_h2_with_obs(h2_bind_config(&files, true, 2)).await;

    let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();
    let addr_c = peer_c.local_addr().unwrap();

    let (client, driver) = connect_h2(server_addr).await;
    let mut ready = client.clone().ready().await.unwrap();
    let (resp_fut, mut req_body) = ready
        .send_request(
            udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
            false,
        )
        .unwrap();
    let response = resp_fut.await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("connect-udp-bind").unwrap(), "?1");
    assert_eq!(response.headers().get("capsule-protocol").unwrap(), "?1");
    let proxy_addr = parse_proxy_public_address(
        response
            .headers()
            .get("proxy-public-address")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap()[0];
    let mut resp_body = response.into_body();
    let mut decoder = CapsuleDecoder::new();

    // Unsolicited ingress before any context exists is dropped and counted.
    peer_a.send_to(b"early-drop", proxy_addr).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(200), resp_body.data())
            .await
            .is_err()
    );
    wait_for_metric_at_least(obs, "masque_udp_bind_no_context_drops_total{", 1).await;

    // Assign Context ID 2 (Uncompressed).
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: CompressionTarget::Uncompressed,
        }),
        &mut wire,
    );
    req_body.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
        [CapsuleFrame::CompressionAck(2)]
    );

    // Uncompressed multi-peer egress & unsolicited ingress over Context ID 2.
    req_body
        .send_data(
            Bytes::from(bound_datagram_capsule(2, Some(addr_a), b"h2-hello-a")),
            false,
        )
        .unwrap();
    req_body
        .send_data(
            Bytes::from(bound_datagram_capsule(2, Some(addr_b), b"h2-hello-b")),
            false,
        )
        .unwrap();
    let mut rbuf = [0u8; 128];
    let (len_a, from_a) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..len_a], b"h2-hello-a");
    let (len_b, from_b) = tokio::time::timeout(H2_TIMEOUT, peer_b.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..len_b], b"h2-hello-b");
    assert_eq!(from_a, from_b);

    peer_a.send_to(b"h2-in-a", from_a).await.unwrap();
    peer_b.send_to(b"h2-in-b", from_a).await.unwrap();
    peer_c.send_to(b"h2-unsol-c", from_a).await.unwrap();
    let mut received = Vec::new();
    for _ in 0..3 {
        received.push(recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[2]).await);
    }
    assert!(received.contains(&(2, Some(addr_a), b"h2-in-a".to_vec())));
    assert!(received.contains(&(2, Some(addr_b), b"h2-in-b".to_vec())));
    assert!(received.contains(&(2, Some(addr_c), b"h2-unsol-c".to_vec())));

    // Compress peer_a -> Context ID 4 takes ingress precedence over CID 2.
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    req_body.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
        [CapsuleFrame::CompressionAck(4)]
    );
    req_body
        .send_data(
            Bytes::from(bound_datagram_capsule(4, None, b"h2-comp-out")),
            false,
        )
        .unwrap();
    let (len_c, _) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..len_c], b"h2-comp-out");
    peer_a.send_to(b"h2-comp-in", from_a).await.unwrap();
    assert_eq!(
        recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[2]).await,
        (4, None, b"h2-comp-in".to_vec())
    );

    // Close CID 4 & reclaim slot with CID 6 (ordered causal barrier under bind_max_contexts = 2).
    let mut wire = Vec::new();
    encoder::encode(&CapsuleFrame::CompressionClose(4), &mut wire);
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 6,
            target: compression_target(addr_b),
        }),
        &mut wire,
    );
    req_body.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
        [CapsuleFrame::CompressionAck(6)]
    );
    peer_a.send_to(b"h2-after-close", from_a).await.unwrap();
    assert_eq!(
        recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[2]).await,
        (2, Some(addr_a), b"h2-after-close".to_vec())
    );

    // Reusing closed CID 4 resets the H2 stream with PROTOCOL_ERROR.
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: CompressionTarget::Uncompressed,
        }),
        &mut wire,
    );
    req_body.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        wait_for_h2_reset(&mut resp_body).await,
        h2::Reason::PROTOCOL_ERROR
    );

    let _ = client;
    server_task.abort();
    driver.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_udp_bind_concrete_target_fallback_and_request_gating() {
    let files = TestFiles::new();
    let target_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = target_a.local_addr().unwrap();
    let addr_b = target_b.local_addr().unwrap();
    let concrete_path = format!("/.well-known/masque/udp/{}/{}/", addr_a.ip(), addr_a.port());

    // 1. enable_bind = true: concrete target + Connect-UDP-Bind supports CID 0 + CID 2 + request gating.
    {
        let (server_addr, _, server_task) =
            spawn_h2_with_obs(h2_bind_config(&files, true, 8)).await;
        let (client, driver) = connect_h2(server_addr).await;

        let mut ready = client.clone().ready().await.unwrap();
        let (resp_fut, mut req_body) = ready
            .send_request(
                udp_bind_request(&concrete_path, &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("connect-udp-bind").unwrap(), "?1");
        assert!(resp.headers().contains_key("proxy-public-address"));
        let mut resp_body = resp.into_body();
        let mut decoder = CapsuleDecoder::new();

        let mut assign = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_b),
            }),
            &mut assign,
        );
        req_body.send_data(Bytes::from(assign), false).unwrap();
        assert_eq!(
            recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
            [CapsuleFrame::CompressionAck(2)]
        );

        req_body
            .send_data(
                Bytes::from(bound_datagram_capsule(0, None, b"h2-c0")),
                false,
            )
            .unwrap();
        let mut rbuf = [0u8; 64];
        let (na, from_a) = tokio::time::timeout(H2_TIMEOUT, target_a.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..na], b"h2-c0");
        target_a.send_to(b"h2-c0-ok", from_a).await.unwrap();
        assert_eq!(
            recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[]).await,
            (0, None, b"h2-c0-ok".to_vec())
        );

        req_body
            .send_data(
                Bytes::from(bound_datagram_capsule(2, None, b"h2-c2")),
                false,
            )
            .unwrap();
        let (nb, from_b) = tokio::time::timeout(H2_TIMEOUT, target_b.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..nb], b"h2-c2");
        assert_eq!(from_a, from_b);
        target_b.send_to(b"h2-c2-ok", from_b).await.unwrap();
        assert_eq!(
            recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[]).await,
            (2, None, b"h2-c2-ok".to_vec())
        );

        for (path, bind, cap) in [
            ("/.well-known/masque/udp/*/*/", &[][..], &["?1"][..]),
            ("/.well-known/masque/udp/*/*/", &["?1"][..], &[][..]),
            ("/.well-known/masque/udp/*/443/", &["?1"][..], &["?1"][..]),
            (
                "/.well-known/masque/udp/127.0.0.1/*/",
                &["?1"][..],
                &["?1"][..],
            ),
            (concrete_path.as_str(), &["?1", "?1"][..], &["?1"][..]),
            (concrete_path.as_str(), &["bogus"][..], &["?1"][..]),
        ] {
            let mut ready = client.clone().ready().await.unwrap();
            let (fut, _) = ready
                .send_request(udp_bind_request(path, bind, cap, None), true)
                .unwrap();
            assert_eq!(fut.await.unwrap().status(), StatusCode::BAD_REQUEST);
        }

        server_task.abort();
        driver.abort();
    }

    // 2. enable_bind = false: concrete falls back cleanly; */* returns 501.
    {
        let (server_addr, _, server_task) =
            spawn_h2_with_obs(h2_bind_config(&files, false, 8)).await;
        let (client, driver) = connect_h2(server_addr).await;

        let mut ready = client.clone().ready().await.unwrap();
        let (resp_fut, mut req_body) = ready
            .send_request(
                udp_bind_request(&concrete_path, &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("connect-udp-bind").is_none());
        assert!(resp.headers().get("proxy-public-address").is_none());
        let mut resp_body = resp.into_body();
        let mut decoder = CapsuleDecoder::new();
        req_body
            .send_data(
                Bytes::from(bound_datagram_capsule(0, None, b"h2-fallback")),
                false,
            )
            .unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = tokio::time::timeout(H2_TIMEOUT, target_a.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], b"h2-fallback");
        target_a.send_to(b"h2-fallback-ok", from).await.unwrap();
        assert_eq!(
            recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[]).await,
            (0, None, b"h2-fallback-ok".to_vec())
        );

        let mut ready = client.clone().ready().await.unwrap();
        let (unimpl, _) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                true,
            )
            .unwrap();
        assert_eq!(unimpl.await.unwrap().status(), StatusCode::NOT_IMPLEMENTED);

        server_task.abort();
        driver.abort();
    }

    // 3. Basic auth enabled: unauthenticated */* returns stealth 404.
    {
        let mut config = h2_bind_config(&files, true, 8);
        config.listeners[0].auth.enabled = true;
        config.listeners[0].auth.mode = AuthMode::Basic;
        config.listeners[0].auth.username = "alice".into();
        config.listeners[0].auth.password_hash = masque::auth::hash_password(b"secret").unwrap();
        let (server_addr, _, server_task) = spawn_h2_with_obs(config).await;
        let (client, driver) = connect_h2(server_addr).await;
        let mut ready = client.clone().ready().await.unwrap();
        let (unauth, _) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                true,
            )
            .unwrap();
        assert_eq!(unauth.await.unwrap().status(), StatusCode::NOT_FOUND);
        server_task.abort();
        driver.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_udp_bind_exact_payload_limit_pipelining_policy_and_fin_drain() {
    let files = TestFiles::new();
    let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();

    // Part A: Exact http2.max_datagram_size (64 B) pass & 65 B PROTOCOL_ERROR on both modes.
    {
        let mut config = h2_bind_config(&files, true, 8);
        config.http2.max_datagram_size = 64;
        let (server_addr, _, server_task) = spawn_h2_with_obs(config).await;
        let (client, driver) = connect_h2(server_addr).await;

        // Compressed max=64 passes, 65 resets with PROTOCOL_ERROR.
        {
            let mut ready = client.clone().ready().await.unwrap();
            let (fut, mut req_body) = ready
                .send_request(
                    udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                    false,
                )
                .unwrap();
            let resp = fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut resp_body = resp.into_body();
            let mut decoder = CapsuleDecoder::new();

            let mut wire = Vec::new();
            encoder::encode(
                &CapsuleFrame::CompressionAssign(CompressionAssign {
                    context_id: 2,
                    target: compression_target(addr_a),
                }),
                &mut wire,
            );
            req_body.send_data(Bytes::from(wire), false).unwrap();
            assert_eq!(
                recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
                [CapsuleFrame::CompressionAck(2)]
            );

            let ok_payload = vec![0x64u8; 64];
            req_body
                .send_data(
                    Bytes::from(bound_datagram_capsule(2, None, &ok_payload)),
                    false,
                )
                .unwrap();
            let mut rbuf = [0u8; 128];
            let (n, from) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&rbuf[..n], ok_payload.as_slice());
            peer_a.send_to(&ok_payload, from).await.unwrap();
            assert_eq!(
                recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[]).await,
                (2, None, ok_payload)
            );

            let too_big = vec![0x65u8; 65];
            req_body
                .send_data(
                    Bytes::from(bound_datagram_capsule(2, None, &too_big)),
                    false,
                )
                .unwrap();
            assert_eq!(
                wait_for_h2_reset(&mut resp_body).await,
                h2::Reason::PROTOCOL_ERROR
            );
        }

        // Uncompressed max=64 UDP payload (despite +7B IPv4 address tuple) passes, 65 resets.
        {
            let mut ready = client.clone().ready().await.unwrap();
            let (fut, mut req_body) = ready
                .send_request(
                    udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                    false,
                )
                .unwrap();
            let resp = fut.await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let mut resp_body = resp.into_body();
            let mut decoder = CapsuleDecoder::new();

            let mut wire = Vec::new();
            encoder::encode(
                &CapsuleFrame::CompressionAssign(CompressionAssign {
                    context_id: 4,
                    target: CompressionTarget::Uncompressed,
                }),
                &mut wire,
            );
            req_body.send_data(Bytes::from(wire), false).unwrap();
            assert_eq!(
                recv_h2_capsules(&mut resp_body, &mut decoder, 1).await,
                [CapsuleFrame::CompressionAck(4)]
            );

            let ok_payload = vec![0x44u8; 64];
            req_body
                .send_data(
                    Bytes::from(bound_datagram_capsule(4, Some(addr_a), &ok_payload)),
                    false,
                )
                .unwrap();
            let mut rbuf = [0u8; 128];
            let (n, from) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&rbuf[..n], ok_payload.as_slice());
            peer_a.send_to(&ok_payload, from).await.unwrap();
            assert_eq!(
                recv_h2_bound_datagram(&mut resp_body, &mut decoder, &[4]).await,
                (4, Some(addr_a), ok_payload)
            );

            let too_big = vec![0x45u8; 65];
            req_body
                .send_data(
                    Bytes::from(bound_datagram_capsule(4, Some(addr_a), &too_big)),
                    false,
                )
                .unwrap();
            assert_eq!(
                wait_for_h2_reset(&mut resp_body).await,
                h2::Reason::PROTOCOL_ERROR
            );
        }

        server_task.abort();
        driver.abort();
    }

    // Part B: Policy drop, capacity overflow, >64 pipelined ASSIGNs, wire-order close, and FIN drain.

    {
        let mut allow_ports = vec![addr_a.port()];
        for i in 2..=70u16 {
            let mut port = 20_000 + i;
            if port == addr_a.port() || port == addr_b.port() {
                port += 1000;
            }
            allow_ports.push(port);
        }
        let mut config = h2_bind_config(&files, true, 128);
        config.listeners[0].udp_targets = Some(TargetRestrictionSection {
            allow_targets: None,
            deny_targets: Vec::new(),
            allow_ports: Some(allow_ports),
        });
        let (server_addr, obs, server_task) = spawn_h2_with_obs(config).await;
        let (client, driver) = connect_h2(server_addr).await;

        // 70 pipelined ASSIGNs + 1 policy-denied ASSIGN -> 70 ACKs + 1 CLOSE.
        let mut ready = client.clone().ready().await.unwrap();
        let (fut, mut req_body) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp = fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut resp_body = resp.into_body();
        let mut decoder = CapsuleDecoder::new();

        let mut wire = Vec::new();
        for i in 1..=70u64 {
            let cid = i * 2;
            let target = if i == 1 {
                addr_a
            } else {
                let mut port = 20_000u16 + i as u16;
                if port == addr_a.port() || port == addr_b.port() {
                    port += 1000;
                }
                SocketAddr::from(([127, 0, 0, 1], port))
            };
            encoder::encode(
                &CapsuleFrame::CompressionAssign(CompressionAssign {
                    context_id: cid,
                    target: compression_target(target),
                }),
                &mut wire,
            );
        }
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 142,
                target: compression_target(addr_b),
            }),
            &mut wire,
        );
        req_body.send_data(Bytes::from(wire), false).unwrap();
        let replies = recv_h2_capsules(&mut resp_body, &mut decoder, 71).await;
        for i in 1..=70u64 {
            assert_eq!(
                replies[(i - 1) as usize],
                CapsuleFrame::CompressionAck(i * 2)
            );
        }
        assert_eq!(replies[70], CapsuleFrame::CompressionClose(142));
        wait_for_metric_at_least(obs, "masque_udp_bind_policy_drops_total{", 1).await;

        // Same-chunk [ASSIGN(2)][DATAGRAM(2)][CLOSE(2)], then DATAGRAM(2, dropped) + ASSIGN(4) + DATAGRAM(4).
        let mut ready = client.clone().ready().await.unwrap();
        let (fut2, mut req2) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp2 = fut2.await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let mut resp2_body = resp2.into_body();
        let mut dec2 = CapsuleDecoder::new();

        let mut chunk = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_a),
            }),
            &mut chunk,
        );
        chunk.extend_from_slice(&bound_datagram_capsule(2, None, b"h2-ordered"));
        encoder::encode(&CapsuleFrame::CompressionClose(2), &mut chunk);
        chunk.extend_from_slice(&bound_datagram_capsule(2, None, b"h2-dropped"));
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 4,
                target: compression_target(addr_a),
            }),
            &mut chunk,
        );
        chunk.extend_from_slice(&bound_datagram_capsule(4, None, b"h2-cid4-live"));
        req2.send_data(Bytes::from(chunk), false).unwrap();
        assert_eq!(
            recv_h2_capsules(&mut resp2_body, &mut dec2, 2).await,
            [
                CapsuleFrame::CompressionAck(2),
                CapsuleFrame::CompressionAck(4)
            ]
        );
        let mut rbuf = [0u8; 64];
        let (n1, _) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n1], b"h2-ordered");
        let (n2, _) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n2], b"h2-cid4-live");

        // ASSIGN with END_STREAM=true drains COMPRESSION_ACK before server closes stream.
        let mut ready = client.clone().ready().await.unwrap();
        let (fut3, mut req3) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp3 = fut3.await.unwrap();
        assert_eq!(resp3.status(), StatusCode::OK);
        let mut resp3_body = resp3.into_body();
        let mut dec3 = CapsuleDecoder::new();

        let mut assign_fin = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_a),
            }),
            &mut assign_fin,
        );
        req3.send_data(Bytes::from(assign_fin), true).unwrap();
        assert_eq!(
            recv_h2_capsules(&mut resp3_body, &mut dec3, 1).await,
            [CapsuleFrame::CompressionAck(2)]
        );
        while let Some(chunk) = tokio::time::timeout(H2_TIMEOUT, resp3_body.data())
            .await
            .unwrap()
            .transpose()
            .unwrap()
        {
            assert!(chunk.is_empty(), "unexpected trailing data: {chunk:?}");
        }

        server_task.abort();
        driver.abort();
    }

    // Part C: Capacity overflow (bind_max_contexts = 1).
    {
        let (server_addr, _, server_task) =
            spawn_h2_with_obs(h2_bind_config(&files, true, 1)).await;
        let (client, driver) = connect_h2(server_addr).await;
        let mut ready = client.clone().ready().await.unwrap();
        let (fut, mut req) = ready
            .send_request(
                udp_bind_request("/.well-known/masque/udp/*/*/", &["?1"], &["?1"], None),
                false,
            )
            .unwrap();
        let resp = fut.await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let mut resp_body = resp.into_body();
        let mut dec = CapsuleDecoder::new();
        let mut wire = Vec::new();
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 2,
                target: compression_target(addr_a),
            }),
            &mut wire,
        );
        encoder::encode(
            &CapsuleFrame::CompressionAssign(CompressionAssign {
                context_id: 4,
                target: compression_target(addr_b),
            }),
            &mut wire,
        );
        req.send_data(Bytes::from(wire), false).unwrap();
        assert_eq!(
            recv_h2_capsules(&mut resp_body, &mut dec, 2).await,
            [
                CapsuleFrame::CompressionAck(2),
                CapsuleFrame::CompressionClose(4)
            ]
        );
        server_task.abort();
        driver.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_udp_bind_account_narrowing_quota_and_revocation() {
    let _sighup_guard = SIGHUP_TEST_LOCK.lock().await;
    let files = TestFiles::new();
    let peer_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr_a = peer_a.local_addr().unwrap();
    let addr_b = peer_b.local_addr().unwrap();

    let hash_a = masque::auth::hash_password(b"alice-secret").unwrap();
    let hash_b = masque::auth::hash_password(b"bob-secret").unwrap();

    let make_config = |alice_enabled: bool| {
        let mut config = h2_bind_config(&files, true, 8);
        config.listeners[0].auth.enabled = true;
        config.listeners[0].auth.mode = AuthMode::Basic;
        config.listeners[0].auth.users = vec![
            BasicUser {
                username: "alice".into(),
                password_hash: hash_a.clone(),
                enabled: alice_enabled,
                max_tunnels: Some(1),
                udp_targets: Some(TargetRestrictionSection {
                    allow_targets: None,
                    deny_targets: Vec::new(),
                    allow_ports: Some(vec![addr_a.port()]),
                }),
                ip_targets: Some(IpTargetRestrictionSection::default()),
                ..BasicUser::default()
            },
            BasicUser {
                username: "bob".into(),
                password_hash: hash_b.clone(),
                enabled: true,
                max_tunnels: Some(2),
                ..BasicUser::default()
            },
        ];
        config
    };

    let initial = make_config(true);
    let config_path = files.directory.path().join("masque-h2-bind.toml");
    std::fs::write(&config_path, toml::to_string(&initial).unwrap()).unwrap();
    let (server_addr, server_task) =
        spawn_reloadable_http2_config(initial, config_path.clone()).await;

    let auth_alice = format!("Basic {}", STANDARD.encode("alice:alice-secret"));
    let auth_bob = format!("Basic {}", STANDARD.encode("bob:bob-secret"));
    let (client, driver) = connect_h2(server_addr).await;

    // Alice opens 1 bound wildcard tunnel; 2nd exceeds max_tunnels = 1 -> 503.
    let mut ready = client.clone().ready().await.unwrap();
    let (alice_fut, mut alice_req) = ready
        .send_request(
            udp_bind_request(
                "/.well-known/masque/udp/*/*/",
                &["?1"],
                &["?1"],
                Some(&auth_alice),
            ),
            false,
        )
        .unwrap();
    let alice_resp = alice_fut.await.unwrap();
    assert_eq!(alice_resp.status(), StatusCode::OK);
    let mut alice_body = alice_resp.into_body();
    let mut alice_dec = CapsuleDecoder::new();

    let mut ready = client.clone().ready().await.unwrap();
    let (alice_over, _) = ready
        .send_request(
            udp_bind_request(
                "/.well-known/masque/udp/*/*/",
                &["?1"],
                &["?1"],
                Some(&auth_alice),
            ),
            true,
        )
        .unwrap();
    assert_eq!(
        alice_over.await.unwrap().status(),
        StatusCode::SERVICE_UNAVAILABLE
    );

    // Alice port policy allows peer_a (ACK) and rejects peer_b (CLOSE).
    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 4,
            target: compression_target(addr_b),
        }),
        &mut wire,
    );
    alice_req.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        recv_h2_capsules(&mut alice_body, &mut alice_dec, 2).await,
        [
            CapsuleFrame::CompressionAck(2),
            CapsuleFrame::CompressionClose(4)
        ]
    );

    // Bob opens a sibling bound tunnel.
    let mut ready = client.clone().ready().await.unwrap();
    let (bob_fut, mut bob_req) = ready
        .send_request(
            udp_bind_request(
                "/.well-known/masque/udp/*/*/",
                &["?1"],
                &["?1"],
                Some(&auth_bob),
            ),
            false,
        )
        .unwrap();
    let bob_resp = bob_fut.await.unwrap();
    assert_eq!(bob_resp.status(), StatusCode::OK);
    let mut bob_body = bob_resp.into_body();
    let mut bob_dec = CapsuleDecoder::new();

    let mut wire = Vec::new();
    encoder::encode(
        &CapsuleFrame::CompressionAssign(CompressionAssign {
            context_id: 2,
            target: compression_target(addr_a),
        }),
        &mut wire,
    );
    bob_req.send_data(Bytes::from(wire), false).unwrap();
    assert_eq!(
        recv_h2_capsules(&mut bob_body, &mut bob_dec, 1).await,
        [CapsuleFrame::CompressionAck(2)]
    );

    // SIGHUP disables Alice; Alice's H2 bound stream closes while Bob stays alive.
    let tmp_path = files.directory.path().join("masque-h2-bind.toml.next");
    std::fs::write(&tmp_path, toml::to_string(&make_config(false)).unwrap()).unwrap();
    std::fs::rename(&tmp_path, &config_path).unwrap();
    raise_sighup();

    tokio::time::timeout(H2_TIMEOUT, async {
        while let Some(Ok(chunk)) = alice_body.data().await {
            let _ = alice_body.flow_control().release_capacity(chunk.len());
        }
    })
    .await
    .unwrap();

    bob_req
        .send_data(
            Bytes::from(bound_datagram_capsule(2, None, b"h2-bob-ok")),
            false,
        )
        .unwrap();
    let mut rbuf = [0u8; 64];
    let (n, from) = tokio::time::timeout(H2_TIMEOUT, peer_a.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], b"h2-bob-ok");
    peer_a.send_to(b"h2-bob-echo", from).await.unwrap();
    assert_eq!(
        recv_h2_bound_datagram(&mut bob_body, &mut bob_dec, &[]).await,
        (2, None, b"h2-bob-echo".to_vec())
    );

    server_task.abort();
    driver.abort();
}
