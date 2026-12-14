use super::*;

#[path = "../support/ip_ptb.rs"]
mod ptb_support;

#[test]
#[ignore = "requires an isolated Linux network namespace and TUN; run tests/connect-ip-ptb.sh"]
fn http3_capsule_reverse_and_forward_icmp_ptb_delivers_with_default_accept_local_zero() {
    let tun_name = "masque_h3c_ptb";
    let dir = TempDir::new("h3-capsule-ptb-e2e");
    let key = p256_key();
    let (cert, key) = write_pem(dir.path(), "server", &key, &self_signed(&key, None));
    let mut config = server_config(cert, key, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    ptb_support::configure(&mut config, tun_name, 1280);
    config.quic.max_datagram_size = 1500;
    config.observability.listen_addr = Some(ephemeral_addr());

    let server = spawn_server_with_observability(config);
    // Raise host-side TUN link MTU so the kernel hands 1400B test datagrams to
    // the TUN device while the server enforces tun_mtu=1280.
    let status = std::process::Command::new("ip")
        .args(["link", "set", "dev", tun_name, "mtu", "1500"])
        .status()
        .unwrap();
    assert!(
        status.success(),
        "ip link set mtu 1500 failed on {tun_name}"
    );
    ptb_support::assert_default_accept_local_zero(tun_name);

    let mut client = Client::connect_with_windows_and_mtu(
        server.addr(),
        None,
        None,
        false,
        "127.0.0.1".parse().unwrap(),
        false,
        262_144,
        1_048_576,
        1500,
    )
    .unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    client.init_h3().unwrap();
    let stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let setup = client.capsules(stream, 2, Duration::from_secs(5));
    let (client_v4, client_v6) = ptb_support::assigned_pair(&setup);

    ptb_support::verify_reverse_ptb_delivery(client_v4, client_v6, 1280, 1280, || {
        client.drive().unwrap();
    });

    // Also exercise the forward H3 DATAGRAM capsule path on the live TUN setup.
    let mut pkt = vec![0x42u8; 1350];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&1350u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&client_v4.octets());
    pkt[16..20].copy_from_slice(&ptb_support::TARGET_V4.octets());

    let mut payload = Vec::with_capacity(1 + pkt.len());
    payload.push(0);
    payload.extend_from_slice(&pkt);
    let mut wire = Vec::new();
    masque::capsule::encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
    let mut pos = 0;
    while pos < wire.len() {
        match client
            .h3
            .as_mut()
            .unwrap()
            .send_body(&mut client.quic, stream, &wire[pos..], false)
        {
            Ok(n) => pos += n,
            Err(quiche::h3::Error::Done) => {}
            Err(e) => panic!("send_body failed: {e}"),
        }
        client.drive().unwrap();
    }

    let mut decoder = CapsuleDecoder::new();
    let mut buf = [0u8; 4096];
    let mut forward_ptb = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && forward_ptb.is_none() {
        client.drive().unwrap();
        loop {
            match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                Ok((id, quiche::h3::Event::Reset(code))) if id == stream => {
                    panic!("oversized H3 IP capsule reset stream with {code}");
                }
                Ok(_) => {}
                Err(quiche::h3::Error::Done) => break,
                Err(_) => break,
            }
        }
        while let Ok(n) = client
            .h3
            .as_mut()
            .unwrap()
            .recv_body(&mut client.quic, stream, &mut buf)
        {
            match decoder.decode(&buf[..n]) {
                Ok(frames) => {
                    for frame in frames {
                        if let CapsuleFrame::Datagram(raw) = frame
                            && raw.first() == Some(&0)
                        {
                            forward_ptb = Some(raw[1..].to_vec());
                        }
                    }
                }
                Err(DecodeError::Incomplete) => {}
                Err(err) => panic!("unexpected capsule decode error: {err:?}"),
            }
        }
    }
    let forward_ptb = forward_ptb.expect("missing forward H3 capsule ICMPv4 Frag Needed");
    assert_eq!(forward_ptb[20], masque::icmp::ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(forward_ptb[21], masque::icmp::ICMPV4_CODE_FRAG_NEEDED);
    assert_eq!(u16::from_be_bytes([forward_ptb[26], forward_ptb[27]]), 1280);

    let rendered = scrape_metrics(server.observability().unwrap());
    assert!(
        rendered.contains("direction=\"to_tun\"} 2\n"),
        "expected 2 reverse capsule PTBs sent to TUN:\n{rendered}"
    );
    assert!(
        rendered.contains("direction=\"to_client\"} 1\n"),
        "expected 1 forward capsule PTB sent to client:\n{rendered}"
    );
}

fn run_http3_datagram_reverse_ptb(enable_io_uring: bool, tun_name: &str) {
    let dir = TempDir::new("h3-dgram-ptb-e2e");
    let key = p256_key();
    let (cert, key) = write_pem(dir.path(), "server", &key, &self_signed(&key, None));
    let mut config = server_config(cert, key, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.quic.enable_io_uring = enable_io_uring;
    ptb_support::configure(&mut config, tun_name, 1500);
    config.quic.max_datagram_size = 1350;
    config.observability.listen_addr = Some(ephemeral_addr());

    let server = spawn_server_with_observability(config);
    let runtime = server.runtime().clone();
    let start_deadline = Instant::now() + Duration::from_secs(2);
    while runtime.started_shards() < 1 {
        assert!(
            Instant::now() < start_deadline,
            "shard did not finish startup (started={})",
            runtime.started_shards()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    ptb_support::assert_default_accept_local_zero(tun_name);

    let mut client = Client::connect_anonymous(server.addr()).unwrap();
    client.handshake(Duration::from_secs(5)).unwrap();
    if enable_io_uring {
        let metrics = scrape_metrics(server.observability().unwrap());
        assert!(
            metric_total(&metrics, "masque_quic_io_uring_shards{") >= 1,
            "expected io_uring shard active:\n{metrics}"
        );
    }
    client.init_h3().unwrap();
    let stream = client.send_connect_ip("connect-ip").unwrap();
    assert_eq!(
        client
            .response_status(stream, Duration::from_secs(5))
            .unwrap(),
        200
    );
    let setup = client.capsules(stream, 2, Duration::from_secs(5));
    let (client_v4, client_v6) = ptb_support::assigned_pair(&setup);

    ptb_support::verify_reverse_ptb_delivery(client_v4, client_v6, 1280, 1349, || {
        client.drive().unwrap();
    });

    let rendered = scrape_metrics(server.observability().unwrap());
    assert!(
        rendered.contains("direction=\"to_tun\"} 2\n"),
        "expected 2 reverse native-DATAGRAM PTBs sent to TUN:\n{rendered}"
    );
}

#[test]
#[ignore = "requires an isolated Linux network namespace and TUN; run tests/connect-ip-ptb.sh"]
fn http3_datagram_tokio_reverse_icmp_ptb_delivers_with_default_accept_local_zero() {
    run_http3_datagram_reverse_ptb(false, "masque_h3t_ptb");
}

#[test]
#[ignore = "requires an isolated Linux network namespace and TUN; run tests/connect-ip-ptb.sh"]
fn http3_datagram_io_uring_reverse_icmp_ptb_delivers_with_default_accept_local_zero() {
    run_http3_datagram_reverse_ptb(true, "masque_h3u_ptb");
}
