use super::*;

use super::ipv6_fragments as fragments;

#[test]
#[ignore = "requires an isolated Linux network namespace and TUN; run tests/connect-ip-fragments.sh"]
fn ipv6_fragments_reach_udp_target() {
    let dir = TempDir::new("ipv6-fragments");
    let key = p256_key();
    let (cert, key) = write_pem(dir.path(), "server", &key, &self_signed(&key, None));
    let mut config = server_config(cert, key, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    fragments::configure(&mut config);
    let server = spawn_server(config);
    let peer = server.addr();
    let target = UdpSocket::bind((fragments::TARGET, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    for native in [false, true] {
        let mut client = Client::connect_with_transport(
            peer,
            None,
            None,
            false,
            "127.0.0.1".parse().unwrap(),
            native,
            262_144,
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
        let frames = client.capsules(stream, 2, Duration::from_secs(5));
        let source = fragments::assigned_source(&frames);
        for packet in fragments::packets(source, target.local_addr().unwrap().port()) {
            if native {
                let wire = DatagramHeader::new(stream).unwrap().encode(&packet);
                client.quic.dgram_send(&wire).unwrap();
            } else {
                let mut payload = vec![0];
                payload.extend_from_slice(&packet);
                let mut wire = Vec::new();
                masque::capsule::encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
                client
                    .h3
                    .as_mut()
                    .unwrap()
                    .send_body(&mut client.quic, stream, &wire, false)
                    .unwrap();
            }
        }
        client.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let mut response = [0; 64];
            match target.recv_from(&mut response) {
                Ok((length, peer)) => {
                    assert_eq!(&response[..length], &fragments::PAYLOAD);
                    assert_eq!(peer.ip(), source);
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "fragmented IPv6 datagram did not reach the UDP target (native={native})"
                    );
                    client.drive().unwrap();
                }
                Err(error) => panic!("UDP receive failed: {error}"),
            }
        }
    }
}

fn build_ipv6_udp_packet(
    source: Ipv6Addr,
    dest: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut udp = vec![0; 8 + payload.len()];
    udp[..2].copy_from_slice(&sport.to_be_bytes());
    udp[2..4].copy_from_slice(&dport.to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);

    let mut checksum_input = source.octets().to_vec();
    checksum_input.extend_from_slice(&dest.octets());
    checksum_input.extend_from_slice(&u32::from(udp_len).to_be_bytes());
    checksum_input.extend_from_slice(&[0, 0, 0, 17]);
    checksum_input.extend_from_slice(&udp);
    if checksum_input.len() % 2 == 1 {
        checksum_input.push(0);
    }
    let mut sum: u32 = checksum_input
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = !(sum as u16);
    udp[6..8].copy_from_slice(&if checksum == 0 { 0xffff } else { checksum }.to_be_bytes());

    let mut packet = vec![0; 40 + udp.len()];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&udp_len.to_be_bytes());
    packet[6] = 17;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&dest.octets());
    packet[40..].copy_from_slice(&udp);
    packet
}

fn extract_udp_reply(packet: &[u8], expected_sport: u16, expected_dport: u16) -> Option<Vec<u8>> {
    if packet.len() < 48 || (packet[0] >> 4) != 6 || packet[6] != 17 {
        return None;
    }
    let sport = u16::from_be_bytes([packet[40], packet[41]]);
    let dport = u16::from_be_bytes([packet[42], packet[43]]);
    if sport != expected_sport || dport != expected_dport {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([packet[44], packet[45]]));
    if udp_len < 8 || packet.len() < 40 + udp_len {
        return None;
    }
    Some(packet[48..40 + udp_len].to_vec())
}

fn recv_tun_reply(
    client: &mut Client,
    stream: u64,
    native: bool,
    target_port: u16,
    client_port: u16,
    expected: &[u8],
) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut dgram_buf = [0u8; 4096];
    let mut body_buf = [0u8; 4096];
    let mut decoder = CapsuleDecoder::new();

    while Instant::now() < deadline {
        client.drive().unwrap();
        if native {
            loop {
                match client.quic.dgram_recv(&mut dgram_buf) {
                    Ok(len) => {
                        let wire = &dgram_buf[..len];
                        let Ok((sid, hlen)) = masque::datagram::decode_stream_id(wire) else {
                            continue;
                        };
                        if sid != stream {
                            continue;
                        }
                        let Ok((0, clen)) = masque_wire::varint::decode(&wire[hlen..]) else {
                            continue;
                        };
                        if let Some(payload) =
                            extract_udp_reply(&wire[hlen + clen..], target_port, client_port)
                        {
                            assert_eq!(payload, expected);
                            return;
                        }
                    }
                    Err(quiche::Error::Done) => break,
                    Err(error) => panic!("QUIC dgram_recv failed: {error}"),
                }
            }
        } else {
            loop {
                match client.h3.as_mut().unwrap().poll(&mut client.quic) {
                    Ok(_) => continue,
                    Err(quiche::h3::Error::Done) => break,
                    Err(_) => break,
                }
            }
            while let Ok(len) =
                client
                    .h3
                    .as_mut()
                    .unwrap()
                    .recv_body(&mut client.quic, stream, &mut body_buf)
            {
                match decoder.decode(&body_buf[..len]) {
                    Ok(frames) => {
                        for frame in frames {
                            if let CapsuleFrame::Datagram(data) = frame
                                && let Ok((0, clen)) = masque_wire::varint::decode(&data)
                                && let Some(payload) =
                                    extract_udp_reply(&data[clen..], target_port, client_port)
                            {
                                assert_eq!(payload, expected);
                                return;
                            }
                        }
                    }
                    Err(DecodeError::Incomplete) => {}
                    Err(error) => panic!("capsule decode failed: {error:?}"),
                }
            }
        }
    }
    panic!("TUN reply did not reach client within deadline (native={native})");
}

fn run_connect_ip_roundtrip(
    enable_io_uring: bool,
    tun_name: &str,
    force_fallback: Option<Option<usize>>,
    expected_io_uring_shards: usize,
) {
    let dir = TempDir::new("connect-ip-roundtrip");
    let key = p256_key();
    let (cert, key) = write_pem(dir.path(), "server", &key, &self_signed(&key, None));
    let mut config = server_config(cert, key, ephemeral_addr(), vec![]);
    config.listeners[0].auth.enabled = false;
    config.listeners[0].shards = 2;
    config.quic.enable_io_uring = enable_io_uring;
    config.observability.listen_addr = Some(ephemeral_addr());
    fragments::configure(&mut config);
    config.ip_proxy.tun_name = tun_name.to_string();

    let server = match force_fallback {
        Some(shard_index) => spawn_server_with_uring_fallback(config, shard_index),
        None => spawn_server_with_observability(config),
    };
    let runtime = server.runtime().clone();
    let observability = server.observability().unwrap();
    let start_deadline = Instant::now() + Duration::from_secs(2);
    while runtime.started_shards() < 2 || runtime.active_tun_readers() != 1 {
        assert!(
            runtime.peak_tun_readers() <= 1,
            "multiple TUN readers observed during startup (peak={})",
            runtime.peak_tun_readers()
        );
        assert!(
            Instant::now() < start_deadline,
            "shards did not finish startup (started={}, active_tun_readers={})",
            runtime.started_shards(),
            runtime.active_tun_readers()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let startup_metrics = scrape_metrics(observability);
    assert_eq!(
        metric_total(&startup_metrics, "masque_quic_io_uring_shards{"),
        expected_io_uring_shards as u64,
        "unexpected active io_uring shard count (enable_io_uring={enable_io_uring}, force_fallback={force_fallback:?}):\n{startup_metrics}"
    );
    assert_eq!(runtime.active_tun_readers(), 1);
    assert_eq!(runtime.peak_tun_readers(), 1);

    let peer = server.addr();
    let target_ip: Ipv6Addr = fragments::TARGET.parse().unwrap();
    let target = UdpSocket::bind((target_ip, 0)).unwrap();
    target.set_nonblocking(true).unwrap();
    let target_port = target.local_addr().unwrap().port();
    let client_port = 49152u16;
    let ping = b"masque-uring-tun-ping";
    let pong = b"masque-uring-tun-pong";

    for native in [false, true] {
        let mut client = Client::connect_with_transport(
            peer,
            None,
            None,
            false,
            "127.0.0.1".parse().unwrap(),
            native,
            262_144,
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
        let frames = client.capsules(stream, 2, Duration::from_secs(5));
        let source = fragments::assigned_source(&frames);
        let packet = build_ipv6_udp_packet(source, target_ip, client_port, target_port, ping);

        if native {
            let wire = DatagramHeader::new(stream).unwrap().encode(&packet);
            client.quic.dgram_send(&wire).unwrap();
        } else {
            let mut payload = vec![0];
            payload.extend_from_slice(&packet);
            let mut wire = Vec::new();
            masque::capsule::encoder::encode(&CapsuleFrame::Datagram(payload), &mut wire);
            client
                .h3
                .as_mut()
                .unwrap()
                .send_body(&mut client.quic, stream, &wire, false)
                .unwrap();
        }
        client.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(3);
        let client_peer = loop {
            let mut response = [0; 64];
            match target.recv_from(&mut response) {
                Ok((length, from)) => {
                    assert_eq!(&response[..length], ping);
                    assert_eq!(from.ip(), source);
                    break from;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "CONNECT-IP packet did not reach UDP target (io_uring={enable_io_uring}, native={native})"
                    );
                    client.drive().unwrap();
                }
                Err(error) => panic!("UDP receive failed: {error}"),
            }
        };

        target.send_to(pong, client_peer).unwrap();
        recv_tun_reply(&mut client, stream, native, target_port, client_port, pong);
    }

    let steady_metrics = scrape_metrics(observability);
    assert_eq!(
        metric_total(&steady_metrics, "masque_quic_io_uring_shards{"),
        expected_io_uring_shards as u64
    );
    assert!(
        steady_metrics.contains("masque_tun_write_backpressure_batches_total{"),
        "expected TUN write backpressure counter in metrics:\n{steady_metrics}"
    );
    assert!(
        metric_total(&steady_metrics, "masque_quic_receive_packets_total{") > 0,
        "expected QUIC receive packet counter to advance:\n{steady_metrics}"
    );
    assert_eq!(runtime.active_tun_readers(), 1);
    assert_eq!(runtime.peak_tun_readers(), 1);

    drop(server);
    assert_eq!(runtime.active_tun_readers(), 0);
    assert_eq!(runtime.peak_tun_readers(), 1);
}

#[test]
#[ignore = "requires an isolated Linux network namespace, TUN, and kernel io_uring support; run tests/connect-ip-fragments.sh"]
fn io_uring_connect_ip_roundtrip() {
    run_connect_ip_roundtrip(true, "masque0", None, 2);
    run_connect_ip_roundtrip(false, "masque1", None, 0);
}

#[test]
#[ignore = "requires an isolated Linux network namespace, TUN, and kernel io_uring support; run tests/connect-ip-fragments.sh"]
fn io_uring_startup_fallback_keeps_single_tun_reader_and_forwards() {
    run_connect_ip_roundtrip(true, "masque0", Some(None), 0);
    run_connect_ip_roundtrip(true, "masque1", Some(Some(0)), 1);
}
