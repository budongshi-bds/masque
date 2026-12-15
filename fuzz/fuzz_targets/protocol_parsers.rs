#![no_main]

use libfuzzer_sys::fuzz_target;
use masque_wire::capsule::{decoder::CapsuleDecoder, encoder};
use masque_wire::dns;
use masque_wire::icmp;
use masque_wire::ip_packet;

fuzz_target!(|data: &[u8]| {
    let _ = masque_wire::varint::decode(data);
    let _ = dns::decode_response(data, 0, "example.test", dns::RecordType::A);
    let _ = dns::decode_response(data, 0, "example.test", dns::RecordType::Aaaa);
    if let Ok(datagram) = masque_wire::datagram::decode_ref(data) {
        assert!(datagram.stream_id <= masque_wire::varint::MAX_VALUE);
        assert!(datagram.stream_id.is_multiple_of(4));
    }
    let parsed = ip_packet::parse(data);
    let _ = ip_packet::src_addr(data);
    let _ = ip_packet::dst_addr(data);
    if ip_packet::parse_and_check_egress(data).is_ok() {
        assert!(parsed.is_ok());
    }
    let gateways = icmp::GatewayAddresses {
        ipv4: Some(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        ipv6: Some(std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
    };
    if let Ok(ptb) = icmp::build_packet_too_big(data, 1280, 1280, gateways) {
        assert!(ptb.len() <= 1280);
        assert!(ip_packet::parse(&ptb).is_ok());
        assert!(icmp::build_packet_too_big(&ptb, 68, 1280, gateways).is_err());
        assert!(icmp::build_packet_too_big(&ptb, 1280, 1280, gateways).is_err());
    }

    // Exercise the incremental state machine across different split points,
    // not only the one-shot parser path.
    let chunk_size = data.first().map_or(1, |byte| usize::from(*byte % 32) + 1);
    let mut capsules = CapsuleDecoder::with_max_capsule_size(64 * 1024);
    let mut wire = Vec::new();
    let mut roundtrip = CapsuleDecoder::with_max_capsule_size(64 * 1024);
    for chunk in data.chunks(chunk_size) {
        let Ok(frames) = capsules.decode(chunk) else {
            break;
        };
        for frame in frames {
            wire.clear();
            encoder::encode(&frame, &mut wire);
            assert_eq!(roundtrip.decode(&wire).unwrap(), [frame]);
        }
    }

    let mut datagrams = masque_wire::capsule::datagram::DatagramCapsules::new(64 * 1024);
    for chunk in data.chunks(chunk_size) {
        if datagrams.decode(chunk).is_err() {
            break;
        }
    }

    let mut ip = masque_wire::capsule::ip::IpCapsules::new(64 * 1024);
    let mut requests = masque_wire::capsule::ip::AddressRequests::default();
    for chunk in data.chunks(chunk_size) {
        let Ok(frames) = ip.decode(chunk) else {
            break;
        };
        for frame in frames {
            if let masque_wire::capsule::CapsuleFrame::AddressRequest(addresses) = frame {
                let _ = requests.respond(&addresses, &[]);
            }
        }
    }

    let mut udp_bind = masque_wire::capsule::udp_bind::UdpBindCapsules::new(64 * 1024);
    for chunk in data.chunks(chunk_size) {
        if udp_bind.decode(chunk).is_err() {
            break;
        }
    }
    let _ = masque_wire::udp_bind::decode_uncompressed_payload(data);
    let _ = masque_wire::udp_bind::parse_sf_boolean_value(data);

    if let Ok(text) = std::str::from_utf8(data) {
        let mut dns_query = Vec::new();
        let _ = dns::encode_query(0, text, dns::RecordType::A, &mut dns_query);
        let _ = dns::encode_query(0, text, dns::RecordType::Aaaa, &mut dns_query);
        let _ = masque_wire::uri::parse_connect_authority(text);
        let _ = masque_wire::uri::parse_udp_path(
            text,
            "/.well-known/masque/udp/{target_host}/{target_port}/",
        );
        let _ = masque_wire::uri::parse_udp_request_path(
            text,
            "/.well-known/masque/udp/{target_host}/{target_port}/",
        );
        let _ = masque_wire::udp_bind::parse_proxy_public_address(text);
        let _ = masque_wire::uri::parse_ip_path(text, "/.well-known/masque/ip/{target}/{ipproto}/");
        let _ = masque_wire::uri::parse_ip_path(text, "/vpn{?target,ipproto}");
        let _ = masque_wire::uri::validate_ip_template(text);
        // An operator-provided template and a client-provided URI are separate
        // inputs. Exercise their interaction as well as each parser alone.
        if let Some((template, path)) = text.split_once('\n') {
            let _ = masque_wire::uri::parse_ip_path(path, template);
        }
    }
});
