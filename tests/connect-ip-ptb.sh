#!/usr/bin/env bash
# Verify real Linux TUN reverse ICMP PTB delivery across HTTP/2, HTTP/3 Capsule,
# HTTP/3 DATAGRAM (Tokio), and HTTP/3 DATAGRAM (io_uring) with default accept_local=0.
set -euo pipefail
cd "$(dirname "$0")/.."
[ "$(id -u)" = 0 ] || { echo 'root is required for an isolated TUN namespace' >&2; exit 2; }
if [ "${1:-}" = --inside ]; then
    ip link set lo up
    ip addr add 198.51.100.1/32 dev lo
    ip -6 addr add 2001:db8::1/128 dev lo
    exec "$2" "$3" --ignored --exact --nocapture
fi
bin="${MASQUE_TEST_BIN_DIR:?set MASQUE_TEST_BIN_DIR to the compiled test executables}"
for offload in 0 1; do
    unshare --net -- env MASQUE_TEST_NETNS=1 MASQUE_IP_TEST_TUN_OFFLOAD="$offload" \
        bash "$0" --inside "$bin/http2_connect" ip_ptb::http2_reverse_icmp_ptb_delivers_with_default_accept_local_zero
    for name in \
        ip_ptb::http3_capsule_reverse_and_forward_icmp_ptb_delivers_with_default_accept_local_zero \
        ip_ptb::http3_datagram_tokio_reverse_icmp_ptb_delivers_with_default_accept_local_zero \
        ip_ptb::http3_datagram_io_uring_reverse_icmp_ptb_delivers_with_default_accept_local_zero \
        ip_ptb::http3_datagram_tokio_migrated_intermediate_mtu_burst_delivers_all_packets \
        ip_ptb::http3_datagram_io_uring_migrated_intermediate_mtu_burst_delivers_all_packets; do
        unshare --net -- env MASQUE_TEST_NETNS=1 MASQUE_IP_TEST_TUN_OFFLOAD="$offload" \
            bash "$0" --inside "$bin/client_cert_connect_ip" "$name"
    done
done
