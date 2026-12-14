//! HTTP/3 shard lifecycle operations.

use super::*;
use crate::connection::streams::PendingIpResponse;
use crate::tunnel::ip::IpTunnel;
use crate::tunnel::tcp::PendingTcpTunnel;
use crate::tunnel::tcp::TcpTunnel;
use crate::tunnel::udp::PendingUdpTunnel;
use crate::tunnel::udp::UdpTunnel;

/// Close an idle stream before releasing the tunnel. If the empty DATA frame
/// carrying FIN is blocked, RESET_STREAM closes the response without credit.
fn close_idle_stream(
    quic: &mut crate::connection::ServerQuic,
    h3: Option<&mut quiche::h3::Connection>,
    stream_id: u64,
    reset: bool,
) {
    if !reset && h3.is_some_and(|h3| h3.send_body(quic, stream_id, b"", true).is_ok()) {
        // The response FIN only ends one half of a bidirectional stream.
        let _ = quic.stream_shutdown(
            stream_id,
            quiche::Shutdown::Read,
            quiche::h3::WireErrorCode::NoError as u64,
        );
    } else {
        let code = quiche::h3::WireErrorCode::RequestCancelled as u64;
        let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Read, code);
        let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Write, code);
    }
}

impl Shard {
    /// Close tunnels that have been idle too long.
    /// Disconnect connections whose roster entry was removed or changed.
    ///
    /// A revoked client keeping its tunnel until it happens to reconnect would
    /// make revocation meaningless, so the connection is closed rather than
    /// merely barred from opening new streams. An entry that was edited counts
    /// as revoked too: its pinned addresses were decided at setup time, so the
    /// client has to come back to pick up the new ones.
    pub(super) fn enforce_roster(&mut self) {
        let Some(roster) = self.client_certs.as_ref() else {
            return;
        };
        let current = roster.load();

        let mut revoked = Vec::new();
        for (conn_id, client) in &self.connections {
            let Some(identity) = client.identity.as_deref() else {
                continue;
            };
            if !current.still_authorizes(identity) {
                info!(client = %identity.name, "disconnecting client removed from the roster");
                revoked.push(*conn_id);
            }
        }

        for conn_id in revoked {
            if let Some(client) = self.connections.get_mut(&conn_id) {
                // A local close; the teardown that frees addresses and routes
                // runs from the normal closed-connection path.
                let _ = client.quic.close(true, 0x0100, b"revoked");
                self.dirty.mark(client.index);
            }
        }
    }

    /// Disconnect any pending or established HTTP/3 streams whose Basic user
    /// was disabled, removed, had credentials rotated, or had policy modified.
    pub(super) fn enforce_basic_accounts(&mut self) {
        let Some(auth) = self.auth.as_ref() else {
            return;
        };
        let current = auth.load();
        let code = quiche::h3::WireErrorCode::RequestCancelled as u64;
        let mut revoked_ip_tunnels = Vec::new();
        let dirty = &mut self.dirty;

        for (conn_id, client) in &mut self.connections {
            let mut revoked_streams = Vec::new();
            let is_revoked = |acct: Option<&Arc<crate::auth::BasicAccount>>| {
                acct.is_some_and(|account| !current.still_authorizes(account))
            };

            client
                .streams
                .retain::<PendingTcpTunnel>(|stream_id, tunnel| {
                    if is_revoked(tunnel.basic_account.as_ref()) {
                        revoked_streams.push(*stream_id);
                        false
                    } else {
                        true
                    }
                });
            client.streams.retain::<TcpTunnel>(|stream_id, tunnel| {
                if is_revoked(tunnel.basic_account.as_ref()) {
                    revoked_streams.push(*stream_id);
                    false
                } else {
                    true
                }
            });
            client
                .streams
                .retain::<PendingUdpTunnel>(|stream_id, tunnel| {
                    if is_revoked(tunnel.basic_account.as_ref()) {
                        revoked_streams.push(*stream_id);
                        false
                    } else {
                        true
                    }
                });
            client.streams.retain::<UdpTunnel>(|stream_id, tunnel| {
                if is_revoked(tunnel.basic_account.as_ref()) {
                    revoked_streams.push(*stream_id);
                    false
                } else {
                    true
                }
            });
            client
                .streams
                .retain::<PendingIpResponse>(|stream_id, pending| {
                    if is_revoked(pending.basic_account.as_ref()) {
                        revoked_streams.push(*stream_id);
                        false
                    } else {
                        true
                    }
                });
            for (stream_id, tunnel) in client.streams.rows::<IpTunnel>() {
                if is_revoked(tunnel.basic_account.as_ref()) {
                    revoked_streams.push(*stream_id);
                    revoked_ip_tunnels.push((*conn_id, *stream_id));
                }
            }

            if !revoked_streams.is_empty() {
                for stream_id in revoked_streams {
                    let _ = client
                        .quic
                        .stream_shutdown(stream_id, quiche::Shutdown::Read, code);
                    let _ = client
                        .quic
                        .stream_shutdown(stream_id, quiche::Shutdown::Write, code);
                    client.tcp_read_resumes.remove(&stream_id);
                    client.request_datagrams.remove(&stream_id);
                    client.pending_error_responses.remove(stream_id);
                    client.remove_capsule_stream(stream_id);
                }
                dirty.mark(*conn_id);
            }
        }

        for (conn_id, stream_id) in revoked_ip_tunnels {
            if let Some(client) = self.connections.get_mut(&conn_id) {
                Self::teardown_ip_tunnel(&self.shared, client, stream_id, conn_id);
            }
        }
    }

    pub(super) fn cleanup_idle_tunnels(&mut self) {
        let now = Instant::now();
        let mtu_policy = self.ipv6_mtu_policy();
        let shared = &self.shared;
        let server = &self.config.server;
        let timeout = Duration::from_secs(server.idle_timeout_secs);
        let tcp_timeout = server.tcp_tunnel_idle_timeout();
        let udp_timeout = crate::tunnel::udp::udp_idle_timeout(server.udp_tunnel_idle_timeout());
        let ip_timeout = server.ip_tunnel_idle_timeout();
        // Collect idle IP tunnel info so we can clean up after the loop.
        let mut idle_ip_tunnels = Vec::new();
        let dirty = &mut self.dirty;

        for (conn_id, client) in &mut self.connections {
            if mtu_policy.discover_pmtu
                && client.poll_migrated_path_probe(
                    mtu_policy.pmtud_max_probes,
                    mtu_policy.probe_timeout,
                    now,
                )
            {
                dirty.mark(client.index);
            }
            if Self::enforce_ipv6_min_datagram_mtu(shared, client, mtu_policy, now) {
                dirty.mark(client.index);
            }
            if client
                .pending_error_responses
                .expire(&mut client.quic, now, timeout)
            {
                dirty.mark(client.index);
            }
            let expired_ip: Vec<u64> = client
                .streams
                .rows::<PendingIpResponse>()
                .iter()
                .filter_map(|(stream, pending)| {
                    (now.saturating_duration_since(pending.started) > timeout).then_some(*stream)
                })
                .collect();
            for stream in expired_ip {
                client.streams.remove::<PendingIpResponse>(&stream);
                let code = quiche::h3::WireErrorCode::RequestCancelled as u64;
                let _ = client
                    .quic
                    .stream_shutdown(stream, quiche::Shutdown::Read, code);
                let _ = client
                    .quic
                    .stream_shutdown(stream, quiche::Shutdown::Write, code);
                dirty.mark(client.index);
            }
            // Borrow the fields separately so the tunnel maps can be walked
            // while still writing to the same connection's H3 stream.
            let ClientConnection {
                quic,
                streams,
                h3,
                pending_error_responses,
                capsule_streams,
                index,
                ..
            } = client;

            // Closing a tunnel writes a response or a FIN to the connection,
            // so it has to be driven afterwards to put those on the wire.
            let mut wrote = false;

            // Pending connects are bounded by their connect timeout, but the
            // idle sweep is also a final guard if a resolver stalls.
            streams.retain::<PendingTcpTunnel>(|stream_id, tunnel| {
                if !tunnel.is_idle_at(now, timeout) {
                    return true;
                }
                info!(stream_id, "closing idle pending TCP tunnel");
                if tunnel.connected.is_some() {
                    let error = quiche::h3::WireErrorCode::RequestCancelled as u64;
                    let _ = quic.stream_shutdown(*stream_id, quiche::Shutdown::Read, error);
                    let _ = quic.stream_shutdown(*stream_id, quiche::Shutdown::Write, error);
                    wrote = true;
                    return false;
                }
                if let Some(h3) = h3.as_mut() {
                    Self::send_error_response(h3, quic, pending_error_responses, *stream_id, 504);
                    wrote = true;
                }
                false
            });

            streams.retain::<PendingUdpTunnel>(|stream_id, tunnel| {
                if !tunnel.is_idle_at(now, timeout) {
                    return true;
                }
                info!(stream_id, "closing idle pending UDP tunnel");
                if tunnel.prepared.is_some() {
                    let error = quiche::h3::WireErrorCode::RequestCancelled as u64;
                    let _ = quic.stream_shutdown(*stream_id, quiche::Shutdown::Read, error);
                    let _ = quic.stream_shutdown(*stream_id, quiche::Shutdown::Write, error);
                    wrote = true;
                    return false;
                }
                if let Some(h3) = h3.as_mut() {
                    Self::send_error_response(h3, quic, pending_error_responses, *stream_id, 504);
                    wrote = true;
                }
                false
            });

            streams.retain::<TcpTunnel>(|stream_id, tunnel| {
                if !tunnel.is_idle_at(now, tcp_timeout) {
                    return true;
                }
                info!(stream_id, "closing idle TCP tunnel");
                close_idle_stream(quic, h3.as_mut(), *stream_id, false);
                wrote = true;
                false
            });

            // UDP tunnels: dropping the tunnel aborts its receive task.
            streams.retain::<UdpTunnel>(|stream_id, tunnel| {
                let drain_expired = capsule_streams
                    .get(stream_id)
                    .and_then(|stream| stream.drain_expired(now, timeout));
                if !drain_expired.unwrap_or_else(|| tunnel.is_idle_at(now, udp_timeout)) {
                    return true;
                }
                info!(stream_id, "closing idle UDP tunnel");
                let reset = drain_expired == Some(true)
                    || capsule_streams
                        .get(stream_id)
                        .is_some_and(capsules::CapsuleStream::has_partial_output);
                close_idle_stream(quic, h3.as_mut(), *stream_id, reset);
                wrote = true;
                false
            });

            // IP tunnels also need pool and route cleanup, which needs
            // `&mut self`, so only signal the close here and tear down below.
            for (stream_id, tunnel) in streams.rows::<IpTunnel>().iter() {
                // Native datagrams can still arrive after stream FIN. They
                // must not renew the deadline for a blocked control reply.
                let drain_expired = capsule_streams
                    .get(stream_id)
                    .and_then(|stream| stream.drain_expired(now, timeout));
                if !drain_expired.unwrap_or_else(|| tunnel.is_idle_at(now, ip_timeout)) {
                    continue;
                }
                info!(stream_id, "closing idle IP tunnel");
                let reset = drain_expired == Some(true)
                    || capsule_streams
                        .get(stream_id)
                        .is_some_and(capsules::CapsuleStream::has_partial_output);
                close_idle_stream(quic, h3.as_mut(), *stream_id, reset);
                wrote = true;
                idle_ip_tunnels.push((*conn_id, *stream_id));
            }

            if wrote {
                dirty.mark(*index);
            }
            let closed: Vec<_> = client
                .capsule_streams
                .keys()
                .copied()
                .filter(|id| {
                    !client.streams.get::<UdpTunnel>(id).is_some()
                        && !client.streams.get::<IpTunnel>(id).is_some()
                })
                .collect();
            for stream_id in closed {
                client.remove_capsule_stream(stream_id);
            }
        }

        // Now tear down idle IP tunnels (needs &mut self fields).
        for (conn_id, stream_id) in idle_ip_tunnels {
            if let Some(client) = self.connections.get_mut(&conn_id) {
                Self::teardown_ip_tunnel(&self.shared, client, stream_id, conn_id);
            }
        }
    }
}
