//! CONNECT-UDP Bind (`draft-ietf-masque-connect-udp-listen`) socket setup and
//! active tunnel state.

#[path = "udp_bind/state.rs"]
pub mod state;

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::task::JoinHandle;
use tracing::warn;

use crate::capsule::{CompressionAssign, CompressionTarget};
use crate::net::target_udp;
use crate::policy::TargetPolicy;
use crate::uri::{UdpRequestTarget, UdpTarget, UriError};
use crate::wire_udp_bind::SfBooleanHeader;

use super::resolver::TargetResolver;
use super::target::{TargetSetupFailure, resolve_allowed};
use state::{
    AssignInput, AssignTarget, BindFamilyError, BindSocketPlan, DEFAULT_BIND_MAX_CONTEXTS,
    HeaderBoolState, MAX_SEEN_CLIENT_CONTEXT_IDS, UdpBindContextTable,
    UdpRequestMode as GenericUdpRequestMode, UriTargetKind, canonical_socket_addr,
    classify_udp_request as classify_state_request, is_valid_unicast_udp_peer,
    select_bind_families,
};

pub(crate) type UdpRequestMode = GenericUdpRequestMode<UdpTarget>;

pub(crate) fn header_bool_from_wire(header: SfBooleanHeader) -> HeaderBoolState {
    match header {
        SfBooleanHeader::Absent => HeaderBoolState::Absent,
        SfBooleanHeader::True => HeaderBoolState::True,
        SfBooleanHeader::False => HeaderBoolState::False,
        SfBooleanHeader::Invalid => HeaderBoolState::Invalid,
    }
}

pub(crate) fn assign_input_from_wire(assign: CompressionAssign) -> AssignInput {
    AssignInput {
        context_id: assign.context_id,
        target: match assign.target {
            CompressionTarget::Uncompressed => AssignTarget::Uncompressed,
            CompressionTarget::V4(ip, port) => AssignTarget::V4(ip, port),
            CompressionTarget::V6(ip, port) => AssignTarget::V6(ip, port),
        },
    }
}

pub(crate) fn classify_wire_udp_request(
    target: Result<UdpRequestTarget, UriError>,
    connect_udp_bind: SfBooleanHeader,
    capsule_protocol: SfBooleanHeader,
    require_capsule_protocol: bool,
    enable_bind: bool,
) -> Result<UdpRequestMode, u16> {
    let target = match target {
        Ok(UdpRequestTarget::Wildcard) => UriTargetKind::Wildcard,
        Ok(UdpRequestTarget::Target(t)) => UriTargetKind::Concrete(t),
        Err(_) => UriTargetKind::Invalid,
    };
    classify_state_request(
        target,
        header_bool_from_wire(connect_udp_bind),
        header_bool_from_wire(capsule_protocol),
        require_capsule_protocol,
        enable_bind,
    )
}

/// Parameters supplied by shard / listener configuration for bound UDP setup.
#[derive(Debug, Clone)]
pub(crate) struct BoundUdpConfig {
    pub(crate) listener_ip: IpAddr,
    pub(crate) public_addresses: Vec<IpAddr>,
    pub(crate) local_addresses: Vec<IpAddr>,
    pub(crate) max_contexts: usize,
}

impl Default for BoundUdpConfig {
    fn default() -> Self {
        Self {
            listener_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            public_addresses: Vec::new(),
            local_addresses: Vec::new(),
            max_contexts: DEFAULT_BIND_MAX_CONTEXTS,
        }
    }
}

/// Prepared bound UDP target socket(s) and negotiated response metadata, ready
/// to install after sending HTTP `200`.
pub(crate) struct BoundUdpTarget {
    pub(crate) v4: Option<std::net::UdpSocket>,
    pub(crate) v6: Option<std::net::UdpSocket>,
    pub(crate) public_addresses: Vec<SocketAddr>,
    pub(crate) initial_context_zero: Option<SocketAddr>,
    pub(crate) policy: TargetPolicy,
    pub(crate) max_contexts: usize,
}

/// Non-fallible descriptor set prepared before sending HTTP/3 `200`.
pub(crate) struct PreparedHttp3BoundUdp {
    pub(crate) send_v4: Option<std::net::UdpSocket>,
    pub(crate) recv_v4: Option<tokio::net::UdpSocket>,
    pub(crate) send_v6: Option<std::net::UdpSocket>,
    pub(crate) recv_v6: Option<tokio::net::UdpSocket>,
    pub(crate) public_addresses: Vec<SocketAddr>,
    pub(crate) initial_context_zero: Option<SocketAddr>,
    pub(crate) policy: TargetPolicy,
    pub(crate) max_contexts: usize,
}

/// Tokio-ready descriptor set prepared before sending HTTP/2 `200`.
pub(crate) struct PreparedHttp2BoundUdp {
    pub(crate) send_v4: Option<tokio::net::UdpSocket>,
    pub(crate) recv_v4: Option<tokio::net::UdpSocket>,
    pub(crate) send_v6: Option<tokio::net::UdpSocket>,
    pub(crate) recv_v6: Option<tokio::net::UdpSocket>,
    pub(crate) public_addresses: Vec<SocketAddr>,
    pub(crate) initial_context_zero: Option<SocketAddr>,
    pub(crate) policy: TargetPolicy,
    pub(crate) max_contexts: usize,
}

fn split_bound_socket(
    std_sock: Option<std::net::UdpSocket>,
) -> io::Result<(Option<std::net::UdpSocket>, Option<tokio::net::UdpSocket>)> {
    let Some(std_sock) = std_sock else {
        return Ok((None, None));
    };
    let recv_clone = std_sock.try_clone()?;
    recv_clone.set_nonblocking(true)?;
    let recv_tokio = tokio::net::UdpSocket::from_std(recv_clone)?;
    Ok((Some(std_sock), Some(recv_tokio)))
}

impl BoundUdpTarget {
    pub(crate) fn into_http3(self) -> io::Result<PreparedHttp3BoundUdp> {
        let (send_v4, recv_v4) = split_bound_socket(self.v4)?;
        let (send_v6, recv_v6) = split_bound_socket(self.v6)?;
        Ok(PreparedHttp3BoundUdp {
            send_v4,
            recv_v4,
            send_v6,
            recv_v6,
            public_addresses: self.public_addresses,
            initial_context_zero: self.initial_context_zero,
            policy: self.policy,
            max_contexts: self.max_contexts,
        })
    }

    pub(crate) fn into_http2(self) -> io::Result<PreparedHttp2BoundUdp> {
        let h3 = self.into_http3()?;
        let send_v4 = h3
            .send_v4
            .map(tokio::net::UdpSocket::from_std)
            .transpose()?;
        let send_v6 = h3
            .send_v6
            .map(tokio::net::UdpSocket::from_std)
            .transpose()?;
        Ok(PreparedHttp2BoundUdp {
            send_v4,
            recv_v4: h3.recv_v4,
            send_v6,
            recv_v6: h3.recv_v6,
            public_addresses: h3.public_addresses,
            initial_context_zero: h3.initial_context_zero,
            policy: h3.policy,
            max_contexts: h3.max_contexts,
        })
    }
}

/// Active state owned by an established bound UDP tunnel (shared logic with H3;
/// HTTP/2 manages its own receive tasks alongside the mutex-protected table).
pub(crate) struct BoundUdpTunnelState {
    send_v4: Option<Arc<std::net::UdpSocket>>,
    send_v6: Option<Arc<std::net::UdpSocket>>,
    recv_tasks: Vec<JoinHandle<()>>,
    pub(crate) policy: TargetPolicy,
    pub(crate) contexts: UdpBindContextTable,
}

impl BoundUdpTunnelState {
    pub(crate) fn new(
        send_v4: Option<Arc<std::net::UdpSocket>>,
        send_v6: Option<Arc<std::net::UdpSocket>>,
        recv_tasks: Vec<JoinHandle<()>>,
        policy: TargetPolicy,
        initial_context_zero: Option<SocketAddr>,
        max_contexts: usize,
    ) -> Self {
        Self {
            send_v4,
            send_v6,
            recv_tasks,
            policy,
            contexts: UdpBindContextTable::new(
                initial_context_zero,
                max_contexts,
                MAX_SEEN_CLIENT_CONTEXT_IDS,
            ),
        }
    }

    pub(crate) fn supports_family(&self, is_ipv4: bool) -> bool {
        if is_ipv4 {
            self.send_v4.is_some()
        } else {
            self.send_v6.is_some()
        }
    }

    /// Non-blocking outbound UDP send to `peer` using the matching bound socket.
    pub(crate) fn try_send_to(&self, peer: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let socket = if peer.is_ipv4() {
            self.send_v4.as_ref()
        } else {
            self.send_v6.as_ref()
        };
        let Some(socket) = socket else {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "bound UDP socket for target address family unavailable",
            ));
        };
        let sent = socket.send_to(payload, peer)?;
        if sent != payload.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial bound UDP datagram send",
            ));
        }
        Ok(())
    }
}

impl Drop for BoundUdpTunnelState {
    fn drop(&mut self) {
        for task in self.recv_tasks.drain(..) {
            task.abort();
        }
    }
}

fn bind_nonblocking_udp(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let socket = match addr {
        SocketAddr::V4(v4) => {
            let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
            sock.bind(&SocketAddr::V4(v4).into())?;
            std::net::UdpSocket::from(sock)
        }
        SocketAddr::V6(v6) => {
            let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
            sock.set_only_v6(true)?;
            sock.bind(&SocketAddr::V6(v6).into())?;
            std::net::UdpSocket::from(sock)
        }
    };
    target_udp::prevent_fragmentation(&socket, addr.is_ipv4())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Bind an unconnected UDP socket for a selected address-family plan (`draft-ietf-masque-connect-udp-listen` §7),
/// disabling IP fragmentation per RFC 9298.
pub(crate) fn open_bound_udp_socket(
    plan: BindSocketPlan<IpAddr>,
    unspecified: IpAddr,
) -> io::Result<std::net::UdpSocket> {
    match plan {
        BindSocketPlan::StrictLocal(ip) | BindSocketPlan::ExplicitNat { local: ip, .. } => {
            bind_nonblocking_udp(SocketAddr::new(ip, 0))
        }
        BindSocketPlan::PublicWithNatFallback {
            advertised,
            nat_fallback,
        } => match bind_nonblocking_udp(SocketAddr::new(advertised, 0)) {
            Ok(sock) => Ok(sock),
            Err(err) if err.kind() == io::ErrorKind::AddrNotAvailable => {
                bind_nonblocking_udp(SocketAddr::new(nat_fallback.unwrap_or(unspecified), 0))
            }
            Err(err) => Err(err),
        },
    }
}

fn split_configured_addresses(addrs: &[IpAddr]) -> (Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let mut v4 = None;
    let mut v6 = None;
    for ip in addrs {
        match ip.to_canonical() {
            IpAddr::V4(addr) if v4.is_none() => v4 = Some(addr),
            IpAddr::V6(addr) if v6.is_none() => v6 = Some(addr),
            _ => {}
        }
    }
    (v4, v6)
}

/// Open bound UDP socket(s) and determine `Proxy-Public-Address` entries.
pub(crate) async fn setup_bound_udp_target(
    mode: &UdpRequestMode,
    policy: &TargetPolicy,
    bind_config: &BoundUdpConfig,
    timeout: Duration,
    resolver: &TargetResolver,
) -> Result<BoundUdpTarget, TargetSetupFailure> {
    let (configured_v4, configured_v6) = split_configured_addresses(&bind_config.public_addresses);
    let (local_v4, local_v6) = split_configured_addresses(&bind_config.local_addresses);
    let families = select_bind_families(
        configured_v4,
        configured_v6,
        local_v4,
        local_v6,
        bind_config.listener_ip,
        policy.allows_any_v4(),
        policy.allows_any_native_v6(),
    )
    .map_err(|err| match err {
        BindFamilyError::PolicyDenied => TargetSetupFailure {
            status: 403,
            proxy_status: Some("destination_ip_prohibited"),
            reason: "bound UDP target families denied by policy".into(),
        },
        BindFamilyError::NoAdvertisedAddress => TargetSetupFailure {
            status: 503,
            proxy_status: Some("proxy_internal_error"),
            reason: "no non-unspecified Proxy-Public-Address available for allowed UDP families"
                .into(),
        },
    })?;

    let initial_context_zero = match mode {
        UdpRequestMode::BoundWildcard => None,
        UdpRequestMode::BoundTarget(UdpTarget { host, port }) => {
            let deadline = tokio::time::Instant::now() + timeout;
            let resolved = resolve_allowed(host, *port, policy, deadline, resolver).await?;
            let chosen = resolved
                .into_addresses()
                .into_iter()
                .map(canonical_socket_addr)
                .filter(|addr| is_valid_unicast_udp_peer(*addr))
                .find(|addr| {
                    if addr.is_ipv4() {
                        families.ipv4.is_some()
                    } else {
                        families.ipv6.is_some()
                    }
                })
                .ok_or_else(|| TargetSetupFailure {
                    status: 502,
                    proxy_status: Some("destination_ip_unroutable"),
                    reason: "initial bound UDP target family has no advertised public address"
                        .into(),
                })?;
            Some(chosen)
        }
        UdpRequestMode::Connected(_) => {
            unreachable!("setup_bound_udp_target called for non-bound UDP request")
        }
    };

    let mut v4_sock = None;
    let mut v6_sock = None;
    let mut public_addresses = Vec::with_capacity(2);
    let mut last_error = None;

    if let Some(plan_v4) = families.ipv4 {
        let ip_plan = match plan_v4 {
            BindSocketPlan::StrictLocal(ip) => BindSocketPlan::StrictLocal(IpAddr::V4(ip)),
            BindSocketPlan::ExplicitNat { local, advertised } => BindSocketPlan::ExplicitNat {
                local: IpAddr::V4(local),
                advertised: IpAddr::V4(advertised),
            },
            BindSocketPlan::PublicWithNatFallback {
                advertised,
                nat_fallback,
            } => BindSocketPlan::PublicWithNatFallback {
                advertised: IpAddr::V4(advertised),
                nat_fallback: nat_fallback.map(IpAddr::V4),
            },
        };
        match open_bound_udp_socket(ip_plan, IpAddr::V4(Ipv4Addr::UNSPECIFIED)) {
            Ok(sock) => {
                let port = sock
                    .local_addr()
                    .map_err(|err| TargetSetupFailure::connect("UDP bind", err))?
                    .port();
                public_addresses.push(SocketAddr::V4(SocketAddrV4::new(
                    plan_v4.advertised(),
                    port,
                )));
                v4_sock = Some(sock);
            }
            Err(err) => {
                if initial_context_zero.is_some_and(|addr| addr.is_ipv4()) {
                    return Err(TargetSetupFailure::connect("UDP bind", err));
                }
                warn!(%err, "failed to bind IPv4 socket for CONNECT-UDP Bind");
                last_error = Some(err);
            }
        }
    }

    if let Some(plan_v6) = families.ipv6 {
        let ip_plan = match plan_v6 {
            BindSocketPlan::StrictLocal(ip) => BindSocketPlan::StrictLocal(IpAddr::V6(ip)),
            BindSocketPlan::ExplicitNat { local, advertised } => BindSocketPlan::ExplicitNat {
                local: IpAddr::V6(local),
                advertised: IpAddr::V6(advertised),
            },
            BindSocketPlan::PublicWithNatFallback {
                advertised,
                nat_fallback,
            } => BindSocketPlan::PublicWithNatFallback {
                advertised: IpAddr::V6(advertised),
                nat_fallback: nat_fallback.map(IpAddr::V6),
            },
        };
        match open_bound_udp_socket(ip_plan, IpAddr::V6(Ipv6Addr::UNSPECIFIED)) {
            Ok(sock) => {
                let port = sock
                    .local_addr()
                    .map_err(|err| TargetSetupFailure::connect("UDP bind", err))?
                    .port();
                public_addresses.push(SocketAddr::V6(SocketAddrV6::new(
                    plan_v6.advertised(),
                    port,
                    0,
                    0,
                )));
                v6_sock = Some(sock);
            }
            Err(err) => {
                if initial_context_zero.is_some_and(|addr| addr.is_ipv6()) {
                    return Err(TargetSetupFailure::connect("UDP bind", err));
                }
                warn!(%err, "failed to bind IPv6 socket for CONNECT-UDP Bind");
                last_error = Some(err);
            }
        }
    }

    if public_addresses.is_empty() {
        return Err(TargetSetupFailure::connect(
            "UDP bind",
            last_error.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "no UDP bind sockets could be opened",
                )
            }),
        ));
    }

    Ok(BoundUdpTarget {
        v4: v4_sock,
        v6: v6_sock,
        public_addresses,
        initial_context_zero,
        policy: policy.clone(),
        max_contexts: bind_config.max_contexts,
    })
}
