//! CONNECT request classification, authentication precheck, and dispatch.

use std::sync::Arc;

use tracing::{debug, info, warn};

use crate::account::{AccountPolicy, ProxyProtocol};
use crate::auth::{AuthPrecheck, BasicAccount, BasicCredential, SharedBasicAuthenticator};
use crate::client_identity::ClientIdentity;
use crate::config::ServerConfig;
use crate::policy::TargetPolicy;
use crate::tunnel::ip_scope::ConnectIpScope;
use crate::tunnel::udp_bind::{UdpRequestMode, classify_wire_udp_request};
use crate::uri;
use crate::wire_udp_bind::SfBooleanHeader;

use super::{Shard, request_headers::RequestHeaders};

/// The target of a CONNECT request, held while its credentials are verified.
#[derive(Debug)]
pub(super) enum ConnectRequest {
    Tcp {
        authority: String,
    },
    Udp {
        path: String,
        connect_udp_bind: SfBooleanHeader,
        capsule_protocol: SfBooleanHeader,
    },
    Ip {
        path: String,
        standard: bool,
        valid_pseudo_headers: bool,
    },
}

/// A prechecked CONNECT request whose password still has to be verified.
pub(super) struct PendingAuth {
    pub(super) stream_id: u64,
    pub(super) credential: Arc<BasicCredential>,
    pub(super) password: zeroize::Zeroizing<Vec<u8>>,
    pub(super) request: ConnectRequest,
}

/// Tunnel work created while request headers are processed.
///
/// Setup itself runs after the HTTP/3 connection borrow is released.
#[derive(Default)]
pub(super) struct PendingConnectSetups {
    pub(super) tcp: Vec<(u64, uri::TcpTarget, Option<Arc<BasicAccount>>)>,
    pub(super) udp: Vec<(
        u64,
        UdpRequestMode,
        crate::datagram::DatagramHeader,
        Option<Arc<BasicAccount>>,
    )>,
    pub(super) ip: Vec<(u64, ConnectIpScope, Option<Arc<BasicAccount>>)>,
}

impl PendingConnectSetups {
    pub(super) fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty() && self.ip.is_empty()
    }
}

/// Whether `protocol` names CONNECT-IP according to the configured list.
///
/// RFC 9484 registers `connect-ip`. Deployed configurations can also accept
/// the legacy `cf-connect-ip` identifier. The value is
/// compared case-sensitively: `:protocol` is a registered token, not a header
/// name.
///
/// An empty `protocol` never matches, however the list is configured, because
/// that is a standard CONNECT and belongs to the TCP path.
pub(super) fn accepts_connect_ip(configured: &[String], protocol: &[u8]) -> bool {
    !protocol.is_empty()
        && configured
            .iter()
            .any(|accepted| accepted.as_bytes() == protocol)
}

/// Classify the transport-neutral semantics of one header block.
///
/// HTTP/2 and HTTP/3 encode their pseudo-headers differently in memory, but
/// the supported CONNECT methods and feature gates must stay identical.
pub(super) fn classify_connect_request(
    method: &[u8],
    protocol: &[u8],
    authority: &[u8],
    path: &[u8],
    scheme: &[u8],
    config: &ServerConfig,
) -> Option<ConnectRequest> {
    if method != b"CONNECT" {
        return None;
    }

    if protocol.is_empty() && config.tcp_proxy.enabled {
        Some(ConnectRequest::Tcp {
            authority: String::from_utf8_lossy(authority).into_owned(),
        })
    } else if protocol == b"connect-udp" && config.udp_proxy.enabled {
        Some(ConnectRequest::Udp {
            path: String::from_utf8_lossy(path).into_owned(),
            connect_udp_bind: SfBooleanHeader::Absent,
            capsule_protocol: SfBooleanHeader::Absent,
        })
    } else if config.ip_proxy.enabled
        && accepts_connect_ip(&config.ip_proxy.connect_protocols, protocol)
    {
        Some(ConnectRequest::Ip {
            path: String::from_utf8_lossy(path).into_owned(),
            standard: protocol == b"connect-ip",
            valid_pseudo_headers: !authority.is_empty() && !scheme.is_empty() && !path.is_empty(),
        })
    } else {
        None
    }
}

/// Validate only after authentication, before address allocation or a 2xx.
pub(super) fn prepare_connect_ip(
    path: &str,
    standard: bool,
    valid_pseudo_headers: bool,
    template: Option<&uri::ConnectIpTemplate>,
    ip_policy: &TargetPolicy,
) -> Result<ConnectIpScope, u16> {
    if !standard {
        // Preserve deployed cf-connect-ip and explicitly configured aliases.
        let scope = ConnectIpScope::unscoped();
        if ip_policy.is_narrowed() && !scope.has_allowed_routes(ip_policy) {
            return Err(403);
        }
        return Ok(scope);
    }
    if !valid_pseudo_headers {
        return Err(400);
    }
    let uri_target = template.ok_or(400u16)?.capture(path).map_err(|_| 400u16)?;
    let scope = ConnectIpScope::from_uri_target(&uri_target).map_err(|_| 501u16)?;
    if (scope.is_scoped() || ip_policy.is_narrowed()) && !scope.has_allowed_routes(ip_policy) {
        return Err(403);
    }
    Ok(scope)
}

/// Shared request dependencies passed together to keep dispatch APIs focused.
pub(super) struct RequestContext<'a> {
    pub(super) metrics: &'a crate::metrics::ShardMetrics,
    pub(super) shared: &'a super::Shared,
    pub(super) auth: Option<&'a SharedBasicAuthenticator>,
    pub(super) identity: Option<&'a ClientIdentity>,
    pub(super) first_auth_deadline: &'a mut Option<std::time::Instant>,
    pub(super) enable_udp_bind: bool,
}

impl Shard {
    /// Handle an incoming HTTP/3 request.
    pub(super) fn handle_request(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
        headers: Option<(RequestHeaders<'_>, Option<ConnectRequest>)>,
        context: &mut RequestContext<'_>,
        pending: &mut PendingConnectSetups,
    ) -> Option<PendingAuth> {
        let Some((headers, request)) = headers else {
            let code = quiche::h3::WireErrorCode::MessageError as u64;
            let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Read, code);
            let _ = quic.stream_shutdown(stream_id, quiche::Shutdown::Write, code);
            return None;
        };
        let method = headers.method.unwrap_or_default();
        let path = headers.path.unwrap_or_default();
        let protocol = headers.protocol.unwrap_or_default();
        let authority = headers.authority.unwrap_or_default();

        debug!(
            stream_id,
            method = %String::from_utf8_lossy(method),
            path = %String::from_utf8_lossy(path),
            protocol = %String::from_utf8_lossy(protocol),
            authority = %String::from_utf8_lossy(authority),
            "request received"
        );

        // Authenticate supported proxy requests before parsing their target
        // or allocating any tunnel resources. Duplicate credentials are
        // rejected rather than choosing one ambiguously.
        if let Some(request) = request {
            let Some(auth) = context.auth else {
                Self::dispatch_connect(
                    h3,
                    quic,
                    pending_errors,
                    stream_id,
                    &request,
                    None,
                    context,
                    pending,
                );
                return None;
            };

            // The cheap half runs here; only a well-formed request for the
            // configured user reaches the password hash, and that is
            // deliberately slow enough that it must not run on this thread.
            if headers.duplicate_basic_authorization {
                context.metrics.record_auth_failure();
                warn!(stream_id, "multiple Basic credential fields");
                Self::send_auth_rejection(h3, quic, pending_errors, stream_id);
                return None;
            }
            match auth.precheck(headers.basic_authorization) {
                AuthPrecheck::Authenticated(account) => {
                    // A long batch of header events can cross the deadline
                    // after the shard began polling it.
                    if context
                        .first_auth_deadline
                        .is_some_and(|deadline| std::time::Instant::now() >= deadline)
                    {
                        return None;
                    }
                    *context.first_auth_deadline = None;
                    context.metrics.record_auth_cache_hit();
                    context.metrics.record_auth_success();
                    Self::dispatch_connect(
                        h3,
                        quic,
                        pending_errors,
                        stream_id,
                        &request,
                        Some(account),
                        context,
                        pending,
                    );
                    return None;
                }
                AuthPrecheck::Rejected => {
                    context.metrics.record_auth_failure();
                    warn!(stream_id, "proxy authentication failed");
                    Self::send_auth_rejection(h3, quic, pending_errors, stream_id);
                    return None;
                }
                AuthPrecheck::NeedsVerify {
                    credential,
                    password,
                } => {
                    return Some(PendingAuth {
                        stream_id,
                        credential,
                        password,
                        request,
                    });
                }
            }
        }

        // Default: 404 for anything we don't handle.
        Self::send_error_response(h3, quic, pending_errors, stream_id, 404);
        None
    }

    /// Act on an authorized CONNECT request.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_connect(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
        request: &ConnectRequest,
        basic_account: Option<Arc<BasicAccount>>,
        context: &RequestContext<'_>,
        pending: &mut PendingConnectSetups,
    ) {
        let account_policy: Option<&AccountPolicy> = basic_account
            .as_deref()
            .map(|account| &account.policy)
            .or_else(|| context.identity.map(|identity| &identity.policy));
        let protocol = match request {
            ConnectRequest::Tcp { .. } => ProxyProtocol::Tcp,
            ConnectRequest::Udp { .. } => ProxyProtocol::Udp,
            ConnectRequest::Ip { .. } => ProxyProtocol::Ip,
        };
        if account_policy.is_some_and(|policy| !policy.allows_protocol(true, protocol)) {
            warn!(stream_id, ?protocol, "protocol disallowed for account");
            Self::send_error_response(h3, quic, pending_errors, stream_id, 403);
            return;
        }

        match request {
            ConnectRequest::Tcp { authority } => match uri::parse_connect_authority(authority) {
                Ok(target) => {
                    info!(
                        stream_id,
                        host = %target.host,
                        port = target.port,
                        "standard CONNECT"
                    );
                    pending.tcp.push((stream_id, target, basic_account));
                }
                Err(error) => {
                    warn!(stream_id, %error, "bad CONNECT authority");
                    Self::send_error_response(h3, quic, pending_errors, stream_id, 400);
                }
            },
            ConnectRequest::Udp {
                path,
                connect_udp_bind,
                capsule_protocol,
            } => {
                Self::handle_connect_udp(
                    h3,
                    quic,
                    pending_errors,
                    stream_id,
                    path,
                    *connect_udp_bind,
                    *capsule_protocol,
                    context.enable_udp_bind,
                    &context.shared.udp_template,
                    basic_account,
                    &mut pending.udp,
                );
            }
            ConnectRequest::Ip {
                path,
                standard,
                valid_pseudo_headers,
            } => {
                let effective_ip_policy = account_policy.map_or_else(
                    || context.shared.ip_policy.clone(),
                    |policy| policy.effective_ip_policy(&context.shared.ip_policy),
                );
                let scope = match prepare_connect_ip(
                    path,
                    *standard,
                    *valid_pseudo_headers,
                    context.shared.ip_template.as_ref(),
                    &effective_ip_policy,
                ) {
                    Ok(scope) => scope,
                    Err(status) => {
                        Self::send_error_response(h3, quic, pending_errors, stream_id, status);
                        return;
                    }
                };
                // Address allocation can fail (pool exhaustion, bad fixed
                // lease), so defer the response with the setup. Sending 200
                // here would make a later 503 both illegal and invisible to
                // the client.
                info!(stream_id, "CONNECT-IP request accepted for setup");
                pending.ip.push((stream_id, scope, basic_account));
            }
        }
    }

    /// Parse CONNECT-UDP and defer resolution, policy, and socket setup.
    ///
    /// The eventual setup result sends either the final error or the first
    /// `200`, so a failed target cannot leave an already-accepted stream.
    #[allow(clippy::too_many_arguments)]
    fn handle_connect_udp(
        h3: &mut quiche::h3::Connection,
        quic: &mut crate::connection::ServerQuic,
        pending_errors: &mut crate::connection::PendingErrorResponses,
        stream_id: u64,
        path: &str,
        connect_udp_bind: SfBooleanHeader,
        capsule_protocol: SfBooleanHeader,
        enable_bind: bool,
        template: &uri::ConnectUdpTemplate,
        basic_account: Option<Arc<BasicAccount>>,
        pending_udp_setups: &mut Vec<(
            u64,
            UdpRequestMode,
            crate::datagram::DatagramHeader,
            Option<Arc<BasicAccount>>,
        )>,
    ) {
        let mode = match classify_wire_udp_request(
            template.capture_request(path),
            connect_udp_bind,
            capsule_protocol,
            false,
            enable_bind,
        ) {
            Ok(mode) => mode,
            Err(status) => {
                warn!(stream_id, status, "rejected CONNECT-UDP request");
                Self::send_error_response(h3, quic, pending_errors, stream_id, status);
                return;
            }
        };

        match &mode {
            UdpRequestMode::Connected(target) => {
                info!(stream_id, host = %target.host, port = target.port, "CONNECT-UDP");
            }
            UdpRequestMode::BoundWildcard => {
                info!(stream_id, "CONNECT-UDP Bind (*/*)");
            }
            UdpRequestMode::BoundTarget(target) => {
                info!(
                    stream_id,
                    host = %target.host,
                    port = target.port,
                    "CONNECT-UDP Bind"
                );
            }
        }
        let header = match crate::datagram::DatagramHeader::new(stream_id) {
            Ok(header) => header,
            Err(error) => {
                warn!(stream_id, %error, "cannot frame datagrams for stream");
                Self::send_error_response(h3, quic, pending_errors, stream_id, 400);
                return;
            }
        };
        pending_udp_setups.push((stream_id, mode, header, basic_account));
    }
}

#[cfg(test)]
mod tests {
    use super::accepts_connect_ip;
    use crate::config::IpProxySection;

    fn defaults() -> Vec<String> {
        IpProxySection::default().connect_protocols
    }

    #[test]
    fn datagram_requests_use_enabled_proxy_semantics() {
        use super::{ConnectRequest, classify_connect_request};
        use crate::config::ServerConfig;
        let mut config = ServerConfig::default();
        for udp in [false, true] {
            for ip in [false, true] {
                config.udp_proxy.enabled = udp;
                config.ip_proxy.enabled = ip;
                let classify = |token| {
                    classify_connect_request(
                        b"CONNECT",
                        token,
                        b"example.org",
                        b"/",
                        b"https",
                        &config,
                    )
                };
                assert_eq!(
                    matches!(classify(b"connect-udp"), Some(ConnectRequest::Udp { .. })),
                    udp
                );
                for token in [b"connect-ip".as_slice(), b"cf-connect-ip"] {
                    assert_eq!(
                        matches!(classify(token), Some(ConnectRequest::Ip { .. })),
                        ip
                    );
                }
            }
        }
    }

    #[test]
    fn default_list_accepts_both_the_registered_and_legacy_identifiers() {
        assert!(accepts_connect_ip(&defaults(), b"connect-ip"));
        assert!(accepts_connect_ip(&defaults(), b"cf-connect-ip"));
    }

    #[test]
    fn other_protocols_are_not_treated_as_connect_ip() {
        assert!(!accepts_connect_ip(&defaults(), b"connect-udp"));
        assert!(!accepts_connect_ip(&defaults(), b"websocket"));
        // A prefix or suffix of an accepted token must not match.
        assert!(!accepts_connect_ip(&defaults(), b"connect"));
        assert!(!accepts_connect_ip(&defaults(), b"cf-connect-ip-v2"));
    }

    #[test]
    fn absent_protocol_stays_with_the_tcp_path() {
        // An empty `:protocol` is a standard CONNECT; claiming it here would
        // divert every plain CONNECT into the IP tunnel.
        assert!(!accepts_connect_ip(&defaults(), b""));
        assert!(!accepts_connect_ip(&[String::new()], b""));
    }

    #[test]
    fn matching_is_case_sensitive() {
        // `:protocol` carries a registered token, not a header name.
        assert!(!accepts_connect_ip(&defaults(), b"CONNECT-IP"));
        assert!(!accepts_connect_ip(&defaults(), b"CF-Connect-IP"));
    }

    #[test]
    fn an_operator_can_narrow_the_list() {
        let strict = vec!["connect-ip".to_string()];
        assert!(accepts_connect_ip(&strict, b"connect-ip"));
        assert!(!accepts_connect_ip(&strict, b"cf-connect-ip"));

        // Or drop CONNECT-IP support without disabling the proxy section.
        assert!(!accepts_connect_ip(&[], b"connect-ip"));
    }
}
