//! RFC 9484 CONNECT-IP request scope enforcement and route advertisement.

mod rules;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::capsule::{IpAddress, IpAddressRange};
use crate::policy::TargetPolicy;
use crate::uri::IpTarget;

use rules::RawTargetBounds;
pub use rules::{ScopeError, ScopeFamily};

/// Upper bound on `ROUTE_ADVERTISEMENT` ranges encoded for a scoped tunnel.
pub const MAX_ADVERTISED_ROUTES: usize = 256;

/// Validated per-tunnel target IP/CIDR and IP protocol scope.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectIpScope {
    target: Option<IpNet>,
    ipproto: Option<u8>,
}

impl ConnectIpScope {
    #[must_use]
    pub const fn unscoped() -> Self {
        Self {
            target: None,
            ipproto: None,
        }
    }

    pub fn from_uri_target(uri: &IpTarget) -> Result<Self, ScopeError> {
        let ipproto = rules::validate_ipproto(uri.ipproto)?;
        let target = uri.target.as_deref().map(parse_ip_or_net).transpose()?;
        Ok(Self { target, ipproto })
    }

    #[must_use]
    pub const fn is_scoped(&self) -> bool {
        self.target.is_some() || self.ipproto.is_some()
    }

    #[must_use]
    pub const fn target(&self) -> Option<IpNet> {
        self.target
    }

    #[must_use]
    pub const fn ipproto(&self) -> Option<u8> {
        self.ipproto
    }

    #[must_use]
    pub const fn required_family(&self) -> Option<ScopeFamily> {
        match self.target {
            Some(IpNet::V4(_)) => Some(ScopeFamily::V4),
            Some(IpNet::V6(_)) => Some(ScopeFamily::V6),
            None => None,
        }
    }

    #[must_use]
    pub fn allows_addr(&self, addr: IpAddr) -> bool {
        let bounds = match self.target {
            None => RawTargetBounds::Any,
            Some(IpNet::V4(v4)) => {
                RawTargetBounds::V4(u32::from(v4.network()), u32::from(v4.broadcast()))
            }
            Some(IpNet::V6(v6)) => {
                RawTargetBounds::V6(u128::from(v6.network()), u128::from(v6.broadcast()))
            }
        };
        let (v4, v6) = match addr {
            IpAddr::V4(ip) => (Some(u32::from(ip)), None),
            IpAddr::V6(ip) => (None, Some(u128::from(ip))),
        };
        rules::allows_target_addr(bounds, v4, v6)
    }

    #[must_use]
    pub const fn allows_protocol(&self, upper_proto: Option<u8>) -> bool {
        rules::allows_protocol(self.ipproto, upper_proto)
    }

    #[must_use]
    pub fn allows_egress(&self, dst: IpAddr, upper_proto: Option<u8>) -> bool {
        self.allows_addr(dst) && self.allows_protocol(upper_proto)
    }

    #[must_use]
    pub fn allows_ingress(&self, src: IpAddr, upper_proto: Option<u8>) -> bool {
        self.allows_addr(src) && self.allows_protocol(upper_proto)
    }

    #[must_use]
    pub fn has_allowed_routes(&self, policy: &TargetPolicy) -> bool {
        match self.target {
            Some(IpNet::V4(v4)) => !policy.effective_v4_in(v4).is_empty(),
            Some(IpNet::V6(v6)) => !policy.effective_v6_in(v6).is_empty(),
            None => policy.allows_any_v4() || policy.allows_any_v6(),
        }
    }

    #[must_use]
    pub fn advertised_routes(&self, policy: &TargetPolicy) -> Vec<IpAddressRange> {
        if !self.is_scoped() {
            return vec![
                IpAddressRange {
                    start: IpAddress::V4(Ipv4Addr::UNSPECIFIED),
                    end: IpAddress::V4(Ipv4Addr::BROADCAST),
                    ip_protocol: 0,
                },
                IpAddressRange {
                    start: IpAddress::V6(Ipv6Addr::UNSPECIFIED),
                    end: IpAddress::V6(Ipv6Addr::new(
                        0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff,
                    )),
                    ip_protocol: 0,
                },
            ];
        }

        let ip_protocol = self.ipproto.unwrap_or(0);
        let mut routes = Vec::new();
        match self.target {
            Some(IpNet::V4(v4)) => {
                for &(start, end) in policy.effective_v4_in(v4).iter() {
                    if routes.len() == MAX_ADVERTISED_ROUTES {
                        break;
                    }
                    routes.push(IpAddressRange {
                        start: IpAddress::V4(Ipv4Addr::from(start)),
                        end: IpAddress::V4(Ipv4Addr::from(end)),
                        ip_protocol,
                    });
                }
            }
            Some(IpNet::V6(v6)) => {
                for &(start, end) in policy.effective_v6_in(v6).iter() {
                    if routes.len() == MAX_ADVERTISED_ROUTES {
                        break;
                    }
                    routes.push(IpAddressRange {
                        start: IpAddress::V6(Ipv6Addr::from(start)),
                        end: IpAddress::V6(Ipv6Addr::from(end)),
                        ip_protocol,
                    });
                }
            }
            None => {
                for &(start, end) in policy.effective_v4_ranges().iter() {
                    if routes.len() == MAX_ADVERTISED_ROUTES {
                        break;
                    }
                    routes.push(IpAddressRange {
                        start: IpAddress::V4(Ipv4Addr::from(start)),
                        end: IpAddress::V4(Ipv4Addr::from(end)),
                        ip_protocol,
                    });
                }
                for &(start, end) in policy.effective_v6_ranges().iter() {
                    if routes.len() == MAX_ADVERTISED_ROUTES {
                        break;
                    }
                    routes.push(IpAddressRange {
                        start: IpAddress::V6(Ipv6Addr::from(start)),
                        end: IpAddress::V6(Ipv6Addr::from(end)),
                        ip_protocol,
                    });
                }
            }
        }
        routes
    }
}

fn parse_ip_or_net(raw: &str) -> Result<IpNet, ScopeError> {
    if raw.contains('/') {
        raw.parse::<IpNet>()
            .map_err(|_| ScopeError::UnsupportedHostname)
    } else {
        raw.parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| ScopeError::UnsupportedHostname)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(target: Option<&str>, ipproto: Option<u8>) -> IpTarget {
        IpTarget {
            target: target.map(str::to_owned),
            ipproto,
        }
    }

    #[test]
    fn from_uri_target_accepts_ip_cidr_and_nonzero_protocol() {
        assert_eq!(
            ConnectIpScope::from_uri_target(&target(None, None)),
            Ok(ConnectIpScope::unscoped())
        );
        let v4 = ConnectIpScope::from_uri_target(&target(Some("192.0.2.0/24"), Some(17))).unwrap();
        assert_eq!(v4.required_family(), Some(ScopeFamily::V4));
        assert!(v4.is_scoped());
        assert!(v4.allows_egress("192.0.2.42".parse().unwrap(), Some(17)));
        assert!(!v4.allows_egress("192.0.2.42".parse().unwrap(), Some(6)));
        assert!(!v4.allows_egress("192.0.2.42".parse().unwrap(), None));
        assert!(!v4.allows_egress("::ffff:192.0.2.42".parse().unwrap(), Some(17)));

        let mapped =
            ConnectIpScope::from_uri_target(&target(Some("::ffff:192.0.2.0/120"), None)).unwrap();
        assert_eq!(mapped.required_family(), Some(ScopeFamily::V6));
        assert!(mapped.allows_ingress("::ffff:192.0.2.5".parse().unwrap(), None));
        assert!(!mapped.allows_ingress("192.0.2.5".parse().unwrap(), None));
    }

    #[test]
    fn from_uri_target_rejects_hostnames_and_protocol_zero() {
        assert_eq!(
            ConnectIpScope::from_uri_target(&target(Some("example.com"), None)),
            Err(ScopeError::UnsupportedHostname)
        );
        assert_eq!(
            ConnectIpScope::from_uri_target(&target(None, Some(0))),
            Err(ScopeError::UnsupportedProtocolZero)
        );
    }

    #[test]
    fn advertised_routes_intersect_policy_and_preserve_unscoped_defaults() {
        let policy = TargetPolicy::new(
            &["0.0.0.0/0".into(), "::/0".into()],
            &["192.0.2.128/25".into(), "2001:db8::/48".into()],
        )
        .unwrap();

        let unscoped = ConnectIpScope::unscoped();
        let default_routes = unscoped.advertised_routes(&policy);
        assert_eq!(default_routes.len(), 2);
        assert_eq!(default_routes[0].ip_protocol, 0);

        let v4_scope =
            ConnectIpScope::from_uri_target(&target(Some("192.0.2.0/24"), Some(17))).unwrap();
        assert!(v4_scope.has_allowed_routes(&policy));
        let routes = v4_scope.advertised_routes(&policy);
        assert_eq!(
            routes,
            vec![IpAddressRange {
                start: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 0)),
                end: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 127)),
                ip_protocol: 17,
            }]
        );

        let denied = ConnectIpScope::from_uri_target(&target(Some("2001:db8::/48"), None)).unwrap();
        assert!(!denied.has_allowed_routes(&policy));
        assert!(denied.advertised_routes(&policy).is_empty());

        let mapped_denied =
            ConnectIpScope::from_uri_target(&target(Some("::ffff:192.0.2.128/121"), None)).unwrap();
        assert!(!mapped_denied.has_allowed_routes(&policy));
    }
}
