//! RFC 9484 CONNECT-IP request scope enforcement and route advertisement.

mod rules;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::capsule::{IpAddress, IpAddressRange};
use crate::policy::TargetPolicy;
use crate::uri::IpTarget;

use rules::RawTargetBounds;
pub use rules::{MAX_ADVERTISED_ROUTES, RouteAdvertisementError, ScopeError, ScopeFamily};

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
    pub const fn allows_protocol(&self, ip_version: u8, upper_proto: Option<u8>) -> bool {
        rules::allows_protocol(self.ipproto, ip_version, upper_proto)
    }

    #[must_use]
    pub fn allows_egress(&self, dst: IpAddr, upper_proto: Option<u8>) -> bool {
        let ip_version = if dst.is_ipv4() { 4 } else { 6 };
        self.allows_addr(dst) && self.allows_protocol(ip_version, upper_proto)
    }

    #[must_use]
    pub fn allows_ingress(&self, src: IpAddr, upper_proto: Option<u8>) -> bool {
        let ip_version = if src.is_ipv4() { 4 } else { 6 };
        self.allows_addr(src) && self.allows_protocol(ip_version, upper_proto)
    }

    #[must_use]
    pub fn has_allowed_routes(&self, policy: &TargetPolicy) -> bool {
        match self.target {
            Some(IpNet::V4(v4)) => !policy.effective_v4_in(v4).is_empty(),
            Some(IpNet::V6(v6)) => !policy.effective_v6_in(v6).is_empty(),
            None => policy.allows_any_v4() || policy.allows_any_v6(),
        }
    }

    /// Return `(lease_v4, lease_v6)` permitted by both the tunnel scope and
    /// effective destination policy.
    #[must_use]
    pub fn leased_families(&self, policy: &TargetPolicy) -> (bool, bool) {
        let (policy_has_v4, policy_has_v6) = match self.target {
            Some(IpNet::V4(v4)) => (!policy.effective_v4_in(v4).is_empty(), false),
            Some(IpNet::V6(v6)) => (false, !policy.effective_v6_in(v6).is_empty()),
            None => (policy.allows_any_v4(), policy.allows_any_v6()),
        };
        rules::select_leased_families(
            self.required_family(),
            self.is_scoped() || policy.is_narrowed(),
            policy_has_v4,
            policy_has_v6,
        )
    }

    /// Compute `ROUTE_ADVERTISEMENT` ranges for `leased_addrs`, failing closed
    /// when no leased family has an allowed route or when the route count
    /// exceeds `MAX_ADVERTISED_ROUTES`.
    pub fn advertised_routes_for_lease(
        &self,
        policy: &TargetPolicy,
        leased_addrs: &[IpAddr],
    ) -> Result<Vec<IpAddressRange>, RouteAdvertisementError> {
        if !self.is_scoped() && !policy.is_narrowed() {
            return Ok(vec![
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
            ]);
        }

        let leased_v4 = leased_addrs.iter().any(IpAddr::is_ipv4);
        let leased_v6 = leased_addrs.iter().any(IpAddr::is_ipv6);
        let v4_ranges: Box<[(u32, u32)]> = if leased_v4 {
            match self.target {
                Some(IpNet::V4(v4)) => policy.effective_v4_in(v4),
                Some(IpNet::V6(_)) => Box::new([]),
                None => policy.effective_v4_ranges(),
            }
        } else {
            Box::new([])
        };
        let v6_ranges: Box<[(u128, u128)]> = if leased_v6 {
            match self.target {
                Some(IpNet::V4(_)) => Box::new([]),
                Some(IpNet::V6(v6)) => policy.effective_v6_in(v6),
                None => policy.effective_v6_ranges(),
            }
        } else {
            Box::new([])
        };

        let total = rules::check_scoped_route_capacity(
            leased_v4,
            leased_v6,
            v4_ranges.len(),
            v6_ranges.len(),
        )?;

        let ip_protocol = self.ipproto.unwrap_or(0);
        let mut routes = Vec::with_capacity(total);
        for &(start, end) in &v4_ranges {
            routes.push(IpAddressRange {
                start: IpAddress::V4(Ipv4Addr::from(start)),
                end: IpAddress::V4(Ipv4Addr::from(end)),
                ip_protocol,
            });
        }
        for &(start, end) in &v6_ranges {
            routes.push(IpAddressRange {
                start: IpAddress::V6(Ipv6Addr::from(start)),
                end: IpAddress::V6(Ipv6Addr::from(end)),
                ip_protocol,
            });
        }
        Ok(routes)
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
        // RFC 9484 §4.6 / §4.7.3: ICMPv4 is permitted on IPv4 ipproto scopes,
        // whereas other protocols and cross-family ICMPv6 remain denied.
        assert!(v4.allows_egress("192.0.2.42".parse().unwrap(), Some(1)));
        assert!(!v4.allows_egress("192.0.2.42".parse().unwrap(), Some(58)));
        assert!(!v4.allows_egress("192.0.2.42".parse().unwrap(), Some(6)));
        assert!(!v4.allows_egress("192.0.2.42".parse().unwrap(), None));
        assert!(!v4.allows_egress("::ffff:192.0.2.42".parse().unwrap(), Some(17)));

        let v6 = ConnectIpScope::from_uri_target(&target(Some("2001:db8::/32"), Some(17))).unwrap();
        assert!(v6.allows_egress("2001:db8::1".parse().unwrap(), Some(17)));
        assert!(v6.allows_egress("2001:db8::1".parse().unwrap(), Some(58)));
        assert!(!v6.allows_egress("2001:db8::1".parse().unwrap(), Some(1)));
        assert!(!v6.allows_egress("2001:db8::1".parse().unwrap(), Some(6)));
        assert!(!v6.allows_egress("2001:db8::1".parse().unwrap(), None));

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
        let v4_lease = ["100.64.0.1".parse().unwrap()];
        let v6_lease = ["fd00::1".parse().unwrap()];

        let unscoped = ConnectIpScope::unscoped();
        let default_routes = unscoped
            .advertised_routes_for_lease(&policy, &v4_lease)
            .unwrap();
        assert_eq!(default_routes.len(), 2);
        assert_eq!(default_routes[0].ip_protocol, 0);

        let v4_scope =
            ConnectIpScope::from_uri_target(&target(Some("192.0.2.0/24"), Some(17))).unwrap();
        assert!(v4_scope.has_allowed_routes(&policy));
        let routes = v4_scope
            .advertised_routes_for_lease(&policy, &v4_lease)
            .unwrap();
        assert_eq!(
            routes,
            vec![IpAddressRange {
                start: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 0)),
                end: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 127)),
                ip_protocol: 17,
            }]
        );
        assert_eq!(
            v4_scope.advertised_routes_for_lease(&policy, &v6_lease),
            Err(RouteAdvertisementError::NoUsableFamily)
        );

        let denied = ConnectIpScope::from_uri_target(&target(Some("2001:db8::/48"), None)).unwrap();
        assert!(!denied.has_allowed_routes(&policy));
        assert_eq!(
            denied.advertised_routes_for_lease(&policy, &v6_lease),
            Err(RouteAdvertisementError::NoUsableFamily)
        );

        let mapped_denied =
            ConnectIpScope::from_uri_target(&target(Some("::ffff:192.0.2.128/121"), None)).unwrap();
        assert!(!mapped_denied.has_allowed_routes(&policy));

        // Disjoint lease family vs policy family on target=* / ipproto=17.
        let v6_only_policy = TargetPolicy::new(&["2001:db8::/48".into()], &[]).unwrap();
        let proto_scope = ConnectIpScope::from_uri_target(&target(None, Some(17))).unwrap();
        assert_eq!(proto_scope.leased_families(&v6_only_policy), (false, true));
        assert_eq!(
            proto_scope.advertised_routes_for_lease(&v6_only_policy, &v4_lease),
            Err(RouteAdvertisementError::NoUsableFamily)
        );
    }

    #[test]
    fn advertised_routes_enforce_capacity_bounds_without_truncation() {
        let non_adjacent_v4 = |count: usize| -> Vec<String> {
            (0..count)
                .map(|i| {
                    let ip = Ipv4Addr::from(0xc612_0000u32 + (i as u32) * 2);
                    format!("{ip}/32")
                })
                .collect()
        };
        let v4_lease = ["100.64.0.1".parse().unwrap()];
        let dual_lease = ["100.64.0.1".parse().unwrap(), "fd00::1".parse().unwrap()];
        let scope = ConnectIpScope::from_uri_target(&target(None, Some(17))).unwrap();

        let p255 = TargetPolicy::new(&non_adjacent_v4(255), &[]).unwrap();
        assert_eq!(
            scope
                .advertised_routes_for_lease(&p255, &v4_lease)
                .unwrap()
                .len(),
            255
        );

        let p256 = TargetPolicy::new(&non_adjacent_v4(256), &[]).unwrap();
        assert_eq!(
            scope
                .advertised_routes_for_lease(&p256, &v4_lease)
                .unwrap()
                .len(),
            256
        );

        let p257 = TargetPolicy::new(&non_adjacent_v4(257), &[]).unwrap();
        assert_eq!(
            scope.advertised_routes_for_lease(&p257, &v4_lease),
            Err(RouteAdvertisementError::TooManyRoutes)
        );

        // 256 IPv4 routes + 1 IPv6 route = 257 total: fails closed for a dual-stack
        // lease rather than dropping the IPv6 route, while an IPv4-only lease still
        // advertises the 256 IPv4 routes cleanly.
        let mut mixed = non_adjacent_v4(256);
        mixed.push("2001:db8:1::/48".into());
        let p_mixed = TargetPolicy::new(&mixed, &[]).unwrap();
        assert_eq!(
            scope.advertised_routes_for_lease(&p_mixed, &dual_lease),
            Err(RouteAdvertisementError::TooManyRoutes)
        );
        assert_eq!(
            scope
                .advertised_routes_for_lease(&p_mixed, &v4_lease)
                .unwrap()
                .len(),
            256
        );
    }

    #[test]
    fn unscoped_with_narrowed_account_policy_leases_and_advertises_narrowed_routes() {
        use crate::config::IpTargetRestrictionSection;
        use crate::policy::TargetRestrictions;

        let global =
            TargetPolicy::new(&["192.0.2.0/24".into(), "2001:db8::/32".into()], &[]).unwrap();
        let account_rules = TargetRestrictions::from_ip_section(&IpTargetRestrictionSection {
            allow_targets: Some(vec!["192.0.2.0/25".into()]),
            deny_targets: vec!["192.0.2.64/32".into()],
        })
        .unwrap();
        let narrowed = global.narrow(&account_rules);
        assert!(narrowed.is_narrowed());

        let unscoped = ConnectIpScope::unscoped();
        // Global unrestricted still advertises dual default routes.
        assert_eq!(unscoped.leased_families(&global), (true, true));
        assert_eq!(
            unscoped
                .advertised_routes_for_lease(
                    &global,
                    &["100.64.0.1".parse().unwrap(), "fd00::1".parse().unwrap()],
                )
                .unwrap()
                .len(),
            2
        );

        // Unscoped request for a policy-narrowed account advertises the exact narrowed
        // ranges (including mapped IPv4-in-IPv6 rules) instead of 0.0.0.0/0 + ::/0.
        assert_eq!(unscoped.leased_families(&narrowed), (true, true));
        let v4_lease = ["100.64.0.1".parse().unwrap()];
        let v6_lease = ["fd00::1".parse().unwrap()];
        assert_eq!(
            unscoped.advertised_routes_for_lease(&narrowed, &v4_lease),
            Ok(vec![
                IpAddressRange {
                    start: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 0)),
                    end: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 63)),
                    ip_protocol: 0,
                },
                IpAddressRange {
                    start: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 65)),
                    end: IpAddress::V4(Ipv4Addr::new(192, 0, 2, 127)),
                    ip_protocol: 0,
                },
            ])
        );
        assert_eq!(
            unscoped.advertised_routes_for_lease(&narrowed, &v6_lease),
            Ok(vec![
                IpAddressRange {
                    start: IpAddress::V6("::ffff:192.0.2.0".parse().unwrap()),
                    end: IpAddress::V6("::ffff:192.0.2.63".parse().unwrap()),
                    ip_protocol: 0,
                },
                IpAddressRange {
                    start: IpAddress::V6("::ffff:192.0.2.65".parse().unwrap()),
                    end: IpAddress::V6("::ffff:192.0.2.127".parse().unwrap()),
                    ip_protocol: 0,
                },
            ])
        );

        // Unscoped request for an IPv6-only narrowed account drops the IPv4 lease family.
        let v6_only_rules = TargetRestrictions::from_ip_section(&IpTargetRestrictionSection {
            allow_targets: Some(vec!["2001:db8::/48".into()]),
            deny_targets: Vec::new(),
        })
        .unwrap();
        let v6_only_narrowed = global.narrow(&v6_only_rules);
        assert_eq!(unscoped.leased_families(&v6_only_narrowed), (false, true));
        assert_eq!(
            unscoped.advertised_routes_for_lease(&v6_only_narrowed, &v4_lease),
            Err(RouteAdvertisementError::NoUsableFamily)
        );

        // Disjoint narrowed policy fails closed with NoUsableFamily.
        let disjoint_rules = TargetRestrictions::from_ip_section(&IpTargetRestrictionSection {
            allow_targets: Some(vec!["198.51.100.0/24".into()]),
            deny_targets: Vec::new(),
        })
        .unwrap();
        let disjoint = global.narrow(&disjoint_rules);
        assert_eq!(unscoped.leased_families(&disjoint), (false, false));
        assert!(!unscoped.has_allowed_routes(&disjoint));
    }
}
