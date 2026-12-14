// Target policy filter — allow/deny lists based on CIDR ranges.

use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Context;
use ipnet::IpNet;

use crate::account::rules::narrow_ports;
use crate::config::{IpTargetRestrictionSection, TargetRestrictionSection};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRestrictions {
    allow: Option<Arc<[IpNet]>>,
    deny: Arc<[IpNet]>,
    ports: Option<Arc<[u16]>>,
}

impl TargetRestrictions {
    pub(crate) fn from_section(section: &TargetRestrictionSection) -> anyhow::Result<Self> {
        let ports = section
            .allow_ports
            .as_ref()
            .map(|ports| {
                anyhow::ensure!(!ports.contains(&0), "allow_ports cannot include port zero");
                let mut ports = ports.clone();
                ports.sort_unstable();
                ports.dedup();
                Ok::<_, anyhow::Error>(Arc::from(ports))
            })
            .transpose()?;
        Self::from_cidr_and_ports(
            section.allow_targets.as_deref(),
            &section.deny_targets,
            ports,
        )
    }

    pub(crate) fn from_ip_section(section: &IpTargetRestrictionSection) -> anyhow::Result<Self> {
        Self::from_cidr_and_ports(
            section.allow_targets.as_deref(),
            &section.deny_targets,
            None,
        )
    }

    fn from_cidr_and_ports(
        allow_targets: Option<&[String]>,
        deny_targets: &[String],
        ports: Option<Arc<[u16]>>,
    ) -> anyhow::Result<Self> {
        fn parse_rules(rules: &[String]) -> anyhow::Result<Arc<[IpNet]>> {
            rules
                .iter()
                .map(|rule| {
                    rule.parse::<IpNet>()
                        .map(canonical_net)
                        .with_context(|| format!("invalid target CIDR {rule:?}"))
                })
                .collect()
        }

        Ok(Self {
            allow: allow_targets.map(parse_rules).transpose()?,
            deny: parse_rules(deny_targets)?,
            ports,
        })
    }
}

#[path = "policy/intervals.rs"]
mod intervals;
use intervals::{
    contains_interval, effective_v6_with_mapped_v4, intersect_intervals, merge_intervals,
    subtract_intervals, union_intervals,
};

#[derive(Clone, Default)]
struct IpIntervals {
    v4: Box<[(u32, u32)]>,
    v6: Box<[(u128, u128)]>,
}

impl IpIntervals {
    fn from_nets<'a>(networks: impl IntoIterator<Item = &'a IpNet>) -> Self {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for &network in networks {
            match network {
                IpNet::V4(net) => v4.push((u32::from(net.network()), u32::from(net.broadcast()))),
                IpNet::V6(net) => v6.push((u128::from(net.network()), u128::from(net.broadcast()))),
            }
        }
        Self {
            v4: merge_intervals(v4),
            v6: merge_intervals(v6),
        }
    }

    fn union(&self, other: &Self) -> Self {
        Self {
            v4: union_intervals(&self.v4, &other.v4),
            v6: union_intervals(&self.v6, &other.v6),
        }
    }

    fn intersect(&self, other: &Self) -> Self {
        Self {
            v4: intersect_intervals(&self.v4, &other.v4),
            v6: intersect_intervals(&self.v6, &other.v6),
        }
    }
}

struct CompiledPolicy {
    allow: IpIntervals,
    deny: IpIntervals,
}

/// Policy checker for target addresses.
#[derive(Clone)]
pub struct TargetPolicy {
    base: Arc<CompiledPolicy>,
    effective: Arc<CompiledPolicy>,
    effective_ports: Option<Arc<[u16]>>,
    narrowed: bool,
}

impl TargetPolicy {
    /// Create a policy from string CIDR lists.
    ///
    /// Reject the entire policy if any entry is not a valid CIDR. In
    /// particular, silently dropping a deny rule could permit its targets.
    pub fn new(allow: &[String], deny: &[String]) -> anyhow::Result<Self> {
        let base = Arc::new(CompiledPolicy {
            allow: parse_cidrs(allow, "allow_targets")?,
            deny: parse_cidrs(deny, "deny_targets")?,
        });
        Ok(Self {
            effective: Arc::clone(&base),
            base,
            effective_ports: None,
            narrowed: false,
        })
    }

    pub(crate) fn with_restrictions(mut self, restrictions: Option<TargetRestrictions>) -> Self {
        match restrictions {
            None => {
                self.effective = Arc::clone(&self.base);
                self.effective_ports = None;
                self.narrowed = false;
                self
            }
            Some(rules) => Self {
                effective: Arc::clone(&self.base),
                base: self.base,
                effective_ports: None,
                narrowed: false,
            }
            .narrow(&rules),
        }
    }

    /// Monotonically narrow the current effective policy by adding denies,
    /// intersecting allow-CIDRs, and intersecting allowed ports. Never widens
    /// either `base` or prior listener restrictions.
    pub fn narrow(&self, extra: &TargetRestrictions) -> Self {
        let deny_extra = IpIntervals::from_nets(extra.deny.iter());
        let deny = self.effective.deny.union(&deny_extra);
        let allow = match &extra.allow {
            None => self.effective.allow.clone(),
            Some(allow_extra) => self
                .effective
                .allow
                .intersect(&IpIntervals::from_nets(allow_extra.iter())),
        };
        let effective_ports =
            narrow_ports(self.effective_ports.as_deref(), extra.ports.as_deref()).map(Arc::from);
        Self {
            base: Arc::clone(&self.base),
            effective: Arc::new(CompiledPolicy { allow, deny }),
            effective_ports,
            narrowed: true,
        }
    }

    /// Whether listener or per-account restrictions have been layered onto this policy.
    #[inline]
    pub const fn is_narrowed(&self) -> bool {
        self.narrowed
    }

    pub(crate) fn allows_port(&self, port: u16) -> bool {
        self.effective_ports
            .as_ref()
            .is_none_or(|ports| ports.binary_search(&port).is_ok())
    }

    /// Check whether `addr` is allowed by the policy.
    ///
    /// Rules:
    /// 1. If `addr` matches any deny entry → denied.
    /// 2. If `addr` matches any allow entry → allowed.
    /// 3. Otherwise → denied (default-deny).
    #[inline]
    pub fn is_allowed(&self, addr: IpAddr) -> bool {
        // The kernel reaches the same IPv4 target for a mapped IPv6 address.
        // Judge both spellings against the IPv4 rules, before an IPv6 wildcard
        // can bypass a deny such as 127.0.0.0/8 or 169.254.0.0/16.
        let addr = addr.to_canonical();
        let CompiledPolicy { allow, deny } = self.effective.as_ref();
        match addr {
            IpAddr::V4(addr) => {
                let addr = u32::from(addr);
                !contains_interval(addr, &deny.v4) && contains_interval(addr, &allow.v4)
            }
            IpAddr::V6(addr) => {
                let addr = u128::from(addr);
                !contains_interval(addr, &deny.v6) && contains_interval(addr, &allow.v6)
            }
        }
    }

    /// Check a list of resolved addresses — allowed if at least one is allowed.
    pub fn any_allowed(&self, addrs: &[IpAddr]) -> bool {
        addrs.iter().any(|a| self.is_allowed(*a))
    }

    /// Check a list of resolved addresses — all must be allowed.
    pub fn all_allowed(&self, addrs: &[IpAddr]) -> bool {
        addrs.iter().all(|a| self.is_allowed(*a))
    }

    pub(crate) fn effective_v4_ranges(&self) -> Box<[(u32, u32)]> {
        let CompiledPolicy { allow, deny } = self.effective.as_ref();
        subtract_intervals(&allow.v4, &deny.v4)
    }

    pub(crate) fn effective_v6_ranges(&self) -> Box<[(u128, u128)]> {
        let CompiledPolicy { allow, deny } = self.effective.as_ref();
        effective_v6_with_mapped_v4(&allow.v4, &deny.v4, &allow.v6, &deny.v6)
    }

    pub(crate) fn effective_v4_in(&self, net: ipnet::Ipv4Net) -> Box<[(u32, u32)]> {
        let bounds = [(u32::from(net.network()), u32::from(net.broadcast()))];
        intersect_intervals(&self.effective_v4_ranges(), &bounds)
    }

    pub(crate) fn effective_v6_in(&self, net: ipnet::Ipv6Net) -> Box<[(u128, u128)]> {
        let bounds = [(u128::from(net.network()), u128::from(net.broadcast()))];
        intersect_intervals(&self.effective_v6_ranges(), &bounds)
    }

    pub(crate) fn allows_any_v4(&self) -> bool {
        !self.effective_v4_ranges().is_empty()
            && !self
                .effective_ports
                .as_ref()
                .is_some_and(|ports| ports.is_empty())
    }

    pub(crate) fn allows_any_v6(&self) -> bool {
        !self.effective_v6_ranges().is_empty()
            && !self
                .effective_ports
                .as_ref()
                .is_some_and(|ports| ports.is_empty())
    }

    /// Whether any non-mapped native IPv6 address can pass this policy.
    ///
    /// Bound UDP sockets set `IPV6_V6ONLY = true` so IPv4 targets always route
    /// via canonical IPv4; mapped `::ffff:0:0/96` ranges therefore do not imply
    /// native IPv6 reachability.
    pub(crate) fn allows_any_native_v6(&self) -> bool {
        if self
            .effective_ports
            .as_ref()
            .is_some_and(|ports| ports.is_empty())
        {
            return false;
        }
        let CompiledPolicy { allow, deny } = self.effective.as_ref();
        let native_v6 = subtract_intervals(&allow.v6, &deny.v6);
        let non_mapped = subtract_intervals(
            &native_v6,
            &[(
                intervals::IPV4_MAPPED_V6_START,
                intervals::IPV4_MAPPED_V6_END,
            )],
        );
        !non_mapped.is_empty()
    }

    #[inline]
    pub fn is_allowed_socket(&self, addr: std::net::SocketAddr) -> bool {
        self.is_allowed(addr.ip()) && self.allows_port(addr.port())
    }
}

fn parse_cidrs(strings: &[String], field: &str) -> anyhow::Result<IpIntervals> {
    let nets: Vec<IpNet> = strings
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            rule.parse::<IpNet>()
                .map(canonical_net)
                .with_context(|| format!("{field}[{index}]: invalid target CIDR {rule:?}"))
        })
        .collect::<anyhow::Result<_>>()?;
    Ok(IpIntervals::from_nets(nets.iter()))
}

fn canonical_net(net: IpNet) -> IpNet {
    // Preserve explicitly configured mapped CIDRs as aliases of their
    // IPv4 equivalents. Only prefixes wholly inside ::ffff:0:0/96
    // qualify; a broader IPv6 network stays an IPv6 network.
    if let IpNet::V6(v6) = net
        && v6.prefix_len() >= 96
        && let Some(v4) = v6.network().to_ipv4_mapped()
    {
        return IpNet::new(IpAddr::V4(v4), v6.prefix_len() - 96)
            .expect("a mapped IPv6 prefix translates to a valid IPv4 prefix");
    }
    net
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn listener_restrictions_preserve_global_denies_and_match_ports() {
        let restrictions = TargetRestrictions::from_section(&TargetRestrictionSection {
            allow_targets: Some(vec!["192.0.2.0/24".into()]),
            deny_targets: vec!["192.0.2.20/32".into()],
            allow_ports: Some(vec![443]),
        })
        .unwrap();
        let target =
            policy(&["0.0.0.0/0"], &["192.0.2.30/32"]).with_restrictions(Some(restrictions));
        assert!(target.allows_port(443));
        assert!(!target.allows_port(80));
        assert!(target.is_allowed("::ffff:192.0.2.10".parse().unwrap()));
        for addr in ["192.0.2.20", "192.0.2.30", "198.51.100.1"] {
            assert!(!target.is_allowed(addr.parse().unwrap()), "{addr}");
        }
    }

    #[test]
    fn three_layer_narrowing_intersects_cidrs_mapped_ipv6_and_ports_monotonically() {
        let listener = TargetRestrictions::from_section(&TargetRestrictionSection {
            allow_targets: Some(vec!["192.0.2.0/24".into()]),
            deny_targets: vec!["192.0.2.20/32".into()],
            allow_ports: Some(vec![80, 443]),
        })
        .unwrap();
        let account = TargetRestrictions::from_section(&TargetRestrictionSection {
            // Attempts to widen to 198.51.100.0/24 or 192.0.2.20 or port 22 must fail.
            allow_targets: Some(vec!["192.0.2.0/25".into(), "198.51.100.0/24".into()]),
            deny_targets: vec!["192.0.2.15/32".into()],
            allow_ports: Some(vec![22, 443, 8443]),
        })
        .unwrap();

        let effective = policy(&["0.0.0.0/0"], &["192.0.2.10/32"])
            .with_restrictions(Some(listener))
            .narrow(&account);

        assert!(effective.allows_port(443));
        assert!(!effective.allows_port(80));
        assert!(!effective.allows_port(22));
        assert!(!effective.allows_port(8443));

        for allowed in ["192.0.2.11", "::ffff:192.0.2.11"] {
            assert!(effective.is_allowed(allowed.parse().unwrap()), "{allowed}");
        }
        for denied in [
            "192.0.2.10",        // global deny
            "::ffff:192.0.2.10", // mapped global deny
            "192.0.2.20",        // listener deny
            "192.0.2.15",        // account deny
            "192.0.2.200",       // outside account 192.0.2.0/25 allow
            "198.51.100.1",      // outside listener 192.0.2.0/24 allow
        ] {
            assert!(!effective.is_allowed(denied.parse().unwrap()), "{denied}");
        }
    }

    #[test]
    fn malformed_listener_restrictions_are_rejected() {
        assert!(
            TargetRestrictions::from_section(&TargetRestrictionSection {
                deny_targets: vec!["192.0.2.0/99".into()],
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            TargetRestrictions::from_section(&TargetRestrictionSection {
                allow_ports: Some(vec![0]),
                ..Default::default()
            })
            .is_err()
        );
    }

    fn policy(allow: &[&str], deny: &[&str]) -> TargetPolicy {
        TargetPolicy::new(
            &allow.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &deny.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
        )
        .unwrap()
    }

    // ── Basic allow/deny ──────────────────────────────────────────────

    #[test]
    fn allow_all_deny_none() {
        let p = policy(&["0.0.0.0/0"], &[]);
        assert!(p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(p.is_allowed(Ipv4Addr::new(10, 0, 0, 1).into()));
        assert!(p.is_allowed(Ipv4Addr::LOCALHOST.into()));
    }

    #[test]
    fn deny_takes_precedence() {
        let p = policy(&["0.0.0.0/0"], &["127.0.0.0/8"]);
        assert!(p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(!p.is_allowed(Ipv4Addr::LOCALHOST.into()));
        assert!(!p.is_allowed(Ipv4Addr::new(127, 0, 0, 2).into()));
    }

    #[test]
    fn deny_private_ranges() {
        let p = policy(
            &["0.0.0.0/0"],
            &[
                "127.0.0.0/8",
                "10.0.0.0/8",
                "192.168.0.0/16",
                "172.16.0.0/12",
            ],
        );
        assert!(p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(!p.is_allowed(Ipv4Addr::new(10, 1, 2, 3).into()));
        assert!(!p.is_allowed(Ipv4Addr::new(192, 168, 1, 1).into()));
        assert!(!p.is_allowed(Ipv4Addr::new(172, 16, 0, 1).into()));
        assert!(p.is_allowed(Ipv4Addr::new(172, 32, 0, 1).into()));
    }

    #[test]
    fn default_deny_when_no_allow() {
        let p = policy(&[], &[]);
        assert!(!p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
    }

    #[test]
    fn specific_allow_range() {
        let p = policy(&["203.0.113.0/24"], &[]);
        assert!(p.is_allowed(Ipv4Addr::new(203, 0, 113, 1).into()));
        assert!(p.is_allowed(Ipv4Addr::new(203, 0, 113, 254).into()));
        assert!(!p.is_allowed(Ipv4Addr::new(203, 0, 114, 1).into()));
        assert!(!p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
    }

    // ── IPv6 ──────────────────────────────────────────────────────────

    #[test]
    fn ipv6_allow_all() {
        let p = policy(&["0.0.0.0/0", "::/0"], &[]);
        assert!(p.is_allowed(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,))));
    }

    #[test]
    fn ipv6_deny_loopback() {
        let p = policy(&["::/0"], &["::1/128"]);
        assert!(!p.is_allowed(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(p.is_allowed(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,))));
    }

    #[test]
    fn ipv4_not_matched_by_ipv6_allow() {
        // IPv4 address should not be allowed by ::/0
        let p = policy(&["::/0"], &[]);
        assert!(!p.is_allowed(Ipv4Addr::new(8, 8, 8, 8).into()));
    }

    #[test]
    fn mapped_ipv6_cannot_bypass_ipv4_target_denials() {
        let p = policy(
            &["0.0.0.0/0", "::/0"],
            &[
                "127.0.0.0/8",
                "10.0.0.0/8",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
            ],
        );
        for addr in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(10, 1, 2, 3),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
        ] {
            assert!(!p.is_allowed(addr.into()), "{addr}");
            assert!(!p.is_allowed(addr.to_ipv6_mapped().into()), "mapped {addr}");
        }
    }

    #[test]
    fn mapped_ipv6_uses_ipv4_allow_rules() {
        let mapped = "::ffff:192.0.2.10".parse().unwrap();
        assert!(policy(&["192.0.2.0/24"], &[]).is_allowed(mapped));
        assert!(!policy(&["::/0"], &[]).is_allowed(mapped));
        assert!(!policy(&[], &[]).is_allowed(mapped));
    }

    #[test]
    fn explicitly_mapped_cidrs_apply_to_both_target_spellings() {
        for allow in ["::ffff:192.0.2.10/120", "192.0.2.0/24"] {
            for deny in ["::ffff:192.0.2.10/128", "192.0.2.10/32"] {
                let p = policy(&[allow], &[deny]);
                for spelling in ["192.0.2.10", "::ffff:192.0.2.10"] {
                    assert!(!p.is_allowed(spelling.parse().unwrap()), "{allow}, {deny}");
                }
                for spelling in ["192.0.2.11", "::ffff:192.0.2.11"] {
                    assert!(p.is_allowed(spelling.parse().unwrap()), "{allow}, {deny}");
                }
            }
        }
        let p = policy(&["::ffff:0:0/96"], &[]);
        assert!(p.is_allowed("192.0.2.10".parse().unwrap()));
        assert!(!p.is_allowed("2001:db8::1".parse().unwrap()));
    }

    // ── any_allowed / all_allowed ─────────────────────────────────────

    #[test]
    fn any_allowed_mixed() {
        let p = policy(&["0.0.0.0/0"], &["10.0.0.0/8"]);
        let addrs = vec![
            IpAddr::from(Ipv4Addr::new(10, 0, 0, 1)),
            IpAddr::from(Ipv4Addr::new(8, 8, 8, 8)),
        ];
        assert!(p.any_allowed(&addrs));
        assert!(!p.all_allowed(&addrs));
    }

    #[test]
    fn all_allowed_all_pass() {
        let p = policy(&["0.0.0.0/0"], &[]);
        let addrs = vec![
            IpAddr::from(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::from(Ipv4Addr::new(1, 1, 1, 1)),
        ];
        assert!(p.all_allowed(&addrs));
    }

    #[test]
    fn any_allowed_empty_list() {
        let p = policy(&["0.0.0.0/0"], &[]);
        assert!(!p.any_allowed(&[]));
    }

    // ── Invalid CIDR handling ─────────────────────────────────────────

    #[test]
    fn invalid_cidr_rejects_the_entire_policy() {
        for invalid in [
            "not-a-cidr",
            "192.0.2.0/33",
            "2001:db8::/129",
            "192.0.2.1",
            "",
        ] {
            for field in ["allow_targets", "deny_targets"] {
                let valid = vec!["0.0.0.0/0".into(), "::/0".into()];
                let mixed = vec!["192.0.2.0/24".into(), invalid.into()];
                let result = if field == "allow_targets" {
                    TargetPolicy::new(&mixed, &valid)
                } else {
                    TargetPolicy::new(&valid, &mixed)
                };
                let error = result.err().expect("invalid policy must be rejected");
                let message = error.to_string();
                assert!(message.contains(&format!("{field}[1]")), "{message}");
                assert!(message.contains(&format!("{invalid:?}")), "{message}");
            }
        }
    }

    #[test]
    fn sorted_interval_engine_matches_cidr_oracle_across_edge_cases() {
        let global_allow = [
            "10.0.0.0/9",
            "10.128.0.0/9",
            "192.0.2.0/25",
            "192.0.2.128/25",
            "203.0.113.0/24",
            "255.255.255.255/32",
            "2001:db8::/33",
            "2001:db8:8000::/33",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128",
        ];
        let global_deny = ["10.0.0.0/24", "192.0.2.10/31", "2001:db8::/48"];
        let restriction = TargetRestrictionSection {
            allow_targets: Some(vec![
                "10.0.0.0/16".into(),
                "192.0.2.0/24".into(),
                "255.255.255.255/32".into(),
                "2001:db8::/32".into(),
                "::ffff:203.0.113.0/120".into(),
            ]),
            deny_targets: vec!["10.0.5.0/24".into(), "::ffff:192.0.2.200/128".into()],
            allow_ports: None,
        };

        let compiled = TargetPolicy::new(
            &global_allow.map(str::to_owned),
            &global_deny.map(str::to_owned),
        )
        .unwrap()
        .with_restrictions(Some(
            TargetRestrictions::from_section(&restriction).unwrap(),
        ));

        let parse_list = |items: &[&str]| -> Vec<IpNet> {
            items
                .iter()
                .map(|s| canonical_net(s.parse().unwrap()))
                .collect()
        };
        let oracle_allow = parse_list(&global_allow);
        let oracle_deny = parse_list(&global_deny);
        let oracle_rest_allow: Vec<IpNet> = restriction
            .allow_targets
            .as_ref()
            .unwrap()
            .iter()
            .map(|s| canonical_net(s.parse().unwrap()))
            .collect();
        let oracle_rest_deny: Vec<IpNet> = restriction
            .deny_targets
            .iter()
            .map(|s| canonical_net(s.parse().unwrap()))
            .collect();

        let oracle = |raw: IpAddr| -> bool {
            let addr = raw.to_canonical();
            if oracle_rest_deny.iter().any(|n| n.contains(&addr))
                || !oracle_rest_allow.iter().any(|n| n.contains(&addr))
            {
                return false;
            }
            !oracle_deny.iter().any(|n| n.contains(&addr))
                && oracle_allow.iter().any(|n| n.contains(&addr))
        };

        for sample in [
            "0.0.0.0",
            "10.0.0.0",
            "10.0.0.255",
            "10.0.1.0",
            "10.0.5.42",
            "10.1.0.0",
            "192.0.2.9",
            "192.0.2.10",
            "192.0.2.11",
            "192.0.2.127",
            "192.0.2.128",
            "192.0.2.200",
            "::ffff:192.0.2.200",
            "::ffff:192.0.2.201",
            "203.0.113.10",
            "255.255.255.254",
            "255.255.255.255",
            "::",
            "2001:db8::1",
            "2001:db8:1::1",
            "2001:db8:8000::1",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = sample.parse().unwrap();
            assert_eq!(compiled.is_allowed(ip), oracle(ip), "mismatch for {sample}");
        }
    }

    #[test]
    fn effective_ranges_agree_with_is_allowed_including_mapped_v6() {
        let p = policy(
            &["0.0.0.0/0", "::/0"],
            &["127.0.0.0/8", "10.0.0.0/8", "::1/128", "fc00::/7"],
        );
        let v4_ranges = p.effective_v4_ranges();
        let v6_ranges = p.effective_v6_ranges();
        assert!(p.allows_any_v4());
        assert!(p.allows_any_v6());
        for sample in [
            "0.0.0.0",
            "9.255.255.255",
            "10.0.0.1",
            "11.0.0.0",
            "126.255.255.255",
            "127.0.0.1",
            "128.0.0.0",
            "192.0.2.1",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "::ffff:9.255.255.255",
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:192.0.2.1",
            "::fffe:ffff:ffff",
            "::1:0:0:0",
            "2001:db8::1",
            "fc00::1",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fe00::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = sample.parse().unwrap();
            let in_ranges = match ip {
                IpAddr::V4(v4) => contains_interval(u32::from(v4), &v4_ranges),
                IpAddr::V6(v6) => contains_interval(u128::from(v6), &v6_ranges),
            };
            assert_eq!(in_ranges, p.is_allowed(ip), "mismatch for {sample}");
        }

        // Disjoint IPv4-only mapped subrange under ::ffff:0:0/96 vs allowed IPv6 range.
        assert!(
            p.effective_v6_in("::ffff:127.0.0.0/104".parse().unwrap())
                .is_empty()
        );
        assert!(
            !p.effective_v6_in("::ffff:192.0.2.0/120".parse().unwrap())
                .is_empty()
        );
    }
}
