//! Per-account authorization, protocol restrictions, target narrowing, and
//! concurrent tunnel quotas.

pub mod quota;
pub mod rules;

use anyhow::Context as _;

pub use quota::AccountKey;
pub(crate) use quota::{AccountTunnelGuard, AccountTunnelLimiter};
pub use rules::ProxyProtocol;

use crate::config::{IpTargetRestrictionSection, TargetRestrictionSection};
use crate::policy::{TargetPolicy, TargetRestrictions};

/// Upper bound matching `MAX_CONNECTIONS` / `MAX_TUNNELS_PER_CONNECTION` style
/// sanity validation on account-level concurrent tunnel caps.
pub const MAX_ACCOUNT_TUNNELS: usize = 1_000_000;

/// Maximum byte length of an explicit Basic `account_id` used to share quotas
/// across listeners.
pub const MAX_ACCOUNT_ID_LEN: usize = 128;

/// Validate an optional explicit cross-listener `account_id`.
pub fn validate_account_id(account_id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !account_id.is_empty() && account_id.len() <= MAX_ACCOUNT_ID_LEN,
        "account_id must be 1..={MAX_ACCOUNT_ID_LEN} bytes (got {})",
        account_id.len()
    );
    anyhow::ensure!(
        account_id.bytes().all(|byte| byte.is_ascii_graphic()),
        "account_id must contain only printable non-whitespace ASCII characters"
    );
    Ok(())
}

/// Validate that every Basic user entry sharing an explicit `account_id`
/// (across listeners or within a listener, including disabled entries)
/// configures the exact same `max_tunnels` limit.
pub fn validate_listeners_shared_account_caps(
    listeners: &[crate::config::ListenerSection],
) -> anyhow::Result<()> {
    use std::collections::HashMap;

    struct Seen {
        listener_index: usize,
        username: String,
        max_tunnels: Option<usize>,
    }

    let mut by_id: HashMap<String, Seen> = HashMap::new();
    for (listener_index, listener) in listeners.iter().enumerate() {
        if !listener.auth.basic_enabled() {
            continue;
        }
        for user in listener.auth.effective_basic_user_entries() {
            let Some(account_id) = user.account_id else {
                continue;
            };
            validate_account_id(&account_id).with_context(|| {
                format!(
                    "listener {} Basic user {:?}",
                    listener_index + 1,
                    user.username
                )
            })?;
            match by_id.get(&account_id) {
                None => {
                    by_id.insert(
                        account_id,
                        Seen {
                            listener_index,
                            username: user.username,
                            max_tunnels: user.max_tunnels,
                        },
                    );
                }
                Some(first)
                    if !rules::shared_account_cap_consistent(
                        first.max_tunnels,
                        user.max_tunnels,
                    ) =>
                {
                    anyhow::bail!(
                        "shared account_id {account_id:?} declares conflicting max_tunnels limits \
                         (listener {} user {:?} sets {:?}, while listener {} user {:?} sets {:?})",
                        first.listener_index + 1,
                        first.username,
                        first.max_tunnels,
                        listener_index + 1,
                        user.username,
                        user.max_tunnels,
                    );
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// Validated governance policy bound to a single configured Basic user or
/// enrolled client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPolicy {
    pub enabled: bool,
    pub allow_tcp: Option<bool>,
    pub allow_udp: Option<bool>,
    pub allow_ip: Option<bool>,
    pub max_tunnels: Option<usize>,
    pub tcp_targets: Option<TargetRestrictions>,
    pub udp_targets: Option<TargetRestrictions>,
    pub ip_targets: Option<TargetRestrictions>,
}

impl Default for AccountPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_tcp: None,
            allow_udp: None,
            allow_ip: None,
            max_tunnels: None,
            tcp_targets: None,
            udp_targets: None,
            ip_targets: None,
        }
    }
}

/// Raw configuration inputs used to construct a validated [`AccountPolicy`].
pub struct AccountPolicyInput<'a> {
    pub enabled: bool,
    pub allow_tcp: Option<bool>,
    pub allow_udp: Option<bool>,
    pub allow_ip: Option<bool>,
    pub max_tunnels: Option<usize>,
    pub tcp_targets: Option<&'a TargetRestrictionSection>,
    pub udp_targets: Option<&'a TargetRestrictionSection>,
    pub ip_targets: Option<&'a IpTargetRestrictionSection>,
}

impl AccountPolicy {
    /// Parse and validate all per-account fields unconditionally, even when
    /// `enabled = false`, so typos cannot hide in disabled entries.
    pub fn from_input(input: AccountPolicyInput<'_>) -> anyhow::Result<Self> {
        if let Some(limit) = input.max_tunnels {
            anyhow::ensure!(
                (1..=MAX_ACCOUNT_TUNNELS).contains(&limit),
                "max_tunnels must be in 1..={MAX_ACCOUNT_TUNNELS} (got {limit})"
            );
        }
        let tcp_targets = input
            .tcp_targets
            .map(TargetRestrictions::from_section)
            .transpose()
            .context("tcp_targets")?;
        let udp_targets = input
            .udp_targets
            .map(TargetRestrictions::from_section)
            .transpose()
            .context("udp_targets")?;
        let ip_targets = input
            .ip_targets
            .map(TargetRestrictions::from_ip_section)
            .transpose()
            .context("ip_targets")?;

        Ok(Self {
            enabled: input.enabled,
            allow_tcp: input.allow_tcp,
            allow_udp: input.allow_udp,
            allow_ip: input.allow_ip,
            max_tunnels: input.max_tunnels,
            tcp_targets,
            udp_targets,
            ip_targets,
        })
    }

    #[inline]
    pub fn allows_protocol(&self, global_enabled: bool, protocol: ProxyProtocol) -> bool {
        rules::protocol_allowed(
            global_enabled,
            self.enabled,
            self.allow_tcp,
            self.allow_udp,
            self.allow_ip,
            protocol,
        )
    }

    pub fn effective_tcp_policy(&self, base: &TargetPolicy) -> TargetPolicy {
        match &self.tcp_targets {
            None => base.clone(),
            Some(extra) => base.narrow(extra),
        }
    }

    pub fn effective_udp_policy(&self, base: &TargetPolicy) -> TargetPolicy {
        match &self.udp_targets {
            None => base.clone(),
            Some(extra) => base.narrow(extra),
        }
    }

    pub fn effective_ip_policy(&self, base: &TargetPolicy) -> TargetPolicy {
        match &self.ip_targets {
            None => base.clone(),
            Some(extra) => base.narrow(extra),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_account_id_rejects_empty_oversized_and_whitespace() {
        assert!(validate_account_id("shared-ops_1").is_ok());
        assert!(validate_account_id(&"a".repeat(MAX_ACCOUNT_ID_LEN)).is_ok());
        assert!(validate_account_id("").is_err());
        assert!(validate_account_id(&"a".repeat(MAX_ACCOUNT_ID_LEN + 1)).is_err());
        assert!(validate_account_id("shared ops").is_err());
        assert!(validate_account_id("shared\nops").is_err());
        assert!(validate_account_id("shared-ü").is_err());
    }

    #[test]
    fn shared_account_id_requires_identical_max_tunnels_across_listeners_and_disabled_entries() {
        use crate::config::{AuthMode, AuthSection, BasicUser, ListenerSection, ListenerTransport};

        let make_listener = |mode: AuthMode, users: Vec<BasicUser>| ListenerSection {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            transport: ListenerTransport::Http2,
            shards: 1,
            max_datagram_size: None,
            tcp_targets: None,
            udp_targets: None,
            auth: AuthSection {
                enabled: true,
                mode,
                stealth: true,
                username: String::new(),
                password_hash: String::new(),
                users,
            },
        };
        let user =
            |name: &str, account_id: Option<&str>, max_tunnels: Option<usize>, enabled: bool| {
                BasicUser {
                    username: name.into(),
                    password_hash: "hash".into(),
                    account_id: account_id.map(str::to_owned),
                    enabled,
                    max_tunnels,
                    ..BasicUser::default()
                }
            };

        // Matching explicit caps or both omitted succeed.
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
            ])
            .is_ok()
        );
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), None, true)]),
                make_listener(AuthMode::Basic, vec![user("b", Some("s1"), None, true)]),
            ])
            .is_ok()
        );

        // Distinct caps or Some vs None fail across listeners, within one listener, and on disabled entries.
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(3), true)]),
            ])
            .is_err()
        );
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), None, true)]),
            ])
            .is_err()
        );
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(4), false)]),
            ])
            .is_err()
        );
        assert!(
            validate_listeners_shared_account_caps(&[make_listener(
                AuthMode::Basic,
                vec![
                    user("a", Some("s1"), Some(2), true),
                    user("b", Some("s1"), Some(3), true),
                ],
            )])
            .is_err()
        );

        // Distinct account_ids or non-Basic listeners with inactive Basic users do not conflict.
        assert!(
            validate_listeners_shared_account_caps(&[
                make_listener(AuthMode::Basic, vec![user("a", Some("s1"), Some(2), true)]),
                make_listener(
                    AuthMode::ClientCert,
                    vec![user("a", Some("s1"), Some(9), true)],
                ),
                make_listener(AuthMode::Basic, vec![user("c", Some("s2"), Some(5), true)]),
            ])
            .is_ok()
        );
    }

    #[test]
    fn disabled_account_validates_all_policy_fields() {
        let bad_cidr = IpTargetRestrictionSection {
            allow_targets: Some(vec!["not-a-cidr".into()]),
            deny_targets: Vec::new(),
        };
        assert!(
            AccountPolicy::from_input(AccountPolicyInput {
                enabled: false,
                allow_tcp: Some(true),
                allow_udp: None,
                allow_ip: None,
                max_tunnels: None,
                tcp_targets: None,
                udp_targets: None,
                ip_targets: Some(&bad_cidr),
            })
            .is_err()
        );

        assert!(
            AccountPolicy::from_input(AccountPolicyInput {
                enabled: false,
                allow_tcp: None,
                allow_udp: None,
                allow_ip: None,
                max_tunnels: Some(0),
                tcp_targets: None,
                udp_targets: None,
                ip_targets: None,
            })
            .is_err()
        );
    }

    #[test]
    fn protocol_gate_never_widens_global_disabled() {
        let policy = AccountPolicy {
            enabled: true,
            allow_tcp: Some(true),
            allow_udp: Some(false),
            allow_ip: Some(true),
            ..Default::default()
        };
        assert!(!policy.allows_protocol(false, ProxyProtocol::Tcp));
        assert!(policy.allows_protocol(true, ProxyProtocol::Tcp));
        assert!(!policy.allows_protocol(true, ProxyProtocol::Udp));
        assert!(policy.allows_protocol(true, ProxyProtocol::Ip));

        let disabled = AccountPolicy {
            enabled: false,
            allow_tcp: Some(true),
            ..Default::default()
        };
        assert!(!disabled.allows_protocol(true, ProxyProtocol::Tcp));
    }

    #[test]
    fn account_tunnel_limiter_tracks_and_reclaims_slots() {
        let limiter = AccountTunnelLimiter::new();
        let alice = AccountKey::Basic {
            listener_index: 0,
            username: "alice".into(),
        };
        let bob = AccountKey::Basic {
            listener_index: 0,
            username: "bob".into(),
        };

        let g1 = limiter.try_acquire(alice.clone(), Some(2)).unwrap();
        let g2 = limiter.try_acquire(alice.clone(), Some(2)).unwrap();
        assert!(limiter.try_acquire(alice.clone(), Some(2)).is_none());
        assert_eq!(limiter.active_count(&alice), 2);

        // Unrelated account stays unaffected.
        let _bob_guard = limiter.try_acquire(bob.clone(), Some(1)).unwrap();

        // Dropping releases slot cleanly; even adding a tighter cap later observes live count.
        drop(g1);
        assert_eq!(limiter.active_count(&alice), 1);
        assert!(limiter.try_acquire(alice.clone(), Some(1)).is_none());
        let alice_shared = AccountKey::SharedBasic {
            account_id: "shared-ops".into(),
        };
        let alice_l0 = AccountKey::Basic {
            listener_index: 0,
            username: "alice".into(),
        };
        let alice_l1 = AccountKey::Basic {
            listener_index: 1,
            username: "alice".into(),
        };
        assert_ne!(alice_l0, alice_l1);
        assert_ne!(alice_shared, alice_l0);
        let shared_g = limiter.try_acquire(alice_shared.clone(), Some(1)).unwrap();
        assert!(limiter.try_acquire(alice_shared.clone(), Some(1)).is_none());
        drop(shared_g);

        let g3 = limiter.try_acquire(alice.clone(), Some(2)).unwrap();
        drop((g2, g3));
        assert_eq!(limiter.active_count(&alice), 0);
    }
}
