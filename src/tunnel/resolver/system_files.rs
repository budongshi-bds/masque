//! Parsers for `/etc/resolv.conf` and `/etc/hosts`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

const MAX_NAMESERVERS: usize = 16;
const MAX_SEARCH_DOMAINS: usize = 6;
const DEFAULT_NDOTS: usize = 1;
const MAX_NDOTS: usize = 15;

/// Parsed subset of `/etc/resolv.conf` relevant to target resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvConf {
    pub(crate) nameservers: Vec<SocketAddr>,
    pub(crate) search: Vec<String>,
    pub(crate) ndots: usize,
    pub(crate) timeout_secs: Option<u64>,
    pub(crate) attempts: Option<usize>,
}

impl Default for ResolvConf {
    fn default() -> Self {
        Self {
            nameservers: Vec::new(),
            search: Vec::new(),
            ndots: DEFAULT_NDOTS,
            timeout_secs: None,
            attempts: None,
        }
    }
}

/// Load `/etc/resolv.conf` on Unix, returning defaults if missing or unreadable.
pub(crate) fn load_system_resolv_conf() -> ResolvConf {
    #[cfg(unix)]
    {
        match std::fs::read_to_string("/etc/resolv.conf") {
            Ok(contents) => parse_resolv_conf(&contents),
            Err(_) => ResolvConf::default(),
        }
    }
    #[cfg(not(unix))]
    {
        ResolvConf::default()
    }
}

/// Parse `resolv.conf` contents cleanly without failing on unsupported directives.
pub(crate) fn parse_resolv_conf(text: &str) -> ResolvConf {
    let mut conf = ResolvConf::default();

    for raw_line in text.lines() {
        let line = strip_resolv_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_ascii_whitespace();
        let Some(directive) = tokens.next() else {
            continue;
        };

        match directive {
            "nameserver" => {
                if conf.nameservers.len() >= MAX_NAMESERVERS {
                    continue;
                }
                let Some(value) = tokens.next() else {
                    continue;
                };
                if let Ok(ip) = value.parse::<IpAddr>()
                    && !ip.to_canonical().is_unspecified()
                {
                    let addr = SocketAddr::new(ip, 53);
                    if !conf.nameservers.contains(&addr) {
                        conf.nameservers.push(addr);
                    }
                }
            }
            "search" | "domain" => {
                // Per resolv.conf(5), the last `domain` or `search` directive wins.
                let mut domains = Vec::new();
                for token in tokens {
                    if domains.len() >= MAX_SEARCH_DOMAINS {
                        break;
                    }
                    if let Ok(normalized) = crate::dns::normalize_dns_name(token)
                        && !domains.contains(&normalized)
                    {
                        domains.push(normalized);
                    }
                    if directive == "domain" {
                        break;
                    }
                }
                if !domains.is_empty() {
                    conf.search = domains;
                }
            }
            "options" => {
                for opt in tokens {
                    if let Some(value) = opt.strip_prefix("ndots:")
                        && let Ok(parsed) = value.parse::<usize>()
                    {
                        conf.ndots = parsed.min(MAX_NDOTS);
                    } else if let Some(value) = opt.strip_prefix("timeout:")
                        && let Ok(parsed) = value.parse::<u64>()
                    {
                        conf.timeout_secs = Some(parsed.clamp(1, 30));
                    } else if let Some(value) = opt.strip_prefix("attempts:")
                        && let Ok(parsed) = value.parse::<usize>()
                    {
                        conf.attempts = Some(parsed.clamp(1, 5));
                    }
                }
            }
            _ => {}
        }
    }

    conf
}

fn strip_resolv_comment(line: &str) -> &str {
    match line.find(['#', ';']) {
        Some(idx) => &line[..idx],
        None => line,
    }
}

/// Static hostname-to-address table parsed from `/etc/hosts`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HostsTable {
    entries: HashMap<String, Vec<IpAddr>>,
}

/// Load `/etc/hosts` on Unix, returning an empty table if missing or unreadable.
pub(crate) fn load_system_hosts() -> HostsTable {
    #[cfg(unix)]
    {
        match std::fs::read_to_string("/etc/hosts") {
            Ok(contents) => parse_hosts_file(&contents),
            Err(_) => HostsTable::default(),
        }
    }
    #[cfg(not(unix))]
    {
        HostsTable::default()
    }
}

/// Parse `/etc/hosts` contents into normalized lowercase hostname entries.
pub(crate) fn parse_hosts_file(text: &str) -> HostsTable {
    let mut entries: HashMap<String, Vec<IpAddr>> = HashMap::new();

    for raw_line in text.lines() {
        let line = match raw_line.split_once('#') {
            Some((head, _)) => head,
            None => raw_line,
        }
        .trim();
        if line.is_empty() {
            continue;
        }
        let mut tokens = line.split_ascii_whitespace();
        let Some(ip_token) = tokens.next() else {
            continue;
        };
        let Ok(ip) = ip_token.parse::<IpAddr>() else {
            continue;
        };
        for alias in tokens {
            let Ok(normalized) = crate::dns::normalize_dns_name(alias) else {
                continue;
            };
            let list = entries.entry(normalized).or_default();
            if !list.contains(&ip) {
                list.push(ip);
            }
        }
    }

    HostsTable { entries }
}

impl HostsTable {
    pub(crate) fn lookup(&self, host: &str) -> Option<&[IpAddr]> {
        let normalized = crate::dns::normalize_dns_name(host).ok()?;
        self.entries.get(&normalized).map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parses_resolv_conf_directives_and_options() {
        let conf = parse_resolv_conf(
            r#"
# Comment line
; Semicolon comment
domain old.example.test
search corp.example.test. internal.test # inline comment
nameserver 192.0.2.1
nameserver 192.0.2.1
nameserver 2001:db8::53 ; inline comment
nameserver fe80::1%eth0
nameserver 0.0.0.0
options ndots:3 timeout:5 attempts:4
"#,
        );

        assert_eq!(
            conf.nameservers,
            vec![
                "192.0.2.1:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(
            conf.search,
            vec!["corp.example.test".to_string(), "internal.test".to_string()]
        );
        assert_eq!(conf.ndots, 3);
        assert_eq!(conf.timeout_secs, Some(5));
        assert_eq!(conf.attempts, Some(4));
    }

    #[test]
    fn parses_hosts_file_case_insensitively_and_preserves_unspecified_blocks() {
        let table = parse_hosts_file(
            r#"
127.0.0.1 localhost localhost.localdomain # loopback
::1 Localhost.
0.0.0.0 blocked.test
:: blocked6.test
0.0.0.0 mixed.test
192.0.2.10 mixed.test app.internal APP
2001:db8::10 app.internal
"#,
        );

        assert_eq!(
            table.lookup("LOCALHOST"),
            Some(
                [
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ]
                .as_slice()
            )
        );
        assert_eq!(
            table.lookup("app.internal."),
            Some(
                [
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
                ]
                .as_slice()
            )
        );
        assert_eq!(
            table.lookup("blocked.test"),
            Some([IpAddr::V4(Ipv4Addr::UNSPECIFIED)].as_slice())
        );
        assert_eq!(
            table.lookup("blocked6.test"),
            Some([IpAddr::V6(Ipv6Addr::UNSPECIFIED)].as_slice())
        );
        assert_eq!(
            table.lookup("mixed.test"),
            Some(
                [
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
                ]
                .as_slice()
            )
        );
    }
}
