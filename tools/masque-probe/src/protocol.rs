use crate::report::ProbeFailure;
use masque_wire::capsule::{AssignedAddress, CapsuleFrame, IpAddress};
use masque_wire::udp_bind::{
    SfBooleanHeader, parse_proxy_public_address, parse_sf_boolean_headers,
};
use std::net::IpAddr;

pub fn verify_bind<'a>(
    bind: impl Iterator<Item = &'a [u8]>,
    mut public: impl Iterator<Item = &'a [u8]>,
) -> Result<(), ProbeFailure> {
    let valid = public
        .next()
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(parse_proxy_public_address)
        .is_some_and(|addrs| {
            !addrs.is_empty()
                && addrs
                    .iter()
                    .all(|a| !a.ip().is_unspecified() && !a.ip().is_multicast())
        });
    if parse_sf_boolean_headers(bind) != SfBooleanHeader::True || !valid || public.next().is_some()
    {
        return Err(ProbeFailure::new(
            "UDP_BIND_NOT_NEGOTIATED",
            "expected Connect-UDP-Bind and a valid Proxy-Public-Address",
        ));
    }
    Ok(())
}

pub fn ip_path(scope: Option<IpAddr>) -> String {
    match scope {
        None => "/.well-known/masque/ip/*/*/".into(),
        Some(ip) => format!(
            "/.well-known/masque/ip/{}/17/",
            crate::endpoint::encode_path_segment(&ip.to_string())
        ),
    }
}

// Setup capsules may arrive in separate DATA frames or in either order.
#[derive(Default)]
pub struct IpSetup {
    addresses: Vec<AssignedAddress>,
    scoped_route: bool,
}

impl IpSetup {
    pub fn accept(
        &mut self,
        frames: Vec<CapsuleFrame>,
        scope: Option<IpAddr>,
    ) -> Result<Option<Vec<AssignedAddress>>, ProbeFailure> {
        for frame in frames {
            match frame {
                CapsuleFrame::AddressAssign(addresses) => self.addresses = addresses,
                CapsuleFrame::RouteAdvertisement(routes) => {
                    if let Some(ip) = scope {
                        let expected = match ip {
                            IpAddr::V4(v) => IpAddress::V4(v),
                            IpAddr::V6(v) => IpAddress::V6(v),
                        };
                        if !matches!(routes.as_slice(), [r] if r.start == expected && r.end == expected && r.ip_protocol == 17)
                        {
                            return Err(ProbeFailure::new(
                                "CONNECT_IP_SCOPE_MISMATCH",
                                "expected exactly one host route restricted to UDP",
                            ));
                        }
                        self.scoped_route = true;
                    }
                }
                _ => {}
            }
        }
        let assigned = self.addresses.iter().any(|a| {
            scope.is_none_or(|ip| {
                let addr = match a.ip {
                    IpAddress::V4(v) => IpAddr::V4(v),
                    IpAddress::V6(v) => IpAddr::V6(v),
                };
                a.request_id == 0 && addr.is_ipv4() == ip.is_ipv4() && !addr.is_unspecified()
            })
        });
        Ok((assigned && (scope.is_none() || self.scoped_route))
            .then(|| std::mem::take(&mut self.addresses)))
    }
}

pub fn ensure_success_status(status: u16, target: &str) -> Result<(), ProbeFailure> {
    match status {
        200 => Ok(()),
        407 => Err(ProbeFailure::new(
            "AUTH_REJECTED",
            "server returned HTTP 407; credentials are missing or invalid",
        )),
        403 => Err(ProbeFailure::new(
            "TARGET_POLICY_DENIED",
            format!("server policy denied target {target} with HTTP 403"),
        )),
        404 => Err(ProbeFailure::new(
            "PROTOCOL_REJECTED",
            "server returned HTTP 404; verify credentials, endpoint and CONNECT support (the response does not distinguish them)",
        )),
        502 => Err(ProbeFailure::new(
            "TARGET_CONNECT_FAILED",
            format!("proxy was reached, but it could not connect to target {target} (HTTP 502)"),
        )),
        504 => Err(ProbeFailure::new(
            "TARGET_CONNECT_TIMEOUT",
            format!("proxy target setup timed out for {target} (HTTP 504)"),
        )),
        status => Err(ProbeFailure::new(
            "CONNECT_REJECTED",
            format!("server rejected CONNECT with HTTP {status}"),
        )),
    }
}

pub fn dns_query() -> Vec<u8> {
    let mut query = vec![
        0x4d, 0x51, // ID
        0x01, 0x00, // recursion desired
        0x00, 0x01, // one question
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in ["example", "com"] {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0, 0, 1, 0, 1]); // root, A, IN
    query
}

pub fn validate_dns_response(response: &[u8]) -> Result<(), ProbeFailure> {
    if response.len() < 12 || response[..2] != [0x4d, 0x51] || response[2] & 0x80 == 0 {
        return Err(ProbeFailure::new(
            "UDP_RESPONSE_INVALID",
            "received UDP payload is not the matching DNS response",
        ));
    }
    Ok(())
}

pub fn udp_probe_payload(dns: bool) -> Vec<u8> {
    if dns {
        dns_query()
    } else {
        b"masque-probe-connect-udp-echo".to_vec()
    }
}

pub fn validate_udp_probe_response(
    response: &[u8],
    request: &[u8],
    dns: bool,
) -> Result<(), ProbeFailure> {
    if dns {
        validate_dns_response(response)
    } else if response == request {
        Ok(())
    } else {
        Err(ProbeFailure::new(
            "UDP_RESPONSE_INVALID",
            "echo target returned a payload that does not match the request",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_ipv6_requires_both_assignment_and_exact_udp_route() {
        use masque_wire::capsule::IpAddressRange;
        let ip = "2001:db8::20".parse().unwrap();
        let scope = Some(IpAddr::V6(ip));
        assert_eq!(
            ip_path(scope),
            "/.well-known/masque/ip/2001%3Adb8%3A%3A20/17/"
        );
        let route = |protocol| {
            CapsuleFrame::RouteAdvertisement(vec![IpAddressRange {
                start: IpAddress::V6(ip),
                end: IpAddress::V6(ip),
                ip_protocol: protocol,
            }])
        };
        let lease = CapsuleFrame::AddressAssign(vec![AssignedAddress {
            ip: IpAddress::V6("2001:db8::10".parse().unwrap()),
            request_id: 0,
            prefix_len: 128,
        }]);
        for (first, second) in [(lease.clone(), route(17)), (route(17), lease.clone())] {
            let mut setup = IpSetup::default();
            assert!(setup.accept(vec![first], scope).unwrap().is_none());
            assert!(setup.accept(vec![second], scope).unwrap().is_some());
        }
        assert!(
            IpSetup::default()
                .accept(vec![lease, route(0)], scope)
                .is_err()
        );
    }

    #[test]
    fn bind_rejects_missing_or_invalid_advertisements() {
        for value in ["", "\"192.0.2.1:0\"", "\"0.0.0.0:1234\""] {
            assert!(
                verify_bind(
                    [b"?1".as_slice()].into_iter(),
                    [value.as_bytes()].into_iter()
                )
                .is_err()
            );
        }
    }

    #[test]
    fn dns_query_and_response_validation_use_a_stable_id() {
        let query = dns_query();
        assert_eq!(&query[..2], &[0x4d, 0x51]);
        let mut response = query;
        response[2] |= 0x80;
        assert!(validate_dns_response(&response).is_ok());
        response[0] = 0;
        assert!(validate_dns_response(&response).is_err());
    }

    #[test]
    fn status_codes_have_actionable_categories() {
        assert_eq!(
            ensure_success_status(407, "example.com:443")
                .unwrap_err()
                .code,
            "AUTH_REJECTED"
        );
        assert_eq!(
            ensure_success_status(502, "example.com:443")
                .unwrap_err()
                .code,
            "TARGET_CONNECT_FAILED"
        );
        assert_eq!(
            ensure_success_status(504, "example.com:443")
                .unwrap_err()
                .code,
            "TARGET_CONNECT_TIMEOUT"
        );
    }
}
