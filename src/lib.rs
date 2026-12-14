pub use masque_wire::{
    capsule, datagram, dns, icmp, ip_packet, udp_bind as wire_udp_bind, uri, varint,
};

pub mod account;
pub mod address_pool;
mod admission;
pub(crate) use std::collections::hash_map::RandomState as AdmissionHash;
pub(crate) use std::sync as shared_sync;
pub mod auth;
pub mod client_identity;
pub mod config;
pub mod connection;
pub mod crypto;
pub mod enroll;
pub mod error;
pub mod fxhash;
mod metrics;
mod net;
mod observability;
pub mod policy;
pub mod routing;
mod runtime_status;
mod scheduler;
pub mod server;
mod systemd;
pub mod tun;
pub mod tunnel;

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod test_support;
