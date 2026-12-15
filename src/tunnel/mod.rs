// Tunnel types — shared definitions for CONNECT, CONNECT-UDP, and CONNECT-IP.

mod budget;
pub mod ip;
pub mod ip_mtu;
pub mod ip_scope;
pub(crate) mod resolver;
pub(crate) mod target;
pub mod tcp;
pub mod udp;
pub mod udp_bind;
