//! `airlock-exit`: the only process with a real network connection. Box
//! traffic arrives on three listeners and leaves only through a Nym mixnet
//! tunnel; nothing is dialed or resolved on the host for the box. Box DNS is
//! answered by the exit itself, through DNS over HTTPS inside the tunnel.

pub mod config;
pub mod control;
pub mod dns;
pub mod dnsmsg;
pub mod doh;
pub mod flowlog;
pub mod identity;
pub mod listen;
pub mod policy;
pub mod resolver;
pub mod state;
pub mod testing;
pub mod tunnel;
pub mod udp;
