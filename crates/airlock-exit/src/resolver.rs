//! Names asked for over CONNECT and SOCKS5 (ATYP 0x03) are resolved through a
//! [`Resolver`], never by the host. Until the tunnel resolver exists (Task 3),
//! the binary uses [`NoResolver`], which refuses every name.

use std::net::Ipv4Addr;

use crate::tunnel::BoxFuture;

pub trait Resolver: Send + Sync {
    /// Resolves `host` to one IPv4 address, or returns a refusal reason.
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Ipv4Addr, String>>;
}

/// Refuses every name with reason `no_resolver`.
pub struct NoResolver;

impl Resolver for NoResolver {
    fn resolve<'a>(&'a self, _host: &'a str) -> BoxFuture<'a, Result<Ipv4Addr, String>> {
        Box::pin(async { Err("no_resolver".to_string()) })
    }
}
