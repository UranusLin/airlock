//! Task 1 stub of `airlock-exit`.
//!
//! Accepts TCP that the firewall in the `exit` container redirected to the
//! transparent port, reads the destination the box asked for
//! (`SO_ORIGINAL_DST`), prints it, and closes the connection. It relays
//! nothing and never dials out: the Nym tunnel arrives in Task 2.

use std::io::{self, Write};
use std::net::{SocketAddrV4, TcpListener, TcpStream};

const DEFAULT_LISTEN: &str = "0.0.0.0:15001";

fn main() -> io::Result<()> {
    let listen = std::env::var("AIRLOCK_TRANSPARENT_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.into());
    let listener = TcpListener::bind(&listen)?;
    log(&format!("airlock-exit stub: transparent listener on {listen}, relaying nothing"));

    for conn in listener.incoming() {
        match conn {
            Ok(stream) => handle(stream),
            Err(e) => log(&format!("accept error: {e}")),
        }
    }
    Ok(())
}

fn handle(stream: TcpStream) {
    let peer = stream
        .peer_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    match original_dst(&stream) {
        Ok(dst) => log(&format!("transparent peer={peer} original_dst={dst} verdict=closed reason=stub")),
        Err(e) => log(&format!("transparent peer={peer} original_dst=? error={e}")),
    }
    // Dropping the stream closes it; nothing is relayed.
}

fn log(line: &str) {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "{line}");
    let _ = out.flush();
}

#[cfg(target_os = "linux")]
fn original_dst(stream: &TcpStream) -> io::Result<SocketAddrV4> {
    use std::net::Ipv4Addr;
    use std::os::fd::AsRawFd;

    // SAFETY: getsockopt writes at most `len` bytes into `addr`, which is a
    // zeroed sockaddr_in owned by this frame.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok(SocketAddrV4::new(ip, u16::from_be(addr.sin_port)))
}

#[cfg(not(target_os = "linux"))]
fn original_dst(_stream: &TcpStream) -> io::Result<SocketAddrV4> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_ORIGINAL_DST is Linux-only",
    ))
}
