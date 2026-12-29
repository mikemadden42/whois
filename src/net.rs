//! Name resolution and connection setup.

use std::ffi::{CStr, CString};
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::ptr;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

/// The addresses a host name resolved to, and its canonical name.
pub struct HostInfo {
    pub addrs: Vec<SocketAddr>,
    pub canonname: Option<String>,
}

/// Resolves `host` and `port` with getaddrinfo(3). Unlike std's resolver,
/// this accepts service names such as "nicname" and reports the canonical
/// name, which decides how queries to Verisign are phrased.
pub fn resolve(host: &str, port: &str) -> Result<HostInfo, String> {
    let c_host = CString::new(host).map_err(|_| "invalid host name".to_owned())?;
    let c_port = CString::new(port).map_err(|_| "invalid port".to_owned())?;

    // SAFETY: an all-zero addrinfo is a valid "no hints" value.
    let mut hints: libc::addrinfo = unsafe { mem::zeroed() };
    hints.ai_flags = libc::AI_CANONNAME;
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_STREAM;

    let mut res: *mut libc::addrinfo = ptr::null_mut();
    // SAFETY: all pointers are valid for the duration of the call.
    let error = unsafe { libc::getaddrinfo(c_host.as_ptr(), c_port.as_ptr(), &hints, &mut res) };
    if error != 0 {
        // SAFETY: gai_strerror returns a static NUL-terminated string.
        let msg = unsafe { CStr::from_ptr(libc::gai_strerror(error)) };
        return Err(msg.to_string_lossy().into_owned());
    }

    let mut info = HostInfo {
        addrs: Vec::new(),
        canonname: None,
    };
    let mut cur = res;
    while !cur.is_null() {
        // SAFETY: `cur` is a node of the list getaddrinfo returned, which
        // stays valid until freeaddrinfo below.
        let ai = unsafe { &*cur };
        if info.canonname.is_none() && !ai.ai_canonname.is_null() {
            // SAFETY: ai_canonname is a NUL-terminated string when set.
            let name = unsafe { CStr::from_ptr(ai.ai_canonname) };
            info.canonname = Some(name.to_string_lossy().into_owned());
        }
        // SAFETY: ai_addr points to a sockaddr of length ai_addrlen.
        if let Some(addr) = unsafe { sockaddr_to_std(ai.ai_addr, ai.ai_addrlen) } {
            info.addrs.push(addr);
        }
        cur = ai.ai_next;
    }
    // SAFETY: `res` came from a successful getaddrinfo call.
    unsafe { libc::freeaddrinfo(res) };
    Ok(info)
}

/// # Safety
/// `sa` must be null or point to a valid sockaddr of `len` bytes.
unsafe fn sockaddr_to_std(sa: *const libc::sockaddr, len: libc::socklen_t) -> Option<SocketAddr> {
    if sa.is_null() {
        return None;
    }
    let len = len as usize;
    // SAFETY: the caller guarantees `sa` is valid; the family field is
    // checked, along with the length, before the cast to a concrete type.
    unsafe {
        match i32::from((*sa).sa_family) {
            libc::AF_INET if len >= mem::size_of::<libc::sockaddr_in>() => {
                let sin = &*(sa as *const libc::sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                Some(SocketAddr::V4(SocketAddrV4::new(
                    ip,
                    u16::from_be(sin.sin_port),
                )))
            }
            libc::AF_INET6 if len >= mem::size_of::<libc::sockaddr_in6>() => {
                let sin6 = &*(sa as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    u16::from_be(sin6.sin6_port),
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }
}

/// Connects to the first of `addrs` that answers.
///
/// Like the C original, attempts are staggered: each address gets a head
/// start (180 ms, then halving down to 2 ms) before the next one is tried
/// alongside it, and the first attempt to succeed wins. After the last
/// address is started we wait for any outstanding attempt to finish.
pub fn connect_to_any_host(addrs: &[SocketAddr]) -> io::Result<TcpStream> {
    let (tx, rx) = mpsc::channel();
    let mut pending = 0usize;
    let mut timeout_ms: u64 = 180;

    for (i, &addr) in addrs.iter().enumerate() {
        let tx = tx.clone();
        // Losing attempts run to completion in the background; their
        // streams are dropped when the send fails or the result is unread.
        thread::spawn(move || {
            let _ = tx.send(TcpStream::connect(addr));
        });
        pending += 1;

        if i + 1 == addrs.len() {
            break; // wait for the stragglers below
        }
        match rx.recv_timeout(Duration::from_millis(timeout_ms)) {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => pending -= 1,
            Err(_) => {
                if timeout_ms >= 3 {
                    timeout_ms >>= 1;
                }
            }
        }
    }

    while pending > 0 {
        match rx.recv() {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(_)) => pending -= 1,
            Err(_) => break,
        }
    }
    Err(io::Error::from_raw_os_error(libc::ETIMEDOUT))
}
