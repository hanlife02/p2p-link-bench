use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream as StdTcpStream};
use std::process::Command;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, TcpStream};

use crate::error::Result;

#[cfg(target_os = "macos")]
const IP_BOUND_IF: libc::c_int = 25;
#[cfg(target_os = "macos")]
const IPV6_BOUND_IF: libc::c_int = 125;
#[cfg(target_os = "macos")]
const TCP_NOTSENT_LOWAT_DARWIN: libc::c_int = 0x201;

/// Physical network interface details discovered on macOS.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PhysicalNic {
    pub name: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6_secured: Option<String>,
    pub ipv6_temp: Option<String>,
}

/// Returns true when `host` points to loopback and must not be bound to a physical NIC.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim().to_ascii_lowercase();
    if trimmed == "::1" || trimmed == "localhost" {
        return true;
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return ip.is_loopback();
    }
    trimmed.starts_with("127.")
}

/// Pure parser for `/sbin/ifconfig` output; picks the primary active physical `en*` NIC.
pub fn parse_ifconfig_text(output: &str) -> PhysicalNic {
    #[derive(Default)]
    struct IfaceEntry {
        active: bool,
        ipv4: Option<String>,
        ipv6_secured: Option<String>,
        ipv6_temp: Option<String>,
    }

    let mut ifaces: BTreeMap<String, IfaceEntry> = BTreeMap::new();
    let mut current: Option<String> = None;

    for line in output.lines() {
        let starts_with_ws = line.chars().next().is_some_and(char::is_whitespace);
        if !line.is_empty() && !starts_with_ws {
            if let Some((iface_name, _)) = line.split_once(':') {
                let name = iface_name.to_string();
                ifaces.entry(name.clone()).or_default();
                current = Some(name);
            }
            continue;
        }
        let Some(ref cur_name) = current else {
            continue;
        };
        let Some(entry) = ifaces.get_mut(cur_name) else {
            continue;
        };
        let s = line.trim();
        if s.starts_with("status: active") {
            entry.active = true;
        } else if let Some(rest) = s.strip_prefix("inet ") {
            if let Some(ip) = rest.split_whitespace().next() {
                if ip != "127.0.0.1" && entry.ipv4.is_none() {
                    entry.ipv4 = Some(ip.to_string());
                }
            }
        } else if let Some(rest) = s.strip_prefix("inet6 ") {
            if let Some(raw_ip) = rest.split_whitespace().next() {
                let ip6 = raw_ip.split('%').next().unwrap_or(raw_ip);
                if !ip6.starts_with("fe80:") && ip6 != "::1" {
                    if s.contains("autoconf secured") && entry.ipv6_secured.is_none() {
                        entry.ipv6_secured = Some(ip6.to_string());
                    } else if s.contains("autoconf temporary") && entry.ipv6_temp.is_none() {
                        entry.ipv6_temp = Some(ip6.to_string());
                    }
                }
            }
        }
    }

    let to_nic = |name: &String, e: &IfaceEntry| PhysicalNic {
        name: Some(name.clone()),
        ipv4: e.ipv4.clone(),
        ipv6_secured: e.ipv6_secured.clone(),
        ipv6_temp: e.ipv6_temp.clone(),
    };

    for (name, e) in &ifaces {
        if name.starts_with("en") && e.active && (e.ipv4.is_some() || e.ipv6_secured.is_some()) {
            return to_nic(name, e);
        }
    }
    for (name, e) in &ifaces {
        if name.starts_with("en") && (e.ipv4.is_some() || e.ipv6_secured.is_some()) {
            return to_nic(name, e);
        }
    }
    PhysicalNic::default()
}

/// Discover active physical `en*` interface on macOS; returns empty `PhysicalNic` on non-macOS.
pub fn discover_physical_nic() -> PhysicalNic {
    if !cfg!(target_os = "macos") {
        return PhysicalNic::default();
    }
    match Command::new("/sbin/ifconfig").output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            parse_ifconfig_text(&text)
        }
        _ => PhysicalNic::default(),
    }
}

/// Best-effort bind a `socket2::Socket` to a named macOS physical NIC via `IP_BOUND_IF`/`IPV6_BOUND_IF`.
#[cfg(target_os = "macos")]
pub fn bind_socket_to_iface(sock: &Socket, domain: Domain, iface_name: Option<&str>) {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let Some(name) = iface_name else {
        return;
    };
    let Ok(c_name) = CString::new(name) else {
        return;
    };
    // SAFETY: `c_name` is a valid NUL-terminated string passed to `if_nametoindex`.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return;
    }

    let fd = sock.as_raw_fd();
    let idx_u32: u32 = idx;
    let (level, opt) = match domain {
        Domain::IPV4 => (libc::IPPROTO_IP, IP_BOUND_IF),
        Domain::IPV6 => (libc::IPPROTO_IPV6, IPV6_BOUND_IF),
        _ => return,
    };
    let optlen = std::mem::size_of::<u32>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket FD owned by `sock`, `idx_u32` is a live stack `u32`,
    // and `optlen` matches `size_of::<u32>()`.
    let _ = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&raw const idx_u32).cast::<libc::c_void>(),
            optlen,
        )
    };
}

#[cfg(not(target_os = "macos"))]
pub fn bind_socket_to_iface(_sock: &Socket, _domain: Domain, _iface_name: Option<&str>) {}

/// Best-effort enable `TCP_NODELAY` and Darwin `TCP_NOTSENT_LOWAT`.
pub fn set_tcp_low_latency(stream: &TcpStream, lowat: i32) {
    let _ = stream.set_nodelay(true);
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let optlen = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: `fd` is an open TCP socket FD and `lowat` is a valid stack `i32`.
        let _ = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                TCP_NOTSENT_LOWAT_DARWIN,
                (&raw const lowat).cast::<libc::c_void>(),
                optlen,
            )
        };
    }
    #[cfg(not(target_os = "macos"))]
    let _ = lowat;
}

/// Connect to `addr` asynchronously, optionally binding to `iface_name` before `connect`.
pub async fn connect_tcp_bound(addr: SocketAddr, iface_name: Option<&str>) -> Result<TcpStream> {
    let domain = match addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let bind_iface = if addr.ip().is_loopback() {
        None
    } else {
        iface_name.map(str::to_string)
    };

    let std_stream: StdTcpStream =
        tokio::task::spawn_blocking(move || -> std::io::Result<StdTcpStream> {
            let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            bind_socket_to_iface(&sock, domain, bind_iface.as_deref());
            sock.connect(&addr.into())?;
            sock.set_nonblocking(true)?;
            Ok(StdTcpStream::from(sock))
        })
        .await
        .map_err(std::io::Error::other)??;

    let stream = TcpStream::from_std(std_stream)?;
    set_tcp_low_latency(&stream, 16384);
    Ok(stream)
}

/// Bind an IPv6 listener on `[::]:0`, optionally bound to physical `iface_name` on macOS.
pub fn bind_ipv6_p2p_listener(iface_name: Option<&str>) -> Result<(TcpListener, u16)> {
    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.set_only_v6(true)?;
    bind_socket_to_iface(&sock, Domain::IPV6, iface_name);
    let bind_addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0));
    sock.bind(&bind_addr.into())?;
    sock.listen(8)?;
    sock.set_nonblocking(true)?;

    let std_listener: std::net::TcpListener = sock.into();
    let local_port = std_listener.local_addr()?.port();
    let listener = TcpListener::from_std(std_listener)?;
    Ok((listener, local_port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_ifconfig_selects_active_en_with_secured_v6() {
        let sample = "\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tinet6 fe80::1%en0 prefixlen 64 scopeid 0xb
\tinet6 2001:db8:1111::10 prefixlen 64 autoconf secured
\tinet6 2001:db8:1111::99 prefixlen 64 autoconf temporary
\tinet 192.0.2.15 netmask 0xffffff00 broadcast 192.0.2.255
\tstatus: active
utun7: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1500
\tinet 198.18.0.1 --> 198.18.0.1 netmask 0xffff0000
";
        let nic = parse_ifconfig_text(sample);
        assert_eq!(nic.name.as_deref(), Some("en0"));
        assert_eq!(nic.ipv4.as_deref(), Some("192.0.2.15"));
        assert_eq!(nic.ipv6_secured.as_deref(), Some("2001:db8:1111::10"));
        assert_eq!(nic.ipv6_temp.as_deref(), Some("2001:db8:1111::99"));
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("203.0.113.10"));
    }
}
