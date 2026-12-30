//! Picking ephemeral UDP ports that are not shared with other sockets.

use std::net::{SocketAddr, UdpSocket};

/// Returns `addr`, with port 0 replaced by a port no socket on this host is bound to.
///
/// `librqbit-dualstack-sockets` sets `SO_REUSEADDR` on every UDP socket it binds. With that
/// option `bind(0)` may return a port another such socket already holds. The two sockets
/// then share the port, and the kernel delivers each datagram to only one of them: replies
/// meant for one socket arrive at the other, and the port stays occupied after one of them
/// is closed. A plain socket is never given a port that is in use, so one is used to choose.
///
/// The port is free when this returns, but nothing reserves it: another socket could take it
/// before the caller binds. That window is a few microseconds, against the shared-port rate
/// of about one in a hundred that `bind(0)` has with `SO_REUSEADDR`.
///
/// A non-zero port, or a failure to probe (the caller's own bind will then report it), leaves
/// `addr` unchanged.
pub fn exclusive_udp_addr(addr: SocketAddr) -> SocketAddr {
    if addr.port() != 0 {
        return addr;
    }
    let Ok(probe) = UdpSocket::bind(addr) else {
        return addr;
    };
    let Ok(chosen) = probe.local_addr() else {
        return addr;
    };
    SocketAddr::new(addr.ip(), chosen.port())
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use socket2::{Domain, Protocol, Socket, Type};

    use super::*;

    /// Binds the way `librqbit-dualstack-sockets` does: `SO_REUSEADDR` on a UDP socket.
    fn bind_reusing(addr: SocketAddr) -> Socket {
        let socket =
            Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket.set_reuse_address(true).unwrap();
        socket.bind(&addr.into()).unwrap();
        socket
    }

    fn distinct_ports(ip: std::net::IpAddr, sockets: usize) -> (usize, usize) {
        let held: Vec<Socket> = (0..sockets)
            .map(|_| bind_reusing(exclusive_udp_addr(SocketAddr::new(ip, 0))))
            .collect();
        let ports: std::collections::HashSet<u16> = held
            .iter()
            .map(|socket| socket.local_addr().unwrap().as_socket().unwrap().port())
            .collect();
        (ports.len(), held.len())
    }

    #[test]
    fn ipv4_ports_are_never_shared() {
        let (distinct, total) = distinct_ports(Ipv4Addr::LOCALHOST.into(), 600);
        assert_eq!(distinct, total, "sockets shared an ephemeral port");
    }

    #[test]
    fn dual_stack_wildcard_ports_are_never_shared() {
        let (distinct, total) = distinct_ports(Ipv6Addr::UNSPECIFIED.into(), 600);
        assert_eq!(distinct, total, "sockets shared an ephemeral port");
    }

    #[test]
    fn explicit_ports_are_kept() {
        let addr = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 6881);
        assert_eq!(exclusive_udp_addr(addr), addr);
    }
}
