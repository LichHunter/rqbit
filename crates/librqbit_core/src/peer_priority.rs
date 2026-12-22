#![allow(clippy::needless_return)]

use std::net::{IpAddr, SocketAddr};

pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut checksum = u32::MAX;
    for &byte in bytes {
        checksum ^= u32::from(byte);
        for _ in 0..8 {
            checksum = (checksum >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(checksum & 1));
        }
    }
    return !checksum;
}

pub fn canonical_priority(local: SocketAddr, remote: SocketAddr) -> Option<u32> {
    let local_address = normalize(local.ip());
    let remote_address = normalize(remote.ip());
    if local_address == remote_address {
        return Some(ordered_priority(
            local.port().to_be_bytes(),
            remote.port().to_be_bytes(),
        ));
    }

    match (local_address, remote_address) {
        (IpAddr::V4(local_address), IpAddr::V4(remote_address)) => {
            let local_bytes = local_address.octets();
            let remote_bytes = remote_address.octets();
            let unmasked = if local_bytes[..3] == remote_bytes[..3] {
                4
            } else if local_bytes[..2] == remote_bytes[..2] {
                3
            } else {
                2
            };
            return Some(masked_priority(local_bytes, remote_bytes, unmasked));
        }
        (IpAddr::V6(local_address), IpAddr::V6(remote_address)) => {
            let local_bytes = local_address.octets();
            let remote_bytes = remote_address.octets();
            let differing_byte = local_bytes
                .iter()
                .zip(remote_bytes.iter())
                .position(|(local_byte, remote_byte)| local_byte != remote_byte)
                .unwrap_or(15);
            return Some(masked_priority(
                local_bytes,
                remote_bytes,
                (differing_byte + 1).max(6),
            ));
        }
        _ => return None,
    }
}

fn normalize(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => {
            return address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address));
        }
        address => return address,
    }
}

fn masked_priority<const WIDTH: usize>(
    mut local: [u8; WIDTH],
    mut remote: [u8; WIDTH],
    unmasked: usize,
) -> u32 {
    for byte in &mut local[unmasked..] {
        *byte &= 0x55;
    }
    for byte in &mut remote[unmasked..] {
        *byte &= 0x55;
    }
    return ordered_priority(local, remote);
}

fn ordered_priority<const WIDTH: usize>(local: [u8; WIDTH], remote: [u8; WIDTH]) -> u32 {
    let (first, second) = if local <= remote {
        (local, remote)
    } else {
        (remote, local)
    };
    let mut bytes = [0; 32];
    bytes[..WIDTH].copy_from_slice(&first);
    bytes[WIDTH..WIDTH * 2].copy_from_slice(&second);
    return crc32c(&bytes[..WIDTH * 2]);
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    use super::*;

    fn socket(address: &str, port: u16) -> SocketAddr {
        return SocketAddr::new(address.parse().unwrap(), port);
    }

    #[test]
    fn crc32c_published_check_value_and_empty_input() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn bep40_published_ipv4_vectors_are_symmetric() {
        let local = socket("123.213.32.10", 6881);
        for (remote, expected) in [
            (socket("98.76.54.32", 51413), 0xec2d_7224),
            (socket("123.213.32.234", 51413), 0x9956_8189),
        ] {
            assert_eq!(canonical_priority(local, remote), Some(expected));
            assert_eq!(canonical_priority(remote, local), Some(expected));
        }
    }

    #[test]
    fn ipv4_masks_follow_shared_prefix_and_ignore_different_address_ports() {
        for (local, remote, masked) in [
            (
                "123.213.32.10",
                "98.76.54.32",
                [98, 76, 20, 0, 123, 213, 0, 0],
            ),
            (
                "123.213.32.10",
                "123.213.54.234",
                [123, 213, 32, 0, 123, 213, 54, 64],
            ),
            (
                "123.213.32.10",
                "123.213.32.234",
                [123, 213, 32, 10, 123, 213, 32, 234],
            ),
        ] {
            let expected = Some(crc32c(&masked));
            assert_eq!(
                canonical_priority(socket(local, 1), socket(remote, 2)),
                expected
            );
            assert_eq!(
                canonical_priority(socket(remote, 65535), socket(local, 256)),
                expected
            );
        }
    }

    #[test]
    fn ipv6_masks_preserve_the_first_differing_octet_after_the_initial_48_bits() {
        for differing_byte in 0..16 {
            let local_bytes = [0xaa; 16];
            let mut remote_bytes = local_bytes;
            remote_bytes[differing_byte] = 0xab;
            let mut expected_bytes = [0; 32];
            for byte_index in 0..16 {
                let mask = if byte_index < 6 || byte_index <= differing_byte {
                    0xff
                } else {
                    0x55
                };
                expected_bytes[byte_index] = local_bytes[byte_index] & mask;
                expected_bytes[byte_index + 16] = remote_bytes[byte_index] & mask;
            }
            let local = SocketAddr::new(Ipv6Addr::from(local_bytes).into(), 1);
            let remote = SocketAddr::new(Ipv6Addr::from(remote_bytes).into(), 65535);
            let expected = Some(crc32c(&expected_bytes));
            assert_eq!(
                canonical_priority(local, remote),
                expected,
                "{differing_byte}"
            );
            assert_eq!(
                canonical_priority(remote, local),
                expected,
                "{differing_byte}"
            );
        }
    }

    #[test]
    fn same_address_uses_sorted_big_endian_ports_for_both_families() {
        for address in ["123.213.32.10", "2001:4860::1"] {
            for (local_port, remote_port) in [(1u16, 256u16), (256, 1), (0, 65535), (65535, 0)] {
                let lower = local_port.min(remote_port).to_be_bytes();
                let upper = local_port.max(remote_port).to_be_bytes();
                assert_eq!(
                    canonical_priority(socket(address, local_port), socket(address, remote_port)),
                    Some(crc32c(&[lower[0], lower[1], upper[0], upper[1]]))
                );
            }
            assert_eq!(
                canonical_priority(socket(address, 6881), socket(address, 6881)),
                Some(crc32c(&[0x1a, 0xe1, 0x1a, 0xe1]))
            );
        }
    }

    #[test]
    fn mapped_ipv4_addresses_normalize_before_family_and_same_address_checks() {
        let local = socket("123.213.32.10", 6881);
        let mapped_local = socket("::ffff:123.213.32.10", 6881);
        let remote = socket("123.213.32.234", 51413);
        let mapped_remote = socket("::ffff:123.213.32.234", 51413);
        for (local, remote) in [
            (local, mapped_remote),
            (mapped_local, remote),
            (mapped_local, mapped_remote),
        ] {
            assert_eq!(canonical_priority(local, remote), Some(0x9956_8189));
            assert_eq!(canonical_priority(remote, local), Some(0x9956_8189));
        }
        assert_eq!(
            canonical_priority(local, socket("::ffff:123.213.32.10", 256)),
            Some(crc32c(&[0x01, 0x00, 0x1a, 0xe1]))
        );
    }

    #[test]
    fn genuine_mixed_families_are_not_ranked() {
        let local = socket("123.213.32.10", 6881);
        for remote in [
            socket("2001:4860::1", 6881),
            socket("::123.213.32.10", 6881),
        ] {
            assert_eq!(canonical_priority(local, remote), None);
            assert_eq!(canonical_priority(remote, local), None);
        }
        assert_eq!(
            canonical_priority(socket("::ffff:123.213.32.10", 1), socket("::1", 2)),
            None
        );
    }

    #[test]
    fn ipv6_scope_and_flow_information_do_not_affect_priority() {
        let address = "fe80::1234".parse::<Ipv6Addr>().unwrap();
        let local = SocketAddr::V6(SocketAddrV6::new(address, 1, 100, 2));
        let remote = SocketAddr::V6(SocketAddrV6::new(address, 256, 200, 3));
        assert_eq!(
            canonical_priority(local, remote),
            Some(crc32c(&[0, 1, 1, 0]))
        );
        let different = SocketAddr::new(Ipv4Addr::new(123, 213, 32, 10).into(), 1);
        assert_eq!(canonical_priority(local, different), None);
    }
}
