use std::net::IpAddr;

use librqbit_core::hash_id::Id20;
use sha1w::{ISha1, Sha1};

pub fn allowed_fast_set(
    info_hash: Id20,
    address: IpAddr,
    piece_count: u32,
    set_size: usize,
) -> Vec<u32> {
    let IpAddr::V4(address) = address else {
        return Vec::new();
    };
    let target_size = set_size.min(piece_count as usize);
    if target_size == 0 {
        return Vec::new();
    }

    let mut network = address.octets();
    network[3] = 0;
    let mut digest = Sha1::new();
    digest.update(&network);
    digest.update(&info_hash.0);
    let mut hash = digest.finish();
    let mut pieces = Vec::new();

    loop {
        for word in hash.as_chunks::<4>().0 {
            let index = u32::from_be_bytes(*word) % piece_count;
            if !pieces.contains(&index) {
                pieces.push(index);
                if pieces.len() == target_size {
                    return pieces;
                }
            }
        }
        let mut digest = Sha1::new();
        digest.update(&hash);
        hash = digest.finish();
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn test_allowed_fast_set_published_bep6_vectors() {
        let info_hash = Id20::new([0xaa; 20]);
        let address = IpAddr::V4(Ipv4Addr::new(80, 4, 4, 200));
        assert_eq!(
            allowed_fast_set(info_hash, address, 1313, 7),
            [1059, 431, 808, 1217, 287, 376, 1188]
        );
        assert_eq!(
            allowed_fast_set(info_hash, address, 1313, 9),
            [1059, 431, 808, 1217, 287, 376, 1188, 353, 508]
        );
    }

    #[test]
    fn test_allowed_fast_set_uses_ipv4_slash24() {
        let info_hash = Id20::new([0xaa; 20]);
        let expected = [1059, 431, 808, 1217, 287, 376, 1188, 353, 508];
        for host in [0, 1, 42, 199, 200, 254, 255] {
            let address = IpAddr::V4(Ipv4Addr::new(80, 4, 4, host));
            assert_eq!(allowed_fast_set(info_hash, address, 1313, 9), expected);
        }
    }

    #[test]
    fn test_allowed_fast_set_empty_inputs() {
        let info_hash = Id20::new([0xaa; 20]);
        let address = IpAddr::V4(Ipv4Addr::new(80, 4, 4, 200));
        for (piece_count, set_size) in [(0, 0), (0, 10), (0, usize::MAX), (1313, 0)] {
            assert!(allowed_fast_set(info_hash, address, piece_count, set_size).is_empty());
        }
    }

    #[test]
    fn test_allowed_fast_set_caps_size_and_removes_duplicates() {
        let info_hash = Id20::new([0xaa; 20]);
        let address = IpAddr::V4(Ipv4Addr::new(80, 4, 4, 200));
        for piece_count in [1, 2, 3, 7, 16] {
            let pieces = allowed_fast_set(info_hash, address, piece_count, usize::MAX);
            assert_eq!(pieces.len(), piece_count as usize);
            let mut sorted = pieces.clone();
            sorted.sort_unstable();
            assert_eq!(sorted, (0..piece_count).collect::<Vec<_>>());
            assert_eq!(
                allowed_fast_set(info_hash, address, piece_count, 1),
                pieces[..1]
            );
        }
    }

    #[test]
    fn test_allowed_fast_set_large_piece_count_is_deterministic_and_in_range() {
        let info_hash = Id20::new([0xaa; 20]);
        let address = IpAddr::V4(Ipv4Addr::new(80, 4, 4, 200));
        let pieces = allowed_fast_set(info_hash, address, u32::MAX, 32);
        assert_eq!(pieces.len(), 32);
        assert!(pieces.iter().all(|index| *index < u32::MAX));
        assert_eq!(pieces, allowed_fast_set(info_hash, address, u32::MAX, 32));
        let mut unique = pieces;
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 32);
    }

    #[test]
    fn test_allowed_fast_set_does_not_invent_ipv6_sets() {
        let info_hash = Id20::new([0xaa; 20]);
        for address in [
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::UNSPECIFIED,
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            Ipv4Addr::new(80, 4, 4, 200).to_ipv6_mapped(),
        ] {
            assert!(allowed_fast_set(info_hash, IpAddr::V6(address), 1313, 9).is_empty());
        }
        assert!(
            crate::Handshake::new(info_hash, Id20::new([0; 20]))
                .with_fast(true)
                .supports_fast()
        );
    }
}
