#![allow(clippy::needless_return)]

use std::net::IpAddr;

use librqbit_core::{hash_id::Id20, peer_priority::crc32c};

pub fn generate(address: IpAddr, random: [u8; 20]) -> Id20 {
    let random_prefix = random[19] & 7;
    let checksum = match normalize(address) {
        IpAddr::V4(address) => {
            let masked = (u32::from(address) & 0x030f_3fff) | (u32::from(random_prefix) << 29);
            crc32c(&masked.to_be_bytes())
        }
        IpAddr::V6(address) => {
            let high_bits = (u128::from(address) >> 64) as u64;
            let masked = (high_bits & 0x0103_070f_1f3f_7fff) | (u64::from(random_prefix) << 61);
            crc32c(&masked.to_be_bytes())
        }
    };
    let prefix = checksum.to_be_bytes();
    let mut bytes = random;
    bytes[0] = prefix[0];
    bytes[1] = prefix[1];
    bytes[2] = (prefix[2] & 0xf8) | (random[2] & 7);
    return Id20::new(bytes);
}

pub fn is_valid(id: Id20, address: IpAddr) -> bool {
    let address = normalize(address);
    if let IpAddr::V4(address) = address {
        if address.is_private() || address.is_link_local() || address.is_loopback() {
            return true;
        }
    }
    let expected = generate(address, id.0);
    return id.0[..2] == expected.0[..2] && (id.0[2] & 0xf8) == (expected.0[2] & 0xf8);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn address(value: &str) -> IpAddr {
        return value.parse().unwrap();
    }

    #[test]
    fn bep42_all_five_published_vectors_generate_and_validate_exactly() {
        for (source, random_byte, encoded) in [
            (
                "124.31.75.21",
                1,
                "5fbfbff10c5d6a4ec8a88e4c6ab4c28b95eee401",
            ),
            (
                "21.75.31.124",
                86,
                "5a3ce9c14e7a08645677bbd1cfe7d8f956d53256",
            ),
            (
                "65.23.51.170",
                22,
                "a5d43220bc8f112a3d426c84764f8c2a1150e616",
            ),
            (
                "84.124.73.14",
                65,
                "1b0321dd1bb1fe518101ceef99462b947a01ff41",
            ),
            (
                "43.213.53.83",
                90,
                "e56f6cbf5b7c4be0237986d5243b87aa6d51305a",
            ),
        ] {
            let expected = encoded.parse::<Id20>().unwrap();
            let mut random = expected.0;
            random[0] ^= 0xff;
            random[1] ^= 0xff;
            random[2] ^= 0xf8;
            assert_eq!(random[19], random_byte);
            assert_eq!(generate(address(source), random), expected, "{source}");
            assert!(is_valid(expected, address(source)), "{source}");
        }
    }

    #[test]
    fn generation_preserves_every_unrestricted_random_bit() {
        for source in ["124.31.75.21", "2001:4860:4860:8888::1"] {
            for random_byte in 0..=255 {
                let mut random = std::array::from_fn(|index| (index as u8).wrapping_mul(13));
                random[19] = random_byte;
                let generated = generate(address(source), random);
                assert_eq!(generated.0[2] & 7, random[2] & 7);
                assert_eq!(&generated.0[3..], &random[3..]);
                assert!(is_valid(generated, address(source)));
            }
        }
    }

    #[test]
    fn only_the_low_three_bits_of_the_last_random_byte_select_the_prefix() {
        for source in ["124.31.75.21", "2001:4860:4860:8888::1"] {
            for random_prefix in 0..8 {
                let mut random = [0x55; 20];
                random[19] = random_prefix;
                let lower = generate(address(source), random);
                random[19] |= 0xf8;
                let upper = generate(address(source), random);
                assert_eq!(&lower.0[..19], &upper.0[..19]);
                assert_eq!(upper.0[19], random[19]);
                assert!(is_valid(upper, address(source)));
            }
        }
    }

    #[test]
    fn validation_checks_exactly_the_21_bit_prefix() {
        for source in ["124.31.75.21", "2001:4860:4860:8888::1"] {
            let source = address(source);
            let generated = generate(source, [0x55; 20]);
            for bit_index in 0..21 {
                let mut changed = generated;
                changed.0[bit_index / 8] ^= 0x80 >> (bit_index % 8);
                assert!(!is_valid(changed, source), "{source}: {bit_index}");
            }
            for bit_index in 21..152 {
                let mut changed = generated;
                changed.0[bit_index / 8] ^= 0x80 >> (bit_index % 8);
                assert!(is_valid(changed, source), "{source}: {bit_index}");
            }
        }
    }

    #[test]
    fn ipv6_uses_the_masked_high_64_bits_in_network_order() {
        let source = address("2001:4860:4860:8888::1234");
        let mut random = [0x55; 20];
        random[19] = 0x86;
        let generated = generate(source, random);
        let checksum = crc32c(&[0xc0, 0x01, 0x00, 0x00, 0x08, 0x20, 0x08, 0x88]).to_be_bytes();
        assert_eq!(&generated.0[..2], &checksum[..2]);
        assert_eq!(generated.0[2], (checksum[2] & 0xf8) | 5);
        assert!(is_valid(generated, source));
        assert_eq!(
            generate(address("2001:4860:4860:8888:ffff:ffff:ffff:ffff"), random),
            generated
        );
        assert!(is_valid(
            generated,
            address("2001:4860:4860:8888:ffff:ffff:ffff:ffff")
        ));
    }

    #[test]
    fn address_changes_require_the_matching_generated_prefix() {
        for (original, changed) in [
            ("124.31.75.21", "124.31.75.22"),
            ("2001:4860:4860:8888::1", "2101:4860:4860:8888::1"),
        ] {
            let original = address(original);
            let changed = address(changed);
            let random = [0x55; 20];
            let original_id = generate(original, random);
            let changed_id = generate(changed, random);
            assert_ne!(&original_id.0[..3], &changed_id.0[..3]);
            assert!(!is_valid(original_id, changed));
            assert!(!is_valid(changed_id, original));
            assert!(is_valid(changed_id, changed));
        }
    }

    #[test]
    fn mapped_ipv4_generation_and_validation_use_ipv4_rules() {
        for (plain, mapped) in [
            ("124.31.75.21", "::ffff:124.31.75.21"),
            ("21.75.31.124", "::ffff:21.75.31.124"),
        ] {
            let random = [0x55; 20];
            let plain = address(plain);
            let mapped = address(mapped);
            let generated = generate(plain, random);
            assert_eq!(generate(mapped, random), generated);
            assert!(is_valid(generated, mapped));
            let mut changed = generated;
            changed.0[0] ^= 0x80;
            assert!(!is_valid(changed, mapped));
        }
    }

    #[test]
    fn only_explicit_bep42_ipv4_local_ranges_are_exempt() {
        for source in [
            "10.0.0.0",
            "10.255.255.255",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.0.0",
            "192.168.255.255",
            "169.254.0.0",
            "169.254.255.255",
            "127.0.0.0",
            "127.255.255.255",
        ] {
            let source = address(source);
            let mut invalid_prefix = generate(source, [0x55; 20]);
            invalid_prefix.0[0] ^= 0x80;
            assert!(is_valid(invalid_prefix, source), "{source}");
            let IpAddr::V4(ipv4) = source else {
                panic!("IPv4 fixture required");
            };
            assert!(is_valid(invalid_prefix, ipv4.to_ipv6_mapped().into()));
        }
    }

    #[test]
    fn exemption_does_not_extend_to_other_ipv4_or_any_ipv6_ranges() {
        for source in [
            "9.255.255.255",
            "11.0.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.167.255.255",
            "192.169.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "0.0.0.0",
            "100.64.0.1",
            "192.0.2.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd00::1",
            "fe80::1",
            "ff02::1",
            "::124.31.75.21",
        ] {
            let source = address(source);
            let mut invalid_prefix = generate(source, [0x55; 20]);
            invalid_prefix.0[0] ^= 0x80;
            assert!(!is_valid(invalid_prefix, source), "{source}");
            assert!(is_valid(generate(source, [0x55; 20]), source), "{source}");
        }
    }
}
