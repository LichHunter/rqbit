pub fn deterministic_bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut content = Vec::with_capacity(length);
    for _ in 0..length {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        content.push((state >> 56) as u8);
    }
    return content;
}

#[cfg(test)]
mod tests {
    use super::deterministic_bytes;

    #[test]
    fn stable_known_bytes() {
        assert_eq!(
            deterministic_bytes(0, 16),
            [
                20, 26, 154, 102, 98, 143, 20, 91, 123, 114, 162, 93, 12, 24, 233, 50
            ]
        );
        assert_eq!(
            deterministic_bytes(u64::MAX, 16),
            [
                187, 177, 143, 107, 248, 159, 154, 165, 32, 177, 133, 49, 80, 224, 149, 165
            ]
        );
    }

    #[test]
    fn repeatable_and_prefix_stable() {
        let content = deterministic_bytes(42, 4096);
        assert_eq!(content, deterministic_bytes(42, 4096));
        assert_eq!(&content[..128], deterministic_bytes(42, 128));
        assert_ne!(content, deterministic_bytes(43, 4096));
    }

    #[test]
    fn empty_content() {
        assert!(deterministic_bytes(0, 0).is_empty());
        assert!(deterministic_bytes(u64::MAX, 0).is_empty());
    }
}
