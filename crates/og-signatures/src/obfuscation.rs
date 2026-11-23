//! Reversible scrambling of the parts, so that no rule text appears in clear
//! in a package. It is not encryption: the method and its input are public.

use sha2::Digest;

const LABEL: &[u8] = b"OxideGuard signature package obfuscation";

/// Scrambles `data` in place, or unscrambles it: the operation is its own
/// inverse. `part` is the position of the part, so equal parts look
/// different.
pub fn apply(part: u32, data: &mut [u8]) {
    for (block, chunk) in data.chunks_mut(32).enumerate() {
        let mut hasher = sha2::Sha256::new();
        hasher.update(LABEL);
        hasher.update(part.to_le_bytes());
        hasher.update((block as u64).to_le_bytes());
        let stream = hasher.finalize();
        for (byte, mask) in chunk.iter_mut().zip(stream) {
            *byte ^= mask;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applying_twice_gives_back_the_data() {
        let original: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
        let mut data = original.clone();

        apply(3, &mut data);
        assert_ne!(data, original);
        apply(3, &mut data);

        assert_eq!(data, original);
    }

    #[test]
    fn rule_text_does_not_survive() {
        let mut data = b"rule Evil { strings: $a = \"evil\" condition: $a }".to_vec();

        apply(0, &mut data);

        assert!(!data.windows(4).any(|window| window == b"rule"));
        assert!(!data.windows(4).any(|window| window == b"evil"));
    }

    #[test]
    fn each_part_is_scrambled_differently() {
        let mut first = vec![0u8; 64];
        let mut second = vec![0u8; 64];

        apply(0, &mut first);
        apply(1, &mut second);

        assert_ne!(first, second);
    }
}
