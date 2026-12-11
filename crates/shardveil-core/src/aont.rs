//! AONT: All-or-Nothing Transform (Rivest / Boyko style over BLAKE3 XOF).
//!
//! Security property:
//! Any adversary or MITM who intercepts a strict subset of the transformed package
//! (missing even a single shard or a single byte) obtains ZERO information about any byte
//! of the underlying U5SV1 envelope (not even its header or ephemeral public key).
//!
//! Wire layout (`AONT_OVERHEAD = 40` bytes):
//! ```text
//! +-----------------------------------------------+----------------------+
//! | masked_body = (b"AONT" || len_u32 || input)   | tail = K_pkg XOR H   |
//! |               XOR BLAKE3_XOF(K_pkg)           |   (32 bytes)         |
//! +-----------------------------------------------+----------------------+
//! where H = BLAKE3_derive("shardveil-aont-digest-v1", masked_body).
//! ```

use anyhow::{Result, ensure};
use rand_core::{OsRng, RngCore};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

pub const AONT_MAGIC: [u8; 4] = *b"AONT";
pub const AONT_HEADER_LEN: usize = 8; // 4-byte magic + 4-byte BE original length
pub const AONT_TAIL_LEN: usize = 32; // 256-bit masked package key
pub const AONT_OVERHEAD: usize = AONT_HEADER_LEN + AONT_TAIL_LEN;

const AONT_STREAM_CONTEXT: &str = "shardveil-aont-stream-v1";
const AONT_DIGEST_CONTEXT: &str = "shardveil-aont-digest-v1";

fn xor_with_blake3_stream(pkg_key: &[u8; 32], buf: &mut [u8]) {
    let mut hasher = blake3::Hasher::new_derive_key(AONT_STREAM_CONTEXT);
    hasher.update(pkg_key);
    let mut xof = hasher.finalize_xof();

    let mut chunk = [0u8; 4096];
    let mut offset = 0;
    while offset < buf.len() {
        let take = (buf.len() - offset).min(chunk.len());
        xof.fill(&mut chunk[..take]);
        for i in 0..take {
            buf[offset + i] ^= chunk[i];
        }
        offset += take;
    }
    chunk.zeroize();
}

fn digest_masked_body(masked_body: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(AONT_DIGEST_CONTEXT);
    hasher.update(masked_body);
    *hasher.finalize().as_bytes()
}

/// Apply the All-or-Nothing Transform to an opaque input buffer (e.g., a sealed U5SV1 envelope).
pub fn aont_encode(input: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        input.len() <= u32::MAX as usize,
        "AONT input exceeds 4 GiB limit"
    );

    let mut pkg_key = [0u8; 32];
    OsRng.fill_bytes(&mut pkg_key);
    let out = aont_encode_with_key(input, &pkg_key)?;
    pkg_key.zeroize();
    Ok(out)
}

/// Deterministic AONT encoding with an explicit 32-byte package key (for test vectors).
pub fn aont_encode_with_key(input: &[u8], pkg_key: &[u8; 32]) -> Result<Vec<u8>> {
    ensure!(
        input.len() <= u32::MAX as usize,
        "AONT input exceeds 4 GiB limit"
    );

    let body_len = AONT_HEADER_LEN + input.len();
    let mut out = Vec::with_capacity(body_len + AONT_TAIL_LEN);
    out.extend_from_slice(&AONT_MAGIC);
    out.extend_from_slice(&(input.len() as u32).to_be_bytes());
    out.extend_from_slice(input);

    xor_with_blake3_stream(pkg_key, &mut out);

    let h = digest_masked_body(&out);
    let mut tail = [0u8; AONT_TAIL_LEN];
    for i in 0..AONT_TAIL_LEN {
        tail[i] = pkg_key[i] ^ h[i];
    }
    out.extend_from_slice(&tail);
    Ok(out)
}

/// Invert the All-or-Nothing Transform. Fails cleanly if even a single bit was modified or lost.
pub fn aont_decode(package: &[u8]) -> Result<Vec<u8>> {
    ensure!(
        package.len() >= AONT_OVERHEAD,
        "AONT package too short ({} < {})",
        package.len(),
        AONT_OVERHEAD
    );

    let split = package.len() - AONT_TAIL_LEN;
    let masked_body = &package[..split];
    let tail = &package[split..];

    let h = digest_masked_body(masked_body);
    let mut pkg_key = [0u8; 32];
    for i in 0..32 {
        pkg_key[i] = tail[i] ^ h[i];
    }

    let mut plain = masked_body.to_vec();
    xor_with_blake3_stream(&pkg_key, &mut plain);
    pkg_key.zeroize();

    ensure!(
        bool::from(plain[0..4].ct_eq(&AONT_MAGIC)),
        "AONT integrity check failed (missing shard, MITM partial capture, or corrupted data)"
    );
    let orig_len = u32::from_be_bytes(plain[4..8].try_into()?) as usize;
    ensure!(
        AONT_HEADER_LEN + orig_len == plain.len(),
        "AONT decoded length mismatch (expected {orig_len}, actual {})",
        plain.len() - AONT_HEADER_LEN
    );

    Ok(plain.split_off(AONT_HEADER_LEN))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aont_roundtrip_multiple_sizes() {
        for len in [0usize, 1, 17, 64, 513, 16_384, 131_072] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0x5A) as u8)
                .collect();
            let pkg = aont_encode(&data).unwrap();
            assert_eq!(pkg.len(), data.len() + AONT_OVERHEAD);
            let recovered = aont_decode(&pkg).unwrap();
            assert_eq!(recovered, data);
        }
    }

    #[test]
    fn aont_single_bit_flip_anywhere_causes_complete_failure() {
        let data = b"U5SV1 sensitive ciphertext payload that must never partially leak";
        let pkg = aont_encode(data).unwrap();

        for pos in [0, 3, 15, pkg.len() / 2, pkg.len() - 33, pkg.len() - 1] {
            let mut corrupted = pkg.clone();
            corrupted[pos] ^= 0x01;
            assert!(
                aont_decode(&corrupted).is_err(),
                "expected failure when flipping bit at byte {pos}"
            );
        }

        // Truncating even 1 byte must fail
        assert!(aont_decode(&pkg[..pkg.len() - 1]).is_err());
    }

    #[test]
    fn aont_is_randomized_per_invocation() {
        let data = b"identical plaintext";
        let a = aont_encode(data).unwrap();
        let b = aont_encode(data).unwrap();
        assert_ne!(a, b);
        assert_eq!(aont_decode(&a).unwrap(), data);
        assert_eq!(aont_decode(&b).unwrap(), data);
    }
}
