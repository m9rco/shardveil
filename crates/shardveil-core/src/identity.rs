//! Cryptographic identities, fingerprints, symmetric channel root key derivation,
//! and `shardveil://` pairing URIs.

use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use hkdf::Hkdf;
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const PUBLIC_KEY_PREFIX: &str = "shardveil-v1";
const SEED_EXPAND_SALT: &[u8] = b"shardveil-identity-seed-v1";
const CHANNEL_ROOT_SALT: &[u8] = b"shardveil-channel-root-v1";

/// Persistent peer identity holding an Ed25519 signing keypair and an X25519 static keypair.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    master_seed: [u8; 32],
    ed25519_seed: [u8; 32],
    x25519_secret: [u8; 32],
}

/// Shareable public identity (Ed25519 verifying key + X25519 public key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    pub ed25519_pub: [u8; 32],
    pub x25519_pub: [u8; 32],
}

impl IdentityKeyPair {
    /// Generate a brand new random identity using OS CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        Self::from_master_seed(seed)
    }

    /// Deterministically derive both Ed25519 and X25519 subkeys from a 32-byte master seed.
    pub fn from_master_seed(master_seed: [u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(SEED_EXPAND_SALT), &master_seed);
        let mut ed25519_seed = [0u8; 32];
        let mut x25519_secret = [0u8; 32];
        hk.expand(b"ed25519-identity", &mut ed25519_seed)
            .expect("32-byte HKDF output");
        hk.expand(b"x25519-static", &mut x25519_secret)
            .expect("32-byte HKDF output");
        Self {
            master_seed,
            ed25519_seed,
            x25519_secret,
        }
    }

    pub fn master_seed(&self) -> [u8; 32] {
        self.master_seed
    }

    pub fn master_seed_b64(&self) -> String {
        general_purpose::STANDARD.encode(self.master_seed)
    }

    pub fn from_master_seed_b64(encoded: &str) -> Result<Self> {
        let raw = general_purpose::STANDARD
            .decode(encoded.trim())
            .context("invalid base64 master seed")?;
        ensure!(raw.len() == 32, "master seed must be exactly 32 bytes");
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&raw);
        Ok(Self::from_master_seed(seed))
    }

    pub fn signing_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.ed25519_seed)
    }

    pub fn x25519_secret(&self) -> X25519Secret {
        X25519Secret::from(self.x25519_secret)
    }

    pub fn public(&self) -> PublicIdentity {
        let ed_pub = self.signing_key().verifying_key().to_bytes();
        let x_pub = X25519PublicKey::from(&self.x25519_secret()).to_bytes();
        PublicIdentity {
            ed25519_pub: ed_pub,
            x25519_pub: x_pub,
        }
    }

    pub fn fingerprint(&self) -> String {
        self.public().fingerprint()
    }

    pub fn public_line(&self) -> String {
        self.public().to_line()
    }

    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing_key().sign(msg).to_bytes()
    }

    /// Static X25519 DH with a peer, rejecting small-order all-zero outputs.
    pub fn static_dh(&self, peer: &PublicIdentity) -> Result<[u8; 32]> {
        let shared = self
            .x25519_secret()
            .diffie_hellman(&X25519PublicKey::from(peer.x25519_pub));
        let bytes = shared.to_bytes();
        let all_zero = [0u8; 32];
        ensure!(
            !bool::from(bytes.ct_eq(&all_zero)),
            "rejected low-order X25519 shared secret"
        );
        Ok(bytes)
    }
}

impl PublicIdentity {
    pub fn raw_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&self.ed25519_pub);
        out[32..].copy_from_slice(&self.x25519_pub);
        out
    }

    pub fn from_raw_bytes(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() == 64, "public identity must be 64 bytes");
        let mut ed = [0u8; 32];
        let mut x = [0u8; 32];
        ed.copy_from_slice(&raw[..32]);
        x.copy_from_slice(&raw[32..]);
        VerifyingKey::from_bytes(&ed).context("invalid Ed25519 public key")?;
        ensure!(
            !bool::from(x.ct_eq(&[0u8; 32])),
            "X25519 public key must not be all-zero"
        );
        Ok(Self {
            ed25519_pub: ed,
            x25519_pub: x,
        })
    }

    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.raw_bytes());
        format!("SHA256:{}", general_purpose::STANDARD_NO_PAD.encode(digest))
    }

    pub fn verify_fingerprint(&self, expected_pin: &str) -> Result<()> {
        validate_fingerprint(expected_pin)?;
        let actual = self.fingerprint();
        ensure!(
            bool::from(actual.as_bytes().ct_eq(expected_pin.as_bytes())),
            "peer fingerprint mismatch: expected {expected_pin}, got {actual}"
        );
        Ok(())
    }

    pub fn to_line(&self) -> String {
        format!(
            "{} {}",
            PUBLIC_KEY_PREFIX,
            general_purpose::STANDARD.encode(self.raw_bytes())
        )
    }

    pub fn from_line(line: &str) -> Result<Self> {
        let parts: Vec<&str> = line.split_whitespace().collect();
        ensure!(
            parts.len() == 2 && parts[0] == PUBLIC_KEY_PREFIX,
            "expected '{PUBLIC_KEY_PREFIX} <base64>' public identity"
        );
        let raw = general_purpose::STANDARD
            .decode(parts[1])
            .context("invalid base64 in public identity")?;
        Self::from_raw_bytes(&raw)
    }

    pub fn verify_signature(&self, msg: &[u8], sig_bytes: &[u8; 64]) -> Result<()> {
        let vk =
            VerifyingKey::from_bytes(&self.ed25519_pub).context("invalid Ed25519 verifying key")?;
        let sig = Signature::from_bytes(sig_bytes);
        vk.verify(msg, &sig)
            .map_err(|_| anyhow::anyhow!("Ed25519 signature verification failed"))
    }
}

pub fn validate_fingerprint(pin: &str) -> Result<()> {
    let encoded = pin
        .strip_prefix("SHA256:")
        .context("fingerprint must start with 'SHA256:'")?;
    let bytes = general_purpose::STANDARD_NO_PAD
        .decode(encoded)
        .context("invalid base64 fingerprint")?;
    ensure!(bytes.len() == 32, "SHA256 fingerprint must be 32 bytes");
    Ok(())
}

/// Symmetrically derive a 32-byte channel root key shared by two peers.
///
/// Order-independent: `derive(A, B, ch, psk) == derive(B, A, ch, psk)`.
/// Used to authenticate `.idex` atomic pointers and derive shard/stripe/codebook schedules.
pub fn derive_channel_root_key(
    local: &IdentityKeyPair,
    peer: &PublicIdentity,
    channel_id: &str,
    psk: Option<&[u8]>,
) -> Result<[u8; 32]> {
    let dh = local.static_dh(peer)?;
    let local_raw = local.public().raw_bytes();
    let peer_raw = peer.raw_bytes();
    let (first, second) = if local_raw <= peer_raw {
        (local_raw, peer_raw)
    } else {
        (peer_raw, local_raw)
    };

    let mut ikm = Vec::with_capacity(32 + psk.map_or(0, <[u8]>::len));
    ikm.extend_from_slice(&dh);
    if let Some(secret) = psk {
        ikm.extend_from_slice(secret);
    }

    let mut salt_hasher = Sha256::new();
    salt_hasher.update(CHANNEL_ROOT_SALT);
    salt_hasher.update(first);
    salt_hasher.update(second);
    salt_hasher.update((channel_id.len() as u32).to_be_bytes());
    salt_hasher.update(channel_id.as_bytes());
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut out = [0u8; 32];
    hk.expand(b"shardveil-channel-root-key", &mut out)
        .expect("32-byte HKDF output");
    ikm.zeroize();
    Ok(out)
}

/// Pairing URI (`shardveil://channel?...`) for exchanging channel coordinates & pinned keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelPairingUri {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub channel: String,
    pub peer_identity: String,
    pub peer_pin: String,
    pub psk_b64: Option<String>,
}

impl ChannelPairingUri {
    pub fn encode(&self) -> String {
        let mut qs = vec![
            format!("endpoint={}", pct(&self.endpoint)),
            format!("bucket={}", pct(&self.bucket)),
            format!("region={}", pct(&self.region)),
            format!("channel={}", pct(&self.channel)),
            format!("peer={}", pct(&self.peer_identity)),
            format!("pin={}", pct(&self.peer_pin)),
        ];
        if let Some(psk) = &self.psk_b64 {
            qs.push(format!("psk={}", pct(psk)));
        }
        format!("shardveil://channel?{}", qs.join("&"))
    }

    pub fn parse(uri: &str) -> Result<Self> {
        let rest = uri
            .trim()
            .strip_prefix("shardveil://channel?")
            .context("URI must start with 'shardveil://channel?'")?;
        let mut endpoint = None;
        let mut bucket = None;
        let mut region = Some("us-east-1".to_string());
        let mut channel = None;
        let mut peer_identity = None;
        let mut peer_pin = None;
        let mut psk_b64 = None;

        for pair in rest.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair
                .split_once('=')
                .context("malformed query parameter in shardveil URI")?;
            let val = percent_decode_str(v)
                .decode_utf8()
                .context("invalid UTF-8 in shardveil URI")?
                .into_owned();
            match k {
                "endpoint" => endpoint = Some(val),
                "bucket" => bucket = Some(val),
                "region" => region = Some(val),
                "channel" => channel = Some(val),
                "peer" => peer_identity = Some(val),
                "pin" => peer_pin = Some(val),
                "psk" => psk_b64 = Some(val),
                _ => {}
            }
        }

        let peer_identity = peer_identity.context("missing peer identity in URI")?;
        let peer_pin = peer_pin.context("missing peer pin in URI")?;
        let parsed_peer = PublicIdentity::from_line(&peer_identity)?;
        parsed_peer.verify_fingerprint(&peer_pin)?;

        Ok(Self {
            endpoint: endpoint.context("missing endpoint in URI")?,
            bucket: bucket.context("missing bucket in URI")?,
            region: region.unwrap_or_else(|| "us-east-1".to_string()),
            channel: channel.context("missing channel in URI")?,
            peer_identity,
            peer_pin,
            psk_b64,
        })
    }
}

fn pct(s: &str) -> String {
    utf8_percent_encode(s, NON_ALPHANUMERIC).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_channel_root_key_matches_both_directions() {
        let alice = IdentityKeyPair::from_master_seed([0x11; 32]);
        let bob = IdentityKeyPair::from_master_seed([0x22; 32]);

        let k_ab = derive_channel_root_key(&alice, &bob.public(), "ops-chan", Some(b"quantum-psk"))
            .unwrap();
        let k_ba = derive_channel_root_key(&bob, &alice.public(), "ops-chan", Some(b"quantum-psk"))
            .unwrap();
        assert_eq!(k_ab, k_ba);

        let k_other =
            derive_channel_root_key(&alice, &bob.public(), "other", Some(b"quantum-psk")).unwrap();
        assert_ne!(k_ab, k_other);
    }

    #[test]
    fn pairing_uri_roundtrip_and_pin_verification() {
        let alice = IdentityKeyPair::from_master_seed([0x33; 32]);
        let uri = ChannelPairingUri {
            endpoint: "https://s3.example.com".into(),
            bucket: "telemetry-prod".into(),
            region: "us-west-2".into(),
            channel: "alpha".into(),
            peer_identity: alice.public_line(),
            peer_pin: alice.fingerprint(),
            psk_b64: Some("c2VjcmV0".into()),
        };
        let encoded = uri.encode();
        let parsed = ChannelPairingUri::parse(&encoded).unwrap();
        assert_eq!(parsed.bucket, "telemetry-prod");
        assert_eq!(parsed.peer_pin, alice.fingerprint());
    }
}
