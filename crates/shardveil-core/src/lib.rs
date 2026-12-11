//! ShardVeil Core Protocol Library
//!
//! End-to-end covert encrypted communication protocol layered over single- or multi-bucket S3 storage:
//! - [`identity`]: Ed25519 + X25519 identities, SHA-256 fingerprints, `shardveil://` pairing URIs
//! - [`u5sv1`]: Inner double-layer AEAD (`AES-256-GCM` inside `ChaCha20-Poly1305`) + Ed25519 signature
//! - [`aont`]: All-or-Nothing Transform (BLAKE3 XOF) defeating MITM partial-capture attacks
//! - [`codebook`]: Built-in & custom hybrid assembly codebook (S3 lexical camouflage + 16 bijective S-box pages)
//! - [`shard`]: Fixed `N - 1` S3 shard synthesis with stripe interleaving, optional Reed-Solomon GF(2^8) redundancy, and 8-real / 4-decoy layout
//! - [`routing`]: Multi-bucket horizontal shard routing (`KeyedSpread`, `RoundRobin`, `Weighted`) + `.idex` mirror failover
//! - [`idex`]: Five-magic-header `.idex` atomic pointer (`U5SV1`, `IDEX1`, `IDX5A`, `SV5MP`, `U5S2C`) + anti-rollback chain
//! - [`pacing`]: Bounded concurrency, shuffled order, and jittered latency pacing
//! - [`sigv4`]: Complete AWS Signature Version 4 signing & verification (header + presigned URLs)
//! - [`s3_client`]: Standards-compliant S3 REST API client (CRUD, ListV2, BatchDelete, Multipart, Conditional CAS)
//! - [`transport`]: High-level [`transport::ShardVeilChannel`] tying all layers together.

pub mod aont;
pub mod codebook;
pub mod identity;
pub mod idex;
pub mod mode;
pub mod pacing;
pub mod routing;
pub mod s3_client;
pub mod shard;
pub mod sigv4;
pub mod transport;
pub mod u5sv1;
