//! Verification-key storage for the reference `ZkContract`.
//!
//! Groth16 verifying keys are large (the number of IC points scales with the
//! number of public inputs), and a single Soroban ledger entry is capped at
//! 64 KiB. Keys are therefore split into fixed-size chunks across several
//! `StorageType::Persistent` entries and reassembled on load.
//!
//! ## Storage layout
//!
//! | Key                          | Value            | Notes                       |
//! |------------------------------|------------------|-----------------------------|
//! | `VkStorageKey::VkMeta`       | [`VkMeta`]       | chunk count, byte length, TTL |
//! | `VkStorageKey::VkChunk(i)`   | `Bytes`          | `VK_CHUNK_SIZE` max each    |
//! | `ProofContextKey::Active`    | `()` (temporary) | in-flight verification flag |
//!
//! Multi-circuit keys (Issue #601) add a per-circuit namespace so a single
//! contract can hold several keys at once:
//!
//! | Key                                  | Value      |
//! |--------------------------------------|------------|
//! | `VkStorageKey::CircuitVkMeta(sym)`   | [`VkMeta`] |
//! | `VkStorageKey::CircuitVkChunk(sym, i)` | `Bytes`  |
//!
//! The namespaced keys are distinct XDR storage keys, so the legacy
//! single-key layout and the multi-circuit layout coexist without collision:
//! `save_vk` / `load_vk` keep operating on the unnamespaced entries only.
//!
//! ## TTL management
//!
//! Every persisted entry is extended to [`VK_MIN_TTL_LEDGERS`] on write and on
//! read, so a key does not silently disappear while a contract still depends on
//! it.

use alloc::vec::Vec;

use soroban_sdk::{contracttype, Bytes, Env, Symbol, TryFromVal, Val};

use soroban_zk_core::{G1Affine, G2Affine, ZkError};

/// Maximum bytes persisted per chunk.
///
/// 4 KiB keeps each entry far below the 64 KiB ledger-entry limit while
/// keeping the number of entries (and therefore the rent) small.
pub const VK_CHUNK_SIZE: u32 = 4096;

/// Minimum remaining TTL, in ledgers, granted to a stored key (~30 days at
/// 5 s per ledger).
pub const VK_MIN_TTL_LEDGERS: u32 = 518_400;

/// The BN254 G1 generator, `(1, 2)`, in 64-byte uncompressed encoding.
pub const G1_GENERATOR: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
];

/// The BN254 G2 generator, in 128-byte uncompressed encoding.
pub const G2_GENERATOR: [u8; 64] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
