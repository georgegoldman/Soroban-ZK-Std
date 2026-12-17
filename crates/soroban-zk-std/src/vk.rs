//! Optimized storage architecture for BN254 Groth16 verification keys (Issue #369).
//!
//! Verification keys (VKs) and reference structures can be large: a VK is a fixed
//! 448-byte header (4 curve points) plus a variable number of `ic` G1 points at
//! 64 bytes each. When the number of public inputs is large, a single VK can
//! exceed the maximum size of one Soroban ledger entry, so this module:
//!
//! * provides a low-allocation, big-endian serialization of [`Groth16VerifyingKey`]
//!   into host-managed [`Bytes`]; and
//! * transparently **chunks** the serialized VK across several `StorageType::Persistent`
//!   entries so arbitrarily large keys fit within per-entry size limits.
//!
//! Hot cryptographic constants (the standard generator points) are cached in
//! `StorageType::Instance` via the [`crate::cache`] module; see `cache::g1_generator`
//! and `cache::g2_generator`.
//!
//! ## Safety
//! * Chunked data is stored under a `#[contracttype]` namespaced key
//!   ([`VkStorageKey`]) so it cannot collide with external dApp storage keys.
//! * Any function that mutates the on-ledger VK must be gated behind
//!   `require_auth` by the *calling contract* (see `ZkContract::set_verifying_key`).
//! * The software fallback / deserialization re-validates every point, so a
//!   corrupted chunk fails closed with [`ZkError::DeserializationError`].
//!
//! ## State-Rollback Safety Boundaries (Issue #466)
//! [`VerificationContext`] is a RAII guard that ensures the short-lived
//! proof-context flag written to `StorageType::Temporary` at the start of a
//! verification run is **always** removed — whether the run succeeds, returns
//! an error via `?`, or unwinds via a Soroban host trap.  Callers must use
//! this guard instead of calling [`set_proof_context`] / [`clear_proof_context`]
//! manually.

use alloc::vec::Vec;
use ethnum::u256;
use soroban_sdk::{contracttype, Bytes, Env, Symbol};
use soroban_zk_core::{G1Affine, ZkError};

use crate::groth16::{g1_from_bytes, g2_from_bytes, Groth16VerifyingKey};
use crate::pairing::{g1_to_bytes, G2Affine};

/// Maximum size (in bytes) of a single on-ledger chunk.
///
/// Soroban limits the size of a single ledger entry; keeping each chunk well
/// under that bound guarantees `save_vk` never hits the per-entry ceiling even
/// for very large verification keys. 32 KiB is comfortably below the protocol
/// limit and keeps reads cheap.
pub const VK_CHUNK_SIZE: usize = 32 * 1024;

/// Lower TTL bound (ledgers) for VK entries. Entries are extended when they
/// fall to this value or below. ~1 day at 5s ledger close.
pub const VK_TTL_THRESHOLD: u32 = 17_280;
/// Target TTL (ledgers) VK entries are extended to. ~30 days at 5s ledger close.
pub const VK_TTL_AMOUNT: u32 = 518_400;

/// Serialized size of one uncompressed G1 point.
const G1_BYTES: usize = 64;
/// Fixed serialized VK header: `alpha_g1 || beta_g2 || gamma_g2 || delta_g2 || ic_len`.
const VK_HEADER_BYTES: usize = G1_BYTES + 3 * 128 + 4;

/// Storage keys for the chunked verification-key layout.
///
/// `VkMeta` records how many chunks exist and the total serialized length;
/// `VkChunk(i)` holds the `i`-th byte slice. The enum discriminant namespaces
/// these keys in XDR, so they cannot collide with plain `Symbol`/`String` keys
/// an external dApp might use.
///
/// `CircuitVkMeta(circuit_id)` and `CircuitVkChunk(circuit_id, i)` hold the same
/// header/chunk pair for a **named circuit** (Issue #601), so a single contract
/// can keep several verification keys alive at once (e.g. `deposit`,
/// `transfer_2x2`, `withdraw`) without them overwriting each other. The
/// single-key `VkMeta`/`VkChunk` layout is unchanged and stays
/// backwards-compatible.
#[contracttype]
#[derive(Clone)]
pub enum VkStorageKey {
    /// Header describing the chunked payload.
    VkMeta,
    /// The `i`-th chunk of the serialized verification key.
    VkChunk(u32),
    /// Header describing the chunked payload of the circuit `circuit_id`.
    CircuitVkMeta(Symbol),
    /// The `i`-th chunk of the serialized verification key of `circuit_id`.
    CircuitVkChunk(Symbol, u32),
}

/// Header stored at [`VkStorageKey::VkMeta`].
#[contracttype]
#[derive(Clone)]
pub struct VkMeta {
    /// Number of [`VkStorageKey::VkChunk`] entries written.
    pub chunk_count: u32,
    /// Total length in bytes of the reassembled serialized key.
    pub total_len: u32,
}

/// An owned verification key, suitable for storage round-trips.
///
/// [`Groth16VerifyingKey`] borrows its `ic` slice; this type owns it in host
/// memory (via an `alloc::Vec`) so it can be loaded, cached, and handed to
/// verification without copying the (potentially large) `ic` vector off the
/// host. The backing allocator is provided by the downstream contract binary.
#[derive(Clone, Debug, PartialEq)]
pub struct OwnedVerifyingKey {
    pub alpha_g1: G1Affine,
    pub beta_g2: G2Affine,
    pub gamma_g2: G2Affine,
    pub delta_g2: G2Affine,
    /// The `ic` (gamma_abc) G1 points, owned in host memory.
    pub ic: Vec<G1Affine>,
}

impl OwnedVerifyingKey {
    /// Borrow this owned key as a [`Groth16VerifyingKey`] for verification.
    pub fn as_vk(&self) -> Groth16VerifyingKey<'_> {
        Groth16VerifyingKey {
            alpha_g1: self.alpha_g1,
            beta_g2: self.beta_g2,
            gamma_g2: self.gamma_g2,
            delta_g2: self.delta_g2,
            ic: &self.ic,
        }
    }
}

/// Serializes a [`Groth16VerifyingKey`] into a single big-endian [`Bytes`]
/// buffer with **no heap allocation** in library code (all bytes are hosted by
/// the Soroban `Bytes` object):
///
/// ```text
/// alpha_g1 (64) || beta_g2 (128) || gamma_g2 (128) || delta_g2 (128)
///   || ic_len u32 BE (4) || ic[0..] (64 each)
/// ```
pub fn vk_to_bytes(env: &Env, vk: &Groth16VerifyingKey) -> Bytes {
    let mut b = Bytes::new(env);
    b.extend_from_array(&g1_to_bytes(&vk.alpha_g1));
    b.extend_from_array(&vk.beta_g2.to_bytes());
    b.extend_from_array(&vk.gamma_g2.to_bytes());
    b.extend_from_array(&vk.delta_g2.to_bytes());

    let ic_len = vk.ic.len() as u32;
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&ic_len.to_be_bytes());
    b.extend_from_array(&len_buf);

    for point in vk.ic {
        b.extend_from_array(&g1_to_bytes(point));
    }
    b
}

/// Inverse of [`vk_to_bytes`]. Re-validates every point, so a corrupted or
/// truncated buffer fails closed with [`ZkError::DeserializationError`].
pub fn vk_from_bytes(_env: &Env, bytes: &Bytes) -> Result<OwnedVerifyingKey, ZkError> {
    let buf: Vec<u8> = bytes.iter().collect();
    let slice = buf.as_slice();
    if slice.len() < VK_HEADER_BYTES {
        return Err(ZkError::DeserializationError);
    }

    let alpha_g1 = g1_from_bytes(&slice[0..64])?;
    let beta_g2 = g2_from_bytes(&slice[64..192])?;
    let gamma_g2 = g2_from_bytes(&slice[192..320])?;
    let delta_g2 = g2_from_bytes(&slice[320..448])?;

    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&slice[448..452]);
    let ic_len = u32::from_be_bytes(len_buf) as usize;

    // A Groth16 VK always carries at least `ic[0]` (the constant term), so an
    // empty `ic` vector can never verify anything: reject it up front.
    if ic_len == 0 {
        return Err(ZkError::DeserializationError);
    }

    // `ic_len` comes straight from untrusted bytes; never let the length
    // arithmetic wrap (e.g. on 32-bit WASM where `usize` is `u32`).
    let expected = ic_len
        .checked_mul(G1_BYTES)
        .and_then(|n| n.checked_add(VK_HEADER_BYTES))
        .ok_or(ZkError::DeserializationError)?;
    if slice.len() != expected {
        return Err(ZkError::DeserializationError);
    }

    let mut ic: Vec<G1Affine> = Vec::with_capacity(ic_len);
    let mut off = VK_HEADER_BYTES;
    for _ in 0..ic_len {
        ic.push(g1_from_bytes(&slice[off..off + G1_BYTES])?);
        off += G1_BYTES;
    }

    Ok(OwnedVerifyingKey {
        alpha_g1,
        beta_g2,
        gamma_g2,
        delta_g2,
        ic,
    })
}

/// Persists a verification key to `StorageType::Persistent`, splitting it into
/// [`VK_CHUNK_SIZE`]-byte chunks. Existing chunks are overwritten, and when the
/// new key needs fewer chunks than the one it replaces, the now-orphaned
/// higher-indexed chunks are removed so no stale VK data (or its rent) lingers
/// on the ledger. Callers must enforce authorization before invoking this (see
/// `ZkContract::set_verifying_key`).
pub fn save_vk(env: &Env, vk: &Groth16VerifyingKey) -> Result<(), ZkError> {
    let bytes = vk_to_bytes(env, vk);
    save_serialized_vk(env, &bytes, &VkStorageKey::VkMeta, |i| {
        VkStorageKey::VkChunk(i)
    })
}

/// Chunked write shared by the single-key and per-circuit layouts.
///
/// `meta_key` names the header entry and `chunk_key` maps a chunk index onto its
/// own storage key, so the two layouts differ only in their namespace and never
/// in their chunking, TTL or orphan-cleanup behaviour.
fn save_serialized_vk<F>(
    env: &Env,
    bytes: &Bytes,
    meta_key: &VkStorageKey,
    chunk_key: F,
) -> Result<(), ZkError>
where
    F: Fn(u32) -> VkStorageKey,
{
    let total = bytes.len() as usize;
    let chunk_count = total.div_ceil(VK_CHUNK_SIZE);

    let store = env.storage().persistent();

    // Purge chunks left over from a larger, previously stored key.
    if let Some(old) = store.get::<VkStorageKey, VkMeta>(meta_key) {
        for i in (chunk_count as u32)..old.chunk_count {
            store.remove(&chunk_key(i));
        }
    }

    for i in 0..chunk_count {
        let start = i * VK_CHUNK_SIZE;
        let end = core::cmp::min(total, start + VK_CHUNK_SIZE);
        let chunk = bytes.slice((start as u32)..(end as u32));
        let key = chunk_key(i as u32);
        store.set(&key, &chunk);
        store.extend_ttl(&key, VK_TTL_THRESHOLD, VK_TTL_AMOUNT);
    }

    let meta = VkMeta {
        chunk_count: chunk_count as u32,
        total_len: total as u32,
    };
    store.set(meta_key, &meta);
    store.extend_ttl(meta_key, VK_TTL_THRESHOLD, VK_TTL_AMOUNT);
    Ok(())
}

/// Loads a verification key previously written by [`save_vk`] from
/// `StorageType::Persistent`, reassembling and validating the chunks.
///
/// Every successful read also extends the TTL of the meta header and of each
/// chunk, so a key that is actively used for verification never gets archived
/// just because nobody re-saved it.
pub fn load_vk(env: &Env) -> Result<OwnedVerifyingKey, ZkError> {
    load_serialized_vk(env, &VkStorageKey::VkMeta, |i| VkStorageKey::VkChunk(i))
}

/// Chunked read shared by the single-key and per-circuit layouts. Missing chunk
/// or header entries fail closed with [`ZkError::StorageError`]; a reassembled
/// buffer whose length disagrees with the recorded header fails with
/// [`ZkError::DeserializationError`].
fn load_serialized_vk<F>(
    env: &Env,
    meta_key: &VkStorageKey,
    chunk_key: F,
) -> Result<OwnedVerifyingKey, ZkError>
where
    F: Fn(u32) -> VkStorageKey,
{
    let store = env.storage().persistent();
    let meta: VkMeta = store.get(meta_key).ok_or(ZkError::StorageError)?;
    store.extend_ttl(meta_key, VK_TTL_THRESHOLD, VK_TTL_AMOUNT);

    let mut full = Bytes::new(env);
    for i in 0..meta.chunk_count {
        let key = chunk_key(i);
        let chunk: Bytes = store.get(&key).ok_or(ZkError::StorageError)?;
        store.extend_ttl(&key, VK_TTL_THRESHOLD, VK_TTL_AMOUNT);
        full.append(&chunk);
    }

    if full.len() != meta.total_len {
        return Err(ZkError::DeserializationError);
    }
    vk_from_bytes(env, &full)
}

/// Purges all persistent storage entries holding a verification key (the meta
/// header and every chunk). Safe to call even when no key is stored; useful as
/// a cleanup hook after a verification run or when rotating keys.
pub fn clear_vk(env: &Env) {
    clear_serialized_vk(env, &VkStorageKey::VkMeta, |i| VkStorageKey::VkChunk(i));
}

/// Chunked purge shared by the single-key and per-circuit layouts.
fn clear_serialized_vk<F>(env: &Env, meta_key: &VkStorageKey, chunk_key: F)
where
    F: Fn(u32) -> VkStorageKey,
{
    let store = env.storage().persistent();
    if let Some(meta) = store.get::<VkStorageKey, VkMeta>(meta_key) {
        for i in 0..meta.chunk_count {
            store.remove(&chunk_key(i));
        }
    }
    store.remove(meta_key);
}

// ── Multi-circuit keyed VKs (Issue #601) ────────────────────────────────────

/// Persists a verification key under the `circuit_id` namespace (Issue #601).
///
/// Real-world ZK dApps keep several circuits (for example a shielded pool's
/// `deposit`, `transfer_2x2` and `withdraw`) inside one contract. Each circuit
/// gets its own chunked layout under
/// [`VkStorageKey::CircuitVkMeta`] / [`VkStorageKey::CircuitVkChunk`], so saving
/// one circuit's key never touches another's. Chunking, TTL extension and
/// orphan-chunk cleanup behave exactly like [`save_vk`].
///
/// Callers must enforce authorization before invoking this (see
/// `ZkContract::set_circuit_vk`).
pub fn save_vk_for_circuit(
    env: &Env,
    circuit_id: Symbol,
    vk: &Groth16VerifyingKey,
) -> Result<(), ZkError> {
    let bytes = vk_to_bytes(env, vk);
    let namespaced = circuit_id.clone();
    save_serialized_vk(env, &bytes, &VkStorageKey::CircuitVkMeta(circuit_id), |i| {
        VkStorageKey::CircuitVkChunk(namespaced.clone(), i)
    })
}

/// Loads the verification key stored under `circuit_id` (Issue #601).
///
/// Fails closed with [`ZkError::StorageError`] when that circuit has no key, so
/// a proof for one circuit can never be checked against another circuit's key.
pub fn load_vk_for_circuit(env: &Env, circuit_id: Symbol) -> Result<OwnedVerifyingKey, ZkError> {
    let namespaced = circuit_id.clone();
    load_serialized_vk(env, &VkStorageKey::CircuitVkMeta(circuit_id), |i| {
        VkStorageKey::CircuitVkChunk(namespaced.clone(), i)
    })
}

/// Purges the verification key stored under `circuit_id`, leaving every other
/// circuit's key in place. Safe to call when nothing is stored.
pub fn clear_vk_for_circuit(env: &Env, circuit_id: Symbol) {
    let namespaced = circuit_id.clone();
    clear_serialized_vk(env, &VkStorageKey::CircuitVkMeta(circuit_id), |i| {
        VkStorageKey::CircuitVkChunk(namespaced.clone(), i)
    });
}

/// Canonical BN254 G1 generator point `(1, 2)`.
pub const G1_GENERATOR: G1Affine = G1Affine {
    x: u256::from_words(0u128, 1u128),
    y: u256::from_words(0u128, 2u128),
};

/// Canonical BN254 G2 generator point.
pub const G2_GENERATOR: G2Affine = G2Affine {
    x: (
        u256::from_words(
            u128::from_be_bytes([
                24, 0, 222, 239, 18, 31, 30, 118, 66, 106, 0, 102, 94, 92, 68, 121,
            ]),
            u128::from_be_bytes([
                103, 67, 34, 212, 247, 94, 218, 221, 70, 222, 189, 92, 217, 146, 246, 237,
            ]),
        ),
        u256::from_words(
            u128::from_be_bytes([
                25, 142, 147, 147, 146, 13, 72, 58, 114, 96, 191, 183, 49, 251, 93, 37,
            ]),
            u128::from_be_bytes([
                241, 170, 73, 51, 53, 169, 231, 18, 151, 228, 133, 183, 174, 243, 18, 194,
            ]),
        ),
    ),
    y: (
        u256::from_words(
            u128::from_be_bytes([
                18, 200, 94, 165, 219, 140, 109, 235, 74, 171, 113, 128, 141, 203, 64, 143,
            ]),
            u128::from_be_bytes([
                227, 209, 231, 105, 12, 67, 211, 123, 76, 230, 204, 1, 102, 250, 125, 170,
            ]),
        ),
        u256::from_words(
            u128::from_be_bytes([
                9, 6, 137, 208, 88, 95, 240, 117, 236, 158, 153, 173, 105, 12, 51, 149,
            ]),
            u128::from_be_bytes([
                188, 75, 49, 51, 112, 179, 142, 243, 85, 172, 218, 220, 209, 34, 151, 91,
            ]),
        ),
    ),
};

/// Writes a short-lived proof-context flag to `StorageType::Temporary` (used to
/// mark an in-flight verification run). Temporary entries auto-expire, providing
/// automatic cleanup even if a run aborts.
#[contracttype]
#[derive(Clone)]
pub enum ProofContextKey {
    /// A marker flag for the active verification run.
    Active,
}

/// Sets the proof-context flag. Intended to be cleared by [`clear_proof_context`]
/// at the end of a verification run (see the `ZkContract::verify` pattern).
pub fn set_proof_context(env: &Env, payload: &Bytes) {
    let store = env.storage().temporary();
    store.set(&ProofContextKey::Active, payload);
    store.extend_ttl(&ProofContextKey::Active, VK_TTL_THRESHOLD, VK_TTL_AMOUNT);
}

/// Clears the proof-context flag, freeing temporary storage after a run.
pub fn clear_proof_context(env: &Env) {
    env.storage().temporary().remove(&ProofContextKey::Active);
}

// ── State-rollback safety boundary (Issue #466) ─────────────────────────────

/// RAII guard for an in-flight verification run (Issue #466).
///
/// Constructed via [`VerificationContext::begin`], this guard writes a
/// proof-context marker to `StorageType::Temporary` and **guarantees** that
/// the marker is removed when the guard is dropped — whether the caller returns
/// normally, returns an error through `?`, or the Soroban host aborts the
/// invocation.
///
/// Because Soroban's WASM sandbox rolls back *all* ledger state changes on a
/// contract panic, the `Drop` impl is defence-in-depth for the happy path
/// (normal return and explicit error propagation) within a single invocation.
/// For panic/trap paths the host-level rollback provides the ultimate
/// guarantee.
///
/// ## Usage
/// ```ignore
/// let _ctx = VerificationContext::begin(&env, &proof_bytes);
/// // … run verification …
/// // guard is dropped here; temp storage is cleared regardless of outcome.
/// ```
pub struct VerificationContext<'env> {
    env: &'env Env,
}

impl<'env> VerificationContext<'env> {
    /// Marks the start of a verification run.
    ///
    /// Writes `payload` (typically the raw proof bytes) to
    /// `StorageType::Temporary` under [`ProofContextKey::Active`].  The entry
    /// is automatically cleared when the returned guard is dropped.
    ///
    /// Callers should bind the return value with a name (e.g. `let _ctx = …`)
    /// so the guard lives for the entire verification scope.
    #[inline]
    pub fn begin(env: &'env Env, payload: &Bytes) -> Self {
        set_proof_context(env, payload);
        Self { env }
    }

    /// Returns `true` if the proof-context marker is currently set in
    /// `StorageType::Temporary`.  Useful in tests to assert the guard is alive.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.env.storage().temporary().has(&ProofContextKey::Active)
    }
}

impl<'env> Drop for VerificationContext<'env> {
    /// Unconditionally removes the proof-context flag from temporary storage.
    ///
    /// This runs whether the verification succeeded, failed, or the scope was
    /// exited via `?`.  The volatile write performed by
    /// `soroban_zk_core::zeroize::SensitiveBuffer` on any stack-resident
    /// scalar buffers runs in tandem (those guards are dropped first because
    /// Rust drops locals in reverse declaration order).
    fn drop(&mut self) {
        clear_proof_context(self.env);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::groth16::Groth16Proof;
    use soroban_sdk::testutils::storage::Persistent as _;
    use soroban_sdk::{Bytes as SdkBytes, Env};

    fn env() -> Env {
        let e = Env::default();
        e.cost_estimate().budget().reset_unlimited();
        e
    }

    fn test_vk(_e: &Env) -> OwnedVerifyingKey {
        // Use a VK with several ic points to exercise chunking.
        let ic = [
            G1_GENERATOR,
            G1_GENERATOR,
            G1_GENERATOR,
            G1_GENERATOR,
            G1_GENERATOR,
        ];
        OwnedVerifyingKey {
            alpha_g1: G1_GENERATOR,
            beta_g2: G2_GENERATOR,
            gamma_g2: G2_GENERATOR,
            delta_g2: G2_GENERATOR,
            ic: Vec::from(ic),
        }
    }

    /// Builds a verifying key whose `ic` holds `ic_len` points, so the encoded
    /// VK can be pushed past one `VK_CHUNK_SIZE` boundary.
    fn large_vk(ic_len: usize) -> OwnedVerifyingKey {
        let mut ic = Vec::new();
        ic.resize(ic_len, G1_GENERATOR);
        OwnedVerifyingKey {
            alpha_g1: G1_GENERATOR,
            beta_g2: G2_GENERATOR,
            gamma_g2: G2_GENERATOR,
            delta_g2: G2_GENERATOR,
            ic,
        }
    }

    #[test]
    fn vk_serialization_round_trips() {
        let e = env();
        let owned_vk = test_vk(&e);
        let vk = owned_vk.as_vk();
        let bytes = vk_to_bytes(&e, &vk);
        let owned = vk_from_bytes(&e, &bytes).unwrap();
        assert_eq!(owned.alpha_g1, vk.alpha_g1);
        assert_eq!(owned.beta_g2, vk.beta_g2);
        assert_eq!(owned.gamma_g2, vk.gamma_g2);
        assert_eq!(owned.delta_g2, vk.delta_g2);
        assert_eq!(owned.ic.len(), 5);
        let borrowed = owned.as_vk();
        assert_eq!(borrowed.ic.len(), 5);
    }

    #[test]
    fn vk_from_bytes_rejects_truncated() {
        let e = env();
        let owned_vk = test_vk(&e);
        let vk = owned_vk.as_vk();
        let bytes = vk_to_bytes(&e, &vk);
        let truncated = bytes.slice(0..(bytes.len() - 64));
        assert_eq!(
            vk_from_bytes(&e, &truncated),
            Err(ZkError::DeserializationError)
        );
    }

    #[test]
    fn vk_chunked_save_load_and_clear() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let owned_vk = test_vk(&e);
            let vk = owned_vk.as_vk();
            save_vk(&e, &vk).unwrap();

            let loaded = load_vk(&e).unwrap();
            assert_eq!(loaded.alpha_g1, vk.alpha_g1);
            assert_eq!(loaded.ic.len(), 5);

            // Corrupt a chunk: reload should fail closed.
            let store = e.storage().persistent();
            store.set(
                &VkStorageKey::VkChunk(0),
                &SdkBytes::from_array(&e, &[0xaa; 32]),
            );
            assert_eq!(load_vk(&e), Err(ZkError::DeserializationError));

            // Cleanup hook purges everything.
            clear_vk(&e);
            assert_eq!(load_vk(&e), Err(ZkError::StorageError));
            assert!(!store.has(&VkStorageKey::VkMeta));
        });
    }

    #[test]
    fn vk_chunk_count_matches_size() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let owned_vk = test_vk(&e);
            let vk = owned_vk.as_vk();
            save_vk(&e, &vk).unwrap();
            let meta: VkMeta = e.storage().persistent().get(&VkStorageKey::VkMeta).unwrap();
            let full = vk_to_bytes(&e, &vk);
            assert_eq!(meta.total_len, full.len());
            assert_eq!(
                meta.chunk_count as usize,
                full.len() as usize / VK_CHUNK_SIZE
                    + if (full.len() as usize).is_multiple_of(VK_CHUNK_SIZE) {
                        0
                    } else {
                        1
                    }
            );
        });
    }

    // ── multi-chunk storage tests (Issue #639) ──────────────────────────────

    /// `VK_CHUNK_SIZE` is 32 KiB, so these lengths cross one and two chunk
    /// boundaries: 520 points encode to 33_732 bytes (2 chunks) and 1050
    /// points to 67_652 bytes (3 chunks).
    #[test]
    fn vk_multi_chunk_round_trips() {
        let cases = [(520usize, 2u32), (1050usize, 3u32)];
        for (ic_len, expected_chunks) in cases {
            let e = env();
            // A three-chunk key validates over 1000 `ic` points, which exceeds
            // the test host's default per-invocation memory budget. That budget
            // models a mainnet transaction, not a storage guarantee, so it is
            // disabled here; the behaviour under test is chunking, not cost.
            e.host().set_invocation_resource_limits(None).unwrap();
            let id = e.register(crate::ZkContract, ());
            let owned_vk = large_vk(ic_len);
            let vk = owned_vk.as_vk();

            e.as_contract(&id, || {
                e.cost_estimate().budget().reset_unlimited();
                save_vk(&e, &vk).unwrap();

                let meta: VkMeta = e.storage().persistent().get(&VkStorageKey::VkMeta).unwrap();
                let encoded = vk_to_bytes(&e, &vk);
                assert_eq!(meta.total_len, encoded.len());
                assert_eq!(meta.chunk_count, expected_chunks);
                assert!(meta.total_len as usize > VK_CHUNK_SIZE);

                let loaded = load_vk(&e).unwrap();
                assert_eq!(loaded.ic.len(), ic_len);
                assert_eq!(loaded.alpha_g1, vk.alpha_g1);
                assert_eq!(loaded.beta_g2, vk.beta_g2);
                assert_eq!(loaded.gamma_g2, vk.gamma_g2);
                assert_eq!(loaded.delta_g2, vk.delta_g2);
                assert_eq!(loaded.ic.first().unwrap(), vk.ic.first().unwrap());
                assert_eq!(
                    loaded.ic.get(ic_len - 1).unwrap(),
                    vk.ic.get(ic_len - 1).unwrap()
                );

                clear_vk(&e);
                assert!(e
                    .storage()
                    .persistent()
                    .get::<_, VkMeta>(&VkStorageKey::VkMeta)
                    .is_none());
            });
        }
    }

    /// A missing middle chunk must fail closed instead of returning a
    /// short-but-parseable VK.
    #[test]
    fn vk_missing_middle_chunk_is_rejected() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            e.cost_estimate().budget().reset_unlimited();
            let owned_vk = large_vk(1050);
            let vk = owned_vk.as_vk();
            save_vk(&e, &vk).unwrap();

            let store = e.storage().persistent();
            store.remove(&VkStorageKey::VkChunk(1));

            assert_eq!(load_vk(&e), Err(ZkError::StorageError));
        });
    }

    /// Tampering with the recorded length must be caught by the reassembly
    /// length check rather than by the point decoder.
    #[test]
    fn vk_tampered_meta_len_is_rejected() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let owned_vk = large_vk(520);
            let vk = owned_vk.as_vk();
            save_vk(&e, &vk).unwrap();

            let store = e.storage().persistent();
            let meta: VkMeta = store.get(&VkStorageKey::VkMeta).unwrap();
            store.set(
                &VkStorageKey::VkMeta,
                &VkMeta {
                    chunk_count: meta.chunk_count,
                    total_len: meta.total_len + 1,
                },
            );

            assert_eq!(load_vk(&e), Err(ZkError::DeserializationError));
        });
    }

    #[test]
    fn proof_context_flag_set_and_cleared() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let payload = SdkBytes::from_array(&e, &[1, 2, 3, 4]);
            set_proof_context(&e, &payload);
            assert!(e.storage().temporary().has(&ProofContextKey::Active));
            clear_proof_context(&e);
            assert!(!e.storage().temporary().has(&ProofContextKey::Active));
        });
    }

    // ── VerificationContext RAII tests (Issue #466) ──────────────────────────

    /// The context guard sets the flag on construction and removes it when the
    /// binding goes out of scope on the happy path.
    #[test]
    fn verification_context_clears_on_normal_drop() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let payload = SdkBytes::from_array(&e, &[0xAA, 0xBB, 0xCC, 0xDD]);
            {
                let ctx = VerificationContext::begin(&e, &payload);
                // Guard is live: flag must be present.
                assert!(
                    ctx.is_active(),
                    "context flag must be set while guard is alive"
                );
                assert!(
                    e.storage().temporary().has(&ProofContextKey::Active),
                    "temporary storage must hold the context key"
                );
                // Drop happens here at end of block.
            }
            // After drop: temporary storage must no longer hold the context key.
            assert!(
                !e.storage().temporary().has(&ProofContextKey::Active),
                "VerificationContext::drop must have removed the temporary key"
            );
        });
    }

    /// When an error is propagated through `?` the guard still fires on drop.
    /// We simulate this by constructing the guard, then returning early from a
    /// closure that captures the env — the guard drops with the closure.
    #[test]
    fn verification_context_clears_on_early_return() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let payload = SdkBytes::from_array(&e, &[1, 2, 3, 4]);

            // Simulate an early-return path: the closure returns Err after the
            // guard is created, which drops the guard before the function exits.
            let result: Result<(), ZkError> = (|| {
                let _ctx = VerificationContext::begin(&e, &payload);
                // Simulate a mid-verification failure (e.g. invalid public input).
                return Err(ZkError::InvalidFieldElement);
                #[allow(unreachable_code)]
                Ok(())
            })();

            assert_eq!(result, Err(ZkError::InvalidFieldElement));

            // The temporary storage must have been cleared by the guard's Drop
            // even though the closure returned early via `?`.
            assert!(
                !e.storage().temporary().has(&ProofContextKey::Active),
                "VerificationContext must wipe temp storage even on early-return error paths"
            );
        });
    }

    /// Two consecutive verification runs must not see each other's context.
    #[test]
    fn verification_context_does_not_bleed_across_runs() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let payload1 = SdkBytes::from_array(&e, &[1, 1, 1, 1]);
            let payload2 = SdkBytes::from_array(&e, &[2, 2, 2, 2]);

            // First run.
            {
                let _ctx = VerificationContext::begin(&e, &payload1);
            }
            assert!(!e.storage().temporary().has(&ProofContextKey::Active));

            // Second run must be able to start fresh without residual state.
            {
                let ctx = VerificationContext::begin(&e, &payload2);
                assert!(ctx.is_active());
            }
            assert!(
                !e.storage().temporary().has(&ProofContextKey::Active),
                "second run must also clean up after itself"
            );
        });
    }

    /// Nested / double begin: the outer guard's drop must not resurrect the key
    /// after the inner guard already removed it.  In practice callers should
    /// never nest contexts, but we verify the behaviour is safe (the `remove`
    /// call on a missing key is a no-op in Soroban).
    #[test]
    fn verification_context_nested_is_safe() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let p = SdkBytes::from_array(&e, &[0xFF; 4]);
            let outer = VerificationContext::begin(&e, &p);
            {
                let _inner = VerificationContext::begin(&e, &p);
                // inner drops here, removing the key.
            }
            // outer drops here — `remove` on a missing key must not panic.
            drop(outer);
            assert!(
                !e.storage().temporary().has(&ProofContextKey::Active),
                "storage must be clear after all context guards are dropped"
            );
        });
    }

    // ── Storage hygiene & input hardening (Issue #600) ──────────────────────

    fn vk_with_ic(ic_len: usize) -> OwnedVerifyingKey {
        OwnedVerifyingKey {
            alpha_g1: G1_GENERATOR,
            beta_g2: G2_GENERATOR,
            gamma_g2: G2_GENERATOR,
            delta_g2: G2_GENERATOR,
            ic: alloc::vec![G1_GENERATOR; ic_len],
        }
    }

    /// Smallest `ic` length whose serialized key spans `chunks` chunks.
    fn ic_len_for_chunks(chunks: usize) -> usize {
        ((chunks - 1) * VK_CHUNK_SIZE + 1 - VK_HEADER_BYTES).div_ceil(G1_BYTES)
    }

    #[test]
    fn save_vk_purges_orphaned_chunks_when_key_shrinks() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let store = e.storage().persistent();

            // A large key that spans three chunks.
            let big = vk_with_ic(ic_len_for_chunks(3));
            save_vk(&e, &big.as_vk()).unwrap();
            let meta: VkMeta = store.get(&VkStorageKey::VkMeta).unwrap();
            assert_eq!(meta.chunk_count, 3);
            for i in 0..3 {
                assert!(store.has(&VkStorageKey::VkChunk(i)));
            }

            // Replace it with a single-chunk key: chunks 1 and 2 must be gone.
            let small = vk_with_ic(2);
            save_vk(&e, &small.as_vk()).unwrap();
            let meta: VkMeta = store.get(&VkStorageKey::VkMeta).unwrap();
            assert_eq!(meta.chunk_count, 1);
            assert!(store.has(&VkStorageKey::VkChunk(0)));
            assert!(!store.has(&VkStorageKey::VkChunk(1)));
            assert!(!store.has(&VkStorageKey::VkChunk(2)));
            assert_eq!(load_vk(&e).unwrap(), small);

            // `clear_vk` after a downsize leaves nothing behind either.
            clear_vk(&e);
            assert!(!store.has(&VkStorageKey::VkMeta));
            assert!(!store.has(&VkStorageKey::VkChunk(0)));
        });
    }

    #[test]
    fn save_vk_keeps_all_chunks_when_key_grows_or_stays_same() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let store = e.storage().persistent();
            save_vk(&e, &vk_with_ic(2).as_vk()).unwrap();

            let big = vk_with_ic(ic_len_for_chunks(2));
            save_vk(&e, &big.as_vk()).unwrap();
            assert!(store.has(&VkStorageKey::VkChunk(0)));
            assert!(store.has(&VkStorageKey::VkChunk(1)));
            assert_eq!(load_vk(&e).unwrap(), big);

            // Re-saving a key of the same size must not drop any chunk.
            save_vk(&e, &big.as_vk()).unwrap();
            assert!(store.has(&VkStorageKey::VkChunk(1)));
            assert_eq!(load_vk(&e).unwrap(), big);
        });
    }

    #[test]
    fn load_vk_extends_persistent_ttl() {
        use soroban_sdk::testutils::storage::Persistent as _;
        use soroban_sdk::testutils::Ledger as _;

        let e = env();
        let id = e.register(crate::ZkContract, ());
        let big = vk_with_ic(ic_len_for_chunks(2));
        e.as_contract(&id, || {
            save_vk(&e, &big.as_vk()).unwrap();
        });

        // Let the entries age until they are below the extension threshold.
        let aged = VK_TTL_AMOUNT - VK_TTL_THRESHOLD + 1;
        e.ledger().with_mut(|l| l.sequence_number += aged);

        e.as_contract(&id, || {
            let store = e.storage().persistent();
            assert!(store.get_ttl(&VkStorageKey::VkMeta) < VK_TTL_THRESHOLD);
            assert!(store.get_ttl(&VkStorageKey::VkChunk(1)) < VK_TTL_THRESHOLD);

            assert_eq!(load_vk(&e).unwrap(), big);

            assert_eq!(store.get_ttl(&VkStorageKey::VkMeta), VK_TTL_AMOUNT);
            assert_eq!(store.get_ttl(&VkStorageKey::VkChunk(0)), VK_TTL_AMOUNT);
            assert_eq!(store.get_ttl(&VkStorageKey::VkChunk(1)), VK_TTL_AMOUNT);
        });
    }

    fn header_with_ic_len(e: &Env, ic_len: u32) -> Bytes {
        let vk = vk_to_bytes(e, &vk_with_ic(1).as_vk());
        let mut b = vk.slice(0..(VK_HEADER_BYTES as u32 - 4));
        b.extend_from_array(&ic_len.to_be_bytes());
        b
    }

    #[test]
    fn vk_from_bytes_rejects_empty_ic() {
        let e = env();
        let bytes = header_with_ic_len(&e, 0);
        assert_eq!(bytes.len() as usize, VK_HEADER_BYTES);
        assert_eq!(
            vk_from_bytes(&e, &bytes),
            Err(ZkError::DeserializationError)
        );
    }

    #[test]
    fn vk_from_bytes_rejects_huge_ic_len_without_overflow() {
        let e = env();
        // `u32::MAX * 64 + 452` overflows a 32-bit `usize`; it must fail
        // closed with an error instead of wrapping or panicking.
        let bytes = header_with_ic_len(&e, u32::MAX);
        assert_eq!(
            vk_from_bytes(&e, &bytes),
            Err(ZkError::DeserializationError)
        );
    }

    #[test]
    fn vk_from_bytes_rejects_short_header_and_extra_bytes() {
        let e = env();
        let short = header_with_ic_len(&e, 1).slice(0..(VK_HEADER_BYTES as u32 - 1));
        assert_eq!(
            vk_from_bytes(&e, &short),
            Err(ZkError::DeserializationError)
        );

        let mut long = vk_to_bytes(&e, &vk_with_ic(1).as_vk());
        long.push_back(0);
        assert_eq!(vk_from_bytes(&e, &long), Err(ZkError::DeserializationError));
    }

    #[test]
    fn vk_from_bytes_accepts_single_ic_point() {
        let e = env();
        let vk = vk_with_ic(1);
        let bytes = vk_to_bytes(&e, &vk.as_vk());
        assert_eq!(bytes.len() as usize, VK_HEADER_BYTES + G1_BYTES);
        assert_eq!(vk_from_bytes(&e, &bytes).unwrap(), vk);
    }

    // ── Multi-circuit keyed VKs (Issue #601) ────────────────────────────────

    #[test]
    fn circuit_vks_are_isolated_per_namespace() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let deposit = vk_with_ic(2);
            let withdraw = vk_with_ic(ic_len_for_chunks(2));
            let deposit_id = Symbol::new(&e, "deposit");
            let withdraw_id = Symbol::new(&e, "withdraw");

            save_vk_for_circuit(&e, deposit_id.clone(), &deposit.as_vk()).unwrap();
            save_vk_for_circuit(&e, withdraw_id.clone(), &withdraw.as_vk()).unwrap();

            assert_eq!(load_vk_for_circuit(&e, deposit_id).unwrap(), deposit);
            assert_eq!(load_vk_for_circuit(&e, withdraw_id).unwrap(), withdraw);

            // The unnamespaced layout is a separate namespace: nothing was
            // written there, so it fails closed instead of leaking a circuit key.
            assert_eq!(load_vk(&e), Err(ZkError::StorageError));
        });
    }

    #[test]
    fn saving_one_circuit_does_not_touch_another() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let store = e.storage().persistent();
            let shared = Symbol::new(&e, "transfer_2x2");
            let other = Symbol::new(&e, "withdraw");

            // Both circuits start with a two-chunk key.
            let big = vk_with_ic(ic_len_for_chunks(2));
            save_vk_for_circuit(&e, shared.clone(), &big.as_vk()).unwrap();
            save_vk_for_circuit(&e, other.clone(), &big.as_vk()).unwrap();

            // Shrinking one down to a single chunk purges only its own chunk 1.
            let small = vk_with_ic(2);
            save_vk_for_circuit(&e, shared.clone(), &small.as_vk()).unwrap();

            assert!(!store.has(&VkStorageKey::CircuitVkChunk(shared.clone(), 1)));
            assert!(store.has(&VkStorageKey::CircuitVkChunk(other.clone(), 1)));
            assert_eq!(load_vk_for_circuit(&e, shared).unwrap(), small);
            assert_eq!(load_vk_for_circuit(&e, other).unwrap(), big);
        });
    }

    #[test]
    fn clear_vk_for_circuit_leaves_other_circuits_intact() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let store = e.storage().persistent();
            let deposit = Symbol::new(&e, "deposit");
            let withdraw = Symbol::new(&e, "withdraw");
            let vk = vk_with_ic(ic_len_for_chunks(2));

            save_vk_for_circuit(&e, deposit.clone(), &vk.as_vk()).unwrap();
            save_vk_for_circuit(&e, withdraw.clone(), &vk.as_vk()).unwrap();
            save_vk(&e, &vk.as_vk()).unwrap();

            clear_vk_for_circuit(&e, deposit.clone());

            assert_eq!(
                load_vk_for_circuit(&e, deposit.clone()),
                Err(ZkError::StorageError)
            );
            assert!(!store.has(&VkStorageKey::CircuitVkMeta(deposit.clone())));
            assert!(!store.has(&VkStorageKey::CircuitVkChunk(deposit, 0)));
            assert_eq!(load_vk_for_circuit(&e, withdraw).unwrap(), vk);
            assert_eq!(load_vk(&e).unwrap(), vk);
        });
    }

    #[test]
    fn circuit_vk_shares_chunking_and_ttl_with_default_layout() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let store = e.storage().persistent();
            let circuit_id = Symbol::new(&e, "shield");
            let big = vk_with_ic(ic_len_for_chunks(2));

            save_vk_for_circuit(&e, circuit_id.clone(), &big.as_vk()).unwrap();

            let meta: VkMeta = store
                .get(&VkStorageKey::CircuitVkMeta(circuit_id.clone()))
                .unwrap();
            assert_eq!(meta.chunk_count, 2);
            let full = vk_to_bytes(&e, &big.as_vk());
            assert_eq!(meta.total_len, full.len());
            for i in 0..2 {
                assert!(store.has(&VkStorageKey::CircuitVkChunk(circuit_id.clone(), i)));
                assert_eq!(
                    store.get_ttl(&VkStorageKey::CircuitVkChunk(circuit_id.clone(), i)),
                    VK_TTL_AMOUNT
                );
            }
        });
    }

    #[test]
    fn circuit_vk_load_fails_closed_on_tampered_chunk() {
        let e = env();
        let id = e.register(crate::ZkContract, ());
        e.as_contract(&id, || {
            let circuit_id = Symbol::new(&e, "deposit");
            save_vk_for_circuit(&e, circuit_id.clone(), &test_vk(&e).as_vk()).unwrap();

            e.storage().persistent().set(
                &VkStorageKey::CircuitVkChunk(circuit_id.clone(), 0),
                &SdkBytes::from_array(&e, &[0xaa; 32]),
            );
            assert_eq!(
                load_vk_for_circuit(&e, circuit_id),
                Err(ZkError::DeserializationError)
            );
        });
    }

    // Touch Groth16Proof so the import is not flagged unused in builds that
    // exclude some features.
    #[allow(dead_code)]
    fn _use_proof() -> Groth16Proof {
        Groth16Proof {
            a: G1_GENERATOR,
            b: G2_GENERATOR,
            c: G1_GENERATOR,
        }
    }
}
