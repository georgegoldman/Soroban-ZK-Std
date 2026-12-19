#![no_std]
//! # `verifier-sample` — the reference ZK verifier contract
//!
//! This crate is the smallest contract built on top of `soroban-zk-std`, and
//! it is the template most people copy when starting their own Soroban
//! zero-knowledge project. Every item below is documented, and the single
//! entry point is exercised by the tests in `src/test.rs`.
//!
//! ## What this contract does
//!
//! [`Verifier::check`] validates that a Soroban [`U256`] is a well-formed
//! BN254 **scalar field** element, i.e. that it lies in the range `[0, r)`
//! where `r` is the BN254 scalar field modulus:
//!
//! ```text
//! r = 21888242871839275222246405745257275088548364400416034343698204186575808495617
//! ```
//!
//! This is the first gate every ZK proof system applies to public inputs:
//! a value >= `r` cannot be interpreted as a field element, so accepting one
//! would let a caller smuggle a malformed witness past the verifier.
//!
//! The sample deliberately ships **without** a verification key and
//! **without** a `verify_proof` entry point. See the "Swapping in your own
//! verifying key" section of `contracts/verifier-sample/README.md` for the
//! two supported ways to add one: compile-time embedding with
//! `include_snarkjs_vk!` + `#[zk_verifier]`, or runtime storage with
//! `soroban_zk_std::vk`.
//!
//! ## Running the tests and the size check
//!
//! ```bash
//! # Unit tests (the four boundary cases in src/test.rs)
//! cargo test -p verifier-sample
//!
//! # Release WASM build + the CI 64 KB size gate
//! cargo build --target wasm32v1-none --release -p verifier-sample
//! make wasm-size-check
//! ```
//!
//! The README walks through every function, explains the size output, and
//! covers the testnet deploy & smoke test.

use soroban_sdk::{contract, contractimpl, Env, U256};
use soroban_zk_std::ZkEnv;

/// The sample verifier contract.
///
/// The `#[contract]` macro generates the Soroban contract type (and the
/// `VerifierClient` used by the tests). The contract has no constructor and
/// stores no state, so it is registered with `env.register(Verifier, ())`.
#[contract]
pub struct Verifier;

#[contractimpl]
impl Verifier {
    /// Validates that `input` is a BN254 scalar field element (`0 <= input < r`).
    ///
    /// Returns `true` only for values strictly below the BN254 scalar field
    /// modulus `r`; `input == r` and anything larger is rejected. The check
    /// delegates to [`ZkEnv::is_bn254_scalar`], which reinterprets the
    /// big-endian bytes of the Soroban [`U256`] as an `ethnum::u256` and
    /// range-checks it against `r` — no host call, no allocation, no panic
    /// path.
    ///
    /// # Arguments
    ///
    /// * `input` — the candidate scalar supplied by the caller.
    ///
    /// # Returns
    ///
    /// `true` if `input` is in `[0, r)`, `false` otherwise. Zero is a valid
    /// scalar. The four boundary cases (42, 0, `r`, `2^256 - 1`) are covered
    /// by `src/test.rs`.
    pub fn check(env: Env, input: U256) -> bool {
        env.is_bn254_scalar(input)
    }
}

/// Unit tests for [`Verifier::check`]. `#![cfg(test)]` inside `test.rs` keeps
/// them out of the compiled WASM contract.
mod test;
