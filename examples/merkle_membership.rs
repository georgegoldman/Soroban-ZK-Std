// SPDX-License-Identifier: Apache-2.0
//! Demonstrates inserting 4 leaves into a Poseidon2 [`IncrementalMerkleTree`]
//! and verifying a Merkle inclusion proof ([`MerkleProof`]).
//!
//! Run from the repository root with:
//! ```bash
//! cargo run --example merkle_membership
//! ```

use core::fmt::Write as _;
use soroban_sdk::{Env, U256};
use soroban_zk_std::merkle_tree::{hash_pair, IncrementalMerkleTree, MerkleProof};
use soroban_zk_std::ZkContract;

const TREE_DEPTH: usize = 2; // Capacity: 2^2 = 4 leaves.
const TREE_ID: u32 = 0;
const TARGET_INDEX: usize = 2;

fn u256_to_hex(value: &U256) -> String {
    let mut bytes = [0u8; 32];
    value.to_be_bytes().copy_into_slice(&mut bytes);
    let mut hex = String::with_capacity(66);
    hex.push_str("0x");
    for byte in bytes {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn build_proof(env: &Env, leaves: &[U256], target_index: usize) -> MerkleProof {
    let mut level = leaves.to_vec();
    let mut siblings = Vec::with_capacity(TREE_DEPTH);
    let mut pos = target_index;

    for _ in 0..TREE_DEPTH {
        let sibling = level[pos ^ 1].clone();
        siblings.push(sibling);

        let mut next = Vec::with_capacity(level.len() / 2);
        let (pairs, _) = level.as_chunks::<2>();
        for pair in pairs {
            next.push(hash_pair(env, &pair[0], &pair[1]));
        }
        level = next;
        pos >>= 1;
    }

    MerkleProof {
        leaf: leaves[target_index].clone(),
        index: target_index as u64,
        siblings,
    }
}

fn main() -> Result<(), String> {
    let env = Env::default();
    env.cost_estimate().budget().reset_unlimited();

    let contract_id = env.register(ZkContract, ());
    let raw_leaves: [u128; 4] = [1001, 2002, 3003, 4004];
    let leaves: Vec<U256> = raw_leaves
        .iter()
        .map(|&value| U256::from_u128(&env, value))
        .collect();

    let (root, is_known_root) =
        env.as_contract(&contract_id, || -> Result<(U256, bool), String> {
            let tree = IncrementalMerkleTree::<TREE_DEPTH>::new(&env, TREE_ID)
                .map_err(|e| format!("failed to initialize tree: {e:?}"))?;

            println!(
                "Inserted leaves (tree depth = {TREE_DEPTH}, capacity = {}):",
                tree.capacity()
            );
            for leaf in &leaves {
                let index = tree
                    .insert_leaf(leaf)
                    .map_err(|e| format!("failed to insert leaf: {e:?}"))?;
                println!("  leaf[{index}] = {}", u256_to_hex(leaf));
            }

            let root = tree
                .current_root()
                .map_err(|e| format!("failed to read root: {e:?}"))?;
            let known = tree.is_known_root(&root);
            Ok((root, known))
        })?;

    println!();
    println!(
        "Root: {} (known in history: {is_known_root})",
        u256_to_hex(&root)
    );

    let proof = build_proof(&env, &leaves, TARGET_INDEX);
    println!();
    println!("Membership path for leaf[{TARGET_INDEX}]:");
    println!("  leaf  = {}", u256_to_hex(&proof.leaf));
    for (level, sibling) in proof.siblings.iter().enumerate() {
        let side = if (proof.index >> level) & 1 == 0 {
            "right"
        } else {
            "left"
        };
        println!(
            "  level {level} ({side} sibling) = {}",
            u256_to_hex(sibling)
        );
    }

    let computed_root = proof
        .compute_root(&env)
        .map_err(|e| format!("failed to compute root from proof: {e:?}"))?;
    let verified = proof.verify(&env, &root);

    println!();
    println!("Computed root: {}", u256_to_hex(&computed_root));
    println!("Proof verified: {verified}");

    if !is_known_root || !verified {
        return Err("Merkle membership verification failed".to_string());
    }

    Ok(())
}
