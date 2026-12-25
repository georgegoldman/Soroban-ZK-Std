// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_zk_core::bulletproofs::BulletproofProof;

fuzz_target!(|data: &[u8]| {
    let result = BulletproofProof::from_bytes(data);
    if data.len() != soroban_zk_core::bulletproofs::BULLETPROOF_BYTES {
        assert!(result.is_err());
    }
});
