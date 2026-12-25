// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_zk_core::plonk::PlonkProof;

fuzz_target!(|data: &[u8]| {
    let result = PlonkProof::from_bytes(data);
    if data.len() != soroban_zk_core::plonk::PLONK_PROOF_BYTES {
        assert!(result.is_err());
    }
});
