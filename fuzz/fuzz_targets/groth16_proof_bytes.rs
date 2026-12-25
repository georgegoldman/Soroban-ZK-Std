// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_zk_std::Groth16Proof;

fuzz_target!(|data: &[u8]| {
    let result = Groth16Proof::from_bytes(data);
    if data.len() != 256 {
        assert!(result.is_err());
    }
});
