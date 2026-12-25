// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use soroban_sdk::{Bytes, Env};
use soroban_zk_std::vk_from_bytes;

fuzz_target!(|data: &[u8]| {
    let env = Env::default();
    let bytes = Bytes::from_slice(&env, data);
    let result = vk_from_bytes(&env, &bytes);
    if data.len() < 452 {
        assert!(result.is_err());
    }
});
