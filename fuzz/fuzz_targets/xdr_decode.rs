// SPDX-License-Identifier: Apache-2.0
#![no_main]

use libfuzzer_sys::fuzz_target;
use stellar_xdr::{Limits, ReadXdr, ScVal};

fuzz_target!(|data: &[u8]| {
    let result = ScVal::from_xdr(data, Limits::none());
    if data.len() < 4 {
        assert!(result.is_err());
    }
});
