#[cfg(kani)]
mod tests {
    use crate::*;

    #[inline(always)]
    fn any_u256() -> u256 {
        u256::from_words(kani::any::<u128>(), kani::any::<u128>())
    }

    #[kani::proof]
    fn verify_fr_add() {
        let a = any_u256();
        let b = any_u256();
        kani::assume(Bn254::is_valid_scalar(a));
        kani::assume(Bn254::is_valid_scalar(b));

        let c = Bn254::add(a, b);
        assert!(Bn254::is_valid_scalar(c));
    }

    #[kani::proof]
    fn verify_fq_add() {
        let a = any_u256();
        let b = any_u256();
        kani::assume(Bn254::is_valid_fq(a));
        kani::assume(Bn254::is_valid_fq(b));

        let c = Bn254::add_fq(a, b);
        assert!(Bn254::is_valid_fq(c));
    }

    #[kani::proof]
    fn verify_fq_sub() {
        let a = any_u256();
        let b = any_u256();
        kani::assume(Bn254::is_valid_fq(a));
        kani::assume(Bn254::is_valid_fq(b));

        let c = Bn254::sub_fq(a, b);
        assert!(Bn254::is_valid_fq(c));
    }

    #[kani::proof]
    fn verify_foreign_limbs() {
        let a = any_u256();
        kani::assume(a < (u256::from(1u8) << 64));

        let b = any_u256();
        kani::assume(b < (u256::from(1u8) << 64));

        let c = a + b;
        assert!(c < (u256::from(1u8) << 65));
    }

    #[kani::proof]
    fn verify_range_validation() {
        let val = any_u256();

        if val == Bn254::FR_MODULUS {
            assert!(!Bn254::is_valid_scalar(val));
        } else if val == Bn254::FR_MODULUS - u256::from(1u8) {
            assert!(Bn254::is_valid_scalar(val));
        } else if val == Bn254::FR_MODULUS + u256::from(1u8) {
            assert!(!Bn254::is_valid_scalar(val));
        }
    }

    #[kani::proof]
    fn verify_sensitive_buffer_drop_zeroes() {
        let secret: u64 = kani::any();
        let mut slot = core::mem::MaybeUninit::new(crate::zeroize::SensitiveBuffer::new(secret));
        unsafe {
            assert_eq!(*(*slot.as_ptr()).as_ref(), secret);
            core::ptr::drop_in_place(slot.as_mut_ptr());
            let after_drop = core::ptr::read_volatile(slot.as_ptr() as *const u64);
            assert_eq!(after_drop, 0u64);
        }
    }

    /// Bounded proof that `sha256_padding::pad_into` is memory-safe for every
    /// input of up to 119 bytes written into a `MAX_PADDED_LEN`-byte output
    /// buffer (128 bytes = two SHA-256 blocks):
    ///
    /// * `pad_into` never panics — in particular it never indexes past the end
    ///   of the caller-supplied buffer;
    /// * on success the returned length is a non-zero multiple of the 64-byte
    ///   block size and never exceeds the buffer length;
    /// * the returned length agrees with the `padded_length` spec helper;
    /// * the 0x80 marker byte sits immediately after the original message and
    ///   the trailing 8-byte big-endian field encodes `input_len * 8` bits;
    /// * the error arm is unreachable in this domain: 119 bytes is the largest
    ///   input whose padded form still fits in `MAX_PADDED_LEN`, so `pad_into`
    ///   has no rejection reason left for inputs <= 119 bytes.
    ///
    /// The unwind bound covers the longest loop inside `pad_into`, the explicit
    /// zero-fill between the marker byte and the length field, which can span
    /// up to 119 bytes for short inputs that spill into the second block, plus
    /// the byte-copy loops (input copy, length-field copy, and the 8-byte
    /// big-endian comparison).
    #[kani::proof]
    #[kani::unwind(128)]
    fn pad_into_no_overflow() {
        use crate::sha256_padding::{pad_into, padded_length, BLOCK_SIZE, MAX_PADDED_LEN};

        // Symbolic input content, up to 119 bytes (the largest input whose
        // padded form fits in MAX_PADDED_LEN = 128 bytes).  The length is
        // drawn from a u8 so the symbolic length domain stays small, then
        // constrained to <= 119: every reachable input length is covered
        // without a 64-bit-wide symbolic usize.
        const MAX_INPUT: usize = 119;
        let input: [u8; MAX_INPUT] = kani::any();
        let input_len: usize = kani::any::<u8>() as usize;
        kani::assume(input_len <= MAX_INPUT);

        let mut out = [0u8; MAX_PADDED_LEN];

        match pad_into(&input[..input_len], &mut out) {
            Ok(written) => {
                // The returned byte count must never exceed the buffer length.
                assert!(written <= out.len());
                // The written length must be a non-zero multiple of the
                // SHA-256 block size (64 bytes).
                assert!(written > 0);
                assert!(written % BLOCK_SIZE == 0);
                // The returned length matches the spec helper for this input.
                match padded_length(input_len) {
                    Ok(expected) => assert!(written == expected),
                    // padded_length only fails above MAX_INPUT_BYTES; we assumed
                    // input_len <= 119, so this arm must be unreachable too.
                    Err(_) => assert!(false),
                }
                // The 0x80 marker byte immediately follows the input.
                assert!(out[input_len] == 0x80);
                // The final 8 bytes encode the input bit-length, big-endian.
                let bit_len = (input_len as u64) * 8;
                assert!(&out[written - 8..written] == &bit_len.to_be_bytes());
            }
            Err(_) => {
                // For inputs <= 119 bytes the padded length is at most
                // MAX_PADDED_LEN = 128, and the bit-length computation cannot
                // overflow u64, so `pad_into` has no valid error path left.
                // Kani proves this arm unreachable.
                assert!(false);
            }
        }
    }
}
