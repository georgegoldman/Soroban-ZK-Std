//! Kani proofs for arithmetic, padding, and secret-buffer invariants.
//!
//! These harnesses exercise the production implementations.  They deliberately
//! avoid mocked arithmetic and assertions that merely restate a branch condition.

#[cfg(kani)]
mod tests {
    use crate::sha256_padding::{padded_length, BLOCK_SIZE, MAX_INPUT_BYTES};
    use crate::zeroize::SensitiveBuffer;
    use crate::{from_limbs, montgomery_mul, to_limbs, Bn254, FR_N, FR_N0INV, FQ_N, FQ_N0INV};

    #[inline(always)]
    fn any_u256() -> ethnum::u256 {
        ethnum::u256::from_words(kani::any::<u128>(), kani::any::<u128>())
    }

    /// Prove the production Montgomery reduction returns a canonical scalar.
    ///
    /// Kani's unwind assertions are intentionally left enabled: if a carry or
    /// reduction loop exceeds the stated bound, this proof must fail rather
    /// than silently accepting an incomplete exploration.
    #[kani::proof]
    #[kani::unwind(16)]
    fn verify_montgomery_mul_fr_is_canonical() {
        let a = any_u256();
        let b = any_u256();
        kani::assume(a < Bn254::FR_MODULUS);
        kani::assume(b < Bn254::FR_MODULUS);

        let result = from_limbs(&montgomery_mul(
            to_limbs(a),
            to_limbs(b),
            FR_N,
            FR_N0INV,
        ));
        assert!(result < Bn254::FR_MODULUS);
    }

    /// Prove the same canonical-output invariant for the base-field modulus.
    #[kani::proof]
    #[kani::unwind(16)]
    fn verify_montgomery_mul_fq_is_canonical() {
        let a: ethnum::u256 = kani::any();
        let b: ethnum::u256 = kani::any();
        kani::assume(a < Bn254::FQ_MODULUS);
        kani::assume(b < Bn254::FQ_MODULUS);

        let result = from_limbs(&montgomery_mul(
            to_limbs(a),
            to_limbs(b),
            FQ_N,
            FQ_N0INV,
        ));
        assert!(result < Bn254::FQ_MODULUS);
    }

    /// The CIOS/SOS inner multiply-accumulate uses u128 intermediates.
    /// Show that the maximum possible 64x64 product plus two 64-bit addends
    /// fits in u128, which is the bound required by each production limb step.
    #[kani::proof]
    fn verify_montgomery_limb_accumulator_cannot_overflow() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let limb: u64 = kani::any();
        let carry: u64 = kani::any();

        let product = (a as u128) * (b as u128);
        let (with_limb, limb_overflow) = product.overflowing_add(limb as u128);
        let (_, carry_overflow) = with_limb.overflowing_add(carry as u128);
        assert!(!limb_overflow);
        assert!(!carry_overflow);
    }

    /// Bn254 is the scalar-field API in this crate (Fr is its checked wrapper).
    /// Prove closure, additive identity, inverse, and subtraction cancellation
    /// over all canonical field elements.
    #[kani::proof]
    fn verify_fr_add_sub_ring_identities() {
        let a: ethnum::u256 = kani::any();
        let b: ethnum::u256 = kani::any();
        kani::assume(a < Bn254::FR_MODULUS);
        kani::assume(b < Bn254::FR_MODULUS);

        let zero = ethnum::u256::ZERO;
        let sum = Bn254::add(a, b);
        let difference = Bn254::sub(a, b);
        let additive_inverse = Bn254::sub(zero, a);

        assert!(sum < Bn254::FR_MODULUS);
        assert!(difference < Bn254::FR_MODULUS);
        assert_eq!(Bn254::add(a, zero), a);
        assert_eq!(Bn254::add(a, additive_inverse), zero);
        assert_eq!(Bn254::sub(sum, b), a);
        assert_eq!(Bn254::sub(a, a), zero);
    }

    /// Prove padded_length's block alignment and minimality for every accepted
    /// usize input, and prove that values beyond SHA-256's bit-length limit are
    /// rejected rather than overflowing the length arithmetic.
    #[kani::proof]
    fn verify_sha256_padded_length_invariants() {
        let input_len: usize = kani::any();
        let result = padded_length(input_len);

        if input_len > MAX_INPUT_BYTES {
            assert!(result.is_err());
        } else {
            let padded = result.expect("bounded input length must be accepted");
            let required = input_len + 9;
            assert_eq!(padded % BLOCK_SIZE, 0);
            assert!(padded >= required);
            assert!(padded - BLOCK_SIZE < required);
        }
    }

    /// Observe the exact stack storage after running the real Drop
    /// implementation on a symbolic multi-word secret.
    #[kani::proof]
    fn verify_sensitive_buffer_drop_zeroes_all_bytes() {
        let secret: [u64; 4] = kani::any();
        let mut slot = core::mem::MaybeUninit::new(SensitiveBuffer::new(secret));

        unsafe {
            assert_eq!(*(*slot.as_ptr()).as_ref(), secret);
            core::ptr::drop_in_place(slot.as_mut_ptr());
            let after_drop = core::ptr::read_volatile(slot.as_ptr() as *const [u64; 4]);
            assert_eq!(after_drop, [0u64; 4]);
        }
    }
}
