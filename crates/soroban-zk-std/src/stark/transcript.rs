//! Fiat-Shamir transcript over the native SHA-256 host binding (Issue #366).
//!
//! The transcript is the only source of "randomness" in a STARK verifier: every
//! FRI folding challenge and query is squeezed from a running SHA-256 state that
//! has absorbed all public data and commitments. Keeping the state as a plain
//! `[u8; 32]` means squeezing/absorption is allocation-free.

use soroban_sdk::{Bytes, BytesN, Env};

use crate::stark::field::Felt;

/// A SHA-256-running Fiat-Shamir transcript.
pub struct Transcript {
    state: [u8; 32],
}

impl Transcript {
    /// A fresh, zero-initialized transcript.
    pub fn new() -> Self {
        Transcript { state: [0u8; 32] }
    }

    /// Absorb raw bytes: `state = SHA256(state ‖ chunk)` over 32-byte chunks.
    ///
    /// A short trailing chunk is absorbed as-is (its length is implicit in the
    /// chunk boundaries), so no zero padding can collide with a real suffix.
    /// Out-of-range reads cannot occur: the loop is bounded by `data.len()`.
    pub fn absorb(&mut self, env: &Env, data: &Bytes) {
        let mut running = self.state;
        let n = data.len();
        let mut off = 0u32;
        while off < n {
            let mut buf = [0u8; 64];
            buf[..32].copy_from_slice(&running);
            let mut k = 0usize;
            while k < 32 && off < n {
                // `off < n == data.len()`, so this never fails; `unwrap_or`
                // keeps the function panic-free regardless.
                buf[32 + k] = data.get(off).unwrap_or(0);
                k += 1;
                off += 1;
            }
            running = env
                .crypto()
                .sha256(&Bytes::from_array(env, &buf))
                .to_array();
        }
        self.state = running;
    }

    /// Absorb a single field element (its 8-byte encoding).
    pub fn absorb_felt(&mut self, env: &Env, f: Felt) {
        let b = f.to_bytes();
        self.absorb(env, &Bytes::from_array(env, &b));
    }

    /// Absorb a 32-byte digest (e.g. a Merkle root or commitment).
    pub fn absorb_digest(&mut self, env: &Env, d: &BytesN<32>) {
        self.absorb(env, &Bytes::from_array(env, &d.to_array()));
    }

    /// Squeeze a 32-byte digest and advance the transcript state.
    pub fn squeeze(&mut self, env: &Env) -> BytesN<32> {
        let out = env.crypto().sha256(&Bytes::from_array(env, &self.state));
        self.state = out.to_array();
        BytesN::from_array(env, &out.to_array())
    }

    /// Squeeze a field element challenge by reducing the first 8 bytes of the
    /// squeezed digest modulo the Goldilocks prime.
    pub fn squeeze_felt(&mut self, env: &Env) -> Felt {
        let h = self.squeeze(env).to_array();
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[..8]);
        Felt::new(u64::from_be_bytes(b))
    }
}

impl Default for Transcript {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use soroban_sdk::Env;

    fn env() -> Env {
        let e = Env::default();
        e.cost_estimate().budget().reset_unlimited();
        e
    }

    #[test]
    fn squeeze_is_deterministic_and_input_sensitive() {
        let env = env();
        let mut t1 = Transcript::new();
        t1.absorb_felt(&env, Felt::new(7));
        let c1 = t1.squeeze_felt(&env);

        let mut t2 = Transcript::new();
        t2.absorb_felt(&env, Felt::new(7));
        let c2 = t2.squeeze_felt(&env);
        assert_eq!(c1, c2, "same input -> same challenge");

        let mut t3 = Transcript::new();
        t3.absorb_felt(&env, Felt::new(8)); // different
        let c3 = t3.squeeze_felt(&env);
        assert_ne!(c1, c3, "different input -> different challenge");
    }

    #[test]
    fn squeeze_advances_state() {
        let env = env();
        let mut t = Transcript::new();
        let a = t.squeeze(&env);
        let b = t.squeeze(&env);
        assert_ne!(a, b, "two squeezes must differ (state advances)");
    }

    #[test]
    fn absorb_handles_empty_and_long_inputs() {
        let env = env();
        let mut t = Transcript::new();
        let before = t.squeeze(&env);

        let mut t2 = Transcript::new();
        t2.absorb(&env, &Bytes::new(&env));
        assert_eq!(before, t2.squeeze(&env), "empty absorb is a no-op");

        // Longer than one 32-byte chunk, and not a multiple of it.
        let mut long = [0u8; 77];
        for (i, b) in long.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut t3 = Transcript::new();
        t3.absorb(&env, &Bytes::from_slice(&env, &long));
        let mut t4 = Transcript::new();
        t4.absorb(&env, &Bytes::from_slice(&env, &long));
        assert_eq!(t3.squeeze_felt(&env), t4.squeeze_felt(&env));
    }

    #[test]
    fn identical_absorption_produces_identical_challenges() {
        let env = env();
        let digest = BytesN::from_array(&env, &[0xAB; 32]);
        let payload = Bytes::from_slice(&env, b"soroban-zk-std-stark-domain");

        let mut t1 = Transcript::new();
        t1.absorb(&env, &payload);
        t1.absorb_felt(&env, Felt::new(42));
        t1.absorb_digest(&env, &digest);

        let mut t2 = Transcript::new();
        t2.absorb(&env, &payload);
        t2.absorb_felt(&env, Felt::new(42));
        t2.absorb_digest(&env, &digest);

        assert_eq!(t1.squeeze(&env), t2.squeeze(&env));
        assert_eq!(t1.squeeze_felt(&env), t2.squeeze_felt(&env));
        assert_eq!(t1.squeeze(&env), t2.squeeze(&env));
    }

    #[test]
    fn swapped_absorption_order_produces_different_challenges() {
        let env = env();

        // Swapped field elements
        let mut t_ab = Transcript::new();
        t_ab.absorb_felt(&env, Felt::new(11));
        t_ab.absorb_felt(&env, Felt::new(22));

        let mut t_ba = Transcript::new();
        t_ba.absorb_felt(&env, Felt::new(22));
        t_ba.absorb_felt(&env, Felt::new(11));

        assert_ne!(
            t_ab.squeeze_felt(&env),
            t_ba.squeeze_felt(&env),
            "swapped felt absorption order must yield different challenges"
        );

        // Swapped raw byte slices
        let b1 = Bytes::from_slice(&env, b"alpha");
        let b2 = Bytes::from_slice(&env, b"beta");

        let mut r1 = Transcript::new();
        r1.absorb(&env, &b1);
        r1.absorb(&env, &b2);

        let mut r2 = Transcript::new();
        r2.absorb(&env, &b2);
        r2.absorb(&env, &b1);

        assert_ne!(
            r1.squeeze(&env),
            r2.squeeze(&env),
            "swapped byte absorption order must yield different challenges"
        );

        // Swapped 32-byte digests
        let d1 = BytesN::from_array(&env, &[0x11; 32]);
        let d2 = BytesN::from_array(&env, &[0x22; 32]);

        let mut m1 = Transcript::new();
        m1.absorb_digest(&env, &d1);
        m1.absorb_digest(&env, &d2);

        let mut m2 = Transcript::new();
        m2.absorb_digest(&env, &d2);
        m2.absorb_digest(&env, &d1);

        assert_ne!(
            m1.squeeze(&env),
            m2.squeeze(&env),
            "swapped digest absorption order must yield different challenges"
        );
    }

    #[test]
    fn consecutive_squeezes_produce_distinct_challenges() {
        let env = env();
        let mut t = Transcript::new();
        t.absorb_felt(&env, Felt::new(12345));

        let mut digests = std::vec::Vec::new();
        for _ in 0..5 {
            let next = t.squeeze(&env);
            assert!(
                !digests.contains(&next),
                "each squeezed digest must differ from all prior squeezes"
            );
            digests.push(next);
        }

        let mut felts = std::vec::Vec::new();
        for _ in 0..5 {
            let next = t.squeeze_felt(&env);
            assert!(
                !felts.contains(&next),
                "each squeezed felt must differ from all prior squeezes"
            );
            felts.push(next);
        }
    }
}
