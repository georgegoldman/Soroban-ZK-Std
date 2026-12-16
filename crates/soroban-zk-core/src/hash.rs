use sha2::{Digest, Sha256};

/// A 32-byte SHA-256 hash.
///
/// The hash can be formatted as a 64-character hexadecimal string:
///
/// ```
/// use soroban_zk_core::hash::Hash;
///
/// let hash = Hash([0xab; 32]);
/// assert_eq!(format!("{hash:x}"), "ab".repeat(32));
/// ```
#[derive(Clone, Debug)]
pub struct Hash(pub [u8; 32]);

impl core::fmt::LowerHex for Hash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
            f.write_str("0x")?;
        }
        for byte in self.0 {
            core::write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl core::fmt::UpperHex for Hash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
            f.write_str("0x")?;
        }
        for byte in self.0 {
            core::write!(f, "{byte:02X}")?;
        }
        Ok(())
    }
}

impl From<[u8; 32]> for Hash {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Hash {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Hash {
    #[allow(clippy::self_named_constructors)]
    pub fn hash(data: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let result = hasher.finalize();
        let mut output = [0u8; 32];
        output.copy_from_slice(&result);
        Self(output)
    }
}

#[cfg(test)]
mod tests {
    use super::Hash;

    #[test]
    fn formats_lower_hex_with_two_digits_per_byte() {
        let mut bytes = [0; 32];
        bytes[..4].copy_from_slice(&[0x00, 0x0a, 0xab, 0xff]);
        let hash = Hash(bytes);
        assert_eq!(
            format!("{hash:x}"),
            "000aabff00000000000000000000000000000000000000000000000000000000"
        );
    }

    #[test]
    fn formats_upper_hex() {
        let hash = Hash([0xab; 32]);
        assert_eq!(format!("{hash:X}"), "AB".repeat(32));
    }

    #[test]
    fn alternate_formatting_adds_hex_prefix() {
        let hash = Hash([0xab; 32]);
        assert_eq!(format!("{hash:#x}"), format!("0x{}", "ab".repeat(32)));
        assert_eq!(format!("{hash:#X}"), format!("0x{}", "AB".repeat(32)));
    }

    #[test]
    fn converts_from_array_and_as_ref_returns_the_bytes() {
        let bytes = [0x42; 32];
        let hash = Hash::from(bytes);
        assert_eq!(hash.as_ref(), &bytes);
    }
}
