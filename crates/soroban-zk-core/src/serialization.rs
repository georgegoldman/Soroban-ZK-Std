// SPDX-License-Identifier: Apache-2.0
use crate::{Bn254, G1Affine, ZkError};
use ethnum::u256;

const IDENTITY: G1Affine = G1Affine {
    x: u256::from_words(0, 0),
    y: u256::from_words(0, 0),
};

pub(crate) struct ByteReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ByteReader<'a> {
    pub(crate) fn new(bytes: &'a [u8], expected_len: usize) -> Result<Self, ZkError> {
        if bytes.len() != expected_len {
            return Err(ZkError::DeserializationError);
        }
        Ok(Self { bytes, offset: 0 })
    }

    fn read<const N: usize>(&mut self) -> Result<[u8; N], ZkError> {
        let end = self
            .offset
            .checked_add(N)
            .ok_or(ZkError::DeserializationError)?;
        let chunk = self
            .bytes
            .get(self.offset..end)
            .ok_or(ZkError::DeserializationError)?;
        let mut result = [0; N];
        result.copy_from_slice(chunk);
        self.offset = end;
        Ok(result)
    }

    pub(crate) fn read_point(&mut self) -> Result<G1Affine, ZkError> {
        let x = Bn254::fq_from_bytes(self.read()?).ok_or(ZkError::DeserializationError)?;
        let y = Bn254::fq_from_bytes(self.read()?).ok_or(ZkError::DeserializationError)?;
        if (x != u256::from(0u8) || y != u256::from(0u8)) && !Bn254::is_valid_g1_subgroup(x, y) {
            return Err(ZkError::DeserializationError);
        }
        Ok(if x == u256::from(0u8) && y == u256::from(0u8) {
            IDENTITY
        } else {
            G1Affine { x, y }
        })
    }

    pub(crate) fn read_points<const N: usize>(&mut self) -> Result<[G1Affine; N], ZkError> {
        let mut points = [IDENTITY; N];
        for point in &mut points {
            *point = self.read_point()?;
        }
        Ok(points)
    }

    pub(crate) fn read_scalar(&mut self) -> Result<u256, ZkError> {
        let scalar = u256::from_be_bytes(self.read()?);
        if !Bn254::is_valid_scalar(scalar) {
            return Err(ZkError::DeserializationError);
        }
        Ok(scalar)
    }

    pub(crate) fn read_scalars<const N: usize>(&mut self) -> Result<[u256; N], ZkError> {
        let mut scalars = [u256::from(0u8); N];
        for scalar in &mut scalars {
            *scalar = self.read_scalar()?;
        }
        Ok(scalars)
    }
}
