//! Prime field F_p with p = 2^128 - 2^68 - 2^67 - 2^66 + 1.
//!
//! In C++ the field was `NTL::ZZ_p`: the modulus was a GLOBAL variable that
//! had to be set with `init_field(p)` before any operation, and nothing
//! prevented operating before that (or with another modulus). Here the prime
//! is part of the TYPE `F`: there is no `init_field`, no global state, and the
//! compiler knows the exact size (two 64-bit words), so the arithmetic is
//! fixed-width (Montgomery) with no dynamic memory.

use ark_ff::fields::{Fp128, MontBackend, MontConfig};
use ark_ff::{BigInteger, PrimeField, UniformRand};
use rand::{CryptoRng, RngCore};

#[derive(MontConfig, Debug)]
#[modulus = "340282366920938462946865773367900766209"]
#[generator = "7"]
pub struct FieldConfig;

/// Element of F_p (the C++ `FieldElement`).
pub type F = Fp128<MontBackend<FieldConfig, 2>>;

/// Bytes of an element in the fixed-length encoding: `NumBytes(p)` = 16.
pub const FIELD_BYTES: usize = 16;

/// Uniform element of F_p (rejection sampling, no bias).
///
/// In C++ the NTL generator was seeded with system entropy in `init_field`.
/// Here the caller passes the generator: in production a cryptographic one
/// (`rand::thread_rng()`, seeded by the operating system); the `CryptoRng`
/// bound prevents passing a non-cryptographic one by mistake.
pub fn random_element<R: RngCore + CryptoRng>(rng: &mut R) -> F {
    F::rand(rng)
}

/// Uniform non-zero element.
pub fn random_nonzero<R: RngCore + CryptoRng>(rng: &mut R) -> F {
    loop {
        let e = random_element(rng);
        if e != F::from(0u64) {
            return e;
        }
    }
}

/// Fixed-length little-endian encoding (that of `NTL::BytesFromZZ` with
/// `NumBytes(p)` bytes). Merkle leaves and the transcript use it, so it must
/// match the C++ code byte for byte.
pub fn to_bytes_le(x: &F) -> [u8; FIELD_BYTES] {
    let v = x.into_bigint().to_bytes_le();
    let mut out = [0u8; FIELD_BYTES];
    out.copy_from_slice(&v);
    out
}

/// Arbitrary-length little-endian integer reduced modulo p
/// (`NTL::ZZFromBytes` followed by `% p`).
pub fn from_le_bytes_mod_order(bytes: &[u8]) -> F {
    F::from_le_bytes_mod_order(bytes)
}

/// p as little-endian bytes (16 bytes; the top byte is not zero).
pub fn modulus_bytes_le() -> Vec<u8> {
    F::MODULUS.to_bytes_le()
}
