//! System parameters (stage 0, see Registro_de_cambios.pdf).
//!
//! The default size of the demos and tests. The protocol takes any n and t
//! with n >= 3t+1 (change 29), but the bivariate FRI of [ABN23, Sec. 7.3]
//! requires:
//!   - n a power of 2: the evaluation domain is the multiplicative subgroup
//!     {omega^0, ..., omega^(n-1)} of order n;
//!   - t+1 a power of 2: each folding halves the degree exactly.
//!
//! The paper's asynchronous AVSS requires n >= 3t+1, and the robust GetShare
//! of FRI mode requires n >= 4t+1. n = 16, t = 3 satisfies all of them,
//! so both modes can be compared with it.

pub const SYSTEM_PARTICIPANTS: usize = 16;
pub const SYSTEM_THRESHOLD: usize = 3;

/// p = 2^128 - 2^68 - 2^67 - 2^66 + 1, in decimal. The type [`F`](super::field::F)
/// has this prime fixed at compile time.
pub const SYSTEM_PRIME_DECIMAL: &str = "340282366920938462946865773367900766209";

/// Target statistical security of the proximity proof (FRI): 2^-128.
pub const SYSTEM_SECURITY_BITS: u32 = 128;

/// Largest k such that 2^k divides p - 1.
pub const SYSTEM_TWO_ADICITY: u32 = 66;

/// 7 is a quadratic non-residue modulo p: 7^((p-1)/2) = -1. Hence
/// 7^((p-1)/N) has order exactly N for every power of two N <= 2^66.
pub const SYSTEM_QUADRATIC_NON_RESIDUE: u64 = 7;
