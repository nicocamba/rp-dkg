//! HQC-128 (FIPS 207, RustCrypto `hqc-kem`): the key encapsulation mechanism.
//!
//! A KEM does not encrypt messages: `encapsulate` invents a random 32-byte
//! secret and locks it in a ciphertext that only the owner of the private
//! key can open with `decapsulate`. The channel key is derived from such
//! secrets ([`handshake`](super::handshake)).
//!
//! `hqc-kem` uses `rand` 0.10 and the crate uses `rand` 0.8, so the
//! randomness goes in through the deterministic entry points: the 32-byte
//! key seed, and the 16-byte message and salt of an encapsulation, are drawn
//! from our generator. With uniform inputs this is the randomized algorithm.

use hqc_kem::hqc128;
use rand::{CryptoRng, RngCore};

use super::ChannelError;

/// Sizes of HQC-128 in bytes (FIPS 207 parameters).
pub const PUBLIC_KEY_BYTES: usize = hqc128::PUBLIC_KEY_SIZE;
pub const CIPHERTEXT_BYTES: usize = hqc128::CIPHERTEXT_SIZE;
pub const SHARED_SECRET_BYTES: usize = 32;

/// A public key: what is installed on the ground for every party. Only its
/// authenticity matters, not its secrecy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKey(hqc128::EncapsulationKey);

/// A KEM ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext(hqc128::Ciphertext);

/// A 32-byte secret shared through one encapsulation.
pub type SharedSecret = [u8; SHARED_SECRET_BYTES];

/// A key pair: the long-term identity of a party, or an ephemeral pair of
/// one greeting. The private key never leaves the party and is erased (by
/// `hqc-kem`) when the pair is dropped.
pub struct Identity {
    private: hqc128::DecapsulationKey,
}

impl Identity {
    /// A fresh key pair, generated on board.
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let id = Identity::from_seed(&seed);
        seed.fill(0);
        id
    }

    /// The key pair of a 32-byte seed (change 24): what a node keeps on
    /// disk. The seed is as secret as the private key.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let (_, private) = hqc128::generate_key_deterministic(seed);
        Identity { private }
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey(self.private.encapsulation_key().clone())
    }

    pub fn decapsulate(&self, ct: &Ciphertext) -> SharedSecret {
        to_secret(self.private.decapsulate(&ct.0).as_ref())
    }
}

impl PublicKey {
    /// A fresh secret and the ciphertext that carries it to the owner of this key.
    pub fn encapsulate<R: RngCore + CryptoRng>(&self, rng: &mut R) -> (Ciphertext, SharedSecret) {
        let mut m = [0u8; hqc128::MESSAGE_SIZE];
        let mut salt = [0u8; hqc128::SALT_SIZE];
        rng.fill_bytes(&mut m);
        rng.fill_bytes(&mut salt);
        let (ct, ss) = self.0.encapsulate_deterministic(&m, &salt).expect("message of the HQC-128 size");
        m.fill(0);
        (Ciphertext(ct), to_secret(ss.as_ref()))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_ref().to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChannelError> {
        hqc128::EncapsulationKey::try_from(bytes).map(PublicKey).map_err(|_| ChannelError::Malformed)
    }
}

impl Ciphertext {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.as_ref().to_vec()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChannelError> {
        hqc128::Ciphertext::try_from(bytes).map(Ciphertext).map_err(|_| ChannelError::Malformed)
    }
}

fn to_secret(bytes: &[u8]) -> SharedSecret {
    let mut out = [0u8; SHARED_SECRET_BYTES];
    out.copy_from_slice(&bytes[..SHARED_SECRET_BYTES]);
    out
}

/// Hides the private key, so that it never shows up in logs.
impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity").field("private", &"<hidden>").finish()
    }
}
