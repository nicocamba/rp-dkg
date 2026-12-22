//! The channels of a whole system: one per pair of parties, and when to
//! renew them (change 20).
//!
//! A greeting costs about 15.6 KB per pair (HQC keys and ciphertexts), more
//! than a whole DKG for n = 16, so it is not repeated for every DKG:
//!
//! - **Deployment:** every pair greets once ([`Mesh::greet_all`]).
//! - **After each DKG:** every channel ratchets ([`Mesh::after_dkg`]): the
//!   keys become a hash of the old ones and the old ones are erased, so a
//!   party stolen later cannot read the DKGs before (forward secrecy).
//! - **Every K DKGs:** every pair greets again with fresh ephemeral keys. A
//!   thief who copied a channel key could compute every later ratchet;
//!   a new greeting shuts him out (healing after a compromise).
//! - **Reboot or replacement of a party:** it has lost its keys, so it
//!   greets everyone again ([`Mesh::regreet_party`]); the other channels
//!   are not touched.
//!
//! K = 1 greets before every DKG; K = ∞ ([`Renewal::Never`]) only greets at
//! deployment and reboots. One mechanism covers the three designs that were
//! compared (doc 02, change 20).
//!
//! The mesh sees every party's end of every channel: it is the simulator's
//! view. On a real network each party keeps only its own row.

use rand::{CryptoRng, RngCore};

use super::ChannelError;
use super::handshake::{HANDSHAKE_BYTES, Initiator, Responder};
use super::kem::Identity;
use super::session::SecureChannel;

/// When every pair greets again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewal {
    /// After every K DKGs (K >= 1; K = 1: a fresh greeting for every DKG).
    EveryDkgs(u32),
    /// Only at deployment and when a party reboots.
    Never,
}

impl Default for Renewal {
    /// K = 10 until the rhythm of the mission is known.
    fn default() -> Self {
        Renewal::EveryDkgs(10)
    }
}

/// Every channel of the system, and the greeting bytes spent so far.
pub struct Mesh {
    n: usize,
    /// `ends[i][j]`: the end of party i of the channel with j (`None` for i = j).
    ends: Vec<Vec<Option<SecureChannel>>>,
    renewal: Renewal,
    /// DKGs run since the last full greeting.
    dkgs_since_greeting: u32,
    greetings: usize,
    greeting_bytes: usize,
}

impl std::fmt::Debug for Mesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mesh")
            .field("n", &self.n)
            .field("renewal", &self.renewal)
            .field("dkgs_since_greeting", &self.dkgs_since_greeting)
            .field("greetings", &self.greetings)
            .finish()
    }
}

/// One greeting between i (initiator) and j (responder).
fn greet<R: RngCore + CryptoRng>(
    ids: &[Identity],
    i: usize,
    j: usize,
    rng: &mut R,
) -> Result<(SecureChannel, SecureChannel), ChannelError> {
    let (init, hello) = Initiator::start(&ids[i], i, j, &ids[j].public_key(), rng);
    let (resp, answer) = Responder::answer(&ids[j], j, i, &ids[i].public_key(), &hello, rng);
    let (end_i, finish) = init.finish(&ids[i], &answer)?;
    let end_j = resp.finish(&finish)?;
    Ok((end_i, end_j))
}

impl Mesh {
    /// Deployment: every pair greets once. `ids[i]` is the long-term
    /// identity of party i (installed before launch).
    pub fn greet_all<R: RngCore + CryptoRng>(
        ids: &[Identity],
        renewal: Renewal,
        rng: &mut R,
    ) -> Result<Self, ChannelError> {
        let n = ids.len();
        let mut mesh = Mesh {
            n,
            ends: (0..n).map(|_| (0..n).map(|_| None).collect()).collect(),
            renewal,
            dkgs_since_greeting: 0,
            greetings: 0,
            greeting_bytes: 0,
        };
        mesh.regreet_all(ids, rng)?;
        Ok(mesh)
    }

    pub fn n(&self) -> usize {
        self.n
    }

    /// Greets the pair (i, j) again: new keys on both ends.
    pub fn regreet<R: RngCore + CryptoRng>(
        &mut self,
        ids: &[Identity],
        i: usize,
        j: usize,
        rng: &mut R,
    ) -> Result<(), ChannelError> {
        let (lo, hi) = (i.min(j), i.max(j));
        let (end_lo, end_hi) = greet(ids, lo, hi, rng)?;
        self.ends[lo][hi] = Some(end_lo);
        self.ends[hi][lo] = Some(end_hi);
        self.greetings += 1;
        self.greeting_bytes += HANDSHAKE_BYTES;
        Ok(())
    }

    /// Party `p` rebooted (or was replaced): it greets every other party.
    pub fn regreet_party<R: RngCore + CryptoRng>(
        &mut self,
        ids: &[Identity],
        p: usize,
        rng: &mut R,
    ) -> Result<(), ChannelError> {
        for j in (0..self.n).filter(|&j| j != p) {
            self.regreet(ids, p, j, rng)?;
        }
        Ok(())
    }

    fn regreet_all<R: RngCore + CryptoRng>(&mut self, ids: &[Identity], rng: &mut R) -> Result<(), ChannelError> {
        for i in 0..self.n {
            for j in i + 1..self.n {
                self.regreet(ids, i, j, rng)?;
            }
        }
        self.dkgs_since_greeting = 0;
        Ok(())
    }

    /// End of a DKG: every channel ratchets, and every K DKGs every pair
    /// greets again. Returns whether it greeted.
    pub fn after_dkg<R: RngCore + CryptoRng>(&mut self, ids: &[Identity], rng: &mut R) -> Result<bool, ChannelError> {
        self.ends.iter_mut().flatten().flatten().for_each(SecureChannel::ratchet);
        self.dkgs_since_greeting += 1;
        match self.renewal {
            Renewal::EveryDkgs(k) if self.dkgs_since_greeting >= k.max(1) => {
                self.regreet_all(ids, rng)?;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// The end of party `i` of its channel with `j`.
    pub fn end(&mut self, i: usize, j: usize) -> Option<&mut SecureChannel> {
        self.ends.get_mut(i)?.get_mut(j)?.as_mut()
    }

    /// Greetings so far (pairs) and their bytes.
    pub fn greetings(&self) -> usize {
        self.greetings
    }

    pub fn greeting_bytes(&self) -> usize {
        self.greeting_bytes
    }
}
