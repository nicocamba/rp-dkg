//! Deal: the Dealer shares phi(X,Y) (with phi(0,0) = secret), masks it with
//! r(X,Y) and proves that psi = phi + alpha r has degree <= t in X and in Y.

use std::fmt;

use rand::{CryptoRng, RngCore};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::primitives::domain::Domain;
use crate::primitives::field::{F, modulus_bytes_le, to_bytes_le};
use crate::primitives::fri_bivariate::{FriProof, fri_prove, fri_query_count, fri_supports};
use crate::primitives::hygiene::secret_type;
use crate::primitives::matrix::Matrix;
use crate::primitives::merkle::{Commitment, Digest, MerklePath, MerkleTree, commit};
use crate::primitives::ntt::evaluate_on_grid;
use crate::primitives::polynomial::{BivPoly, rand_biv_poly, rand_biv_poly_with_secret};
use crate::primitives::system_parameters::SYSTEM_SECURITY_BITS;
use crate::primitives::transcript::Transcript;
use crate::protocol::broadcast::Digestible;

/// How the Dealer proves that psi has degree <= t in X and in Y.
///
/// Exact: publishes psi in coefficient form, (t+1) x (t+1) values (change 14).
///   Its degree is guaranteed by the format, and each participant only
///   evaluates its own row and column. Exact guarantee, and the cheapest
///   option while n is small.
/// Fri: bivariate FRI [ABN23, Sec. 7.3]. Only pays off for large n and only
///   guarantees CLOSENESS, which is why GetShare decodes (stage 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProximityMode {
    Exact = 0,
    Fri = 1,
}

impl fmt::Display for ProximityMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProximityMode::Exact => "exact",
            ProximityMode::Fri => "FRI",
        })
    }
}

/// Below this n, Exact is always the default. Measured in change 29 with psi
/// in coefficient form (t = n/4 - 1): the public Deal takes 4.3 MB against
/// 5.3 MB with n = 2048, and 17 MB against 6.7 MB with n = 4096. The sizes
/// cross near n = 2300, and this is the next power of 2.
pub const FRI_MIN_PARTICIPANTS: usize = 4096;

/// Whether the parameters allow FRI mode: n and t+1 powers of 2, and
/// n >= 4t+1 so that GetShare can decode. Exact mode only needs n >= 3t+1.
pub fn fri_mode_supported(n: usize, t: usize) -> bool {
    fri_supports(n, t.saturating_add(1)) && n > t.saturating_mul(4)
}

/// Fri if n is large enough for it to pay off and the parameters allow it;
/// Exact otherwise.
pub fn default_proximity_mode(n: usize, t: usize) -> ProximityMode {
    if n >= FRI_MIN_PARTICIPANTS && fri_mode_supported(n, t) { ProximityMode::Fri } else { ProximityMode::Exact }
}

/// Context of an AVSS instance (stage 1). Each participant knows it on its
/// own; it goes into the transcript, so a Deal is only valid for this session,
/// this Dealer and this mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvssSessionContext {
    pub session_id: Vec<u8>,
    /// Index of the Dealer (0-based).
    pub dealer_index: usize,
    pub proximity: ProximityMode,
}

/// Proximity proof of the public message.
///
/// In C++ `BroadcastMessage` carried the fields of both modes at once (`psi`
/// for exact mode; `c_psi_Y` and `pi` for FRI) and the unused one was left
/// empty. Here it is an enum: a message carries one or the other, never both
/// and never neither.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProximityProof {
    /// Exact mode: the coefficients of psi = phi + alpha r, (t+1) x (t+1)
    /// (change 14). Until change 13 it was the whole n x n grid of values; the
    /// two carry the same information, because a grid passes the degree check
    /// exactly when it is the evaluation of such coefficients.
    Exact { psi: BivPoly },
    /// FRI mode: roots of the rows of psi and the FRI proof over them.
    Fri { c_psi_y: Vec<Commitment>, pi: FriProof },
}

/// Public data broadcast to all participants (stages 3 and 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastMessage {
    /// c_phi(x_i, Y): roots of the rows of A = phi.
    pub c_phi_y: Vec<Commitment>,
    /// c_r(x_i, Y): roots of the rows of r.
    pub c_r_y: Vec<Commitment>,
    pub proof: ProximityProof,
}

/// Private row of P_i. Never printed, wiped when dropped (change 21).
#[derive(Clone, PartialEq, Eq)]
pub struct PrivateMessage {
    /// a_{i,j} = phi(x_i, x_j)
    pub a_i: Vec<F>,
    /// b_{i,j} = r(x_i, x_j)
    pub b_i: Vec<F>,
}

secret_type!(PrivateMessage { wipe: [a_i, b_i], show: [] });

/// First byte of the public-Deal digest: keeps it apart from Merkle leaves
/// (0x00) and nodes (0x01) and from the transcript (0x02, 0x03).
const PUBLIC_DEAL_PREFIX: u8 = 0x04;

/// One SHA-256 pass over a canonical encoding of the message (change 16):
/// every list is preceded by its length, so two different messages never
/// give the same bytes. One pass, and not the transcript, which hashes once
/// per value: thousands of hashes for a FRI proof.
fn public_deal_digest(bc: &BroadcastMessage) -> Digest {
    fn len(h: &mut Sha256, k: usize) {
        h.update((k as u64).to_be_bytes());
    }
    fn field(h: &mut Sha256, x: &F) {
        h.update(to_bytes_le(x));
    }
    fn fields(h: &mut Sha256, xs: &[F]) {
        len(h, xs.len());
        xs.iter().for_each(|x| field(h, x));
    }
    fn commitments(h: &mut Sha256, cs: &[Commitment]) {
        len(h, cs.len());
        cs.iter().for_each(|c| h.update(c.0));
    }
    fn path(h: &mut Sha256, p: &MerklePath) {
        len(h, p.siblings.len());
        p.siblings.iter().for_each(|s| h.update(s));
    }
    let mut h = Sha256::new();
    h.update([PUBLIC_DEAL_PREFIX]);
    commitments(&mut h, &bc.c_phi_y);
    commitments(&mut h, &bc.c_r_y);
    match &bc.proof {
        ProximityProof::Exact { psi } => {
            h.update([0]);
            len(&mut h, psi.coeffs_x().len());
            psi.coeffs_x().iter().for_each(|row| fields(&mut h, row));
        }
        ProximityProof::Fri { c_psi_y, pi } => {
            h.update([1]);
            commitments(&mut h, c_psi_y);
            commitments(&mut h, &pi.layer_roots);
            field(&mut h, &pi.final_value);
            len(&mut h, pi.layer0.len());
            for (k, o) in &pi.layer0 {
                len(&mut h, *k);
                o.values.iter().for_each(|v| field(&mut h, v));
                o.paths.iter().for_each(|p| path(&mut h, p));
            }
            len(&mut h, pi.layers.len());
            for layer in &pi.layers {
                len(&mut h, layer.len());
                for (k, o) in layer {
                    len(&mut h, *k);
                    o.values.iter().for_each(|v| field(&mut h, v));
                    path(&mut h, &o.path);
                }
            }
        }
    }
    h.finalize().into()
}

impl Digestible for BroadcastMessage {
    fn digest(&self) -> Digest {
        public_deal_digest(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealResult {
    pub broadcast: BroadcastMessage,
    /// One private message per participant.
    pub private: Vec<PrivateMessage>,
}

/// FRI queries of the AVSS: error <= 2^-SYSTEM_SECURITY_BITS (paper, eq. 27).
pub fn avss_fri_query_count(n: usize, t: usize) -> Result<usize> {
    fri_query_count(n, t, SYSTEM_SECURITY_BITS)
}

/// Fiat-Shamir transcript of an AVSS instance: protocol label, session_id,
/// dealer_index, mode, n, t, p and the n points x_i.
pub fn start_avss_transcript(ctx: &AvssSessionContext, n: usize, t: usize, x_coords: &[F]) -> Transcript {
    let mut tr = Transcript::new("DKG-AVSS-bivariate/v4");
    tr.absorb_bytes("session_id", &ctx.session_id);
    tr.absorb_u64("dealer_index", ctx.dealer_index as u64);
    tr.absorb_u64("proximity_mode", ctx.proximity as u64);
    tr.absorb_u64("n", n as u64);
    tr.absorb_u64("t", t as u64);
    tr.absorb_uint_le("p", &modulus_bytes_le());
    tr.absorb_fields("x_coords", x_coords);
    tr
}

/// alpha: absorbs what the Dealer commits to BEFORE alpha (rows of phi and of
/// r) and draws the challenge, non-zero (change 12): psi = phi + alpha r only
/// hides phi if alpha != 0.
pub fn derive_alpha(tr: &mut Transcript, c_phi_y: &[Commitment], c_r_y: &[Commitment]) -> F {
    tr.absorb_commitments("c_phi_Y", c_phi_y);
    tr.absorb_commitments("c_r_Y", c_r_y);
    loop {
        let alpha = tr.challenge_field("alpha");
        if alpha != F::from(0u64) {
            return alpha;
        }
    }
}

/// Absorbs the commitments to the rows of psi (computed AFTER alpha).
pub fn absorb_psi_commitments(tr: &mut Transcript, c_psi_y: &[Commitment]) {
    tr.absorb_commitments("c_psi_Y", c_psi_y);
}

/// Dealer with already chosen polynomials (the tests and the C++ comparison
/// vectors use fixed polynomials). The points are x_i = omega^i. Any n >= t+1
/// in exact mode (change 29); in FRI mode, n and t+1 must be powers of 2.
pub fn deal_from_polynomials(
    phi: &BivPoly,
    r: &BivPoly,
    n: usize,
    t: usize,
    ctx: &AvssSessionContext,
) -> Result<DealResult> {
    if n < t + 1 {
        return Err(Error::InvalidArgument("Deal error: n must be at least t+1."));
    }
    if !phi.fits_degree(t) || !r.fits_degree(t) {
        return Err(Error::InvalidArgument("Deal error: phi and r must have degree <= t in X and in Y."));
    }
    if ctx.proximity == ProximityMode::Fri && !fri_supports(n, t + 1) {
        return Err(Error::InvalidArgument("Deal error: FRI mode needs n and t+1 to be powers of two."));
    }
    let domain = Domain::new(n)?;
    // A[i][j] = phi(x_i,x_j), B[i][j] = r(x_i,x_j), with the FFT (change 11).
    // Wiped when the function ends, whatever the path (change 21).
    let matrix_a = Zeroizing::new(evaluate_on_grid(&domain, phi)?);
    let matrix_b = Zeroizing::new(evaluate_on_grid(&domain, r)?);
    let c_r_y: Vec<Commitment> = matrix_b.row_iter().map(commit).collect();
    let c_phi_y: Vec<Commitment> = matrix_a.row_iter().map(commit).collect();

    // Fiat-Shamir: public statement, then rows of phi and of r, and from them alpha.
    let mut tr = start_avss_transcript(ctx, n, t, domain.points());
    let alpha = derive_alpha(&mut tr, &c_phi_y, &c_r_y);

    let proof = match ctx.proximity {
        // Coefficient by coefficient: no evaluation on the grid is needed.
        ProximityMode::Exact => ProximityProof::Exact {
            psi: BivPoly::from_coeffs(
                (0..=t).map(|i| (0..=t).map(|j| phi.coeff(i, j) + alpha * r.coeff(i, j)).collect()).collect(),
            ),
        },
        ProximityMode::Fri => {
            let psi = Zeroizing::new(Matrix::from_fn(n, n, |i, j| matrix_a[(i, j)] + alpha * matrix_b[(i, j)]));
            // Tree of each row of psi: c_psi(x_i, Y), which is both what each P_i
            // checks against its row and layer 0 of the FRI.
            let row_trees: Vec<MerkleTree> = psi.row_iter().map(MerkleTree::from_field).collect();
            let c_psi_y: Vec<Commitment> = row_trees.iter().map(MerkleTree::root).collect();
            absorb_psi_commitments(&mut tr, &c_psi_y);
            let pi = fri_prove(&psi, &row_trees, t + 1, avss_fri_query_count(n, t)?, &mut tr)?;
            ProximityProof::Fri { c_psi_y, pi }
        }
    };

    let private =
        (0..n).map(|i| PrivateMessage { a_i: matrix_a.row(i).to_vec(), b_i: matrix_b.row(i).to_vec() }).collect();
    // The rows now live in `private`, which wipes itself (change 21).
    Ok(DealResult { broadcast: BroadcastMessage { c_phi_y, c_r_y, proof }, private })
}

/// Dealer: random phi in F_t[X,Y] with phi(0,0) = `secret` and a random mask r.
pub fn run_deal<R: RngCore + CryptoRng>(
    secret: F,
    n: usize,
    t: usize,
    ctx: &AvssSessionContext,
    rng: &mut R,
) -> Result<DealResult> {
    // phi(0,0) is the secret: nothing of the Dealer's polynomials stays in
    // memory once the rows are out (change 21).
    let phi = Zeroizing::new(rand_biv_poly_with_secret(t, secret, rng));
    let r = Zeroizing::new(rand_biv_poly(t, rng));
    deal_from_polynomials(&phi, &r, n, t, ctx)
}
