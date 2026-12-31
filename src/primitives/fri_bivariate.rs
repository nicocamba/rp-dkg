//! Bivariate FRI: proximity proof to RS[L,k] (x) RS[L,k]
//! [ABN23, Sec. 7.3, with m = 2], the one the AVSS paper asks for (Def. 5).
//!
//! Claim: f : L x L -> F_p is at relative distance < delta from a polynomial
//! of degree < k in X and < k in Y (in the AVSS, k = t+1).
//!
//! FOLDING (one round). Every f of degree < k_i per variable can be written
//!   f(X,Y) = g00(X^2,Y^2) + X g10(X^2,Y^2) + Y g01(X^2,Y^2) + XY g11(X^2,Y^2)
//! and with the challenge p = (p1, p2):
//!   Fold[f,p](u,v) = g00(u,v) + p1 g10(u,v) + p2 g01(u,v) + p1 p2 g11(u,v),
//! which lives on L^2 x L^2 and has degree < k_i/2. Fold at (x^2, y^2) is
//! obtained from the 4 values f(+-x, +-y) (the "fiber").
//!
//! COMMIT. r = log2(k) rounds. f_0 is committed outside (one root per row:
//! the c_psi_Y). For i = 0..r-1: challenge p_i; f_{i+1} = Fold[f_i, p_i]; if
//! i+1 < r, f_{i+1} is committed with a tree whose leaves are FIBERS; f_r must
//! be constant and is sent in the clear (beta).
//!
//! QUERY. ell times: a uniform point (a,b) in L x L; in each round the fiber
//! containing it is opened, its consistency with the previous folding is
//! checked, it is folded and the point moves to (a^2, b^2). At the end the
//! folded value must be beta.
//!
//! SOUNDNESS [ABN23, Thm. 3; AVSS paper, Prop. 1 and eq. (27)]:
//!   4 log n / (2|F|) + (1 - delta + 2 eps log n)^ell,
//! with delta = ((n-t)^2 - 1)/(6 n^2) and eps = 1/(72 log n).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use ark_ff::Field;

use super::domain::root_of_unity;
use super::field::{F, FIELD_BYTES, to_bytes_le};
use super::matrix::Matrix;
use super::merkle::{Commitment, Leaf, LeafPosition, MerklePath, MerkleTree, hash_element, hash_leaf, verify_path};
use super::transcript::Transcript;
use crate::error::{Error, Result};

/// delta = ((n-t)^2 - 1) / (6 n^2), the proximity radius used by the paper.
pub fn fri_proximity_delta(n: usize, t: usize) -> Result<f64> {
    if t >= n {
        return Err(Error::InvalidArgument("FRI: t must be < n."));
    }
    let d = (n - t) as f64;
    let nn = n as f64;
    Ok((d * d - 1.0) / (6.0 * nn * nn))
}

/// Number of queries for error <= 2^-security_bits:
/// ell >= (lambda + 3) / log2(1 / (1 - delta + 1/36)).
pub fn fri_query_count(n: usize, t: usize, security_bits: u32) -> Result<usize> {
    let base = 1.0 - fri_proximity_delta(n, t)? + 1.0 / 36.0;
    if base >= 1.0 {
        return Err(Error::InvalidArgument("FRI: delta too small for this (n, t)."));
    }
    let per_query_bits = -base.log2();
    Ok(((security_bits as f64 + 3.0) / per_query_bits).ceil() as usize)
}

/// Whether the FRI can prove degree < k on n x n points: the conditions of
/// [ABN23, Thm. 3]. Both sizes are halved in every folding, so both must be
/// powers of 2.
pub fn fri_supports(n: usize, k: usize) -> bool {
    n.is_power_of_two() && k.is_power_of_two() && k >= 2 && k <= n
}

/// Number of rounds r = log2(k), with the conditions of [`fri_supports`].
fn num_rounds(n: usize, k: usize) -> Result<usize> {
    if !fri_supports(n, k) {
        return Err(Error::InvalidArgument("FRI: n and k must be powers of two with 2 <= k <= n."));
    }
    Ok(k.trailing_zeros() as usize)
}

/// 1/2 in F_p.
fn inv2() -> F {
    F::from(2u64).inverse().unwrap()
}

/// Folding with precomputed inverses (prover and verifier take them from
/// tables; in C++ three inversions were computed per fiber).
fn fold_with_inverses(v: &[F; 4], inv_x: F, inv_y: F, p1: F, p2: F, inv2: F) -> F {
    // Folding in X: (f(x)+f(-x))/2 = E(x^2), (f(x)-f(-x))/(2x) = O(x^2).
    let fold_x = |at_x: F, at_mx: F| (at_x + at_mx) * inv2 + p1 * (at_x - at_mx) * inv2 * inv_x;
    let at_y = fold_x(v[0], v[1]);
    let at_my = fold_x(v[2], v[3]);
    // Same folding in Y with p2.
    (at_y + at_my) * inv2 + p2 * (at_y - at_my) * inv2 * inv_y
}

/// Folding of a fiber: values = { f(x,y), f(-x,y), f(x,-y), f(-x,-y) }
/// (index s = sx + 2 sy). Returns Fold[f,p](x^2, y^2).
pub fn fold_fiber(values: &[F; 4], x: F, y: F, p1: F, p2: F) -> F {
    let inv_x = x.inverse().expect("x != 0");
    let inv_y = y.inverse().expect("y != 0");
    fold_with_inverses(values, inv_x, inv_y, p1, p2, inv2())
}

/// Merkle leaf of a fiber of a layer i >= 1: hash_leaf of the 4 values.
pub fn hash_fiber(values: &[F; 4]) -> Leaf {
    let mut buf = [0u8; 4 * FIELD_BYTES];
    for (chunk, v) in buf.as_chunks_mut::<FIELD_BYTES>().0.iter_mut().zip(values) {
        chunk.copy_from_slice(&to_bytes_le(v));
    }
    hash_leaf(&buf)
}

/// Opening of a layer-0 fiber: 4 values with their paths in the row trees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayer0Opening {
    pub values: [F; 4],
    pub paths: [MerklePath; 4],
}

/// Opening of a fiber of a layer i >= 1: one leaf (4 values) and its path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriLayerOpening {
    pub values: [F; 4],
    pub path: MerklePath,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FriProof {
    /// Roots of the layers f_1, ..., f_{r-1}.
    pub layer_roots: Vec<Commitment>,
    /// Constant value of f_r.
    pub final_value: F,
    /// Opened fibers, without repetition, indexed by fa * (N_i/2) + fb.
    pub layer0: BTreeMap<usize, FriLayer0Opening>,
    /// Layers 1..r-1.
    pub layers: Vec<BTreeMap<usize, FriLayerOpening>>,
}

/// Fiber at position (fa, fb) of a layer of size 2h x 2h.
fn fiber_of(f: &Matrix, fa: usize, fb: usize, h: usize) -> [F; 4] {
    [f[(fa, fb)], f[(fa + h, fb)], f[(fa, fb + h)], f[(fa + h, fb + h)]]
}

/// Common start of the FRI transcript (prover and verifier).
fn absorb_fri_parameters(tr: &mut Transcript, n: usize, k: usize, queries: usize) {
    tr.absorb_u64("fri.n", n as u64);
    tr.absorb_u64("fri.k", k as u64);
    tr.absorb_u64("fri.queries", queries as u64);
}

#[derive(Clone, Copy)]
struct Challenge {
    p1: F,
    p2: F,
}

fn draw_challenge(tr: &mut Transcript) -> Challenge {
    let p1 = tr.challenge_field("fri.p1");
    let p2 = tr.challenge_field("fri.p2");
    Challenge { p1, p2 }
}

/// w^0, w^1, ..., w^(len-1).
fn powers(w: F, len: usize) -> Vec<F> {
    let mut v = Vec::with_capacity(len);
    let mut x = F::from(1u64);
    for _ in 0..len {
        v.push(x);
        x *= w;
    }
    v
}

fn query_bound(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n * n).expect("n >= 2")
}

/// Prover. `evals[(a,b)]` = f(omega^a, omega^b), and `row_trees[a]` is the
/// tree of row a, whose roots are already in the transcript. Continues the
/// transcript: challenges p_i, layer roots, beta and queries.
pub fn fri_prove(
    evals: &Matrix,
    row_trees: &[MerkleTree],
    k: usize,
    num_queries: usize,
    tr: &mut Transcript,
) -> Result<FriProof> {
    let n = evals.rows();
    let r = num_rounds(n, k)?;
    if !evals.is_square(n) {
        return Err(Error::InvalidArgument("FRI prove: evals must be n x n."));
    }
    if row_trees.len() != n {
        return Err(Error::InvalidArgument("FRI prove: one row tree per row is required."));
    }
    absorb_fri_parameters(tr, n, k, num_queries);

    let i2 = inv2();
    // folded[i-1] = f_i (i >= 1) on its domain N_i x N_i; trees[i-1] its tree if i < r.
    let mut folded: Vec<Matrix> = Vec::with_capacity(r);
    let mut trees: Vec<MerkleTree> = Vec::with_capacity(r.saturating_sub(1));
    let mut layer_roots = Vec::with_capacity(r.saturating_sub(1));
    let mut final_value = F::from(0u64);

    let mut omega_i = root_of_unity(n)?;
    for i in 0..r {
        let ch = draw_challenge(tr);
        let cur = if i == 0 { evals } else { &folded[i - 1] };
        let h = cur.rows() / 2;
        let inv_pw = powers(omega_i.inverse().unwrap(), h);
        let next = Matrix::from_fn(h, h, |fa, fb| {
            fold_with_inverses(&fiber_of(cur, fa, fb, h), inv_pw[fa], inv_pw[fb], ch.p1, ch.p2, i2)
        });
        if i + 1 < r {
            // Commitment to f_{i+1}: one leaf per fiber of layer i+1.
            let h2 = h / 2;
            let mut leaves = Vec::with_capacity(h2 * h2);
            for fa in 0..h2 {
                for fb in 0..h2 {
                    leaves.push(hash_fiber(&fiber_of(&next, fa, fb, h2)));
                }
            }
            let tree = MerkleTree::build(&leaves);
            tr.absorb_commitment("fri.layer_root", &tree.root());
            layer_roots.push(tree.root());
            trees.push(tree);
        } else {
            final_value = next[(0, 0)];
            tr.absorb_field("fri.final", &final_value);
        }
        folded.push(next);
        omega_i.square_in_place();
    }

    // Queries: open the fibers along the chain of each point.
    let mut layer0 = BTreeMap::new();
    let mut layers: Vec<BTreeMap<usize, FriLayerOpening>> = vec![BTreeMap::new(); r - 1];
    for _ in 0..num_queries {
        let idx = tr.challenge_index("fri.query", query_bound(n));
        let (mut a, mut b) = (idx / n, idx % n);
        for i in 0..r {
            let cur = if i == 0 { evals } else { &folded[i - 1] };
            let h = cur.rows() / 2;
            let (fa, fb) = (a % h, b % h);
            let key = fa * h + fb;
            if i == 0 {
                layer0.entry(key).or_insert_with(|| FriLayer0Opening {
                    values: fiber_of(evals, fa, fb, h),
                    paths: std::array::from_fn(|s| row_trees[fa + (s & 1) * h].path(fb + (s >> 1) * h)),
                });
            } else {
                layers[i - 1].entry(key).or_insert_with(|| FriLayerOpening {
                    values: fiber_of(cur, fa, fb, h),
                    path: trees[i - 1].path(key),
                });
            }
            a = fa;
            b = fb;
        }
    }
    Ok(FriProof { layer_roots, final_value, layer0, layers })
}

/// Verifier. `row_roots[a]` = committed root of row a (already absorbed into
/// the transcript, in the same order as the prover). Rejects malformed
/// proofs, invalid paths, inconsistent foldings, a wrong beta and opened
/// fibers that no query needs (canonical proof).
pub fn fri_verify(
    proof: &FriProof,
    row_roots: &[Commitment],
    n: usize,
    k: usize,
    num_queries: usize,
    tr: &mut Transcript,
) -> bool {
    let Ok(r) = num_rounds(n, k) else { return false };
    if row_roots.len() != n || proof.layer_roots.len() != r - 1 || proof.layers.len() != r - 1 {
        return false;
    }

    absorb_fri_parameters(tr, n, k, num_queries);
    let mut ch = Vec::with_capacity(r);
    for i in 0..r {
        ch.push(draw_challenge(tr));
        if i + 1 < r {
            tr.absorb_commitment("fri.layer_root", &proof.layer_roots[i]);
        } else {
            tr.absorb_field("fri.final", &proof.final_value);
        }
    }

    // inv_pw[i][a] = omega_i^-a, with omega_i of order n / 2^i (a < n / 2^(i+1)).
    let Ok(omega) = root_of_unity(n) else { return false };
    let mut omega_inv = omega.inverse().unwrap();
    let mut inv_pw = Vec::with_capacity(r);
    for i in 0..r {
        inv_pw.push(powers(omega_inv, (n >> i) / 2));
        omega_inv.square_in_place();
    }
    let i2 = inv2();

    // Fibers already verified (Merkle only once) and used by some query.
    let mut ok0 = BTreeSet::new();
    let mut ok: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); r - 1];

    for _ in 0..num_queries {
        let idx = tr.challenge_index("fri.query", query_bound(n));
        let (mut a, mut b) = (idx / n, idx % n);
        let mut expected = F::from(0u64); // f_i(a,b) according to the previous folding
        for i in 0..r {
            let h = (n >> i) / 2;
            let (fa, fb) = (a % h, b % h);
            let key = fa * h + fb;
            let values = if i == 0 {
                let Some(op) = proof.layer0.get(&key) else { return false };
                if !ok0.contains(&key) {
                    for s in 0..4 {
                        let row = fa + (s & 1) * h;
                        let col = fb + (s >> 1) * h;
                        let at = LeafPosition { index: col, n_leaves: n };
                        if !verify_path(&row_roots[row], &hash_element(&op.values[s]), at, &op.paths[s]) {
                            return false;
                        }
                    }
                    ok0.insert(key);
                }
                &op.values
            } else {
                let Some(op) = proof.layers[i - 1].get(&key) else { return false };
                if !ok[i - 1].contains(&key) {
                    let at = LeafPosition { index: key, n_leaves: h * h };
                    if !verify_path(&proof.layer_roots[i - 1], &hash_fiber(&op.values), at, &op.path) {
                        return false;
                    }
                    ok[i - 1].insert(key);
                }
                // Consistency between rounds: f_i(a,b) = Fold[f_{i-1}, p_{i-1}](a,b).
                let sel = usize::from(a >= h) + 2 * usize::from(b >= h);
                if op.values[sel] != expected {
                    return false;
                }
                &op.values
            };
            expected = fold_with_inverses(values, inv_pw[i][fa], inv_pw[i][fb], ch[i].p1, ch[i].p2, i2);
            a = fa;
            b = fb;
        }
        if expected != proof.final_value {
            return false;
        }
    }

    ok0.len() == proof.layer0.len() && ok.iter().zip(&proof.layers).all(|(used, opened)| used.len() == opened.len())
}
