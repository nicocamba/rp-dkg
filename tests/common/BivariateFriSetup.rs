//! Setup shared by the tests that came from `tests/primitives/BivariateFri.rs`
//! (they are now split between several files).
#![allow(dead_code)]

use crate::common::*;
use ark_ff::Field;
use dkg_avss::F;
use dkg_avss::primitives::domain::Domain;
use dkg_avss::primitives::fri_bivariate::{
    FriProof, fold_fiber, fri_prove, fri_proximity_delta, fri_query_count, fri_verify,
};
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{Commitment, MerkleTree};
use dkg_avss::primitives::polynomial::BivPoly;
use dkg_avss::primitives::transcript::Transcript;

pub fn grid_n(p: &BivPoly, n: usize) -> Matrix {
    let x = Domain::new(n).unwrap().points().to_vec();
    Matrix::from_fn(n, n, |a, b| p.evaluate(x[a], x[b]))
}

#[derive(Clone)]
pub struct Committed {
    pub trees: Vec<MerkleTree>,
    pub roots: Vec<Commitment>,
}

pub fn commit_rows(m: &Matrix) -> Committed {
    let trees: Vec<MerkleTree> = m.row_iter().map(MerkleTree::from_field).collect();
    let roots = trees.iter().map(MerkleTree::root).collect();
    Committed { trees, roots }
}

pub fn context(roots: &[Commitment], label: &str) -> Transcript {
    let mut tr = Transcript::new(label);
    tr.absorb_commitments("rows", roots);
    tr
}

pub fn prove(m: &Matrix, c: &Committed, k: usize, q: usize) -> FriProof {
    fri_prove(m, &c.trees, k, q, &mut context(&c.roots, "fri-test")).unwrap()
}

pub fn verify_l(pf: &FriProof, c: &Committed, n: usize, k: usize, q: usize, label: &str) -> bool {
    fri_verify(pf, &c.roots, n, k, q, &mut context(&c.roots, label))
}

pub fn verify(pf: &FriProof, c: &Committed, n: usize, k: usize, q: usize) -> bool {
    verify_l(pf, c, n, k, q, "fri-test")
}

pub fn run(m: &Matrix, k: usize, q: usize) -> bool {
    let c = commit_rows(m);
    verify(&prove(m, &c, k, q), &c, m.rows(), k, q)
}

/// Fiber at position (fa, fb) of a layer of size 2h x 2h.
pub fn fiber(m: &Matrix, fa: usize, fb: usize, h: usize) -> [F; 4] {
    [m[(fa, fb)], m[(fa + h, fb)], m[(fa, fb + h)], m[(fa + h, fb + h)]]
}

/// CHEATING prover (n = 16, k = 4, two rounds): commits layer 0 of a function
/// `bad` far from the code, but as layer 1 commits the folding of another
/// function `good` of correct degree. So every Merkle path is valid and the
/// final folding is indeed constant: the ONLY thing that gives it away is the
/// consistency between rounds (f_1(a,b) = Fold[f_0](a,b)).
///
/// New test (not in the C++ code): mutation testing showed that, if that check
/// was removed from the verifier, no test failed.
pub fn cheating_prove(
    bad: &Matrix,
    bad_trees: &[MerkleTree],
    good: &Matrix,
    q: usize,
    tr: &mut Transcript,
) -> FriProof {
    use dkg_avss::primitives::domain::root_of_unity;
    use dkg_avss::primitives::fri_bivariate::{FriLayer0Opening, FriLayerOpening, hash_fiber};
    use std::collections::BTreeMap;
    use std::num::NonZeroUsize;
    let (n, k) = (16usize, 4usize);
    tr.absorb_u64("fri.n", n as u64);
    tr.absorb_u64("fri.k", k as u64);
    tr.absorb_u64("fri.queries", q as u64);
    let w = root_of_unity(n).unwrap();
    // Round 0: f_1 = folding of `good` (not of `bad`).
    let (p1, p2) = (tr.challenge_field("fri.p1"), tr.challenge_field("fri.p2"));
    let f1 = Matrix::from_fn(8, 8, |fa, fb| {
        fold_fiber(&fiber(good, fa, fb, 8), w.pow([fa as u64]), w.pow([fb as u64]), p1, p2)
    });
    let leaves: Vec<_> = (0..4)
        .flat_map(|fa| (0..4).map(move |fb| (fa, fb)))
        .map(|(fa, fb)| hash_fiber(&fiber(&f1, fa, fb, 4)))
        .collect();
    let tree1 = MerkleTree::build(&leaves);
    tr.absorb_commitment("fri.layer_root", &tree1.root());
    // Round 1: constant f_2 (f_1 has degree < 2).
    let (q1, q2) = (tr.challenge_field("fri.p1"), tr.challenge_field("fri.p2"));
    let final_value = fold_fiber(&fiber(&f1, 0, 0, 4), F::from(1u64), F::from(1u64), q1, q2);
    tr.absorb_field("fri.final", &final_value);
    let mut layer0 = BTreeMap::new();
    let mut layer1 = BTreeMap::new();
    for _ in 0..q {
        let idx = tr.challenge_index("fri.query", NonZeroUsize::new(n * n).unwrap());
        let (fa, fb) = ((idx / n) % 8, (idx % n) % 8);
        layer0.entry(fa * 8 + fb).or_insert_with(|| FriLayer0Opening {
            values: fiber(bad, fa, fb, 8),
            paths: std::array::from_fn(|s| bad_trees[fa + (s & 1) * 8].path(fb + (s >> 1) * 8)),
        });
        let (ga, gb) = (fa % 4, fb % 4);
        layer1
            .entry(ga * 4 + gb)
            .or_insert_with(|| FriLayerOpening { values: fiber(&f1, ga, gb, 4), path: tree1.path(ga * 4 + gb) });
    }
    FriProof { layer_roots: vec![tree1.root()], final_value, layer0, layers: vec![layer1] }
}
