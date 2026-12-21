//! Byte for byte equality with the original C++ code.

use dkg_avss::F;
use dkg_avss::primitives::domain::{Domain, interpolate_at_zero, make_evaluation_points, root_of_unity};
use dkg_avss::primitives::field::to_bytes_le;
use dkg_avss::primitives::fri_bivariate::{FriProof, fri_prove, fri_query_count};
use dkg_avss::primitives::matrix::Matrix;
use dkg_avss::primitives::merkle::{
    Commitment, Digest, MerklePath, MerkleTree, commit, hash_bytes, hash_element, hash_leaf, hash_node,
};
use dkg_avss::primitives::ntt::evaluate_on_grid;
use dkg_avss::primitives::polynomial::{BivPoly, Poly};
use dkg_avss::primitives::reed_solomon::{rs_decode, rs_online_decode};
use dkg_avss::primitives::system_parameters::{SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD};
use dkg_avss::primitives::transcript::Transcript;
use dkg_avss::protocol::avss::deal::{
    AvssSessionContext, BroadcastMessage, DealResult, PrivateMessage, ProximityMode, ProximityProof,
    absorb_psi_commitments, avss_fri_query_count, derive_alpha, start_avss_transcript,
};
use dkg_avss::protocol::avss::getshare::{DealResponse, ParticipantState};
use std::fmt::Write as _;
use std::num::NonZeroUsize;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hf(x: &F) -> String {
    hex(&to_bytes_le(x))
}

fn hp(p: &MerklePath) -> String {
    if p.siblings.is_empty() { "-".into() } else { p.siblings.iter().map(|h| hex(h)).collect() }
}

struct Out(String);

impl Out {
    fn line(&mut self, k: &str, v: impl AsRef<str>) {
        writeln!(self.0, "{k} {}", v.as_ref()).unwrap();
    }
    fn f(&mut self, k: &str, v: &F) {
        self.line(k, hf(v));
    }
    fn h(&mut self, k: &str, v: &Digest) {
        self.line(k, hex(v));
    }
}

/// The same deterministic generator as the C++ exporter.
struct Gen(Transcript);

impl Gen {
    fn next(&mut self) -> F {
        self.0.challenge_field("coef")
    }
    fn vec(&mut self, n: usize) -> Vec<F> {
        (0..n).map(|_| self.next()).collect()
    }
    fn biv(&mut self, kx: usize, ky: usize) -> BivPoly {
        BivPoly::from_coeffs((0..kx).map(|_| self.vec(ky)).collect())
    }
}

fn sec_sha(o: &mut Out) {
    o.h("sha.empty", &hash_bytes(b""));
    o.h("sha.abc", &hash_bytes(b"abc"));
    for len in [55usize, 56, 63, 64, 65, 119, 120, 1000] {
        let m: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        o.h(&format!("sha.len{len}"), &hash_bytes(&m));
    }
    o.h("sha.nist448", &hash_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"));
    o.h(
        "sha.nist896",
        &hash_bytes(b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"),
    );
    o.h("sha.million_a", &hash_bytes(&vec![b'a'; 1_000_000]));
}

fn sec_merkle(o: &mut Out, g: &mut Gen) {
    let v = g.vec(16);
    o.h("merkle.leaf0", &hash_element(&v[0]).0);
    o.h("merkle.leaf_hello", &hash_leaf(b"hello").0);
    o.h("merkle.node01", &hash_node(&hash_element(&v[0]).0, &hash_element(&v[1]).0));
    let tree = MerkleTree::from_field(&v);
    o.h("merkle.root16", &tree.root().0);
    for i in [0usize, 5, 15] {
        o.line(&format!("merkle.path16.{i}"), hp(&tree.path(i)));
    }
    let t5 = MerkleTree::from_field(&v[..5]);
    o.h("merkle.root5", &t5.root().0);
    o.line("merkle.path5.4", hp(&t5.path(4)));
    o.h("merkle.root1", &commit(&[v[7]]).0);
}

fn sec_transcript(o: &mut Out, g: &mut Gen) {
    let mut tr = Transcript::new("P");
    o.h("tr.init", tr.state());
    tr.absorb_bytes("x", b"hello");
    tr.absorb_bytes("empty", b"");
    tr.absorb_u64("u", 0x0102030405060708);
    tr.absorb_uint_le("p", &dkg_avss::primitives::field::modulus_bytes_le());
    tr.absorb_uint_le("zero", &[]);
    tr.absorb_uint_le("thousand", &1000u64.to_le_bytes());
    tr.absorb_field("f", &g.next());
    tr.absorb_fields("fs", &g.vec(3));
    let mut c = [0u8; 32];
    c[0] = 0xab;
    c[31] = 0xcd;
    tr.absorb_commitment("c", &Commitment(c));
    tr.absorb_commitments("cs", &[Commitment(c), Commitment([0u8; 32])]);
    o.h("tr.after_absorb", tr.state());
    let cb = tr.challenge_bytes("cb");
    o.h("tr.challenge_bytes", &cb);
    let cf = tr.challenge_field("cf");
    o.f("tr.challenge_field", &cf);
    let mut idx = String::new();
    for bound in [1usize, 3, 16, 256, 1000003, (1 << 40) + 3, (1 << 63) + 1] {
        for _ in 0..4 {
            write!(idx, "{},", tr.challenge_index("ci", NonZeroUsize::new(bound).unwrap())).unwrap();
        }
    }
    o.line("tr.challenge_index", idx);
    o.h("tr.final", tr.state());
}

fn sec_domain(o: &mut Out, g: &mut Gen) {
    o.f("domain.omega16", &root_of_unity(16).unwrap());
    o.f("domain.omega2^62", &root_of_unity(1 << 62).unwrap());
    let d = Domain::new(16).unwrap();
    for (i, x) in d.points().iter().enumerate() {
        o.f(&format!("domain.x{i}"), x);
    }
    let c = g.vec(16);
    for (i, e) in d.evaluate(&c).unwrap().iter().enumerate() {
        o.f(&format!("ntt.eval{i}"), e);
    }
    let ys = g.vec(16);
    for (i, e) in d.interpolate(&ys).unwrap().iter().enumerate() {
        o.f(&format!("ntt.interp{i}"), e);
    }
    o.f("domain.interp0", &interpolate_at_zero(&d.points()[..4], &ys[..4]));
}

fn dump_fri(o: &mut Out, pre: &str, pf: &FriProof) {
    for (i, r) in pf.layer_roots.iter().enumerate() {
        o.h(&format!("{pre}.layer_root{i}"), &r.0);
    }
    o.f(&format!("{pre}.final"), &pf.final_value);
    o.line(&format!("{pre}.l0.count"), pf.layer0.len().to_string());
    for (key, op) in &pf.layer0 {
        for s in 0..4 {
            o.f(&format!("{pre}.l0.{key}.v{s}"), &op.values[s]);
            o.line(&format!("{pre}.l0.{key}.p{s}"), hp(&op.paths[s]));
        }
    }
    for (i, layer) in pf.layers.iter().enumerate() {
        o.line(&format!("{pre}.l{}.count", i + 1), layer.len().to_string());
        for (key, op) in layer {
            let k = format!("{pre}.l{}.{key}", i + 1);
            for s in 0..4 {
                o.f(&format!("{k}.v{s}"), &op.values[s]);
            }
            o.line(&format!("{k}.path"), hp(&op.path));
        }
    }
}

/// The Deal step by step with fixed polynomials, like the C++ exporter
/// (which cannot call run_deal because it samples the polynomials inside).
fn sec_deal(o: &mut Out, g: &mut Gen, mode: ProximityMode) {
    let (n, t) = (SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD);
    let pre = format!("deal.{mode}");
    let ctx = AvssSessionContext { session_id: b"golden".to_vec(), dealer_index: 2, proximity: mode };
    let phi = g.biv(t + 1, t + 1);
    let r = g.biv(t + 1, t + 1);
    let d = Domain::new(n).unwrap();
    let a = evaluate_on_grid(&d, &phi).unwrap();
    let b = evaluate_on_grid(&d, &r).unwrap();
    let c_phi: Vec<Commitment> = a.row_iter().map(commit).collect();
    let c_r: Vec<Commitment> = b.row_iter().map(commit).collect();
    let mut tr = start_avss_transcript(&ctx, n, t, d.points());
    o.h(&format!("{pre}.transcript_start"), tr.state());
    let alpha = derive_alpha(&mut tr, &c_phi, &c_r);
    for i in 0..n {
        o.h(&format!("{pre}.c_phi{i}"), &c_phi[i].0);
        o.h(&format!("{pre}.c_r{i}"), &c_r[i].0);
    }
    o.f(&format!("{pre}.alpha"), &alpha);
    let w = Matrix::from_fn(n, n, |i, j| a[(i, j)] + alpha * b[(i, j)]);
    for j in 0..n {
        o.f(&format!("{pre}.A0_{j}"), &a[(0, j)]);
    }
    let proof = match mode {
        ProximityMode::Exact => {
            // Change 14: published in coefficient form; same value at (x_5, x_9).
            let psi = BivPoly::from_coeffs(
                (0..=t).map(|i| (0..=t).map(|j| phi.coeff(i, j) + alpha * r.coeff(i, j)).collect()).collect(),
            );
            assert_eq!(evaluate_on_grid(&d, &psi).unwrap(), w, "coefficients of psi = the C++ psi grid");
            o.f(&format!("{pre}.psi_5_9"), &w[(5, 9)]);
            ProximityProof::Exact { psi }
        }
        ProximityMode::Fri => {
            let rows: Vec<MerkleTree> = w.row_iter().map(MerkleTree::from_field).collect();
            let c_psi: Vec<Commitment> = rows.iter().map(MerkleTree::root).collect();
            for (i, c) in c_psi.iter().enumerate() {
                o.h(&format!("{pre}.c_psi{i}"), &c.0);
            }
            absorb_psi_commitments(&mut tr, &c_psi);
            let q = avss_fri_query_count(n, t).unwrap();
            o.line(&format!("{pre}.queries"), q.to_string());
            let pi = fri_prove(&w, &rows, t + 1, q, &mut tr).unwrap();
            dump_fri(o, &format!("{pre}.fri"), &pi);
            ProximityProof::Fri { c_psi_y: c_psi, pi }
        }
    };
    o.h(&format!("{pre}.transcript_end"), tr.state());

    // Extra check: run_deal with these polynomials gives exactly the same Deal.
    let deal = DealResult {
        broadcast: BroadcastMessage { c_phi_y: c_phi, c_r_y: c_r, proof },
        private: (0..n).map(|i| PrivateMessage { a_i: a.row(i).to_vec(), b_i: b.row(i).to_vec() }).collect(),
    };
    let from_lib = dkg_avss::protocol::avss::deal::deal_from_polynomials(&phi, &r, n, t, &ctx).unwrap();
    assert_eq!(from_lib, deal, "deal_from_polynomials must give the Deal built step by step");

    // Complete honest GetShare.
    let mut parts: Vec<ParticipantState> = (0..n).map(|i| ParticipantState::new(i, n, t, &ctx).unwrap()).collect();
    let responses: Vec<DealResponse> =
        parts.iter_mut().enumerate().map(|(i, p)| p.receive_deal(&deal.broadcast, &deal.private[i])).collect();
    let mut ready_order = String::new();
    let mut ready = vec![false; n];
    for s in 0..n {
        for rcv in (0..n).filter(|&r| r != s) {
            if parts[rcv].receive_echo(s, responses[s].echo_for(rcv).unwrap()).send_ready() {
                ready[rcv] = true;
                write!(ready_order, "{rcv}@{},", parts[rcv].valid_pairs().len()).unwrap();
            }
        }
    }
    o.line(&format!("{pre}.echo_ready"), ready_order);
    for s in (0..n).filter(|&s| ready[s]) {
        for p in parts.iter_mut() {
            p.receive_ready(s);
        }
    }
    let path_psi = responses[0].echo_for(9).unwrap().path_psi.as_ref().map_or("none".into(), hp);
    o.line(&format!("{pre}.echo_P1_to_P10.path_psi"), path_psi);
    for (i, p) in parts.iter().enumerate() {
        let v = p.reconstruct().map_or("none".into(), |res| hf(&res.phi_share.evaluate(F::from(0u64))));
        o.line(&format!("{pre}.share{i}"), v);
    }
    o.f(&format!("{pre}.secret"), &phi.evaluate(F::from(0u64), F::from(0u64)));
}

fn sec_fri32(o: &mut Out, g: &mut Gen) {
    let (n, k) = (32, 8);
    let d = Domain::new(n).unwrap();
    let m = evaluate_on_grid(&d, &g.biv(k, k)).unwrap();
    let trees: Vec<MerkleTree> = m.row_iter().map(MerkleTree::from_field).collect();
    let roots: Vec<Commitment> = trees.iter().map(MerkleTree::root).collect();
    let mut tr = Transcript::new("fri-golden");
    tr.absorb_commitments("rows", &roots);
    let pf = fri_prove(&m, &trees, k, 40, &mut tr).unwrap();
    dump_fri(o, "fri32", &pf);
    o.h("fri32.transcript_end", tr.state());
    o.line("fri32.query_count_16_3", fri_query_count(16, 3, 128).unwrap().to_string());
    o.line("fri32.query_count_32_7", fri_query_count(32, 7, 128).unwrap().to_string());
    o.line("fri32.query_count_1024_255", fri_query_count(1024, 255, 128).unwrap().to_string());
}

fn coeffs_hex(p: &Poly) -> String {
    p.coeffs().iter().map(|c| hf(c) + ",").collect()
}

fn sec_rs(o: &mut Out, g: &mut Gen) {
    let x = make_evaluation_points(16).unwrap();
    let f = Poly::from_coeffs(g.vec(4));
    let mut ys: Vec<F> = x.iter().map(|&xi| f.evaluate(xi)).collect();
    for k in [2usize, 7, 12, 13] {
        ys[k] += g.next();
    }
    o.line("rs.decode", rs_decode(&x, &ys, 3, 6).unwrap().map_or("none".into(), |p| coeffs_hex(&p)));
    o.line("rs.decode_too_few", if rs_decode(&x, &ys, 3, 3).unwrap().is_some() { "some" } else { "none" });
    o.line("rs.online11", if rs_online_decode(&x[..11], &ys[..11], 3, 3).is_some() { "some" } else { "none" });
    o.line("rs.online16", rs_online_decode(&x, &ys, 3, 3).map_or("none".into(), |p| coeffs_hex(&p)));
}

/// Lines of the C++ output that differ ON PURPOSE: (key, value Rust prints).
const INTENTIONAL_DIFFERENCES: &[(&str, &str)] = &[
    // Change 14: in exact mode the Echo carries no path of psi.
    ("deal.exact.echo_P1_to_P10.path_psi", "none"),
];

#[test]
fn rust_matches_cpp_vectors_exactly() {
    let mut o = Out(String::new());
    let mut g = Gen(Transcript::new("golden-vectors/gen"));
    sec_sha(&mut o);
    sec_merkle(&mut o, &mut g);
    sec_transcript(&mut o, &mut g);
    sec_domain(&mut o, &mut g);
    sec_deal(&mut o, &mut g, ProximityMode::Exact);
    sec_deal(&mut o, &mut g, ProximityMode::Fri);
    sec_fri32(&mut o, &mut g);
    sec_rs(&mut o, &mut g);

    let golden = include_str!("../vectors/cpp_golden.txt");
    let ours = o.0;
    let (gl, ol): (Vec<&str>, Vec<&str>) = (golden.lines().collect(), ours.lines().collect());
    let mut skipped = 0;
    for (k, (a, b)) in gl.iter().zip(&ol).enumerate() {
        if let Some((_, expected)) = INTENTIONAL_DIFFERENCES.iter().find(|(key, _)| a.split(' ').next() == Some(key)) {
            assert_eq!(b.split_once(' ').map(|(_, v)| v), Some(*expected), "line {}: intentional difference", k + 1);
            skipped += 1;
            continue;
        }
        assert_eq!(a, b, "first difference with the C++ output at line {}", k + 1);
    }
    assert_eq!(skipped, INTENTIONAL_DIFFERENCES.len(), "every intentional difference is found once");
    assert_eq!(gl.len(), ol.len(), "different number of lines than the C++ output");
    println!("{} lines identical to the C++ output, {skipped} intentional difference", gl.len() - skipped);
}
