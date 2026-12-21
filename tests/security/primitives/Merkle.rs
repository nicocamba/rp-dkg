//! Entry point PR-MERKLE: a Merkle opening only verifies at its own position.

use crate::common::*;
use dkg_avss::F;
use dkg_avss::primitives::merkle::{Leaf, LeafPosition, MerkleTree, hash_element, hash_leaf, hash_node, verify_path};

fn at(index: usize) -> LeafPosition {
    LeafPosition { index, n_leaves: N }
}

/// Covers: PR-MERKLE.REPLAY.
#[test]
fn merkle_tree() {
    let values: Vec<F> = (0..N).map(|_| rand_f()).collect();
    let tree = MerkleTree::from_field(&values);
    let root = tree.root();
    for i in 0..N {
        let path = tree.path(i);
        assert!(verify_path(&root, &hash_element(&values[i]), at(i), &path), "honest opening {i}");
        for j in (0..N).filter(|&j| j != i) {
            assert!(!verify_path(&root, &hash_element(&values[i]), at(j), &path), "opening of {i} at {j}");
        }
    }
    let p4 = tree.path(4);
    let leaf4 = hash_element(&values[4]);
    assert!(!verify_path(&root, &leaf4, at(N), &p4), "index == n (padding) is rejected");
    assert!(!verify_path(&root, &leaf4, at(4 + N.next_power_of_two()), &p4), "same low bits, out of range");

    let mut short = p4.clone();
    short.siblings.pop();
    assert!(!verify_path(&root, &leaf4, at(4), &short), "path with one sibling too few");

    // Level-1 internal node presented as a leaf with a shorter path.
    let mut internal = p4.clone();
    internal.siblings.remove(0);
    assert!(!verify_path(&root, &Leaf(tree.level(1)[2]), at(2), &internal), "an internal node is not a leaf");

    let (a, b) = (hash_element(&values[0]).0, hash_element(&values[1]).0);
    assert_ne!(hash_node(&a, &b), hash_leaf(&[a, b].concat()).0, "domain separation");
}

/// Covers: PR-MERKLE.FORGE.
#[test]
fn an_opening_of_another_value_does_not_verify() {
    let values: Vec<F> = (0..N).map(|_| rand_f()).collect();
    let tree = MerkleTree::from_field(&values);
    let root = tree.root();
    for i in 0..N {
        let path = tree.path(i);
        let other = values[i] + one();
        assert!(!verify_path(&root, &hash_element(&other), at(i), &path), "value + 1 at {i}");
        // The value of a neighbour, or the zero padding, at position i.
        assert!(!verify_path(&root, &hash_element(&values[i ^ 1]), at(i), &path));
        assert!(!verify_path(&root, &Leaf([0; 32]), at(i), &path));
        // A sibling changed in any level.
        for lvl in 0..path.siblings.len() {
            let mut bad = path.clone();
            bad.siblings[lvl][0] ^= 1;
            assert!(!verify_path(&root, &hash_element(&values[i]), at(i), &bad), "{i}, level {lvl}");
        }
    }
}

/// Covers: PR-MERKLE.MALF.
#[test]
fn malformed_paths_and_positions_are_rejected() {
    let values: Vec<F> = (0..N).map(|_| rand_f()).collect();
    let tree = MerkleTree::from_field(&values);
    let root = tree.root();
    let leaf = hash_element(&values[3]);
    let path = tree.path(3);
    let mut short = path.clone();
    short.siblings.pop();
    let mut long = path.clone();
    long.siblings.push([0; 32]);
    let empty = dkg_avss::primitives::merkle::MerklePath { siblings: vec![] };
    for (what, p) in [("one sibling short", &short), ("one sibling extra", &long), ("no siblings", &empty)] {
        assert!(!verify_path(&root, &leaf, at(3), p), "{what}");
    }
    for (index, n_leaves) in [(N, N), (N + 3, N), (usize::MAX, N), (0, 0), (3, 3), (3, usize::MAX)] {
        let pos = LeafPosition { index, n_leaves };
        assert!(!verify_path(&root, &leaf, pos, &path), "position {index} of {n_leaves}");
    }
    // Leaf and inner node hashes are domain separated: an inner node cannot
    // be presented as a leaf one level up.
    let node = hash_node(&hash_element(&values[2]).0, &hash_element(&values[3]).0);
    assert_ne!(hash_leaf(&node), Leaf(node));
}
