//! Merkle trees with SHA-256 and domain separation (as in RFC 6962):
//!   leaf = H(0x00 || data)        node = H(0x01 || left || right)
//!
//! Differences with the C++ code:
//!  - SHA-256 comes from the `sha2` crate (RustCrypto), not from a hand-written
//!    implementation. The results are the same (FIPS 180-4); the NIST vectors
//!    are in the tests.
//!  - Distinct types for distinct things: in C++ `Commitment`, a leaf and an
//!    internal node were the same `std::array<uint8_t, 32>`, so one could be
//!    passed where another was expected without any compiler error. Here
//!    [`Commitment`] (root) and [`Leaf`] (leaf) are different types.
//!  - [`verify_path`] takes the position as a [`LeafPosition`] with named
//!    fields: in C++ they were two consecutive `size_t` (`index`, `n_leaves`)
//!    that could be swapped by mistake.
//!  - The global counter `hash_count`, incremented on every hash but never
//!    read, has been removed.

use sha2::{Digest as _, Sha256};

use super::field::{F, to_bytes_le};

pub const HASH_SIZE: usize = 32;

/// SHA-256 output (internal node, transcript state...).
pub type Digest = [u8; HASH_SIZE];

pub const MERKLE_LEAF_PREFIX: u8 = 0x00;
pub const MERKLE_NODE_PREFIX: u8 = 0x01;

/// Root of a Merkle tree: the published commitment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Commitment(pub Digest);

/// Hash of a leaf (already with the 0x00 prefix).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Leaf(pub Digest);

/// SHA-256 of a byte string.
pub fn hash_bytes(data: &[u8]) -> Digest {
    Sha256::digest(data).into()
}

/// Leaf of an arbitrary byte string: H(0x00 || data).
pub fn hash_leaf(data: &[u8]) -> Leaf {
    let mut h = Sha256::new();
    h.update([MERKLE_LEAF_PREFIX]);
    h.update(data);
    Leaf(h.finalize().into())
}

/// Leaf of an F_p element: its 16 little-endian bytes.
pub fn hash_element(x: &F) -> Leaf {
    hash_leaf(&to_bytes_le(x))
}

/// Internal node: H(0x01 || left || right). The order matters.
pub fn hash_node(left: &Digest, right: &Digest) -> Digest {
    let mut h = Sha256::new();
    h.update([MERKLE_NODE_PREFIX]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Depth of a tree with `n_leaves` leaves (padded to the next power of 2):
/// the number of siblings of any valid path.
pub fn merkle_depth(n_leaves: usize) -> usize {
    // ceil(log2(n_leaves)), without the overflow of next_power_of_two()
    // for n_leaves > 2^63 (change 18).
    if n_leaves <= 1 { 0 } else { (usize::BITS - (n_leaves - 1).leading_zeros()) as usize }
}

/// Merkle path: only the siblings, from the leaves up to the root. It does not
/// include the side of each sibling: the verifier derives it from the position
/// it expects.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct MerklePath {
    pub siblings: Vec<Digest>,
}

/// Merkle tree with all its levels: `levels[0]` are the leaves (zero-padded
/// to a power of 2) and the last level is the root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MerkleTree {
    levels: Vec<Vec<Digest>>,
}

impl MerkleTree {
    /// Builds the tree from already hashed leaves. Panics if there are no leaves
    /// (the protocol always has n >= 1).
    pub fn build(leaves: &[Leaf]) -> Self {
        assert!(!leaves.is_empty(), "Merkle tree error: cannot build a tree from an empty leaf list.");
        let mut current: Vec<Digest> = leaves.iter().map(|l| l.0).collect();
        current.resize(leaves.len().next_power_of_two(), [0u8; HASH_SIZE]);
        let mut levels = vec![current];
        while levels.last().unwrap().len() > 1 {
            let next = levels.last().unwrap().as_chunks::<2>().0.iter().map(|[l, r]| hash_node(l, r)).collect();
            levels.push(next);
        }
        MerkleTree { levels }
    }

    /// Tree of a list of F_p elements (`MerkleTree::tree_field` in C++).
    pub fn from_field(values: &[F]) -> Self {
        let leaves: Vec<Leaf> = values.iter().map(hash_element).collect();
        Self::build(&leaves)
    }

    pub fn root(&self) -> Commitment {
        Commitment(self.levels.last().unwrap()[0])
    }

    /// Level `l` of the tree (0 = leaves).
    pub fn level(&self, l: usize) -> &[Digest] {
        &self.levels[l]
    }

    /// Path of leaf `position` (panics if outside the tree).
    pub fn path(&self, position: usize) -> MerklePath {
        assert!(position < self.levels[0].len(), "Merkle tree error: leaf position is out of range.");
        let mut idx = position;
        let mut siblings = Vec::with_capacity(self.levels.len() - 1);
        for level in &self.levels[..self.levels.len() - 1] {
            siblings.push(level[idx ^ 1]);
            idx >>= 1;
        }
        MerklePath { siblings }
    }
}

/// Root of the tree of a list of elements, without storing the levels
/// (in C++ it built the whole tree and kept only the root).
pub fn commit(values: &[F]) -> Commitment {
    assert!(!values.is_empty(), "Merkle tree error: cannot commit to an empty value list.");
    let mut level: Vec<Digest> = values.iter().map(|v| hash_element(v).0).collect();
    level.resize(values.len().next_power_of_two(), [0u8; HASH_SIZE]);
    while level.len() > 1 {
        let half = level.len() / 2;
        for i in 0..half {
            level[i] = hash_node(&level[2 * i], &level[2 * i + 1]);
        }
        level.truncate(half);
    }
    Commitment(level[0])
}

/// Position of a leaf: its index and the number of leaves of the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafPosition {
    pub index: usize,
    pub n_leaves: usize,
}

/// Checks that `leaf` is the leaf at `at.index` of a tree with `at.n_leaves`
/// leaves and root `root` (MT.Verif in the paper). The side of each sibling
/// comes from the bits of the index. False if the index is outside the real
/// leaves, if the path does not have exactly `merkle_depth(n_leaves)` siblings
/// or if the recomputed root does not match.
pub fn verify_path(root: &Commitment, leaf: &Leaf, at: LeafPosition, path: &MerklePath) -> bool {
    if at.n_leaves == 0 || at.index >= at.n_leaves {
        return false;
    }
    let depth = merkle_depth(at.n_leaves);
    if path.siblings.len() != depth {
        return false;
    }
    let mut current = leaf.0;
    for (lvl, sibling) in path.siblings.iter().enumerate() {
        current = if (at.index >> lvl) & 1 == 0 { hash_node(&current, sibling) } else { hash_node(sibling, &current) };
    }
    current == root.0
}
