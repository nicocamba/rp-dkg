//! Regression: attacks that worked against an earlier version (the proofs
//! of concept of the audit) and byte-for-byte equality with the C++ code.
//! Each one must keep failing (or keep matching) forever.
//!
//! Run only this group: `cargo test --test regression`.
#![allow(non_snake_case)]

#[path = "../common/mod.rs"]
mod common;

mod CorruptRRow;
mod CppVectors;
mod ExactModePocs;
mod MerklePosition;
mod ProofsOfConcept;
