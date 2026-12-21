//! The AVSS of one Dealer: the two phases of the paper.
//!
//! - [`deal`]: the Dealer builds the bivariate polynomial, the commitments,
//!   the proximity proof and the messages.
//! - [`getshare`]: what each participant does with what it receives (checks,
//!   Echo, Ready and its share).

pub mod deal;
pub mod getshare;
