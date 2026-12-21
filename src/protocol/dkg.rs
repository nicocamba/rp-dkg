//! The DKG on top of the AVSS and the agreement: which Dealers count.
//!
//! Every party runs the AVSS of every Dealer. The parties then agree on a
//! list Q of n - t Dealers ([`agreement`](super::agreement)), and each party's
//! global share is the sum of its AVSS shares from the Dealers of Q.
//!
//! - Input of a party: the first n - t Dealers whose AVSS finished for it.
//! - `valid(Q)` at a party: Q has n - t distinct Dealers and the AVSS of each
//!   one finished for it. A party only votes a valid Q, so the decided Q
//!   was valid for at least one honest party; by the agreement property of
//!   the AVSS, every honest party then gets its share from every Dealer of Q.
//! - Q has n - t ≥ 2t + 1 Dealers, so at least t + 1 of them are honest: the
//!   key is random and unknown as long as one of them is.

use crate::primitives::field::F;

/// A list Q of Dealers (0-based, increasing).
pub type DealerSet = Vec<usize>;

/// The input of a party: the first n - t Dealers in `finished` (in the order
/// their AVSS finished for it), sorted. `None` until there are n - t.
pub fn choose_input(finished: &[usize], n: usize, t: usize) -> Option<DealerSet> {
    let mut q: DealerSet = finished.get(..n - t)?.to_vec();
    q.sort_unstable();
    q.dedup();
    (q.len() == n - t).then_some(q)
}

/// Whether Q is valid for a party: n - t distinct Dealers in range, in
/// increasing order, each with its AVSS finished (`finished(d)`).
pub fn is_valid(q: &[usize], n: usize, t: usize, finished: impl Fn(usize) -> bool) -> bool {
    q.len() == n - t && q.windows(2).all(|w| w[0] < w[1]) && q.iter().all(|&d| d < n && finished(d))
}

/// The global share: the sum of the AVSS shares from the Dealers of Q
/// (`None` if one is missing).
pub fn global_share(q: &[usize], share_from: impl Fn(usize) -> Option<F>) -> Option<F> {
    q.iter().map(|&d| share_from(d)).sum()
}

/// Bytes of Q on the wire: one bit per party.
pub fn dealer_set_bytes(n: usize) -> usize {
    n.div_ceil(8)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_is_the_first_n_minus_t_sorted() {
        assert_eq!(choose_input(&[5, 2, 9, 0], 5, 1), Some(vec![0, 2, 5, 9]));
        assert_eq!(choose_input(&[5, 2], 5, 1), None);
    }

    #[test]
    fn validity() {
        let all = |_: usize| true;
        assert!(is_valid(&[0, 1, 3], 4, 1, all));
        assert!(!is_valid(&[0, 1], 4, 1, all), "too short");
        assert!(!is_valid(&[1, 0, 3], 4, 1, all), "not sorted");
        assert!(!is_valid(&[0, 0, 3], 4, 1, all), "repeated");
        assert!(!is_valid(&[0, 1, 4], 4, 1, all), "out of range");
        assert!(!is_valid(&[0, 1, 3], 4, 1, |d| d != 3), "AVSS of 3 not finished");
    }
}
