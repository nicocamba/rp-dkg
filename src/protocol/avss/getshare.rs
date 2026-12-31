//! GetShare: what each participant P_i does on receiving the Deal, the Echo
//! and the Ready messages, until it reconstructs its share phi(X, x_i).
//!
//! Main difference with the C++ code: the state of the Deal.
//! In C++ `ParticipantState` had two booleans (`deal_received`,
//! `deal_verified`), another one left uninitialised in the declaration
//! (`hon_d`), and the commitments and `alpha` as fields that always existed,
//! even if the Deal had not arrived (empty or holding garbage). Not using them
//! too early depended on checking the right boolean everywhere.
//! Here the Deal state is an enum ([`DealPhase`]): the commitments and alpha
//! ONLY exist inside `Verified`, so they cannot be read unless the Deal has
//! been verified, and the buffered Echo messages only exist while waiting.

use std::mem;

use zeroize::Zeroizing;

use super::deal::{
    AvssSessionContext, BroadcastMessage, PrivateMessage, ProximityMode, ProximityProof, absorb_psi_commitments,
    avss_fri_query_count, derive_alpha, start_avss_transcript,
};
use crate::error::{Error, Result};
use crate::primitives::domain::Domain;
use crate::primitives::field::F;
use crate::primitives::fri_bivariate::{fri_supports, fri_verify};
use crate::primitives::hygiene::secret_type;
use crate::primitives::merkle::{Commitment, LeafPosition, MerklePath, MerkleTree, commit, hash_element, verify_path};
use crate::primitives::polynomial::Poly;
use crate::primitives::reed_solomon::{rs_is_codeword_on_domain, rs_online_decode};

/// Echo message that P_i sends to P_j. No sender field (stage 6): the sender
/// is given by the authenticated channel. Its two values are points of phi
/// and r: never printed, wiped when dropped (change 21).
#[derive(Clone, PartialEq, Eq)]
pub struct EchoMessage {
    /// a_{i,j} = phi(x_i, x_j)
    pub a_ij: F,
    /// b_{i,j} = r(x_i, x_j)
    pub b_ij: F,
    /// Path of a_{i,j} in c_phi_Y[i] (stage 4).
    pub path_phi: MerklePath,
    /// Path of b_{i,j} in c_r_Y[i].
    pub path_r: MerklePath,
    /// FRI mode: path of a_{i,j} + alpha b_{i,j} in c_psi_Y[i].
    /// Exact mode: `None` (change 14). psi is public, so the receiver compares
    /// the value with psi(x_i, x_j) directly and no path is needed.
    pub path_psi: Option<MerklePath>,
}

secret_type!(EchoMessage { wipe: [a_ij, b_ij], show: [] });

/// Pair (a, b)_{j,i} verified by P_i after receiving the Echo of P_j.
#[derive(Clone, PartialEq, Eq)]
pub struct ValidPair {
    pub from_index: usize,
    /// phi(x_j, x_i)
    pub a_ji: F,
    /// r(x_j, x_i)
    pub b_ji: F,
}

secret_type!(ValidPair { wipe: [a_ji, b_ji], show: [from_index] });

/// Result of GetShare: phi(X, x_i) and r(X, x_i). The share is phi(0, x_i).
#[derive(Clone, PartialEq, Eq)]
pub struct GetShareResult {
    pub phi_share: Poly,
    pub r_share: Poly,
}

secret_type!(GetShareResult { wipe: [phi_share, r_share], show: [] });

/// What P_i knows after verifying the public Deal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDeal {
    pub alpha: F,
    /// Roots of the rows phi(x_j, Y).
    pub c_phi_y: Vec<Commitment>,
    /// Roots of the rows r(x_j, Y).
    pub c_r_y: Vec<Commitment>,
    /// What P_i checks values of psi against.
    pub psi: PsiCheck,
    /// State of its private row (change 15: it travels apart from the public Deal).
    pub row: RowStatus,
}

impl VerifiedDeal {
    /// hon_d of the paper: the private row arrived and is the committed one.
    pub fn hon_d(&self) -> bool {
        self.row == RowStatus::Good
    }
}

/// State of the private row once the public Deal is verified (change 15).
///
/// Until change 14 the row arrived together with the public Deal, so "not
/// arrived" and "wrong" were the same `hon_d = false`. In a network they are
/// different: a missing row can still arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowStatus {
    /// Not received yet (the Dealer may be slow, or never send it).
    Missing,
    /// Received and committed: hon_d, the participant sends its Echo.
    Good,
    /// Received but not the committed one: no Echo; the share will come from the others.
    Bad,
}

/// How P_i checks values of psi = phi + alpha r, depending on the mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PsiCheck {
    /// Exact mode (change 14): psi is public, so P_i keeps only the values it
    /// will need. `row[j]` = psi(x_i, x_j) (its private row) and
    /// `column[j]` = psi(x_j, x_i) (the Echo it receives).
    Exact { row: Vec<F>, column: Vec<F> },
    /// FRI mode: psi is hidden behind the roots of its rows, psi(x_j, Y).
    Fri { c_psi_y: Vec<Commitment> },
}

/// Phase of the Deal for a participant.
#[derive(Clone, Debug, PartialEq, Eq)]
enum DealPhase {
    /// The public Deal has not arrived. Echo received before it (one per
    /// sender, stage 6) and the private row, if it came first (change 15).
    Waiting { pending: Vec<Option<EchoMessage>>, row: Option<PrivateMessage> },
    /// The Deal arrived and its public part is invalid: everything else is ignored.
    Rejected,
    /// The public Deal is valid.
    Verified(VerifiedDeal),
}

/// Response to receiving the Deal.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DealResponse {
    /// (receiver, Echo) for each P_j with j != i (empty if hon_d = false).
    ///
    /// In C++ it was a vector without the participant itself, and the Echo for
    /// r was looked up with `E[s][r < s ? r : r - 1]`; here the receiver is explicit.
    pub echoes: Vec<(usize, EchoMessage)>,
    /// true if the Ready threshold has just been reached (buffered Echo
    /// messages, or a correct row arriving after enough Echo).
    pub send_ready: bool,
}

impl DealResponse {
    /// Both responses together (a call can trigger the two parts of the Deal).
    fn merge(mut self, other: DealResponse) -> DealResponse {
        self.echoes.extend(other.echoes);
        self.send_ready |= other.send_ready;
        self
    }

    pub fn echo_for(&self, receiver: usize) -> Option<&EchoMessage> {
        self.echoes.iter().find(|(to, _)| *to == receiver).map(|(_, e)| e)
    }
}

/// What happened to an Echo.
///
/// In C++ `receive_echo` returned a `bool` ("must send Ready") and `false`
/// mixed four different cases: accepted without Ready, buffered, ignored and
/// rejected. Here each case has its own name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EchoResult {
    /// Valid: it enters V. `send_ready` if Ready must be sent because of it.
    Accepted { send_ready: bool },
    /// The Deal has not arrived yet: buffered, to be verified when it does.
    Buffered,
    /// Discarded without verification: sender out of range, itself, already
    /// accepted, one already buffered from that sender, or the Deal was rejected.
    Ignored,
    /// One of its Merkle paths does not verify, or its value of psi is wrong.
    Rejected,
}

impl EchoResult {
    pub fn send_ready(self) -> bool {
        matches!(self, EchoResult::Accepted { send_ready: true })
    }
}

/// Minimum number of participants for each mode (change 12): 3t+1 in exact
/// mode (paper), 4t+1 with the FRI (GetShare has to decode).
pub fn min_participants(threshold: usize, mode: ProximityMode) -> usize {
    match mode {
        ProximityMode::Exact => 3 * threshold + 1,
        ProximityMode::Fri => 4 * threshold + 1,
    }
}

/// Local state of P_i during the AVSS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantState {
    my_index: usize,
    n: usize,
    threshold: usize,
    /// Domain x_k = omega^k (points and FFT tables).
    domain: Domain,
    /// Session and Dealer of this instance: set by the participant itself.
    ctx: AvssSessionContext,
    phase: DealPhase,
    /// Valid values (a, b)_{j,i}.
    v: Vec<ValidPair>,
    /// Senders whose Echo is already in V.
    seen_echo: Vec<bool>,
    ready_count: usize,
    ready_sent: bool,
    rdy_counted: Vec<bool>,
}

impl ParticipantState {
    /// `init_participant` of the C++ code. Requires n >= min_participants(t, mode)
    /// and, in FRI mode only, n and t+1 powers of 2 (change 29).
    pub fn new(my_index: usize, n: usize, threshold: usize, ctx: &AvssSessionContext) -> Result<Self> {
        if my_index >= n {
            return Err(Error::InvalidArgument("Participant error: index is out of range."));
        }
        if n < min_participants(threshold, ctx.proximity) {
            return Err(Error::InvalidArgument(match ctx.proximity {
                ProximityMode::Exact => "Participant error: GetShare needs n >= 3t+1.",
                ProximityMode::Fri => "Participant error: robust GetShare with the FRI needs n >= 4t+1.",
            }));
        }
        if ctx.proximity == ProximityMode::Fri && !fri_supports(n, threshold + 1) {
            return Err(Error::InvalidArgument("Participant error: FRI mode needs n and t+1 to be powers of two."));
        }
        Ok(ParticipantState {
            my_index,
            n,
            threshold,
            domain: Domain::new(n)?,
            ctx: ctx.clone(),
            phase: DealPhase::Waiting { pending: vec![None; n], row: None },
            v: Vec::new(),
            seen_echo: vec![false; n],
            ready_count: 0,
            ready_sent: false,
            rdy_counted: vec![false; n],
        })
    }

    // ----- State queries -----

    pub fn my_index(&self) -> usize {
        self.my_index
    }

    pub fn x_coords(&self) -> &[F] {
        self.domain.points()
    }

    /// The Deal has arrived (valid or not).
    pub fn deal_received(&self) -> bool {
        !matches!(self.phase, DealPhase::Waiting { .. })
    }

    /// The public Deal passed the proximity proof.
    pub fn deal_verified(&self) -> bool {
        matches!(self.phase, DealPhase::Verified(_))
    }

    pub fn verified_deal(&self) -> Option<&VerifiedDeal> {
        match &self.phase {
            DealPhase::Verified(d) => Some(d),
            _ => None,
        }
    }

    /// hon_d of the paper: Deal verified and private row correct.
    pub fn hon_d(&self) -> bool {
        self.verified_deal().is_some_and(VerifiedDeal::hon_d)
    }

    /// The private row has arrived (stored, or already checked).
    pub fn private_row_received(&self) -> bool {
        match &self.phase {
            DealPhase::Waiting { row, .. } => row.is_some(),
            DealPhase::Rejected => false,
            DealPhase::Verified(d) => d.row != RowStatus::Missing,
        }
    }

    pub fn alpha(&self) -> Option<F> {
        self.verified_deal().map(|d| d.alpha)
    }

    pub fn valid_pairs(&self) -> &[ValidPair] {
        &self.v
    }

    pub fn seen_echo(&self, sender: usize) -> bool {
        self.seen_echo.get(sender).copied().unwrap_or(false)
    }

    pub fn ready_sent(&self) -> bool {
        self.ready_sent
    }

    pub fn ready_count(&self) -> usize {
        self.ready_count
    }

    /// Only for the simulator: a Byzantine participant that already sent Ready
    /// on its own (without reaching the threshold) does not send it again.
    pub fn mark_ready_sent(&mut self) {
        self.ready_sent = true;
    }

    fn exact_mode(&self) -> bool {
        self.ctx.proximity == ProximityMode::Exact
    }

    // ----- Deal -----

    /// Both parts of the Deal at once: the public part, then the private row.
    /// Kept as a shortcut for the tests that do not care about the order.
    pub fn receive_deal(&mut self, broadcast: &BroadcastMessage, my_share: &PrivateMessage) -> DealResponse {
        let public = self.receive_public_deal(broadcast);
        public.merge(self.receive_private_row(my_share))
    }

    /// Public part of the Deal, from the broadcast (only the first one counts):
    /// 1) verifies the proximity proof; if it fails, rejects the whole Deal;
    /// 2) if it passes, stores the commitments (to verify Echo messages);
    /// 3) if the private row came first, checks it now;
    /// 4) verifies the Echo messages that arrived before the Deal (stage 6).
    pub fn receive_public_deal(&mut self, broadcast: &BroadcastMessage) -> DealResponse {
        // While verifying, the state is Rejected: if anything fails, it stays so.
        let (pending, early_row) = match mem::replace(&mut self.phase, DealPhase::Rejected) {
            DealPhase::Waiting { pending, row } => (pending, row),
            other => {
                self.phase = other; // Repeated Deal: ignored.
                return DealResponse::default();
            }
        };
        let Some(verified) = self.verify_public_deal(broadcast) else {
            return DealResponse::default();
        };
        self.phase = DealPhase::Verified(verified);

        let mut response = match early_row {
            Some(row) => self.check_private_row(&row),
            None => DealResponse::default(),
        };
        for (j, echo) in pending.into_iter().enumerate() {
            if let Some(echo) = echo
                && self.verify_and_store_echo(j, &echo).send_ready()
            {
                response.send_ready = true;
            }
        }
        response
    }

    /// Private row, from the Dealer's private channel (change 15). It may
    /// arrive before the public Deal (it is stored), after it (it is checked
    /// now) or never. Only the first row counts.
    pub fn receive_private_row(&mut self, my_share: &PrivateMessage) -> DealResponse {
        match &mut self.phase {
            DealPhase::Waiting { row, .. } => {
                if row.is_none() {
                    *row = Some(my_share.clone());
                }
                DealResponse::default()
            }
            DealPhase::Verified(d) if d.row == RowStatus::Missing => self.check_private_row(my_share),
            // Public Deal rejected, or a row already received: ignored.
            _ => DealResponse::default(),
        }
    }

    /// Checks the private row against the verified public Deal. If correct,
    /// hon_d: the own diagonal value enters V and the Echo messages are
    /// generated; and if V already reached the threshold (the row came after
    /// the Echo of the others), Ready is due now.
    fn check_private_row(&mut self, my_share: &PrivateMessage) -> DealResponse {
        let DealPhase::Verified(d) = &self.phase else { return DealResponse::default() };
        let w_row = self.private_row(d, my_share);
        let DealPhase::Verified(d) = &mut self.phase else { unreachable!() };
        d.row = if w_row.is_some() { RowStatus::Good } else { RowStatus::Bad };
        let Some(w_row) = w_row else { return DealResponse::default() };

        let i = self.my_index;
        // V starts with the participant's own diagonal sub-share.
        self.v.push(ValidPair { from_index: i, a_ji: my_share.a_i[i], b_ji: my_share.b_i[i] });
        let tree_a = MerkleTree::from_field(&my_share.a_i);
        let tree_b = MerkleTree::from_field(&my_share.b_i);
        // Exact mode: psi is public, so its tree is not needed (change 14).
        let tree_w = (!self.exact_mode()).then(|| MerkleTree::from_field(&w_row));
        let echoes = (0..self.n)
            .filter(|&j| j != i)
            .map(|j| {
                let echo = EchoMessage {
                    a_ij: my_share.a_i[j],
                    b_ij: my_share.b_i[j],
                    path_phi: tree_a.path(j),
                    path_r: tree_b.path(j),
                    path_psi: tree_w.as_ref().map(|tree| tree.path(j)),
                };
                (j, echo)
            })
            .collect();
        DealResponse { echoes, send_ready: self.echo_threshold_reached(true) }
    }

    /// Public part of the Deal: sizes, alpha (redoing the transcript with its
    /// OWN context) and the proximity proof. `None` if invalid.
    fn verify_public_deal(&self, bc: &BroadcastMessage) -> Option<VerifiedDeal> {
        let (n, t) = (self.n, self.threshold);
        if bc.c_phi_y.len() != n || bc.c_r_y.len() != n {
            return None;
        }
        let mut tr = start_avss_transcript(&self.ctx, n, t, self.domain.points());
        let alpha = derive_alpha(&mut tr, &bc.c_phi_y, &bc.c_r_y);
        let psi_check = match (self.ctx.proximity, &bc.proof) {
            (ProximityMode::Exact, ProximityProof::Exact { psi }) => {
                // psi must have EXACTLY degree <= t in X and in Y (change 10). In
                // coefficient form (change 14) that is the shape of the table:
                // nothing else to check.
                if !psi.has_square_shape(t) {
                    return None;
                }
                let x_i = self.domain.points()[self.my_index];
                PsiCheck::Exact {
                    row: self.domain.evaluate(&psi.row_at(x_i)).ok()?,
                    column: self.domain.evaluate(&psi.column_at(x_i)).ok()?,
                }
            }
            (ProximityMode::Fri, ProximityProof::Fri { c_psi_y, pi }) => {
                if c_psi_y.len() != n {
                    return None;
                }
                absorb_psi_commitments(&mut tr, c_psi_y);
                let queries = avss_fri_query_count(n, t).ok()?;
                if !fri_verify(pi, c_psi_y, n, t + 1, queries, &mut tr) {
                    return None;
                }
                PsiCheck::Fri { c_psi_y: c_psi_y.clone() }
            }
            // A Deal of the other mode is invalid (the system fixes the mode, not the Dealer).
            _ => return None,
        };
        Some(VerifiedDeal {
            alpha,
            c_phi_y: bc.c_phi_y.clone(),
            c_r_y: bc.c_r_y.clone(),
            psi: psi_check,
            row: RowStatus::Missing,
        })
    }

    /// Private row: a_i, b_i and a_i + alpha b_i match their commitments and, in
    /// FRI mode, a_i and b_i have degree <= t (stage 5). Returns the row
    /// w_i = a_i + alpha b_i if everything is correct.
    fn private_row(&self, d: &VerifiedDeal, my_share: &PrivateMessage) -> Option<Vec<F>> {
        let (n, i) = (self.n, self.my_index);
        if my_share.a_i.len() != n || my_share.b_i.len() != n {
            return None;
        }
        let w_row: Vec<F> = my_share.a_i.iter().zip(&my_share.b_i).map(|(&a, &b)| a + d.alpha * b).collect();
        let psi_ok = match &d.psi {
            PsiCheck::Exact { row, .. } => w_row == *row,
            PsiCheck::Fri { c_psi_y } => commit(&w_row) == c_psi_y[i],
        };
        if !psi_ok || commit(&my_share.a_i) != d.c_phi_y[i] || commit(&my_share.b_i) != d.c_r_y[i] {
            return None;
        }
        // Exact mode: the degree need not be checked (paper, Fig. 2 l.7).
        // FRI mode: the FRI only says that psi is CLOSE to the code.
        if !self.exact_mode()
            && !(rs_is_codeword_on_domain(&self.domain, &my_share.a_i, self.threshold)
                && rs_is_codeword_on_domain(&self.domain, &my_share.b_i, self.threshold))
        {
            return None;
        }
        Some(w_row)
    }

    // ----- Echo -----

    /// Echo from P_`sender` (the sender is given by the authenticated channel, stage 6).
    pub fn receive_echo(&mut self, sender: usize, echo: &EchoMessage) -> EchoResult {
        if sender >= self.n || sender == self.my_index || self.seen_echo[sender] {
            return EchoResult::Ignored;
        }
        match &mut self.phase {
            // Stage 6: an Echo can arrive before the Deal; one per sender is buffered.
            DealPhase::Waiting { pending, .. } => {
                if pending[sender].is_some() {
                    return EchoResult::Ignored;
                }
                pending[sender] = Some(echo.clone());
                EchoResult::Buffered
            }
            DealPhase::Rejected => EchoResult::Ignored,
            DealPhase::Verified(_) => self.verify_and_store_echo(sender, echo),
        }
    }

    /// The leaves must be at THIS participant's position within rows j of phi
    /// and r (change 2 and stage 4). The value of psi is checked against the
    /// public psi in exact mode (change 14) and through its path in FRI mode.
    fn verify_and_store_echo(&mut self, j: usize, echo: &EchoMessage) -> EchoResult {
        let DealPhase::Verified(d) = &self.phase else { return EchoResult::Ignored };
        let at = LeafPosition { index: self.my_index, n_leaves: self.n };
        let w_ji = echo.a_ij + d.alpha * echo.b_ij;
        let psi_ok = match (&d.psi, &echo.path_psi) {
            (PsiCheck::Exact { column, .. }, None) => w_ji == column[j],
            (PsiCheck::Fri { c_psi_y }, Some(path)) => verify_path(&c_psi_y[j], &hash_element(&w_ji), at, path),
            // An Echo in the format of the other mode.
            _ => false,
        };
        if !psi_ok
            || !verify_path(&d.c_r_y[j], &hash_element(&echo.b_ij), at, &echo.path_r)
            || !verify_path(&d.c_phi_y[j], &hash_element(&echo.a_ij), at, &echo.path_phi)
        {
            return EchoResult::Rejected;
        }
        let hon_d = d.hon_d();
        // Stage 6: the sender is marked as seen only when its Echo is valid.
        self.seen_echo[j] = true;
        self.v.push(ValidPair { from_index: j, a_ji: echo.a_ij, b_ji: echo.b_ij });
        EchoResult::Accepted { send_ready: self.echo_threshold_reached(hon_d) }
    }

    /// Ready through the Echo path (only once): hon_d and |V| >= 2t+1 in exact
    /// mode (paper) or |V| >= n - t in FRI mode (stage 5).
    fn echo_threshold_reached(&mut self, hon_d: bool) -> bool {
        let needed = if self.exact_mode() { 2 * self.threshold + 1 } else { self.n - self.threshold };
        if !self.ready_sent && hon_d && self.v.len() >= needed {
            self.ready_sent = true;
            return true;
        }
        false
    }

    // ----- Ready -----

    /// Counts each sender only once; true if, with t+1 Ready, its own must be
    /// sent.
    pub fn receive_ready(&mut self, from: usize) -> bool {
        if from >= self.n || self.rdy_counted[from] {
            return false;
        }
        self.rdy_counted[from] = true;
        self.ready_count += 1;
        if !self.ready_sent && self.ready_count > self.threshold {
            self.ready_sent = true;
            return true;
        }
        false
    }

    // ----- Reconstruction -----

    /// Share of the participant. Requires >= 2t+1 Ready.
    ///  - Exact mode (change 12): interpolates the first t+1 values of V.
    ///  - FRI mode (stage 5): decodes with ALL of V and only accepts f if it
    ///    agrees with >= 2t+1 values.
    ///
    /// `None` if there are not enough values yet (wait for more Echo).
    pub fn reconstruct(&self) -> Option<GetShareResult> {
        let t = self.threshold;
        if self.ready_count < 2 * t + 1 {
            return None;
        }
        let xs: Vec<F> = self.v.iter().map(|p| self.domain.points()[p.from_index]).collect();
        // Copies of the values in V: wiped on every way out (change 21).
        let phi_vals: Zeroizing<Vec<F>> = Zeroizing::new(self.v.iter().map(|p| p.a_ji).collect());
        let r_vals: Zeroizing<Vec<F>> = Zeroizing::new(self.v.iter().map(|p| p.b_ji).collect());
        if self.exact_mode() {
            if self.v.len() < t + 1 {
                return None;
            }
            return Some(GetShareResult {
                phi_share: Poly::interpolate(&xs[..=t], &phi_vals[..=t]),
                r_share: Poly::interpolate(&xs[..=t], &r_vals[..=t]),
            });
        }
        Some(GetShareResult {
            phi_share: rs_online_decode(&xs, &phi_vals, t, t)?,
            r_share: rs_online_decode(&xs, &r_vals, t, t)?,
        })
    }
}

#[cfg(test)]
mod tests {
    //! Stage 5 (FRI mode), first test of `tests/getshare_decoding.cpp`: it lives
    //! here because it sets the state of P_10 by hand (a Deal already
    //! "accepted"), which can only be done from inside the module: outside,
    //! only `receive_deal` can create the verified state.
    use super::*;
    use crate::primitives::field::{random_element, random_nonzero};
    use crate::primitives::matrix::Matrix;
    use crate::primitives::polynomial::{BivPoly, rand_biv_poly, rand_biv_poly_with_secret};

    const N: usize = 16;
    const T: usize = 3;

    fn ctx() -> AvssSessionContext {
        AvssSessionContext { session_id: b"decode".to_vec(), dealer_index: 0, proximity: ProximityMode::Fri }
    }

    fn grid(p: &BivPoly, x: &[F]) -> Matrix {
        Matrix::from_fn(N, N, |i, j| p.evaluate(x[i], x[j]))
    }

    fn column_poly(m: &Matrix, i: usize, x: &[F]) -> Poly {
        let ys: Vec<F> = (0..N).map(|j| m[(j, i)]).collect();
        Poly::interpolate(x, &ys)
    }

    fn echo_from_rows(from: usize, to: usize, a: &Matrix, b: &Matrix, w: &Matrix) -> EchoMessage {
        EchoMessage {
            a_ij: a[(from, to)],
            b_ij: b[(from, to)],
            path_phi: MerkleTree::from_field(a.row(from)).path(to),
            path_r: MerkleTree::from_field(b.row(from)).path(to),
            path_psi: Some(MerkleTree::from_field(w.row(from)).path(to)),
        }
    }

    /// Stage 5: in FRI mode a private row that is committed but has degree > t
    /// is rejected (hon_d = false); in exact mode it is not checked (paper,
    /// Fig. 2 l.7: the exact check of psi already prevents it). New test:
    /// mutation testing showed that removing this check made no test fail.
    #[test]
    fn private_row_degree_checked_only_in_fri_mode() {
        let rng = &mut rand::thread_rng();
        let x = Domain::new(N).unwrap().points().to_vec();
        let mut a = grid(&rand_biv_poly(T, rng), &x);
        let b = grid(&rand_biv_poly(T, rng), &x);
        let victim = 9;
        a[(victim, 3)] += random_nonzero(rng); // row of degree > t, but committed
        let alpha = random_nonzero(rng);
        let w = Matrix::from_fn(N, N, |i, j| a[(i, j)] + alpha * b[(i, j)]);
        let d = VerifiedDeal {
            alpha,
            c_phi_y: a.row_iter().map(commit).collect(),
            c_r_y: b.row_iter().map(commit).collect(),
            psi: PsiCheck::Fri { c_psi_y: w.row_iter().map(commit).collect() },
            row: RowStatus::Missing,
        };
        let msg = PrivateMessage { a_i: a.row(victim).to_vec(), b_i: b.row(victim).to_vec() };
        let fri = ParticipantState::new(victim, N, T, &ctx()).unwrap();
        assert!(fri.private_row(&d, &msg).is_none(), "FRI mode: row of degree > t rejected");
        // Exact mode: the row of psi that P_10 would have computed from a
        // public psi agreeing with this (wrong) row.
        let column: Vec<F> = (0..N).map(|j| w[(j, victim)]).collect();
        let d_exact = VerifiedDeal { psi: PsiCheck::Exact { row: w.row(victim).to_vec(), column }, ..d.clone() };
        let exact_ctx = AvssSessionContext { proximity: ProximityMode::Exact, ..ctx() };
        let exact = ParticipantState::new(victim, N, T, &exact_ctx).unwrap();
        assert!(exact.private_row(&d_exact, &msg).is_some(), "exact mode: the degree is not checked (as in the paper)");
        let good = PrivateMessage { a_i: a.row(0).to_vec(), b_i: b.row(0).to_vec() };
        let p0 = ParticipantState::new(0, N, T, &ctx()).unwrap();
        assert!(p0.private_row(&d, &good).is_some(), "control: a correct row is accepted");
    }

    #[test]
    fn corrupt_rows_are_decoded() {
        let rng = &mut rand::thread_rng();
        let x = Domain::new(N).unwrap().points().to_vec();
        let phi = rand_biv_poly_with_secret(T, random_element(rng), rng);
        let r = rand_biv_poly(T, rng);
        let (a_true, b) = (grid(&phi, &x), grid(&r, &x));
        let victim = 9;
        // Dealer colluding with P_1..P_3: one wrong (committed) value in their rows, column of P_10.
        let mut a = a_true.clone();
        for j in 0..T {
            a[(j, victim)] += random_nonzero(rng);
        }
        let c_phi_y: Vec<Commitment> = a.row_iter().map(commit).collect();
        let c_r_y: Vec<Commitment> = b.row_iter().map(commit).collect();
        let mut tr = start_avss_transcript(&ctx(), N, T, &x);
        let alpha = derive_alpha(&mut tr, &c_phi_y, &c_r_y);
        let w = Matrix::from_fn(N, N, |i, j| a[(i, j)] + alpha * b[(i, j)]);
        let c_psi_y: Vec<Commitment> = w.row_iter().map(commit).collect();

        // State of P_10 after accepting the Deal (its row is correct); the FRI is assumed to have passed.
        let mut p = ParticipantState::new(victim, N, T, &ctx()).unwrap();
        p.phase = DealPhase::Verified(VerifiedDeal {
            alpha,
            c_phi_y,
            c_r_y,
            psi: PsiCheck::Fri { c_psi_y },
            row: RowStatus::Good,
        });
        p.v.push(ValidPair { from_index: victim, a_ji: a[(victim, victim)], b_ji: b[(victim, victim)] });
        for s in 0..=2 * T {
            p.receive_ready(s);
        }

        let all_accepted = (0..T)
            .all(|j| matches!(p.receive_echo(j, &echo_from_rows(j, victim, &a, &b, &w)), EchoResult::Accepted { .. }));
        assert!(all_accepted, "the 3 Echo messages with a wrong value pass the Merkle paths (they are committed)");

        // Control: interpolating the first t+1 values of V gives a WRONG share.
        let xs: Vec<F> = p.v.iter().map(|q| x[q.from_index]).collect();
        let ys: Vec<F> = p.v.iter().map(|q| q.a_ji).collect();
        assert_ne!(Poly::interpolate(&xs[..=T], &ys[..=T]), column_poly(&a_true, victim, &x));
        assert!(p.reconstruct().is_none(), "with 1 own + 3 wrong values, reconstruct waits");

        let mut decoded_at = 0;
        for j in T..N {
            if j == victim {
                continue;
            }
            p.receive_echo(j, &echo_from_rows(j, victim, &a, &b, &w));
            if let Some(res) = p.reconstruct() {
                if decoded_at == 0 {
                    decoded_at = p.v.len();
                }
                assert_eq!(res.phi_share, column_poly(&a_true, victim, &x));
                assert_eq!(res.r_share, column_poly(&b, victim, &x));
            }
        }
        assert_eq!(decoded_at, 3 * T + 1, "decodes as soon as there are 2t+1 = 7 correct values (|V| = 10)");
    }
}
