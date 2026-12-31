//! Simulator of a complete AVSS instance (Deal, Echo, Ready, GetShare) over
//! the simulated network (change 15), with fault injection: the corrupt
//! parties are an adversary and the delivery order is a scheduler.

use std::fmt;

use rand::{CryptoRng, RngCore};

use crate::primitives::domain::interpolate_at_zero;
use crate::primitives::field::{F, random_element};
use crate::primitives::hygiene::secret_type;
use crate::primitives::system_parameters::{SYSTEM_PARTICIPANTS, SYSTEM_PRIME_DECIMAL, SYSTEM_THRESHOLD};
use crate::protocol::avss::deal::{AvssSessionContext, default_proximity_mode};
use crate::protocol::avss::getshare::min_participants;
use crate::simulator::{Fifo, PlanAdversary, PropertyViolation, Scheduler, Simulation, Slow};

/// Simulation faults for testing. Party identifiers are 1-based. Since change
/// 15 they are played by a [`PlanAdversary`]: the parties that send faulty
/// messages are corrupt, and the AVSS code verifies what it receives with no
/// shortcuts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AvssFaultPlan {
    pub corrupt_dealer_proximity_proof: bool,
    pub echo_withholders: Vec<usize>,
    pub forged_echo_senders: Vec<usize>,
    pub equivocating_echo_senders: Vec<usize>,
    pub premature_ready_senders: Vec<usize>,
    pub duplicate_ready_senders: Vec<usize>,
    /// Stage 6. The Dealer sends these parties a private row that is not the
    /// committed one (they end with hon_d = 0 and get their share from the Echo messages).
    pub bad_row_receivers: Vec<usize>,
    /// Change 15. The Dealer never sends these parties their private row.
    pub missing_row_receivers: Vec<usize>,
    /// Change 16. The Dealer never sends these parties the public part: with
    /// Bracha they ask for it to those that sent its Echo.
    pub missing_public_receivers: Vec<usize>,
    /// Change 16. The Dealer deals twice: one version for P_1..P_{n/2}, the
    /// other for the rest; its corrupt helpers back the second one.
    pub equivocating_dealer: bool,
    /// Stage 6. Slow parties: since change 15, the `Slow` scheduler delivers
    /// nothing to or from them while anything else is pending (so they get
    /// the Deal after the Echo of the others).
    pub late_deal_receivers: Vec<usize>,
}

/// Shares of the n parties (the AVSS finished and t+1 of them give the secret).
///
/// In C++ `AVSSResult` carried `success`, `error`,
/// `reconstruction_matches_secret` and `shares` at once (with empty shares on
/// failure). Here success is `Ok(AvssOutput)` and failure `Err(AvssError)`:
/// there are no meaningless combinations.
/// Never printed, wiped when dropped (change 21).
#[derive(Clone, PartialEq, Eq)]
pub struct AvssOutput {
    pub shares: Vec<F>,
    /// The value the shares open: the Dealer's secret if the Dealer is
    /// honest. A corrupt Dealer may have shared another one (change 16: an
    /// equivocating Dealer shares the version the broadcast delivered).
    pub secret: F,
}

secret_type!(AvssOutput { wipe: [shares, secret], show: [] });

/// Why the AVSS stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AvssError {
    InvalidParameters(String),
    /// P_party (1-based) rejected the public Deal.
    DealerRejected {
        party: usize,
    },
    GetShareIncomplete {
        party: usize,
    },
    ReconstructionMismatch,
}

impl fmt::Display for AvssError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AvssError::InvalidParameters(e) => write!(f, "Invalid AVSS parameters: {e}"),
            AvssError::DealerRejected { party } => write!(
                f,
                "Dealer rejected by participant P_{party} during Deal verification (proximity proof or public data)."
            ),
            AvssError::GetShareIncomplete { party } => write!(
                f,
                "AVSS stopped: participant P_{party} could not complete GetShare (insufficient verified Echo/Ready messages)."
            ),
            AvssError::ReconstructionMismatch => {
                write!(f, "AVSS stopped: reconstructed dealer secret does not match the sampled secret.")
            }
        }
    }
}

impl std::error::Error for AvssError {}

/// Random 16-byte session identifier.
pub fn new_session_id<R: RngCore + CryptoRng>(rng: &mut R) -> Vec<u8> {
    let mut id = vec![0u8; 16];
    rng.fill_bytes(&mut id);
    id
}

/// Complete instance with a random secret, a new session and Dealer P_1.
pub fn run_avss<R: RngCore + CryptoRng>(rng: &mut R) -> Result<AvssOutput, AvssError> {
    narrate!("[AVSS] Dealer samples a random secret in the fixed field (value kept private).");
    let ctx = AvssSessionContext {
        session_id: new_session_id(rng),
        dealer_index: 0,
        proximity: default_proximity_mode(SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD),
    };
    let secret = random_element(rng);
    run_avss_with_secret(secret, &ctx, &AvssFaultPlan::default(), rng)
}

/// AVSS with the secret of a given Dealer, within session `ctx`. The
/// network delivers in sending order (`Fifo`), with the parties of
/// `late_deal_receivers` slowed down.
pub fn run_avss_with_secret<R: RngCore + CryptoRng>(
    dealer_secret: F,
    ctx: &AvssSessionContext,
    faults: &AvssFaultPlan,
    rng: &mut R,
) -> Result<AvssOutput, AvssError> {
    let late: Vec<usize> = faults.late_deal_receivers.iter().filter(|&&id| id >= 1).map(|id| id - 1).collect();
    if late.is_empty() {
        run_avss_scheduled(dealer_secret, ctx, faults, &mut Fifo, rng)
    } else {
        run_avss_scheduled(dealer_secret, ctx, faults, &mut Slow::new(late, Fifo), rng)
    }
}

/// The same with any delivery order. `late_deal_receivers` is not used:
/// the scheduler decides who is slow.
pub fn run_avss_scheduled<R: RngCore + CryptoRng>(
    dealer_secret: F,
    ctx: &AvssSessionContext,
    faults: &AvssFaultPlan,
    scheduler: &mut dyn Scheduler,
    rng: &mut R,
) -> Result<AvssOutput, AvssError> {
    let (n, t, dealer) = (SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD, ctx.dealer_index);
    let invalid = |e: crate::Error| AvssError::InvalidParameters(e.to_string());
    if n < min_participants(t, ctx.proximity) {
        return Err(AvssError::InvalidParameters("n too small for this mode".into()));
    }
    narrate!("[AVSS] Field ready: p={SYSTEM_PRIME_DECIMAL}, n={n}, t={t}.");
    narrate!("[AVSS] Network scheduler: {scheduler:?}.");

    let mut adversary = PlanAdversary::for_avss(faults, dealer);
    let mut sim = Simulation::new(n, t, scheduler, &mut adversary).map_err(invalid)?;
    narrate!("[AVSS] Deal: constructing polynomials, commitments, {} proximity proof, and messages.", ctx.proximity);
    sim.start_instance(dealer_secret, ctx, rng).map_err(invalid)?;
    sim.open();
    narrate!("[AVSS] Public Deal and private rows sent; delivering messages until the network is empty.");
    sim.run_to_end();
    narrate!("[AVSS] Network empty after {} deliveries: {}.", sim.deliveries(), sim.traffic());
    if let Some(summary) = sim.adversary_summary() {
        narrate!("[AVSS fault] Corrupt parties: {summary}.");
    }

    let part = |p: usize| sim.participant(dealer, p).expect("instance started");
    if let Some(p) = (0..n).find(|&p| !part(p).deal_verified()) {
        narrate!("[AVSS] P_{} rejected the Dealer's Deal during verification.", p + 1);
        return Err(AvssError::DealerRejected { party: p + 1 });
    }
    for p in (0..n).filter(|&p| !part(p).hon_d()) {
        let why = if part(p).private_row_received() { "wrong" } else { "never arrived" };
        narrate!(
            "[AVSS] P_{}: private row {why} (hon_d = 0); it sent no Echo and took its share from the others' Echo.",
            p + 1
        );
    }
    let mut shares = Vec::with_capacity(n);
    for p in 0..n {
        let share = sim.share(dealer, p).ok_or(AvssError::GetShareIncomplete { party: p + 1 })?;
        shares.push(share);
    }
    narrate!("[AVSS] All {n} participants derived their private AVSS share.");

    // Local checks of the simulator: completeness, agreement and coherence
    // over the honest parties, and t+1 shares open the Dealer secret.
    match sim.check_instance(dealer) {
        Ok(_) => {}
        Err(PropertyViolation::Agreement { party, .. } | PropertyViolation::Completeness { party, .. }) => {
            return Err(AvssError::GetShareIncomplete { party });
        }
        Err(_) => return Err(AvssError::ReconstructionMismatch),
    }
    let secret = interpolate_at_zero(&sim.x_coords()[..=t], &shares[..=t]);
    if sim.is_honest(dealer) && secret != dealer_secret {
        return Err(AvssError::ReconstructionMismatch);
    }
    narrate!("[AVSS] Local consistency check passed: t+1 shares recover the shared secret.");
    Ok(AvssOutput { shares, secret })
}
