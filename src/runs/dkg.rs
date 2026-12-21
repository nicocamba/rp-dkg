//! Two DKGs over the AVSS:
//!
//! - [`run_dkg`], sequential (the one of the document): one AVSS after the
//!   other until t+1 Dealers are accepted. The simulator, which sees
//!   everything, decides which Dealers count.
//! - [`run_dkg_parallel`] (change 15): the n AVSS run at the same time on one
//!   network and the parties agree on the list Q of Dealers that count. Since
//!   change 17 the agreement is the signature-free consensus
//!   ([`Agreement::Consensus`], by default); the ideal oracle of change 15
//!   ([`Agreement::Oracle`]) stays for comparison. Each party adds up its
//!   shares from the Dealers of Q.
//!
//! The global share of each party is the sum of its shares from the Dealers
//! that count.

use std::fmt;

use rand::{CryptoRng, RngCore};

use crate::primitives::domain::{interpolate_at_zero, make_evaluation_points};
use crate::primitives::field::{F, random_element};
use crate::primitives::hygiene::secret_type;
use crate::primitives::reed_solomon::rs_is_codeword;
use crate::primitives::system_parameters::{SYSTEM_PARTICIPANTS, SYSTEM_PRIME_DECIMAL, SYSTEM_THRESHOLD};
use crate::protocol::agreement::Timing;
use crate::protocol::avss::deal::{AvssSessionContext, ProximityMode};
use crate::runs::avss::{AvssFaultPlan, new_session_id, run_avss_with_secret};
use crate::simulator::{ConsensusFaults, DealerFaults, Links, PlanAdversary, Scheduler, Simulation, Traffic};

/// DKG scenario: Dealer and/or AVSS sender faults (1-based ids).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DkgFaultPlan {
    pub byzantine_party_ids: Vec<usize>,
    pub dealers_with_invalid_proof: Vec<usize>,
    /// Stage 6: Dealers that send a bad private row to the parties in
    /// `avss_participant_faults.bad_row_receivers`, and no row (change 15) or
    /// no public part (change 16) to those in `missing_row_receivers` /
    /// `missing_public_receivers` (the other Dealers do not).
    pub dealers_sending_bad_rows: Vec<usize>,
    /// Change 16: Dealers that send different public Deals to each half.
    pub equivocating_dealers: Vec<usize>,
    /// Change 17: parties that send nothing in the consensus.
    pub consensus_silent: Vec<usize>,
    /// Change 17: parties that send a forged Q to half of the parties in the consensus.
    pub consensus_equivocating: Vec<usize>,
    pub avss_participant_faults: AvssFaultPlan,
}

/// The shares are never printed and are wiped when dropped (change 21).
#[derive(Clone, PartialEq, Eq)]
pub struct DkgOutput {
    pub accepted_dealers: Vec<usize>,
    pub rejected_dealers: Vec<usize>,
    pub global_shares: Vec<F>,
}

secret_type!(DkgOutput { wipe: [global_shares], show: [accepted_dealers, rejected_dealers] });

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DkgError {
    NotEnoughDealers {
        accepted: Vec<usize>,
        rejected: Vec<usize>,
    },
    NotEnoughHonestParties,
    InconsistentHonestShares,
    ReconstructionMismatch,
    /// Parallel DKG: an honest party (1-based) received Q but is missing the
    /// share of a Dealer of Q at the end of the run (AVSS agreement broken).
    HonestPartyStuck {
        party: usize,
        dealer: usize,
    },
    /// Consensus: an honest party (1-based) did not decide before the step limit.
    NoDecision {
        party: usize,
    },
    /// Consensus: two honest parties decided different lists (safety broken).
    Disagreement,
}

impl fmt::Display for DkgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DkgError::NotEnoughDealers { .. } => "DKG stopped: fewer than t+1 Dealers completed AVSS.",
            DkgError::NotEnoughHonestParties => {
                "DKG stopped: fewer than t+1 modeled honest parties remain for verification."
            }
            DkgError::InconsistentHonestShares => {
                "DKG stopped: honest global shares are not on one degree-t polynomial."
            }
            DkgError::ReconstructionMismatch => {
                "DKG stopped: global shares do not reconstruct the sum of dealer secrets."
            }
            DkgError::HonestPartyStuck { .. } => "DKG stopped: an honest party never got its share from a Dealer of Q.",
            DkgError::NoDecision { .. } => "DKG stopped: an honest party did not decide Q.",
            DkgError::Disagreement => "DKG stopped: honest parties decided different lists Q.",
        })
    }
}

impl std::error::Error for DkgError {}

pub fn run_dkg<R: RngCore + CryptoRng>(
    faults: &DkgFaultPlan,
    mode: ProximityMode,
    rng: &mut R,
) -> Result<DkgOutput, DkgError> {
    let (n, t) = (SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD);
    narrate!("[DKG] System parameters: n={n}, t={t}, p={SYSTEM_PRIME_DECIMAL}");
    let x_coords = make_evaluation_points(n).expect("n is a power of two");
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut global_shares = vec![F::from(0u64); n];
    let mut global_secret = F::from(0u64);
    // Each AVSS is bound to this session and to its Dealer.
    let session_id = new_session_id(rng);
    let needed = t + 1;
    narrate!("[DKG] Need {needed} accepted Dealers (t+1) before forming the global key.");

    for dealer in 0..n {
        if accepted.len() >= needed {
            break;
        }
        let id = dealer + 1;
        narrate!("\n[DKG] P_{id} becomes a Dealer and samples s_i in F_p (value kept private).");
        let dealer_secret = random_element(rng);
        narrate!("[DKG] Starting the complete AVSS instance for P_{id}.");
        let mut avss_faults = faults.avss_participant_faults.clone();
        avss_faults.corrupt_dealer_proximity_proof |= faults.dealers_with_invalid_proof.contains(&id);
        avss_faults.equivocating_dealer |= faults.equivocating_dealers.contains(&id);
        if !faults.dealers_sending_bad_rows.contains(&id) {
            avss_faults.bad_row_receivers.clear();
            avss_faults.missing_row_receivers.clear();
            avss_faults.missing_public_receivers.clear();
        }
        let ctx = AvssSessionContext { session_id: session_id.clone(), dealer_index: dealer, proximity: mode };
        match run_avss_with_secret(dealer_secret, &ctx, &avss_faults, rng) {
            Ok(out) if out.shares.len() == n => {
                accepted.push(id);
                global_secret += out.secret;
                for (g, s) in global_shares.iter_mut().zip(&out.shares) {
                    *g += s;
                }
                narrate!(
                    "[DKG] P_{id} accepted ({}/{needed}). Added s_i to the hidden global-secret check\n       and added its AVSS share to every party's running sum.",
                    accepted.len()
                );
            }
            Ok(_) | Err(_) => {
                rejected.push(id);
                narrate!("[DKG] P_{id} is not counted: its AVSS did not return n shares.");
            }
        }
    }

    if accepted.len() < needed {
        narrate!("[DKG] Abort: the required t+1 accepted Dealers were not reached.");
        return Err(DkgError::NotEnoughDealers { accepted, rejected });
    }
    narrate!(
        "\n[DKG] Quorum reached. Each party now holds the sum of its shares\n       from the accepted Dealers; stopping the Dealer loop."
    );

    // The test oracle only uses shares of parties declared honest.
    let (honest_x, honest_shares): (Vec<F>, Vec<F>) = (0..n)
        .filter(|p| !faults.byzantine_party_ids.contains(&(p + 1)))
        .map(|p| (x_coords[p], global_shares[p]))
        .unzip();
    if honest_shares.len() < t + 1 {
        narrate!("[DKG] Verification cannot run: fewer than t+1 honest shares.");
        return Err(DkgError::NotEnoughHonestParties);
    }
    // Stage 6: ALL the honest shares on a single polynomial of degree t.
    if !rs_is_codeword(&honest_x, &honest_shares, t).unwrap_or(false) {
        narrate!("[DKG] Verification failed: honest global shares are inconsistent.");
        return Err(DkgError::InconsistentHonestShares);
    }
    narrate!("[DKG] All {} honest global shares lie on one degree-t polynomial.", honest_shares.len());
    narrate!("[DKG] Interpolating t+1 global shares from modeled honest parties at x=0.");
    if interpolate_at_zero(&honest_x[..=t], &honest_shares[..=t]) != global_secret {
        narrate!("[DKG] Verification failed: reconstruction differs from sum_i s_i.");
        return Err(DkgError::ReconstructionMismatch);
    }
    narrate!("[DKG] Verification passed: reconstructed secret equals sum_i s_i.");
    Ok(DkgOutput { accepted_dealers: accepted, rejected_dealers: rejected, global_shares })
}

/// When the ideal agreement decides Q. Either way Q is the same for every
/// party, has at least n - t Dealers, and only holds Dealers whose AVSS has
/// already finished for at least one honest party: exactly what an ACS
/// guarantees, and nothing more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgreementPolicy {
    /// As soon as n - t AVSS have finished for some honest party: Q is those.
    /// Many honest parties do not have those shares yet when Q reaches them,
    /// so they must wait for them (the tightest race).
    Earliest,
    /// When the network has nothing left: Q is every AVSS that finished
    /// (corrupt Dealers that completed included).
    Latest,
}

/// How the parties agree on Q in the parallel DKG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agreement {
    /// The ideal oracle of change 15, deciding at `policy`.
    Oracle(AgreementPolicy),
    /// The signature-free consensus of change 17 (UAC), with these timers.
    Consensus(Timing),
}

impl Default for Agreement {
    fn default() -> Self {
        Agreement::Consensus(Timing::default())
    }
}

/// A run with the consensus stops after this many events (a guard: with a
/// scheduler that never lets the network become synchronous the consensus
/// may run forever, as FLP says it must be possible).
pub const MAX_EVENTS: usize = 3_000_000;

/// Result of the parallel DKG. The shares are never printed and are wiped
/// when dropped (change 21).
#[derive(Clone, PartialEq, Eq)]
pub struct ParallelDkgOutput {
    /// Q: the Dealers (1-based) agreed by the oracle.
    pub agreed_dealers: Vec<usize>,
    /// Global share of each party: the sum of its shares from the Dealers
    /// of Q. `None` only for a corrupt party that did not get them all.
    pub global_shares: Vec<Option<F>>,
    /// Messages delivered in the whole run.
    pub deliveries: usize,
    pub traffic: Traffic,
    /// Consensus: the view whose UAC committed Q at each party (`None`: decided
    /// through the `Decided` messages, or the oracle).
    pub decision_views: Vec<Option<u64>>,
    /// Virtual time at the end of the run.
    pub end_time: u64,
}

secret_type!(ParallelDkgOutput {
    wipe: [global_shares],
    show: [agreed_dealers, deliveries, traffic, decision_views, end_time]
});

/// Parallel DKG (change 15). The n AVSS start at the same time; `scheduler`
/// chooses the delivery order and `agreement` how Q is agreed. Faults as in
/// [`run_dkg`]; here `late_deal_receivers` is not used: the scheduler decides
/// who is slow (for example `Slow`).
pub fn run_dkg_parallel<R: RngCore + CryptoRng>(
    faults: &DkgFaultPlan,
    mode: ProximityMode,
    scheduler: &mut dyn Scheduler,
    agreement: Agreement,
    rng: &mut R,
) -> Result<ParallelDkgOutput, DkgError> {
    run_parallel(faults, mode, scheduler, agreement, None, rng).0
}

/// [`run_dkg_parallel`] with every message sealed by the channels of
/// `links` (change 20). The links come back at the end, whatever the
/// result, so their channels can be ratcheted for the next DKG.
pub fn run_dkg_parallel_sealed<R: RngCore + CryptoRng>(
    faults: &DkgFaultPlan,
    mode: ProximityMode,
    scheduler: &mut dyn Scheduler,
    agreement: Agreement,
    links: Links,
    rng: &mut R,
) -> (Result<ParallelDkgOutput, DkgError>, Links) {
    let (result, links) = run_parallel(faults, mode, scheduler, agreement, Some(links), rng);
    (result, links.expect("the simulation keeps the links it was given"))
}

fn run_parallel<R: RngCore + CryptoRng>(
    faults: &DkgFaultPlan,
    mode: ProximityMode,
    scheduler: &mut dyn Scheduler,
    agreement: Agreement,
    links: Option<Links>,
    rng: &mut R,
) -> (Result<ParallelDkgOutput, DkgError>, Option<Links>) {
    let (n, t) = (SYSTEM_PARTICIPANTS, SYSTEM_THRESHOLD);
    let zero_based = |ids: &[usize]| ids.iter().filter(|&&id| id >= 1).map(|id| id - 1).collect::<Vec<_>>();
    let dealers = DealerFaults {
        invalid_proof: zero_based(&faults.dealers_with_invalid_proof),
        bad_rows: zero_based(&faults.dealers_sending_bad_rows),
        equivocating: zero_based(&faults.equivocating_dealers),
    };
    let consensus_faults = ConsensusFaults {
        silent: zero_based(&faults.consensus_silent),
        equivocating: zero_based(&faults.consensus_equivocating),
    };
    let mut adversary =
        PlanAdversary::new(&faults.avss_participant_faults, &dealers, &zero_based(&faults.byzantine_party_ids))
            .with_consensus_faults(n, &consensus_faults);
    let mut sim = Simulation::new(n, t, scheduler, &mut adversary).expect("n is a power of two");
    if let Agreement::Consensus(timing) = agreement {
        sim = sim.with_consensus(timing).expect("n >= 3t+1");
    }
    if let Some(links) = links {
        sim = sim.with_links(links);
    }
    let result = drive_parallel(&mut sim, mode, agreement, rng);
    (result, sim.take_links())
}

fn drive_parallel<R: RngCore + CryptoRng>(
    sim: &mut Simulation<'_>,
    mode: ProximityMode,
    agreement: Agreement,
    rng: &mut R,
) -> Result<ParallelDkgOutput, DkgError> {
    let (n, t) = (sim.n(), sim.threshold());
    let sealed = if sim.links().is_some() { "sealed channels" } else { "ideal channels" };
    narrate!("[DKG-par] n={n}, t={t}, {mode} mode, {sealed}: all {n} AVSS start at once; agreement: {agreement:?}.");
    let session_id = new_session_id(rng);
    for dealer in 0..n {
        let ctx = AvssSessionContext { session_id: session_id.clone(), dealer_index: dealer, proximity: mode };
        sim.start_instance(random_element(rng), &ctx, rng).expect("valid system parameters");
    }
    sim.open();

    let needed = n - t;
    let q: Vec<usize> = match agreement {
        Agreement::Oracle(policy) => {
            let mut q: Option<Vec<usize>> = None;
            loop {
                if q.is_none() {
                    let done = sim.finished_somewhere();
                    let time = match policy {
                        AgreementPolicy::Earliest => true,
                        AgreementPolicy::Latest => sim.is_idle(),
                    };
                    if time && done.len() >= needed {
                        narrate!(
                            "[DKG-par] Oracle decides Q after {} deliveries: {} Dealers.",
                            sim.deliveries(),
                            done.len()
                        );
                        sim.hand_out_agreement(done.clone());
                        q = Some(done);
                    }
                }
                if !sim.step() {
                    break;
                }
            }
            match q {
                Some(q) => q,
                None => {
                    let done = sim.finished_somewhere();
                    narrate!("[DKG-par] Abort: only {} AVSS finished, the oracle needs {needed}.", done.len());
                    let accepted: Vec<usize> = done.iter().map(|d| d + 1).collect();
                    let rejected = (1..=n).filter(|id| !accepted.contains(id)).collect();
                    return Err(DkgError::NotEnoughDealers { accepted, rejected });
                }
            }
        }
        Agreement::Consensus(_) => {
            let mut events = 0;
            while events < MAX_EVENTS && sim.step() {
                events += 1;
            }
            let honest = sim.honest_parties();
            if let Some(&p) = honest.iter().find(|&&p| sim.agreed(p).is_none()) {
                narrate!("[DKG-par] P_{} did not decide Q ({} events, time {}).", p + 1, events, sim.now());
                return Err(DkgError::NoDecision { party: p + 1 });
            }
            let first = sim.agreed(honest[0]).expect("checked").to_vec();
            if honest.iter().any(|&p| sim.agreed(p) != Some(first.as_slice())) {
                narrate!("[DKG-par] Safety broken: honest parties decided different lists.");
                return Err(DkgError::Disagreement);
            }
            let views: Vec<String> = honest
                .iter()
                .filter_map(|&p| sim.consensus(p).and_then(|c| c.decided_view()))
                .map(|v| v.to_string())
                .collect();
            narrate!(
                "[DKG-par] Consensus decided Q ({} Dealers) at time {}; committed in views [{}]; {} consensus messages.",
                first.len(),
                sim.now(),
                views.join(", "),
                sim.traffic().consensus().messages
            );
            first
        }
    };
    narrate!("[DKG-par] Network empty after {} deliveries: {}.", sim.deliveries(), sim.traffic());
    if let Some(summary) = sim.adversary_summary() {
        narrate!("[DKG-par] Corrupt parties: {summary}.");
    }

    // Each party adds up its shares from the Dealers of Q, once it has Q and all of them.
    let global_shares: Vec<Option<F>> = (0..n)
        .map(|p| {
            sim.agreed(p)?;
            q.iter().map(|&d| sim.share(d, p)).sum::<Option<F>>()
        })
        .collect();
    let honest = sim.honest_parties();
    for &p in &honest {
        if let Some(&d) = q.iter().find(|&&d| sim.share(d, p).is_none()) {
            narrate!("[DKG-par] P_{} is missing its share from P_{}.", p + 1, d + 1);
            return Err(DkgError::HonestPartyStuck { party: p + 1, dealer: d + 1 });
        }
    }
    let (honest_x, honest_shares): (Vec<F>, Vec<F>) =
        honest.iter().map(|&p| (sim.x_coords()[p], global_shares[p].expect("checked above"))).unzip();
    if honest_shares.len() < t + 1 {
        return Err(DkgError::NotEnoughHonestParties);
    }
    if !rs_is_codeword(&honest_x, &honest_shares, t).unwrap_or(false) {
        narrate!("[DKG-par] Verification failed: honest global shares are inconsistent.");
        return Err(DkgError::InconsistentHonestShares);
    }
    // An honest Dealer's secret is the one it sampled; a corrupt Dealer's is
    // whatever its honest shares open (an equivocating one may have shared
    // another polynomial).
    let global_secret: F = q
        .iter()
        .map(|&d| if sim.is_honest(d) { sim.secret(d) } else { sim.shared_value(d) })
        .map(|v| v.expect("every Dealer of Q finished for every honest party"))
        .sum();
    if interpolate_at_zero(&honest_x[..=t], &honest_shares[..=t]) != global_secret {
        narrate!("[DKG-par] Verification failed: reconstruction differs from the sum over Q.");
        return Err(DkgError::ReconstructionMismatch);
    }
    let agreed_dealers: Vec<usize> = q.iter().map(|d| d + 1).collect();
    narrate!(
        "[DKG-par] Verification passed: the {} honest global shares lie on one degree-t polynomial\n          whose value at 0 is the sum of the secrets of Q = {agreed_dealers:?}.",
        honest_shares.len()
    );
    Ok(ParallelDkgOutput {
        agreed_dealers,
        global_shares,
        deliveries: sim.deliveries(),
        traffic: sim.traffic().clone(),
        decision_views: (0..n).map(|p| sim.consensus(p).and_then(|c| c.decided_view())).collect(),
        end_time: sim.now(),
    })
}
