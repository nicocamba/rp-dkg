//! Schedulers: who decides the delivery order.
//!
//! All of them answer the same question: "of the pending messages, which one
//! is delivered now?". None of them can drop a message: the run only ends
//! when every message has been delivered.
//!
//! Timers (change 17): the untimed schedulers only see messages, and a timer
//! fires when no message is pending. `Random::with_early_timers` also picks
//! timers at random (timers that fire at any moment: the network is fully
//! asynchronous). `PartialSync` gives every event an arrival time: arbitrary
//! before GST, at most Δ after the sending time after GST.

use std::fmt;

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::network::{Envelope, Payload, Pending};

pub trait Scheduler: fmt::Debug {
    /// Position in `pending` (never empty) of the message to deliver now.
    fn pick(&mut self, pending: &Pending<'_>) -> usize;

    /// Whether `pick` also sees the timers. If not, a timer only fires when
    /// no message is pending (the earliest one first).
    fn controls_timers(&self) -> bool {
        false
    }

    /// Virtual time at which message `e` arrives. Untimed schedulers: when it
    /// was sent (the clock only moves with the timers).
    fn arrival_time(&mut self, e: &Envelope) -> u64 {
        e.sent_at
    }
}

fn position_by_seq(pending: &Pending<'_>, oldest: bool) -> usize {
    let it = (0..pending.len()).map(|k| (pending.seq(k), k));
    let found = if oldest { it.min() } else { it.max() };
    found.map_or(0, |(_, k)| k)
}

/// In sending order: the calm case, close to the old sequential simulator.
#[derive(Clone, Copy, Debug, Default)]
pub struct Fifo;

impl Scheduler for Fifo {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        position_by_seq(pending, true)
    }
}

/// The last message sent goes first: Ready before Echo, Echo before Deal.
#[derive(Clone, Copy, Debug, Default)]
pub struct Reverse;

impl Scheduler for Reverse {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        position_by_seq(pending, false)
    }
}

/// At random, from a seed: the same seed gives the same order.
#[derive(Clone, Debug)]
pub struct Random {
    seed: u64,
    rng: StdRng,
    early_timers: bool,
}

impl Random {
    pub fn new(seed: u64) -> Self {
        Random { seed, rng: StdRng::seed_from_u64(seed), early_timers: false }
    }

    /// The timers are picked at random with the messages: a timeout may
    /// expire before any message arrives (full asynchrony, as before GST).
    pub fn with_early_timers(seed: u64) -> Self {
        Random { early_timers: true, ..Random::new(seed) }
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }
}

impl Scheduler for Random {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        self.rng.gen_range(0..pending.len())
    }

    fn controls_timers(&self) -> bool {
        self.early_timers
    }
}

/// Slow parties: nothing to or from them is delivered while anything else
/// is pending. They finish long after the others. Among the messages it may
/// deliver, `inner` chooses.
#[derive(Clone, Debug)]
pub struct Slow<S> {
    slow: Vec<usize>,
    inner: S,
}

impl<S: Scheduler> Slow<S> {
    /// `slow`: 0-based indices.
    pub fn new(slow: Vec<usize>, inner: S) -> Self {
        Slow { slow, inner }
    }

    fn touches_slow(&self, e: &Envelope) -> bool {
        self.slow.contains(&e.from) || self.slow.contains(&e.to)
    }
}

impl<S: Scheduler> Scheduler for Slow<S> {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        let fast: Vec<usize> = (0..pending.len()).filter(|&k| !self.touches_slow(pending.get(k))).collect();
        if fast.is_empty() || fast.len() == pending.len() {
            return self.inner.pick(pending);
        }
        let seqs: Vec<u64> = fast.iter().map(|&k| pending.seq(k)).collect();
        fast[self.inner.pick(&pending.restricted(&seqs))]
    }
}

/// Partial synchrony (change 17): every event has an arrival time and the
/// earliest is delivered.
///
/// - A message sent at or after GST arrives within Δ: at a random time in
///   (sent, sent + Δ].
/// - A message sent before GST arrives at a random time up to GST + Δ; if it
///   comes from or goes to a `partitioned` party, not before GST.
/// - A timer fires at its time.
///
/// The arrival time of a message is a hash of the seed and its `seq`, so a
/// seed always gives the same run.
#[derive(Clone, Debug)]
pub struct PartialSync {
    seed: u64,
    gst: u64,
    delta: u64,
    partitioned: Vec<usize>,
}

impl PartialSync {
    pub fn new(seed: u64, gst: u64, delta: u64) -> Self {
        PartialSync { seed, gst, delta: delta.max(1), partitioned: Vec::new() }
    }

    /// Cut these parties (0-based) off until GST.
    pub fn with_partition(mut self, parties: Vec<usize>) -> Self {
        self.partitioned = parties;
        self
    }

    pub fn seed(&self) -> u64 {
        self.seed
    }

    fn due(&self, e: &Envelope) -> u64 {
        if let Payload::Timer(t) = &e.payload {
            return t.fire_at;
        }
        let r = splitmix(self.seed ^ e.seq.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        if e.sent_at >= self.gst {
            e.sent_at + 1 + r % self.delta
        } else if self.partitioned.contains(&e.from) || self.partitioned.contains(&e.to) {
            self.gst + 1 + r % self.delta
        } else {
            e.sent_at + 1 + r % (self.gst + self.delta - e.sent_at)
        }
    }
}

fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl Scheduler for PartialSync {
    fn pick(&mut self, pending: &Pending<'_>) -> usize {
        (0..pending.len()).min_by_key(|&k| (self.due(pending.get(k)), pending.seq(k))).unwrap_or(0)
    }

    fn controls_timers(&self) -> bool {
        true
    }

    fn arrival_time(&mut self, e: &Envelope) -> u64 {
        self.due(e)
    }
}
