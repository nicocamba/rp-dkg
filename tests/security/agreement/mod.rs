mod Active;
mod Decided;
mod Propose;
mod Safety;
mod Uac;

use dkg_avss::protocol::agreement::{Consensus, Message, Output, Timer, TimerKind, Timing, UacMessage};

pub const N: usize = 16;
pub const F: usize = 3;
/// The party under attack (P10).
pub const ME: usize = 9;

/// Values >= 1000 are invalid.
pub fn valid(x: &u64) -> bool {
    *x < 1000
}

/// P10, started with input 5 (view 0, whose leader is P1).
pub fn started() -> (Consensus<u64>, Output<u64>) {
    let mut c = Consensus::new(ME, N, F, Timing::default()).unwrap();
    let out = c.start(5, &valid);
    (c, out)
}

pub fn timer(out: &Output<u64>, kind: TimerKind) -> Timer {
    out.timers.iter().map(|(t, _)| *t).find(|t| t.kind == kind).expect("timer requested")
}

/// The UAC messages of view `view` in `out`.
pub fn uac(out: &Output<u64>, view: u64) -> Vec<UacMessage<u64>> {
    out.broadcast
        .iter()
        .filter_map(|m| match m {
            Message::Uac { view: v, msg } if *v == view => Some(msg.clone()),
            _ => None,
        })
        .collect()
}

pub fn votes(out: &Output<u64>, view: u64) -> Vec<u64> {
    uac(out, view)
        .into_iter()
        .filter_map(|m| match m {
            UacMessage::Vote(x) => Some(x),
            _ => None,
        })
        .collect()
}

/// Sends `msg` from each party of `from`; all outputs merged.
pub fn feed(c: &mut Consensus<u64>, from: impl IntoIterator<Item = usize>, msg: Message<u64>) -> Output<u64> {
    let mut all = Output::default();
    for j in from {
        let o = c.receive(j, msg.clone(), &valid);
        all.broadcast.extend(o.broadcast);
        all.timers.extend(o.timers);
        all.decided = all.decided.or(o.decided);
    }
    all
}

/// The other 15 parties.
pub fn others() -> impl Iterator<Item = usize> {
    (0..N).filter(|&j| j != ME)
}
