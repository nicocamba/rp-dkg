//! Entry points AG-VOTE, AG-CAND, AG-ADOPT and AG-COMMIT: the four messages
//! of the Uniform Adopt-Commit of each view.

use super::*;

fn m(view: u64, msg: UacMessage<u64>) -> Message<u64> {
    Message::Uac { view, msg }
}

/// What each message, once it reaches its threshold, makes P10 do in that
/// view: (message, threshold of distinct senders, the effect).
fn cases() -> Vec<(&'static str, UacMessage<u64>, usize)> {
    vec![
        ("Vote", UacMessage::Vote(7), N - F),         // -> Commit(7)
        ("Cand", UacMessage::Cand(Some(7)), N - F),   // -> Adopt(7)
        ("Adopt", UacMessage::Adopt(Some(7)), F + 1), // -> Adopt(7) (amplification)
        ("Commit", UacMessage::Commit(7), N - F),     // -> decides 7
    ]
}

/// Did `out` show the effect of `name` reaching its threshold?
fn reacted(name: &str, out: &Output<u64>, view: u64) -> bool {
    let msgs = uac(out, view);
    match name {
        "Vote" => msgs.contains(&UacMessage::Commit(7)),
        "Cand" | "Adopt" => msgs.contains(&UacMessage::Adopt(Some(7))),
        _ => out.decided == Some(7),
    }
}

/// Covers: AG-VOTE.DUP, AG-CAND.DUP, AG-ADOPT.DUP, AG-COMMIT.DUP.
#[test]
fn each_message_counts_once_per_sender_and_view() {
    for (name, msg, threshold) in cases() {
        let (mut c, _) = started();
        let senders: Vec<usize> = others().collect();
        let out = feed(&mut c, senders[..threshold - 1].iter().copied(), m(0, msg.clone()));
        assert!(!reacted(name, &out, 0), "{name}: one short of the threshold");
        // The last of them repeats its message 30 times.
        let out = feed(&mut c, std::iter::repeat_n(senders[threshold - 2], 30), m(0, msg.clone()));
        assert!(!reacted(name, &out, 0), "{name}: repetitions do not count");
        let out = feed(&mut c, [senders[threshold - 1]], m(0, msg.clone()));
        assert!(reacted(name, &out, 0), "{name}: a new sender reaches the threshold");
    }
}

/// Covers: AG-VOTE.ORDER, AG-CAND.ORDER, AG-ADOPT.ORDER, AG-COMMIT.ORDER.
#[test]
fn messages_of_another_view_do_not_count_in_this_one() {
    for (name, msg, threshold) in cases() {
        let (mut c, _) = started();
        let senders: Vec<usize> = others().collect();
        feed(&mut c, senders[..threshold - 1].iter().copied(), m(0, msg.clone()));
        // The missing one arrives, but for view 1 (and for view 7).
        let out = feed(&mut c, [senders[threshold - 1]], m(1, msg.clone()));
        let out7 = feed(&mut c, [senders[threshold - 1]], m(7, msg.clone()));
        assert!(!reacted(name, &out, 0) && !reacted(name, &out7, 0), "{name}");
        assert!(out.decided.is_none() && out7.decided.is_none(), "{name}");
    }
}

/// Covers: AG-VOTE.FLOOD, AG-CAND.FLOOD, AG-ADOPT.FLOOD, AG-COMMIT.FLOOD.
#[test]
fn floods_of_views_and_values_cost_bounded_memory() {
    // f corrupt parties send each message for 200 views and 50 values each.
    // Only the live views are kept (view 0 here) and, per sender, at most
    // what an honest party sends: 1 Vote, 3 Cand, 6 Adopt, 1 Commit.
    let corrupt = [1, 2, 3];
    for (name, msg, threshold) in cases() {
        let (mut c, _) = started();
        for view in 0..200u64 {
            for x in 7..57u64 {
                let flood = match msg {
                    UacMessage::Vote(_) => UacMessage::Vote(x),
                    UacMessage::Cand(_) => UacMessage::Cand(Some(x)),
                    UacMessage::Adopt(_) => UacMessage::Adopt(Some(x)),
                    UacMessage::Commit(_) => UacMessage::Commit(x),
                };
                feed(&mut c, corrupt, m(view, flood));
            }
        }
        let per_sender = match name {
            "Cand" => 3,
            "Adopt" => 6,
            _ => 1,
        };
        assert_eq!(c.stored_messages(), corrupt.len() * per_sender, "{name}");
        assert_eq!(c.active_views(), vec![0], "{name}");
        // Their first value was 7: with the honest ones, 7 still reaches its threshold.
        let honest: Vec<usize> = others().filter(|j| !corrupt.contains(j)).collect();
        let out = feed(&mut c, honest[..threshold - corrupt.len()].iter().copied(), m(0, msg.clone()));
        assert!(reacted(name, &out, 0), "{name}: honest messages still count");
    }
}

/// Covers: AG-VOTE.SPOOF, AG-CAND.SPOOF, AG-ADOPT.SPOOF, AG-COMMIT.SPOOF.
#[test]
fn messages_from_out_of_range_senders_are_ignored() {
    for (name, msg, threshold) in cases() {
        let (mut c, _) = started();
        for from in [N, N + 1, 4096, usize::MAX] {
            let out = feed(&mut c, std::iter::repeat_n(from, threshold), m(0, msg.clone()));
            assert!(out.broadcast.is_empty() && out.decided.is_none(), "{name} from {from}");
        }
        // Huge views: no panic, no effect on view 0.
        for view in [u64::MAX, (1 << 40) + 1] {
            let out = feed(&mut c, others(), m(view, msg.clone()));
            assert!(!reacted(name, &out, 0), "{name} for view {view}");
        }
    }
}
