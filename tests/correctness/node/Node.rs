//! The node on its own (change 23): one party of the DKG, with no simulator.
//!
//! These tests drive n nodes with a plain first-in first-out queue and a
//! clock for the timers, written here in a few lines. If the DKG finishes
//! with that, nothing of the protocol lives in the simulator any more: a
//! real transport only has to do what this queue does.

use std::collections::VecDeque;

use dkg_avss::primitives::domain::{interpolate_at_zero, make_evaluation_points};
use dkg_avss::primitives::field::{F, random_element};
use dkg_avss::primitives::reed_solomon::rs_is_codeword;
use dkg_avss::protocol::agreement::{Timer, Timing};
use dkg_avss::protocol::avss::deal::{AvssSessionContext, ProximityMode, run_deal};
use dkg_avss::protocol::dkg::global_share;
use dkg_avss::protocol::node::{Action, BroadcastMode, Node, Reaction};
use dkg_avss::wire::Body;
use rand::SeedableRng;
use rand::rngs::StdRng;

const N: usize = 16;
const T: usize = 3;
const TIMING: Timing = Timing { delta: 10, validity_slack: 60, rho: 20 };

/// A message in the queue: sender, receiver, instance, content.
type Message = (usize, usize, Option<usize>, Body);

/// The smallest environment a node needs: a queue of messages and a list
/// of timers. Messages go first; a timer fires only when no message is left.
struct Queue {
    messages: VecDeque<Message>,
    timers: Vec<(u64, usize, Timer)>,
    now: u64,
}

impl Queue {
    fn carry_out(&mut self, p: usize, reaction: Reaction) {
        for action in reaction.actions {
            match action {
                Action::Send { to, instance, body } => self.messages.push_back((p, to, instance, body)),
                Action::SetTimer { timer, after } => self.timers.push((self.now + after, p, timer)),
            }
        }
    }

    /// Delivers until nothing is left; returns the number of steps.
    fn run(&mut self, nodes: &mut [Node]) -> usize {
        let mut steps = 0;
        loop {
            steps += 1;
            assert!(steps < 2_000_000, "the run does not end");
            if let Some((from, to, instance, body)) = self.messages.pop_front() {
                let reaction = nodes[to].receive(from, instance, body);
                self.carry_out(to, reaction);
                continue;
            }
            let Some(k) = (0..self.timers.len()).min_by_key(|&k| self.timers[k].0) else { return steps };
            let (fire_at, p, timer) = self.timers.swap_remove(k);
            self.now = self.now.max(fire_at);
            let reaction = nodes[p].on_timer(timer);
            self.carry_out(p, reaction);
        }
    }
}

/// n nodes with the consensus; every one of them deals.
fn start(mode: ProximityMode, broadcast: BroadcastMode, seed: u64) -> (Vec<Node>, Queue) {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut nodes: Vec<Node> =
        (0..N).map(|i| Node::new(i, N, T).with_broadcast(broadcast).with_consensus(TIMING).unwrap()).collect();
    let mut queue = Queue { messages: VecDeque::new(), timers: Vec::new(), now: 0 };
    let session_id = b"node test session".to_vec();
    for dealer in 0..N {
        let ctx = AvssSessionContext { session_id: session_id.clone(), dealer_index: dealer, proximity: mode };
        nodes.iter_mut().for_each(|node| node.open_instance(&ctx).unwrap());
        let deal = run_deal(random_element(&mut rng), N, T, &ctx, &mut rng).unwrap();
        let reaction = nodes[dealer].send_deal(deal);
        queue.carry_out(dealer, reaction);
    }
    (nodes, queue)
}

/// Every node decided the same Q of n - t Dealers, and the global shares
/// are one polynomial of degree t.
fn check_dkg(nodes: &[Node]) {
    let q = nodes[0].agreed().expect("P_1 decided").to_vec();
    assert_eq!(q.len(), N - T);
    for node in nodes {
        assert_eq!(node.agreed(), Some(q.as_slice()), "P_{} decided another Q", node.index() + 1);
    }
    let xs = make_evaluation_points(N).unwrap();
    let shares: Vec<F> =
        nodes.iter().map(|node| global_share(&q, |d| node.share(d)).expect("every share of Q")).collect();
    assert!(rs_is_codeword(&xs, &shares, T).unwrap(), "the global shares are on one degree-t polynomial");
    let _key = interpolate_at_zero(&xs[..=T], &shares[..=T]);
}

#[test]
fn n_nodes_and_a_plain_queue_run_the_whole_dkg() {
    for (mode, broadcast) in [
        (ProximityMode::Exact, BroadcastMode::Bracha),
        (ProximityMode::Exact, BroadcastMode::Ideal),
        (ProximityMode::Fri, BroadcastMode::Bracha),
    ] {
        let (mut nodes, mut queue) = start(mode, broadcast, 1);
        queue.run(&mut nodes);
        check_dkg(&nodes);
        for node in &nodes {
            assert_eq!(node.finished_order().len(), N, "[{mode}, {broadcast:?}] every AVSS finished");
        }
    }
}

/// The node only answers to its inputs: the same inputs in the same order
/// give the same run, step for step.
#[test]
fn the_same_inputs_give_the_same_run() {
    let run = || {
        let (mut nodes, mut queue) = start(ProximityMode::Exact, BroadcastMode::Bracha, 7);
        let steps = queue.run(&mut nodes);
        (steps, queue.now, nodes[0].agreed().map(<[usize]>::to_vec), nodes[5].share(9))
    };
    assert_eq!(run(), run());
}

/// What the node sends stays inside the system, and only the consensus
/// travels without an instance.
#[test]
fn every_action_is_addressed_to_a_party() {
    let (mut nodes, mut queue) = start(ProximityMode::Exact, BroadcastMode::Bracha, 3);
    let mut seen = 0;
    while let Some((from, to, instance, body)) = queue.messages.pop_front() {
        assert!(from < N && to < N);
        assert_eq!(instance.is_none(), matches!(body, Body::Consensus(_)), "{body:?}");
        let reaction = nodes[to].receive(from, instance, body);
        queue.carry_out(to, reaction);
        seen += 1;
        if seen > 200_000 {
            break;
        }
    }
    assert!(seen > 0);
}

/// The public Deal and the rows only count from the Dealer: the channel
/// says who sent them, and the node checks it (ideal broadcast, where the
/// node reads the Deal directly).
#[test]
fn a_deal_from_someone_else_is_ignored() {
    let mut rng = StdRng::seed_from_u64(5);
    let ctx = AvssSessionContext { session_id: b"s".to_vec(), dealer_index: 2, proximity: ProximityMode::Exact };
    let mut node = Node::new(0, N, T).with_broadcast(BroadcastMode::Ideal);
    node.open_instance(&ctx).unwrap();
    let deal = run_deal(random_element(&mut rng), N, T, &ctx, &mut rng).unwrap();
    let from_dealer = Node::new(2, N, T).send_deal(deal);
    for action in from_dealer.actions {
        let Action::Send { to: 0, instance, body } = action else { continue };
        let reaction = node.receive(7, instance, body);
        assert_eq!(reaction, Reaction::default(), "P_8 is not the Dealer");
    }
    assert!(node.participant(2).is_some());
    assert_eq!(node.share(2), None);
}

/// A message for an instance the node never opened, or with no instance,
/// does nothing.
#[test]
fn unknown_instances_are_ignored() {
    let mut node = Node::new(0, N, T);
    assert_eq!(node.receive(1, Some(4), Body::Ready), Reaction::default());
    assert_eq!(node.receive(1, Some(99), Body::Ready), Reaction::default());
    assert_eq!(node.receive(1, None, Body::Ready), Reaction::default());
}

/// The node keeps its shares, but never prints them (change 21).
#[test]
fn a_node_does_not_print_its_shares() {
    let (mut nodes, mut queue) = start(ProximityMode::Exact, BroadcastMode::Bracha, 11);
    queue.run(&mut nodes);
    let shown = format!("{:?}", nodes[4]);
    for d in 0..N {
        let share = nodes[4].share(d).expect("every AVSS finished");
        assert!(!shown.contains(&share.to_string()), "the share from P_{} is printed", d + 1);
    }
}
