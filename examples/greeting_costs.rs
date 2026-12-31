//! What the defenses of the greeting cost (changes 27 and 28, doc 05 §8):
//! the pair keys at installation (two boxes per pair since change 28), the
//! tag of each greeting step, and what a forged step costs a node before and
//! after it. Times on this computer, release; on a processor with fast and
//! slow cores, pin it to a fast one (see `protocol_costs`).
//!
//! ```text
//! cargo run --release --example greeting_costs
//! ```

use std::hint::black_box;
use std::mem::size_of;
use std::time::Instant;

use dkg_avss::channel::kem::{CIPHERTEXT_BYTES, PUBLIC_KEY_BYTES};
use dkg_avss::channel::pairkey::{KeyBox, PAIR_KEY_BYTES, install_all, open_box, seal_box};
use dkg_avss::channel::{Identity, Initiator, Responder};
use dkg_avss::net::{ANSWERED_KEPT, GreetingStep, Limits, MAX_GREETING_BYTES, Packet, Party, PartyConfig};
use dkg_avss::protocol::agreement::Timing;
use dkg_avss::protocol::avss::deal::ProximityMode;
use dkg_avss::protocol::node::BroadcastMode;
use dkg_avss::wire::header::session_of;
use rand::SeedableRng;
use rand::rngs::StdRng;

const N: usize = 16;

/// Mean time of `f` in microseconds, over `iters` runs after a few to warm up.
fn micros(iters: usize, mut f: impl FnMut()) -> f64 {
    for _ in 0..iters.min(10) {
        f();
    }
    let t = Instant::now();
    for _ in 0..iters {
        f();
    }
    t.elapsed().as_secs_f64() * 1e6 / iters as f64
}

fn config(me: usize) -> PartyConfig {
    PartyConfig {
        me,
        n: N,
        t: 3,
        mode: ProximityMode::Exact,
        broadcast: BroadcastMode::Bracha,
        timing: Timing { delta: 50, validity_slack: 300, rho: 250 },
        session_id: b"greeting costs".to_vec(),
        number: 1,
        limits: Limits::default(),
    }
}

fn main() {
    let mut rng = StdRng::seed_from_u64(27);
    let ids: Vec<Identity> = (0..N).map(|i| Identity::from_seed(&[i as u8 + 1; 32])).collect();
    let keys: Vec<_> = ids.iter().map(Identity::public_key).collect();
    let pairs = install_all(&ids, &mut rng);

    println!("== Installation (once per system, before launch) ==");
    let seal = micros(200, || {
        black_box(seal_box(&ids[0], 0, 1, &keys[1], &mut rng));
    });
    let (b, _) = seal_box(&ids[0], 0, 1, &keys[1], &mut rng);
    let open = micros(200, || {
        black_box(open_box(&ids[1], 1, &keys[0], &b).unwrap());
    });
    println!("seal a box (1 HQC encapsulation + HKDF):   {seal:8.1} us");
    println!("open a box (1 HQC decapsulation + HKDF):   {open:8.1} us");
    // Change 28: every node seals a box for every other and opens one from
    // every other.
    for n in [16usize, 128, 512] {
        let work = (n - 1) as f64 * (seal + open) / 1e3;
        let boxes = n * (n - 1);
        println!(
            "n = {n:3}: per node {:4} boxes sealed and {:4} opened, {work:7.1} ms; it keeps {:6} B of pair keys; \
             it sends and receives {:8} B of boxes; all boxes of the system: {:10} B",
            n - 1,
            n - 1,
            (n - 1) * PAIR_KEY_BYTES,
            (n - 1) * KeyBox::BYTES,
            boxes * KeyBox::BYTES
        );
    }

    println!("\n== Tag of a greeting step (every greeting) ==");
    let step = GreetingStep { session: session_of(b"greeting costs"), number: 1, from: 0, to: 1, answers: &[] };
    let mut p1 = Party::new(config(0), Identity::from_seed(&[1; 32]), keys.clone(), pairs[0].clone(), [1; 32]).unwrap();
    let hello = p1.start(0).unwrap().into_iter().find(|o| o.to == 1 && o.bytes[0] == 1).unwrap().bytes;
    let mut buf = hello.clone();
    let tag = micros(100_000, || step.sign(&pairs[0], black_box(&mut buf)));
    let check = micros(100_000, || {
        black_box(step.verify(&pairs[1], black_box(&hello)));
    });
    println!("tag a Hello ({} B, HMAC-SHA256):         {tag:8.2} us", hello.len());
    println!("check the tag of a Hello:                  {check:8.2} us");

    println!("\n== A forged Hello at the responder (P_2) ==");
    // Before change 27 a forged Hello within the turn of P_1 cost an Answer:
    // one HQC decapsulation and two encapsulations.
    let (_, h) = Initiator::start(&ids[15], 0, 1, &keys[1], &mut rng);
    let before = micros(200, || {
        black_box(Responder::answer(&ids[1], 1, 0, &keys[0], &h, &mut rng));
    });
    let forged = Packet::Hello { hello: Box::new(h.clone()), mac: [7; 16] }.to_bytes();
    let mut p2 = Party::new(config(1), Identity::from_seed(&[2; 32]), keys.clone(), pairs[1].clone(), [2; 32]).unwrap();
    let after = micros(20_000, || {
        black_box(p2.on_packet(0, black_box(&forged), 0));
    });
    println!("before (an Answer: 1 decaps + 2 encaps):   {before:8.1} us");
    println!("after  (read the packet, check the tag):   {after:8.1} us   x{:.0} cheaper", before / after);
    println!("a core absorbs: before {:9.0} forged Hellos/s, after {:9.0}/s", 1e6 / before, 1e6 / after);

    println!("\n== A forged Answer at the initiator (P_1), finding N16 ==");
    // Before: the two decapsulations ran for any Answer while P_1 waited.
    let (init, h) = Initiator::start(&ids[0], 0, 1, &keys[1], &mut rng);
    let (_, real) = Responder::answer(&ids[1], 1, 0, &keys[0], &h, &mut rng);
    let mut wrong = real.clone();
    wrong.confirm[0] ^= 1;
    let before = micros(200, || {
        black_box(init.finish(&ids[0], &wrong).is_err());
    });
    let forged = Packet::Answer { answer: Box::new(real), mac: [9; 16] }.to_bytes();
    let after = micros(20_000, || {
        black_box(p1.on_packet(1, black_box(&forged), 0));
    });
    println!("before (2 decapsulations):                 {before:8.1} us");
    println!("after  (read the packet, check the tag):   {after:8.1} us   x{:.0} cheaper", before / after);

    println!("\n== A whole greeting (both ends, no network) ==");
    let pure = micros(100, || {
        let (init, h) = Initiator::start(&ids[0], 0, 1, &keys[1], &mut rng);
        let (resp, a) = Responder::answer(&ids[1], 1, 0, &keys[0], &h, &mut rng);
        let (_, f) = init.finish(&ids[0], &a).unwrap();
        black_box(resp.finish(&f).unwrap());
    });
    println!("HQC greeting (keygen, 3 encaps, 3 decaps): {pure:8.1} us");
    println!(
        "its 2 tags and 2 checks add:               {:8.1} us ({:.2} %)",
        2.0 * (tag + check),
        200.0 * (tag + check) / pure
    );

    println!("\n== State per node ==");
    let per_peer = size_of::<Option<[u8; 32]>>();
    for n in [16usize, 512] {
        println!(
            "n = {n:3}: pair keys in memory {:6} B; remembered Hellos at most {:7} B; resend times {:5} B",
            n * per_peer,
            n * ANSWERED_KEPT * 32,
            n * 2 * size_of::<Option<u64>>()
        );
    }
    println!(
        "greeting packets: Hello {} B, Answer {} B (+16 B each for the tag); MAX_GREETING_BYTES = {MAX_GREETING_BYTES}",
        1 + PUBLIC_KEY_BYTES + CIPHERTEXT_BYTES + 16,
        MAX_GREETING_BYTES
    );
}
