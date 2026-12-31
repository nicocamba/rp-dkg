//! Pair keys (change 27): one secret per pair of parties, used only to tag
//! the first two steps of the greeting.
//!
//! The greeting ([`handshake`](super::handshake)) cannot tell who sent a
//! `Hello`: with a KEM the initiator proves who it is only in the last step.
//! So until change 27 a node gave its HQC work "to whoever comes first", and
//! someone who could send from a party's address could use up that party's
//! turns for ever (finding N14). With a secret that only the two parties of
//! the pair know, the first packet already proves who sends it, and a forged
//! one is dropped for the price of one MAC.
//!
//! **How the pair gets its secret without anybody else knowing it.** Once,
//! at installation, each party of a pair encapsulates to the long-term
//! public key of the other (change 28: both ways). The ciphertexts (the
//! *boxes*) are public; the secret inside a box can only be opened by its
//! receiver. Each party keeps the half it sealed and opens the half it got,
//! and the pair key is a hash of both halves ([`pair_key`]). Both keep it
//! next to their private key ([`PairKeys`]). Nothing is sent on the network
//! for it, and there is no new round in the greeting.
//!
//! **Why two boxes (change 28).** With one box, whoever swapped it on its
//! way for one of its own knew the key of that pair. With two, the key of
//! each party contains the half it sealed itself, which only the other
//! party can open: a swapped box gives the two parties different keys (their
//! greetings fail, visibly) but nobody else learns either. So the boxes need
//! no authentic distribution; only the public keys do, as before.
//!
//! The pair key only protects the availability of the greeting. The channel
//! keys still come from the three fresh encapsulations of every greeting: a
//! stolen pair key lets the thief use up turns (the situation before change
//! 27), never read or forge a message.

use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::ChannelError;
use super::kem::{CIPHERTEXT_BYTES, Ciphertext, Identity, PublicKey, SharedSecret};
use crate::primitives::hygiene::secret_type;

pub const PAIR_KEY_BYTES: usize = 32;
/// Tag of a greeting step: 128 bits, the security level of the rest.
pub const MAC_BYTES: usize = 16;

/// Domain separation: a pair key is never a channel key, nor the other way round.
const KEY_DOMAIN: &[u8] = b"dkg_avss pair key v1: HQC-128 box, HKDF-SHA256";
const MAC_DOMAIN: &[u8] = b"dkg_avss greeting tag v1: HMAC-SHA256/128";

/// The box that carries the pair key of (`from`, `to`) to `to`. Public.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyBox {
    pub from: usize,
    pub to: usize,
    pub ciphertext: Ciphertext,
}

impl KeyBox {
    /// Two indices (2 bytes each) and the HQC ciphertext.
    pub const BYTES: usize = 4 + CIPHERTEXT_BYTES;

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::BYTES);
        out.extend((self.from as u16).to_be_bytes());
        out.extend((self.to as u16).to_be_bytes());
        out.extend(self.ciphertext.to_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ChannelError> {
        if bytes.len() != Self::BYTES {
            return Err(ChannelError::Malformed);
        }
        Ok(KeyBox {
            from: u16::from_be_bytes([bytes[0], bytes[1]]) as usize,
            to: u16::from_be_bytes([bytes[2], bytes[3]]) as usize,
            ciphertext: Ciphertext::from_bytes(&bytes[4..])?,
        })
    }
}

/// One half of a pair key: HKDF of the secret of one box, bound to who
/// sealed it for whom and to both public keys.
fn half(
    secret: &SharedSecret,
    from: usize,
    to: usize,
    from_key: &PublicKey,
    to_key: &PublicKey,
) -> Zeroizing<[u8; PAIR_KEY_BYTES]> {
    let mut info = Vec::with_capacity(4 + 16 + 64);
    info.extend(b"half");
    info.extend((from as u64).to_le_bytes());
    info.extend((to as u64).to_le_bytes());
    info.extend(Sha256::digest(from_key.to_bytes()));
    info.extend(Sha256::digest(to_key.to_bytes()));
    let mut out = Zeroizing::new([0u8; PAIR_KEY_BYTES]);
    Hkdf::<Sha256>::new(Some(KEY_DOMAIN), secret).expand(&info, &mut out[..]).expect("short HKDF output");
    out
}

/// The key of the pair (`a`, `b`) from its two halves: `a_to_b`, the half
/// of the box `a` sealed for `b`, and `b_to_a`. The same whichever of the
/// two computes it: the halves go in order of index.
pub fn pair_key(
    a: usize,
    b: usize,
    a_to_b: &[u8; PAIR_KEY_BYTES],
    b_to_a: &[u8; PAIR_KEY_BYTES],
) -> Zeroizing<[u8; PAIR_KEY_BYTES]> {
    let (lo, hi, up, down) = if a < b { (a, b, a_to_b, b_to_a) } else { (b, a, b_to_a, a_to_b) };
    let mut ikm = Zeroizing::new([0u8; 2 * PAIR_KEY_BYTES]);
    ikm[..PAIR_KEY_BYTES].copy_from_slice(up);
    ikm[PAIR_KEY_BYTES..].copy_from_slice(down);
    let mut info = Vec::with_capacity(4 + 16);
    info.extend(b"pair");
    info.extend((lo as u64).to_le_bytes());
    info.extend((hi as u64).to_le_bytes());
    let mut key = Zeroizing::new([0u8; PAIR_KEY_BYTES]);
    Hkdf::<Sha256>::new(Some(KEY_DOMAIN), &ikm[..]).expand(&info, &mut key[..]).expect("short HKDF output");
    key
}

/// Seals a box for `to`: done once, at installation, by every party for
/// every other. Gives the box (public) and its half (secret: to keep until
/// the box from `to` is opened, then to combine with [`pair_key`]).
pub fn seal_box<R: RngCore + CryptoRng>(
    me: &Identity,
    my_index: usize,
    to: usize,
    to_key: &PublicKey,
    rng: &mut R,
) -> (KeyBox, Zeroizing<[u8; PAIR_KEY_BYTES]>) {
    let (ciphertext, mut secret) = to_key.encapsulate(rng);
    let h = half(&secret, my_index, to, &me.public_key(), to_key);
    secret.fill(0);
    (KeyBox { from: my_index, to, ciphertext }, h)
}

/// Opens a box addressed to `my_index` and gives its half; `from_key` is
/// the installed public key of the sender. A box for someone else is
/// refused. A box that was swapped opens to an unrelated half (HQC
/// decapsulation never fails): the greetings of that pair will fail.
pub fn open_box(
    me: &Identity,
    my_index: usize,
    from_key: &PublicKey,
    b: &KeyBox,
) -> Result<Zeroizing<[u8; PAIR_KEY_BYTES]>, ChannelError> {
    if b.to != my_index || b.from == my_index {
        return Err(ChannelError::Malformed);
    }
    let mut secret = me.decapsulate(&b.ciphertext);
    let h = half(&secret, b.from, my_index, from_key, &me.public_key());
    secret.fill(0);
    Ok(h)
}

/// The pair keys of one party (index = peer). As secret as the private key.
#[derive(Clone)]
pub struct PairKeys {
    me: usize,
    keys: Vec<Option<[u8; PAIR_KEY_BYTES]>>,
}

secret_type!(PairKeys { wipe: [keys], show: [me] });

impl PairKeys {
    /// No keys yet, for party `me` of `n`.
    pub fn new(me: usize, n: usize) -> Self {
        PairKeys { me, keys: vec![None; n] }
    }

    pub fn me(&self) -> usize {
        self.me
    }

    pub fn n(&self) -> usize {
        self.keys.len()
    }

    pub fn insert(&mut self, peer: usize, key: &[u8; PAIR_KEY_BYTES]) {
        if peer != self.me
            && let Some(slot) = self.keys.get_mut(peer)
        {
            *slot = Some(*key);
        }
    }

    /// The key of the pair (me, `peer`), to store it next to the private key.
    pub fn key(&self, peer: usize) -> Option<&[u8; PAIR_KEY_BYTES]> {
        self.keys.get(peer)?.as_ref()
    }

    pub fn has(&self, peer: usize) -> bool {
        self.keys.get(peer).is_some_and(Option::is_some)
    }

    /// A key for every other party.
    pub fn is_complete(&self) -> bool {
        (0..self.n()).all(|j| j == self.me || self.has(j))
    }

    fn mac(&self, peer: usize, parts: &[&[u8]]) -> Option<Hmac<Sha256>> {
        let key = self.keys.get(peer)?.as_ref()?;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(MAC_DOMAIN);
        for part in parts {
            mac.update(&(part.len() as u64).to_le_bytes());
            mac.update(part);
        }
        Some(mac)
    }

    /// The tag of `parts` with the key of the pair (me, `peer`).
    pub fn tag(&self, peer: usize, parts: &[&[u8]]) -> Option<[u8; MAC_BYTES]> {
        let full = self.mac(peer, parts)?.finalize().into_bytes();
        let mut out = [0u8; MAC_BYTES];
        out.copy_from_slice(&full[..MAC_BYTES]);
        Some(out)
    }

    /// Whether `tag` is the tag of `parts` with the key of the pair (me,
    /// `peer`). Constant time.
    pub fn verify(&self, peer: usize, parts: &[&[u8]], tag: &[u8]) -> bool {
        tag.len() == MAC_BYTES && self.mac(peer, parts).is_some_and(|m| m.verify_truncated_left(tag).is_ok())
    }

    /// The keys in order of peer, 32 bytes each, without the party itself:
    /// what a node keeps on disk next to its private key.
    pub fn to_bytes(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(Vec::with_capacity((self.n().saturating_sub(1)) * PAIR_KEY_BYTES));
        for (j, k) in self.keys.iter().enumerate() {
            if j != self.me {
                out.extend(k.as_ref()?);
            }
        }
        Some(out)
    }

    pub fn from_bytes(me: usize, n: usize, bytes: &[u8]) -> Result<Self, ChannelError> {
        if me >= n || bytes.len() != (n - 1) * PAIR_KEY_BYTES {
            return Err(ChannelError::Malformed);
        }
        let mut keys = PairKeys::new(me, n);
        let (chunks, _) = bytes.as_chunks::<PAIR_KEY_BYTES>();
        for (j, k) in (0..n).filter(|&j| j != me).zip(chunks) {
            keys.keys[j] = Some(*k);
        }
        Ok(keys)
    }
}

impl PairKeys {
    /// The pair keys of a party from the halves it sealed (`sealed`, one
    /// per peer) and the halves it opened (`opened`). `None` if a half is
    /// missing or the two are not of the same party.
    pub fn combine(sealed: &PairKeys, opened: &PairKeys) -> Option<PairKeys> {
        if sealed.me != opened.me || sealed.n() != opened.n() {
            return None;
        }
        let me = sealed.me;
        let mut keys = PairKeys::new(me, sealed.n());
        for j in (0..sealed.n()).filter(|&j| j != me) {
            keys.insert(j, &pair_key(me, j, sealed.key(j)?, opened.key(j)?));
        }
        Some(keys)
    }
}

/// Every box of a system, sealed and opened at once: the pair keys of every
/// party. Only for tests and test clusters, where one place knows every
/// identity; a real installation runs [`seal_box`] on each node and
/// [`open_box`] on the receiver.
pub fn install_all<R: RngCore + CryptoRng>(ids: &[Identity], rng: &mut R) -> Vec<PairKeys> {
    let n = ids.len();
    let public: Vec<PublicKey> = ids.iter().map(Identity::public_key).collect();
    let mut all: Vec<PairKeys> = (0..n).map(|i| PairKeys::new(i, n)).collect();
    for i in 0..n {
        for j in i + 1..n {
            let (up, h_ij) = seal_box(&ids[i], i, j, &public[j], rng);
            let (down, h_ji) = seal_box(&ids[j], j, i, &public[i], rng);
            let opened_ij = open_box(&ids[j], j, &public[i], &up).expect("addressed to j");
            let opened_ji = open_box(&ids[i], i, &public[j], &down).expect("addressed to i");
            all[i].insert(j, &pair_key(i, j, &h_ij, &opened_ji));
            all[j].insert(i, &pair_key(j, i, &h_ji, &opened_ij));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn both_ends_of_a_box_get_the_same_half_and_nobody_else_does() {
        let mut rng = StdRng::seed_from_u64(26);
        let ids: Vec<Identity> = (0..3).map(|_| Identity::generate(&mut rng)).collect();
        let (b, half) = seal_box(&ids[0], 0, 1, &ids[1].public_key(), &mut rng);
        let opened = open_box(&ids[1], 1, &ids[0].public_key(), &b).unwrap();
        assert_eq!(*half, *opened);
        // P_3 with the box: refused; with the box readdressed: another half.
        assert_eq!(open_box(&ids[2], 2, &ids[0].public_key(), &b).unwrap_err(), ChannelError::Malformed);
        let stolen = KeyBox { to: 2, ..b.clone() };
        assert_ne!(*open_box(&ids[2], 2, &ids[0].public_key(), &stolen).unwrap(), *half);
        // The half depends on who sealed it: the same box "from P_3" opens to another.
        let relabelled = KeyBox { from: 2, ..b.clone() };
        assert_ne!(*open_box(&ids[1], 1, &ids[2].public_key(), &relabelled).unwrap(), *half);
        assert_eq!(KeyBox::from_bytes(&b.to_bytes()).unwrap(), b);
    }

    #[test]
    fn whoever_swaps_the_boxes_of_a_pair_learns_neither_key() {
        // P_1 and P_2 seal a box for each other. An attacker (P_3's
        // identity, or anybody's) swaps both on their way for boxes of its
        // own, whose halves it knows. Each party still mixes in the half it
        // sealed itself, which only the other could open: the two keys
        // differ (the greetings fail, visibly) and the attacker, with every
        // half it knows, computes neither.
        let mut rng = StdRng::seed_from_u64(28);
        let ids: Vec<Identity> = (0..3).map(|_| Identity::generate(&mut rng)).collect();
        let pk: Vec<PublicKey> = ids.iter().map(Identity::public_key).collect();
        let (_, h12) = seal_box(&ids[0], 0, 1, &pk[1], &mut rng);
        let (_, h21) = seal_box(&ids[1], 1, 0, &pk[0], &mut rng);
        // The attacker's boxes, labelled as the real ones.
        let (mut fake12, _) = seal_box(&ids[2], 2, 1, &pk[1], &mut rng);
        let (mut fake21, _) = seal_box(&ids[2], 2, 0, &pk[0], &mut rng);
        (fake12.from, fake21.from) = (0, 1);
        let got_by_2 = open_box(&ids[1], 1, &pk[0], &fake12).unwrap();
        let got_by_1 = open_box(&ids[0], 0, &pk[1], &fake21).unwrap();
        let key_1 = pair_key(0, 1, &h12, &got_by_1);
        let key_2 = pair_key(1, 0, &h21, &got_by_2);
        assert_ne!(*key_1, *key_2, "a swap is seen: the pair cannot greet");
        // What the attacker can compute: the halves inside its own boxes.
        let known = [*got_by_1, *got_by_2];
        for a in &known {
            for b in &known {
                assert_ne!(*pair_key(0, 1, a, b), *key_1);
                assert_ne!(*pair_key(0, 1, a, b), *key_2);
            }
        }
        // Without a swap both ends get the same key.
        let all = install_all(&ids, &mut rng);
        assert_eq!(all[0].key(1), all[1].key(0));
        assert_eq!(all[1].key(2), all[2].key(1));
        assert_ne!(all[0].key(1), all[0].key(2));
    }

    #[test]
    fn a_party_gets_its_keys_from_the_halves_it_sealed_and_opened() {
        let mut rng = StdRng::seed_from_u64(29);
        let ids: Vec<Identity> = (0..3).map(|_| Identity::generate(&mut rng)).collect();
        let pk: Vec<PublicKey> = ids.iter().map(Identity::public_key).collect();
        // Every party seals for every other; then each opens what it got.
        let mut sealed: Vec<PairKeys> = (0..3).map(|i| PairKeys::new(i, 3)).collect();
        let mut boxes = Vec::new();
        for i in 0..3 {
            for j in (0..3).filter(|&j| j != i) {
                let (b, h) = seal_box(&ids[i], i, j, &pk[j], &mut rng);
                sealed[i].insert(j, &h);
                boxes.push(b);
            }
        }
        let keys: Vec<PairKeys> = (0..3)
            .map(|me| {
                let mut opened = PairKeys::new(me, 3);
                for b in boxes.iter().filter(|b| b.to == me) {
                    opened.insert(b.from, &open_box(&ids[me], me, &pk[b.from], b).unwrap());
                }
                PairKeys::combine(&sealed[me], &opened).expect("a half from everybody")
            })
            .collect();
        for i in 0..3 {
            for j in (0..3).filter(|&j| j != i) {
                assert_eq!(keys[i].key(j), keys[j].key(i), "P_{} and P_{} agree", i + 1, j + 1);
            }
        }
        assert!(PairKeys::combine(&sealed[0], &PairKeys::new(0, 3)).is_none(), "a half missing");
        assert!(PairKeys::combine(&sealed[0], &sealed[1]).is_none(), "halves of another party");
    }

    #[test]
    fn a_half_is_bound_to_who_sealed_it_for_whom_and_to_their_keys() {
        // Domain separation: the same box secret gives another half as soon
        // as the sender, the receiver or either public key is another one.
        // No attack in these tests needs it while the keys are distinct,
        // but a copied public key or a box reused at another index must not
        // give a half that is already in use.
        let mut rng = StdRng::seed_from_u64(30);
        let ids: Vec<Identity> = (0..3).map(|_| Identity::generate(&mut rng)).collect();
        let pk: Vec<PublicKey> = ids.iter().map(Identity::public_key).collect();
        let (_, secret) = pk[1].encapsulate(&mut rng);
        let base = half(&secret, 0, 1, &pk[0], &pk[1]);
        let others = [
            half(&secret, 2, 1, &pk[0], &pk[1]),
            half(&secret, 0, 2, &pk[0], &pk[1]),
            half(&secret, 1, 0, &pk[0], &pk[1]),
            half(&secret, 0, 1, &pk[2], &pk[1]),
            half(&secret, 0, 1, &pk[0], &pk[2]),
        ];
        for (k, other) in others.iter().enumerate() {
            assert_ne!(*base, **other, "change {k}");
        }
    }

    #[test]
    fn a_tag_only_verifies_with_its_pair_and_its_content() {
        let mut rng = StdRng::seed_from_u64(27);
        let ids: Vec<Identity> = (0..3).map(|_| Identity::generate(&mut rng)).collect();
        let keys = install_all(&ids, &mut rng);
        assert!(keys.iter().all(PairKeys::is_complete));
        let tag = keys[0].tag(1, &[b"hello", b"world"]).unwrap();
        assert!(keys[1].verify(0, &[b"hello", b"world"], &tag));
        assert!(!keys[1].verify(0, &[b"hello", b"worle"], &tag), "other content");
        assert!(!keys[1].verify(0, &[b"hellow", b"orld"], &tag), "the parts are length-prefixed");
        assert!(!keys[2].verify(0, &[b"hello", b"world"], &tag), "other pair");
        assert!(!keys[1].verify(0, &[b"hello", b"world"], &tag[..15]), "short tag");
        let back = PairKeys::from_bytes(1, 3, &keys[1].to_bytes().unwrap()).unwrap();
        assert!(back.verify(0, &[b"hello", b"world"], &tag));
        assert_eq!(format!("{back:?}"), "PairKeys { me: 1, .. }", "the keys are never printed");
    }
}
