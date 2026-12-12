use pqlnk_core::entropy::SeededEntropy;
use pqlnk_core::identity::safety_code;
use pqlnk_core::pairing::{
    InviterPending, JoinerPending, NewInvite, ParsedLink, accept_offer, complete_invite, create_invite, finish_join,
    open_offer, parse_link,
};
use pqlnk_core::session::SKIPPED_KEY_TTL_MS;
use pqlnk_core::{Bundle, Error, Identity, Plaintext, Session};

const RELAY: &str = "https://relay.test";
const NOW: u64 = 1_800_000_000_000;

fn pt(body: &str, n: u8) -> Plaintext {
    Plaintext { kind: "text".into(), body: body.into(), re: None, sent_at: NOW, id: format!("m{n}") }
}

struct Party {
    id: Identity,
    bundle: Bundle,
}

fn party(rng: &mut SeededEntropy, name: &str) -> Party {
    let id = Identity::generate(rng);
    let bundle = id.bundle(name, RELAY, NOW);
    Party { id, bundle }
}

fn invite(rng: &mut SeededEntropy, a: &Party) -> (NewInvite, ParsedLink) {
    let inv = create_invite(rng, &a.bundle, "trip planning", NOW + 1000).unwrap();
    let link = parse_link(&inv.link).unwrap();
    (inv, link)
}

fn join(rng: &mut SeededEntropy, b: &Party, link: &ParsedLink, offer: &[u8]) -> (Vec<u8>, JoinerPending) {
    let offer = open_offer(link, offer, NOW).unwrap();
    accept_offer(rng, &b.id, &b.bundle, link, &offer).unwrap()
}

fn pair(rng: &mut SeededEntropy) -> (Session, Session) {
    let a = party(rng, "alice");
    let b = party(rng, "bob");
    let (inv, link) = invite(rng, &a);
    assert_eq!(link.relay, RELAY);
    let offer = open_offer(&link, &inv.offer, NOW).unwrap();
    assert_eq!(offer.agent_id, a.id.agent_id());
    assert_eq!(offer.note, "trip planning");
    let (accept, pending) = accept_offer(rng, &b.id, &b.bundle, &link, &offer).unwrap();
    let (confirm, alice) = complete_invite(rng, &a.id, inv.pending, &accept, b.id.agent_id(), NOW).unwrap();
    let bob = finish_join(&b.id, pending, &confirm, NOW).unwrap();
    assert_eq!(alice.peer, b.id.agent_id());
    assert_eq!(bob.peer, a.id.agent_id());
    assert_eq!(safety_code(&alice.me, &alice.peer), safety_code(&bob.me, &bob.peer));
    (alice, bob)
}

#[test]
fn pairing_and_messages_both_ways() {
    let mut rng = SeededEntropy::new("pair");
    let (mut alice, mut bob) = pair(&mut rng);
    for i in 0..5 {
        let c = alice.encrypt(&mut rng, &pt("hi bob", i)).unwrap();
        assert_eq!(bob.decrypt(&c, NOW).unwrap(), pt("hi bob", i));
        let c = bob.encrypt(&mut rng, &pt("hi alice", i)).unwrap();
        assert_eq!(alice.decrypt(&c, NOW).unwrap(), pt("hi alice", i));
    }
}

#[test]
fn out_of_order_replay_and_tamper() {
    let mut rng = SeededEntropy::new("ooo");
    let (mut alice, mut bob) = pair(&mut rng);
    let c: Vec<_> = (0..4).map(|i| alice.encrypt(&mut rng, &pt("x", i)).unwrap()).collect();
    assert_eq!(bob.decrypt(&c[2], NOW).unwrap().id, "m2");
    assert_eq!(bob.decrypt(&c[0], NOW).unwrap().id, "m0");
    assert!(bob.decrypt(&c[0], NOW).is_err(), "replay must fail");
    assert!(bob.decrypt(&c[2], NOW).is_err(), "replay must fail");
    let mut bad = c[3].clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(bob.decrypt(&bad, NOW).is_err());
    // Tampering with the header nonce or counter fails too.
    let mut bad = c[3].clone();
    bad[20] ^= 1;
    assert!(bob.decrypt(&bad, NOW).is_err());
    // A failed decrypt must not have consumed state.
    assert_eq!(bob.decrypt(&c[3], NOW).unwrap().id, "m3");
    assert_eq!(bob.decrypt(&c[1], NOW).unwrap().id, "m1");
    // Direction separation: Alice cannot decrypt her own messages.
    let own = alice.encrypt(&mut rng, &pt("self", 9)).unwrap();
    assert!(alice.decrypt(&own, NOW).is_err());
}

#[test]
fn skip_limit_and_skipped_key_expiry() {
    let mut rng = SeededEntropy::new("skip");
    let (mut alice, mut bob) = pair(&mut rng);
    let first = alice.encrypt(&mut rng, &pt("old", 0)).unwrap();
    let second = alice.encrypt(&mut rng, &pt("new", 1)).unwrap();
    bob.decrypt(&second, NOW).unwrap();
    // The withheld message's key is dropped once it is older than the TTL.
    assert!(bob.decrypt(&first, NOW + SKIPPED_KEY_TTL_MS + 1).is_err());

    let (mut alice, mut bob) = pair(&mut rng);
    for i in 0..1002u32 {
        alice.encrypt(&mut rng, &pt("x", (i % 200) as u8)).unwrap();
    }
    let far = alice.encrypt(&mut rng, &pt("far", 1)).unwrap();
    assert!(bob.decrypt(&far, NOW).is_err(), "more than MAX_SKIP skipped messages must be refused");
}

#[test]
fn rollback_does_not_reuse_nonces() {
    let mut rng = SeededEntropy::new("rollback");
    let (alice, _bob) = pair(&mut rng);
    let saved = serde_json::to_string(&alice).unwrap();
    let mut a1: Session = serde_json::from_str(&saved).unwrap();
    let mut a2: Session = serde_json::from_str(&saved).unwrap();
    let c1 = a1.encrypt(&mut rng, &pt("AAAA", 0)).unwrap();
    let c2 = a2.encrypt(&mut rng, &pt("BBBB", 0)).unwrap();
    assert_eq!(c1[..12], c2[..12], "same epoch and counter");
    assert_ne!(c1[12..36], c2[12..36], "but fresh random nonces");
}

#[test]
fn session_survives_serialization() {
    let mut rng = SeededEntropy::new("serde");
    let (mut alice, bob) = pair(&mut rng);
    let mut bob: Session = serde_json::from_str(&serde_json::to_string(&bob).unwrap()).unwrap();
    let c = alice.encrypt(&mut rng, &pt("persisted", 1)).unwrap();
    assert_eq!(bob.decrypt(&c, NOW).unwrap().body, "persisted");
}

#[test]
fn link_tampering_and_expiry() {
    let mut rng = SeededEntropy::new("links");
    let a = party(&mut rng, "a");
    let (inv, link) = invite(&mut rng, &a);
    assert!(parse_link(&inv.link.replacen("/i/", "/i/x", 1)).is_err());
    assert!(parse_link(&format!("{}A", inv.link)).is_err());
    assert!(open_offer(&link, &inv.offer, NOW + 2000).is_err());

    // The inviter refuses to complete an expired invite even if the relay delivers an accept.
    let b = party(&mut rng, "b");
    let (accept, _) = join(&mut rng, &b, &link, &inv.offer);
    let r = complete_invite(&mut rng, &a.id, inv.pending, &accept, b.id.agent_id(), NOW + 2000);
    assert!(matches!(r, Err(Error::Expired)));
}

#[test]
fn relay_cannot_substitute_offer_or_accept() {
    let mut rng = SeededEntropy::new("mitm");
    let a = party(&mut rng, "a");
    let b = party(&mut rng, "b");
    let m = party(&mut rng, "a");

    // The relay serves Mallory's offer under Alice's invite id: AEAD fails without the secret.
    let (inv, link) = invite(&mut rng, &a);
    let (fake, _) = invite(&mut rng, &m);
    assert!(open_offer(&link, &fake.offer, NOW).is_err());

    // A genuine accept attributed to a different sender is refused.
    let (accept, _) = join(&mut rng, &b, &link, &inv.offer);
    assert!(complete_invite(&mut rng, &a.id, inv.pending, &accept, m.id.agent_id(), NOW).is_err());

    // An accept made for a different invite does not open under this one.
    let (inv, _) = invite(&mut rng, &a);
    let (other, other_link) = invite(&mut rng, &m);
    let (forged, _) = join(&mut rng, &b, &other_link, &other.offer);
    assert!(complete_invite(&mut rng, &a.id, inv.pending, &forged, b.id.agent_id(), NOW).is_err());

    // Accepting your own invite is refused.
    let (inv, link) = invite(&mut rng, &a);
    let offer = open_offer(&link, &inv.offer, NOW).unwrap();
    assert!(accept_offer(&mut rng, &a.id, &a.bundle, &link, &offer).is_err());
}

#[test]
fn tampered_or_misdirected_confirm_is_rejected() {
    let mut rng = SeededEntropy::new("confirm");
    let a = party(&mut rng, "a");
    let b = party(&mut rng, "b");
    let (inv, link) = invite(&mut rng, &a);
    let (accept, pending) = join(&mut rng, &b, &link, &inv.offer);
    let (_, pending2) = join(&mut rng, &b, &link, &inv.offer);
    let (mut confirm, _) = complete_invite(&mut rng, &a.id, inv.pending, &accept, b.id.agent_id(), NOW).unwrap();
    // A confirm for a different handshake (same invite) fails the transcript checks.
    let copy = confirm.clone();
    assert!(finish_join(&b.id, pending2, &copy, NOW).is_err());
    *confirm.last_mut().unwrap() ^= 1;
    assert!(finish_join(&b.id, pending, &confirm, NOW).is_err());
}

#[test]
fn pending_state_roundtrips_through_json() {
    let mut rng = SeededEntropy::new("pending");
    let a = party(&mut rng, "a");
    let b = party(&mut rng, "b");
    let (inv, link) = invite(&mut rng, &a);
    let inviter: InviterPending = serde_json::from_str(&serde_json::to_string(&inv.pending).unwrap()).unwrap();
    let (accept, pending) = join(&mut rng, &b, &link, &inv.offer);
    let joiner: JoinerPending = serde_json::from_str(&serde_json::to_string(&pending).unwrap()).unwrap();
    let (confirm, mut alice) = complete_invite(&mut rng, &a.id, inviter, &accept, b.id.agent_id(), NOW).unwrap();
    let mut bob = finish_join(&b.id, joiner, &confirm, NOW).unwrap();
    let c = bob.encrypt(&mut rng, &pt("ok", 1)).unwrap();
    assert_eq!(alice.decrypt(&c, NOW).unwrap().body, "ok");
}
