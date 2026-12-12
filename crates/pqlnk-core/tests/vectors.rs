//! Generates and checks docs/test-vectors.json. Regenerate with PQLNK_WRITE_VECTORS=1.

use pqlnk_core::api::auth_data;
use pqlnk_core::encoding::{b64, hkdf, hmac};
use pqlnk_core::identity::{IdentitySeeds, decapsulate, encapsulate, fingerprint, kem_keypair, safety_code, verify};
use pqlnk_core::pairing::{
    accept_key, accept_offer, complete_invite, confirm_mac_key, confirm_seal_key, create_invite, finish_join,
    invite_aad, invite_id_for, invite_link, offer_key, open_offer, parse_link, root_key, transcript1, transcript2,
};
use pqlnk_core::session::{Role, message_key};
use pqlnk_core::{Entropy, Identity, Plaintext, Session, aead};
use serde_json::{Value, json};

/// Hands out exactly the bytes it was given, so every random input is listed in the vectors.
struct Fixed(Vec<u8>);

impl Entropy for Fixed {
    fn fill(&mut self, buf: &mut [u8]) {
        assert!(self.0.len() >= buf.len(), "vector ran out of fixed randomness");
        buf.copy_from_slice(&self.0[..buf.len()]);
        self.0.drain(..buf.len());
    }
}

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag.wrapping_add(i as u8)).collect()
}

fn arr(tag: u8) -> [u8; 32] {
    bytes(tag, 32).try_into().unwrap()
}

fn identity_vector(id: &Identity) -> Value {
    let p = id.public();
    json!({
        "seed_ed": b64(&id.seeds().ed), "seed_dsa": b64(&id.seeds().dsa),
        "ed_pub": b64(&p.ed), "dsa_pub": b64(&p.dsa),
        "agent_id": id.agent_id(), "fingerprint": fingerprint(id.agent_id()),
    })
}

fn build() -> Value {
    const RELAY: &str = "https://relay.example";
    let a = Identity::from_seeds(IdentitySeeds { ed: arr(0x10), dsa: arr(0x20) });
    let b = Identity::from_seeds(IdentitySeeds { ed: arr(0x40), dsa: arr(0x50) });

    let sig = a.sign("test", b"pqlnk");
    verify(&a.public().ed, &a.public().dsa, "test", b"pqlnk", &sig).unwrap();

    let bundle_a = a.bundle("alice's agent", RELAY, 1_800_000_000_000);
    let bundle_b = b.bundle("bob's agent", RELAY, 1_800_000_000_001);

    // Invite and offer. Ephemeral KEM keys come from fixed seeds.
    let s = arr(0x70);
    let invite_id = invite_id_for(&s);
    let (eph_a, ek_a) = kem_keypair(&mut Fixed(bytes(0x31, 32)));
    let (eph_b, ek_b) = kem_keypair(&mut Fixed(bytes(0x61, 32)));
    let offer_nonce = bytes(0x80, 24);
    let expires_at = 1_800_086_400_000u64;
    // The real API, fed fixed randomness in the order it draws it: secret, ephemeral seed, seal nonce.
    let inv = create_invite(
        &mut Fixed([s.to_vec(), bytes(0x31, 32), offer_nonce.clone()].concat()),
        &bundle_a,
        "weekend trip",
        expires_at,
    )
    .unwrap();
    let offer = inv.offer.clone();
    let offer_pt = aead::open(&offer_key(&s), &invite_aad("offer", &invite_id), &offer).unwrap();

    // Handshake.
    let enc1 = bytes(0x90, 64);
    let (ct1, ss1) = encapsulate(&mut Fixed(enc1.clone()), &ek_a).unwrap();
    assert_eq!(decapsulate(&eph_a, &ct1).unwrap(), ss1);
    let t1 = transcript1(&invite_id, &bundle_a.hash(), &bundle_b.hash(), &ek_a, &ek_b, &ct1);
    let accept_sig = b.sign("accept", &t1);
    let enc2 = bytes(0xa0, 64);
    let (ct2, ss2) = encapsulate(&mut Fixed(enc2.clone()), &ek_b).unwrap();
    assert_eq!(decapsulate(&eph_b, &ct2).unwrap(), ss2);
    let t2 = transcript2(&t1, &ct2);
    let root = root_key(&t2, &s, &ss1, &ss2);
    let k_confirm = confirm_mac_key(&root);
    let confirm_sig = a.sign("confirm", &t2);

    // Accept and confirm through the API: accept draws ephemeral seed, encap randomness, nonce; confirm draws
    // encap randomness, nonce.
    let link = parse_link(&inv.link).unwrap();
    let opened = open_offer(&link, &offer, 0).unwrap();
    let accept_nonce = bytes(0xd0, 24);
    let (accept, pending_b) = accept_offer(
        &mut Fixed([bytes(0x61, 32), enc1.clone(), accept_nonce.clone()].concat()),
        &b,
        &bundle_b,
        &link,
        &opened,
    )
    .unwrap();
    let accept_pt = aead::open(&accept_key(&s), &invite_aad("accept", &invite_id), &accept).unwrap();
    let confirm_nonce = bytes(0xe0, 24);
    let (confirm, _) = complete_invite(
        &mut Fixed([enc2.clone(), confirm_nonce.clone()].concat()),
        &a,
        inv.pending,
        &accept,
        b.agent_id(),
        0,
    )
    .unwrap();
    let confirm_pt = aead::open(&confirm_seal_key(&s), &invite_aad("confirm", &invite_id), &confirm).unwrap();
    finish_join(&b, pending_b, &confirm, 0).unwrap();

    // Relay login signature and padding at bucket boundaries.
    let challenge = bytes(0xf0, 32);
    let auth_origin = "http://relay.example:8787";
    let auth_sig = a.sign("auth", &auth_data(&challenge, auth_origin));
    let pad_cases: Vec<Value> = [0usize, 254, 255, 256, 1023, 16384]
        .iter()
        .map(|&n| json!({"input_len": n, "padded_len": aead::pad(&vec![0x61; n]).unwrap().len()}))
        .collect();

    // Session.
    let ck_a2b: [u8; 32] = hkdf(b"", &root, b"pqlnk/v1/chain/a2b");
    let ck_b2a: [u8; 32] = hkdf(b"", &root, b"pqlnk/v1/chain/b2a");
    let mk0 = hmac(&ck_a2b, &[0x01]);
    let msg_key0 = message_key(&mk0);
    let mut alice = Session::new(Role::Inviter, a.agent_id(), bundle_b.clone(), &root, 0);
    let mut bob = Session::new(Role::Joiner, b.agent_id(), bundle_a.clone(), &root, 0);
    let pts = [
        Plaintext {
            kind: "text".into(),
            body: "hello bob".into(),
            re: None,
            sent_at: 1_800_000_000_100,
            id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
        },
        Plaintext {
            kind: "request".into(),
            body: "free fri-sun?".into(),
            re: None,
            sent_at: 1_800_000_000_200,
            id: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
        },
    ];
    let mut messages = Vec::new();
    for p in &pts {
        let payload = alice.encrypt(&mut Fixed(bytes(0xb0 + messages.len() as u8, 24)), p).unwrap();
        assert_eq!(&bob.decrypt(&payload, 0).unwrap(), p);
        messages.push(json!({"plaintext_json": String::from_utf8(serde_json::to_vec(p).unwrap()).unwrap(), "payload": b64(&payload)}));
    }
    let reply_pt = Plaintext {
        kind: "response".into(),
        body: "yes".into(),
        re: Some("AQEBAQEBAQEBAQEBAQEBAQ".into()),
        sent_at: 1_800_000_000_300,
        id: "AgICAgICAgICAgICAgICAg".into(),
    };
    let reply = bob.encrypt(&mut Fixed(bytes(0xc0, 24)), &reply_pt).unwrap();
    assert_eq!(alice.decrypt(&reply, 0).unwrap(), reply_pt);

    json!({
        "description": "pqlnk protocol v1 test vectors. Binary values are base64url without padding. See docs/SPEC.md.",
        "identities": {"a": identity_vector(&a), "b": identity_vector(&b)},
        "signature": {"signer": "a", "label": "test", "data_utf8": "pqlnk", "sig": b64(&sig)},
        "bundles": {
            "a": {"json": bundle_a, "tbs_sha256": b64(&bundle_a.hash())},
            "b": {"json": bundle_b, "tbs_sha256": b64(&bundle_b.hash())},
        },
        "invite": {
            "secret": b64(&s), "invite_id": invite_id, "link": invite_link(RELAY, &invite_id, &s),
            "k_offer": b64(&offer_key(&s)), "k_accept": b64(&accept_key(&s)), "k_confirm_seal": b64(&confirm_seal_key(&s)),
            "offer_aad_utf8": String::from_utf8(invite_aad("offer", &invite_id)).unwrap(),
            "ephemeral_a_seed": b64(&eph_a), "ek_a": b64(&ek_a), "ephemeral_b_seed": b64(&eph_b), "ek_b": b64(&ek_b),
            "offer_plaintext_utf8": String::from_utf8(offer_pt).unwrap(), "offer_nonce": b64(&offer_nonce), "offer": b64(&offer),
        },
        "handshake": {
            "encap1_randomness": b64(&enc1), "ct1": b64(&ct1), "ss1": b64(&ss1), "t1": b64(&t1),
            "accept_sig_by_b": b64(&accept_sig),
            "accept_nonce": b64(&accept_nonce), "accept_plaintext_utf8": String::from_utf8(accept_pt).unwrap(),
            "accept": b64(&accept),
            "confirm_sig_by_a": b64(&confirm_sig), "confirm_nonce": b64(&confirm_nonce),
            "confirm_plaintext_utf8": String::from_utf8(confirm_pt).unwrap(), "confirm": b64(&confirm),
            "encap2_randomness": b64(&enc2), "ct2": b64(&ct2), "ss2": b64(&ss2), "t2": b64(&t2),
            "root": b64(&root), "k_confirm": b64(&k_confirm), "confirm_mac": b64(&hmac(&k_confirm, &t2)),
        },
        "auth": {
            "signer": "a", "challenge": b64(&challenge), "relay_origin": auth_origin,
            "signed_data": b64(&auth_data(&challenge, auth_origin)), "sig": b64(&auth_sig),
        },
        "padding": {"note": "pad(x) of x = input_len bytes of 0x61", "cases": pad_cases},
        "session": {
            "ck_a2b": b64(&ck_a2b), "ck_b2a": b64(&ck_b2a),
            "a2b_msg0_mk": b64(&mk0), "a2b_msg0_key": b64(&msg_key0),
            "safety_code": safety_code(a.agent_id(), b.agent_id()),
            "a2b_messages": messages,
            "b2a_messages": [{"plaintext_json": String::from_utf8(serde_json::to_vec(&reply_pt).unwrap()).unwrap(), "payload": b64(&reply)}],
        },
    })
}

#[test]
fn test_vectors() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/test-vectors.json");
    let built = build();
    if std::env::var_os("PQLNK_WRITE_VECTORS").is_some() {
        std::fs::write(path, serde_json::to_string_pretty(&built).unwrap() + "\n").unwrap();
        return;
    }
    let stored: Value =
        serde_json::from_str(&std::fs::read_to_string(path).expect("run with PQLNK_WRITE_VECTORS=1 first")).unwrap();
    assert_eq!(built, stored, "implementation output differs from docs/test-vectors.json");
}
