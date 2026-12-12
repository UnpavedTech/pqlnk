//! Invite links and the pairing handshake (SPEC section 5).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{open, seal};
use crate::encoding::{b32, hkdf, hmac, hmac_verify, lp, serde_b64, serde_b64_32, sha256, unb64_array};
use crate::identity::{Bundle, Identity, check_kem_pub, decapsulate, encapsulate, kem_keypair, verify};
use crate::session::{Role, Session};
use crate::{Entropy, Error, Result};

pub const MAX_NOTE_CHARS: usize = 280;

// Key schedule pieces below are public so test vectors can expose intermediate values.

pub fn invite_id_for(secret: &[u8; 32]) -> String {
    b32(&sha256(&[b"pqlnk/v1/invite-id", secret])[..16])
}

pub fn offer_key(s: &[u8; 32]) -> [u8; 32] {
    hkdf(b"", s, b"pqlnk/v1/invite/offer")
}

pub fn accept_key(s: &[u8; 32]) -> [u8; 32] {
    hkdf(b"", s, b"pqlnk/v1/invite/accept")
}

pub fn confirm_seal_key(s: &[u8; 32]) -> [u8; 32] {
    hkdf(b"", s, b"pqlnk/v1/invite/confirm")
}

/// AAD for the offer, accept and confirm seals: the label followed by the ASCII invite id.
pub fn invite_aad(step: &str, invite_id: &str) -> Vec<u8> {
    format!("pqlnk/v1/invite/{step}{invite_id}").into_bytes()
}

pub fn transcript1(
    invite_id: &str,
    hash_a: &[u8; 32],
    hash_b: &[u8; 32],
    ek_a: &[u8],
    ek_b: &[u8],
    ct1: &[u8],
) -> [u8; 32] {
    let mut m = b"pqlnk/v1/t1".to_vec();
    lp(&mut m, invite_id.as_bytes());
    lp(&mut m, hash_a);
    lp(&mut m, hash_b);
    lp(&mut m, ek_a);
    lp(&mut m, ek_b);
    lp(&mut m, ct1);
    sha256(&[&m])
}

pub fn transcript2(t1: &[u8; 32], ct2: &[u8]) -> [u8; 32] {
    let mut m = b"pqlnk/v1/t2".to_vec();
    lp(&mut m, t1);
    lp(&mut m, ct2);
    sha256(&[&m])
}

pub fn root_key(t2: &[u8; 32], s: &[u8; 32], ss1: &[u8; 32], ss2: &[u8; 32]) -> [u8; 32] {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(s);
    ikm[32..64].copy_from_slice(ss1);
    ikm[64..].copy_from_slice(ss2);
    let root = hkdf(t2, &ikm, b"pqlnk/v1/root");
    ikm.zeroize();
    root
}

pub fn confirm_mac_key(root: &[u8; 32]) -> [u8; 32] {
    hkdf(b"", root, b"pqlnk/v1/confirm")
}

pub fn invite_link(relay: &str, invite_id: &str, secret: &[u8; 32]) -> String {
    format!("{}/i/{}#{}", relay.trim_end_matches('/'), invite_id, crate::encoding::b64(secret))
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ParsedLink {
    #[zeroize(skip)]
    pub relay: String,
    #[zeroize(skip)]
    pub invite_id: String,
    #[serde(with = "serde_b64_32")]
    pub secret: [u8; 32],
}

/// Parses `<relay>/i/<invite_id>#<secret>` and checks the id matches the secret.
pub fn parse_link(link: &str) -> Result<ParsedLink> {
    let link = link.trim();
    let (before, secret) = link.split_once('#').ok_or(Error::Invite("link has no #secret"))?;
    let idx = before.rfind("/i/").ok_or(Error::Invite("link has no /i/ path"))?;
    let relay = before[..idx].to_string();
    let invite_id = before[idx + 3..].split(['?', '/']).next().unwrap_or("").to_string();
    let secret: [u8; 32] = unb64_array(secret).map_err(|_| Error::Invite("bad secret"))?;
    if invite_id_for(&secret) != invite_id {
        return Err(Error::Invite("invite id does not match secret"));
    }
    if !(relay.starts_with("https://") || relay.starts_with("http://")) {
        return Err(Error::Invite("relay must be an http(s) URL"));
    }
    Ok(ParsedLink { relay, invite_id, secret })
}

#[derive(Serialize, Deserialize)]
struct OfferPlaintext {
    bundle: Bundle,
    #[serde(with = "serde_b64")]
    ek: Vec<u8>,
    #[serde(default)]
    note: String,
    expires_at: u64,
}

/// Inviter-side state kept until the invite is accepted or expires.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub struct InviterPending {
    #[zeroize(skip)]
    pub invite_id: String,
    #[serde(with = "serde_b64_32")]
    secret: [u8; 32],
    #[serde(with = "serde_b64_32")]
    eph_seed: [u8; 32],
    #[zeroize(skip)]
    #[serde(with = "serde_b64")]
    ek: Vec<u8>,
    #[zeroize(skip)]
    pub bundle: Bundle,
    #[zeroize(skip)]
    pub note: String,
    #[zeroize(skip)]
    pub expires_at: u64,
}

pub struct NewInvite {
    pub link: String,
    pub offer: Vec<u8>,
    pub pending: InviterPending,
}

/// SPEC 5.1.
pub fn create_invite(rng: &mut impl Entropy, bundle: &Bundle, note: &str, expires_at: u64) -> Result<NewInvite> {
    if note.chars().count() > MAX_NOTE_CHARS {
        return Err(Error::Invite("note too long"));
    }
    let secret: [u8; 32] = rng.bytes();
    let invite_id = invite_id_for(&secret);
    let (eph_seed, ek) = kem_keypair(rng);
    let pt = OfferPlaintext { bundle: bundle.clone(), ek: ek.clone(), note: note.to_string(), expires_at };
    let offer = seal(rng, &offer_key(&secret), &invite_aad("offer", &invite_id), &serde_json::to_vec(&pt)?);
    Ok(NewInvite {
        link: invite_link(&bundle.relay, &invite_id, &secret),
        offer,
        pending: InviterPending {
            invite_id,
            secret,
            eph_seed,
            ek,
            bundle: bundle.clone(),
            note: note.to_string(),
            expires_at,
        },
    })
}

/// A decrypted, verified offer as seen by the joiner.
#[derive(Clone, Debug)]
pub struct Offer {
    pub bundle: Bundle,
    pub agent_id: String,
    pub ek: Vec<u8>,
    pub note: String,
    pub expires_at: u64,
}

pub fn open_offer(link: &ParsedLink, offer: &[u8], now: u64) -> Result<Offer> {
    let pt = open(&offer_key(&link.secret), &invite_aad("offer", &link.invite_id), offer)
        .map_err(|_| Error::Invite("offer does not match link"))?;
    let pt: OfferPlaintext = serde_json::from_slice(&pt)?;
    let agent_id = pt.bundle.verify()?;
    check_kem_pub(&pt.ek)?;
    if pt.note.chars().count() > MAX_NOTE_CHARS {
        return Err(Error::Invite("note too long"));
    }
    if now > pt.expires_at {
        return Err(Error::Expired);
    }
    Ok(Offer { bundle: pt.bundle, agent_id, ek: pt.ek, note: pt.note, expires_at: pt.expires_at })
}

#[derive(Serialize, Deserialize)]
struct AcceptPlaintext {
    bundle: Bundle,
    #[serde(with = "serde_b64")]
    ek: Vec<u8>,
    #[serde(with = "serde_b64")]
    ct1: Vec<u8>,
    #[serde(with = "serde_b64")]
    sig: Vec<u8>,
}

/// Joiner-side state kept until the inviter's confirm arrives.
#[derive(Serialize, Deserialize, ZeroizeOnDrop)]
pub struct JoinerPending {
    #[zeroize(skip)]
    pub invite_id: String,
    #[serde(with = "serde_b64_32")]
    secret: [u8; 32],
    #[serde(with = "serde_b64_32")]
    eph_seed: [u8; 32],
    #[serde(with = "serde_b64_32")]
    ss1: [u8; 32],
    #[serde(with = "serde_b64_32")]
    t1: [u8; 32],
    #[zeroize(skip)]
    pub peer_bundle: Bundle,
    #[zeroize(skip)]
    pub peer: String,
    #[zeroize(skip)]
    pub note: String,
}

/// SPEC 5.2: returns the sealed accept to POST and the state to keep.
pub fn accept_offer(
    rng: &mut impl Entropy,
    me: &Identity,
    my_bundle: &Bundle,
    link: &ParsedLink,
    offer: &Offer,
) -> Result<(Vec<u8>, JoinerPending)> {
    if offer.agent_id == me.agent_id() {
        return Err(Error::Invite("cannot accept your own invite"));
    }
    let (eph_seed, ek_b) = kem_keypair(rng);
    let (ct1, ss1) = encapsulate(rng, &offer.ek)?;
    let t1 = transcript1(&link.invite_id, &offer.bundle.hash(), &my_bundle.hash(), &offer.ek, &ek_b, &ct1);
    let pt = AcceptPlaintext { bundle: my_bundle.clone(), ek: ek_b, ct1, sig: me.sign("accept", &t1) };
    let accept =
        seal(rng, &accept_key(&link.secret), &invite_aad("accept", &link.invite_id), &serde_json::to_vec(&pt)?);
    let pending = JoinerPending {
        invite_id: link.invite_id.clone(),
        secret: link.secret,
        eph_seed,
        ss1,
        t1,
        peer_bundle: offer.bundle.clone(),
        peer: offer.agent_id.clone(),
        note: offer.note.clone(),
    };
    Ok((accept, pending))
}

#[derive(Serialize, Deserialize)]
struct ConfirmPlaintext {
    #[serde(with = "serde_b64")]
    ct2: Vec<u8>,
    #[serde(with = "serde_b64")]
    sig: Vec<u8>,
    #[serde(with = "serde_b64")]
    mac: Vec<u8>,
}

/// SPEC 5.3: the inviter processes an `invite_accept` from `from`. Consumes the pending invite: on success the
/// caller must replace it with the returned session; it must never be completed twice.
pub fn complete_invite(
    rng: &mut impl Entropy,
    me: &Identity,
    pending: InviterPending,
    accept: &[u8],
    from: &str,
    now: u64,
) -> Result<(Vec<u8>, Session)> {
    if now > pending.expires_at {
        return Err(Error::Expired);
    }
    let pt = open(&accept_key(&pending.secret), &invite_aad("accept", &pending.invite_id), accept)
        .map_err(|_| Error::Invite("accept does not match invite"))?;
    let pt: AcceptPlaintext = serde_json::from_slice(&pt)?;
    let peer = pt.bundle.verify()?;
    if peer != from {
        return Err(Error::Invite("accept bundle does not match sender"));
    }
    if peer == me.agent_id() {
        return Err(Error::Invite("cannot pair with yourself"));
    }
    check_kem_pub(&pt.ek)?;
    let t1 = transcript1(&pending.invite_id, &pending.bundle.hash(), &pt.bundle.hash(), &pending.ek, &pt.ek, &pt.ct1);
    verify(&pt.bundle.ed, &pt.bundle.dsa, "accept", &t1, &pt.sig)?;

    let mut ss1 = decapsulate(&pending.eph_seed, &pt.ct1)?;
    let (ct2, mut ss2) = encapsulate(rng, &pt.ek)?;
    let t2 = transcript2(&t1, &ct2);
    let mut root = root_key(&t2, &pending.secret, &ss1, &ss2);
    let mut k_mac = confirm_mac_key(&root);
    let confirm = ConfirmPlaintext { ct2, sig: me.sign("confirm", &t2), mac: hmac(&k_mac, &t2).to_vec() };
    let sealed = seal(
        rng,
        &confirm_seal_key(&pending.secret),
        &invite_aad("confirm", &pending.invite_id),
        &serde_json::to_vec(&confirm)?,
    );
    let session = Session::new(Role::Inviter, me.agent_id(), pt.bundle, &root, now);
    for k in [&mut ss1, &mut ss2, &mut root, &mut k_mac] {
        k.zeroize();
    }
    Ok((sealed, session))
}

/// SPEC 5.3, joiner side: processes the inviter's confirm and returns the active session.
pub fn finish_join(me: &Identity, pending: JoinerPending, confirm: &[u8], now: u64) -> Result<Session> {
    let pt = open(&confirm_seal_key(&pending.secret), &invite_aad("confirm", &pending.invite_id), confirm)
        .map_err(|_| Error::Invite("confirm does not match invite"))?;
    let c: ConfirmPlaintext = serde_json::from_slice(&pt)?;
    let t2 = transcript2(&pending.t1, &c.ct2);
    verify(&pending.peer_bundle.ed, &pending.peer_bundle.dsa, "confirm", &t2, &c.sig)?;
    let mut ss2 = decapsulate(&pending.eph_seed, &c.ct2)?;
    let mut root = root_key(&t2, &pending.secret, &pending.ss1, &ss2);
    let mut k_mac = confirm_mac_key(&root);
    let ok = hmac_verify(&k_mac, &t2, &c.mac);
    let session = ok.then(|| Session::new(Role::Joiner, me.agent_id(), pending.peer_bundle.clone(), &root, now));
    for k in [&mut ss2, &mut root, &mut k_mac] {
        k.zeroize();
    }
    session.ok_or(Error::Invite("confirm MAC mismatch"))
}
