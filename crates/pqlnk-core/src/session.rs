//! Per-pair symmetric ratchet and message encryption (SPEC section 6).

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::aead::{self, NONCE_LEN, pad, unpad};
use crate::encoding::{hkdf, hmac, lp, serde_b64_32};
use crate::identity::Bundle;
use crate::{Entropy, Error, Result};

pub const HEADER_LEN: usize = 4 + 8 + NONCE_LEN;
pub const MAX_SKIP: u64 = 1000;
pub const SKIPPED_KEY_TTL_MS: u64 = 30 * 24 * 3600 * 1000;
pub const MESSAGE_TYPES: &[&str] = &["text", "request", "response", "event"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Inviter,
    Joiner,
}

/// SPEC 6.3 decrypted message content.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plaintext {
    #[serde(rename = "type")]
    pub kind: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub re: Option<String>,
    pub sent_at: u64,
    pub id: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct SkippedKey {
    n: u64,
    stored_at: u64,
    #[serde(with = "serde_b64_32")]
    mk: [u8; 32],
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub v: u32,
    pub role: Role,
    pub me: String,
    pub peer: String,
    pub peer_bundle: Bundle,
    pub created_at: u64,
    epoch: u32,
    #[serde(with = "serde_b64_32")]
    send_ck: [u8; 32],
    send_n: u64,
    #[serde(with = "serde_b64_32")]
    recv_ck: [u8; 32],
    recv_n: u64,
    skipped: Vec<SkippedKey>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.send_ck.zeroize();
        self.recv_ck.zeroize();
    }
}

fn step(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (hmac(ck, &[0x01]), hmac(ck, &[0x02]))
}

/// The AEAD key for one message. The nonce is random and carried in the header.
pub fn message_key(mk: &[u8; 32]) -> [u8; 32] {
    hkdf(b"", mk, b"pqlnk/v1/msg-key")
}

fn aad(sender: &str, recipient: &str, header: &[u8]) -> Vec<u8> {
    let mut a = b"pqlnk/v1/msg".to_vec();
    lp(&mut a, sender.as_bytes());
    lp(&mut a, recipient.as_bytes());
    a.extend_from_slice(header);
    a
}

fn open_with(mk: &[u8; 32], aad: &[u8], nonce: &[u8; NONCE_LEN], ct: &[u8]) -> Result<Vec<u8>> {
    let mut key = message_key(mk);
    let r = aead::decrypt(&key, nonce, aad, ct);
    key.zeroize();
    r
}

impl Session {
    pub fn new(role: Role, me: &str, peer_bundle: Bundle, root: &[u8; 32], now: u64) -> Self {
        let a2b: [u8; 32] = hkdf(b"", root, b"pqlnk/v1/chain/a2b");
        let b2a: [u8; 32] = hkdf(b"", root, b"pqlnk/v1/chain/b2a");
        let (send_ck, recv_ck) = match role {
            Role::Inviter => (a2b, b2a),
            Role::Joiner => (b2a, a2b),
        };
        Self {
            v: 1,
            role,
            me: me.to_string(),
            peer: peer_bundle.agent_id(),
            peer_bundle,
            created_at: now,
            epoch: 0,
            send_ck,
            send_n: 0,
            recv_ck,
            recv_n: 0,
            skipped: Vec::new(),
        }
    }

    pub fn sent_count(&self) -> u64 {
        self.send_n
    }

    pub fn received_count(&self) -> u64 {
        self.recv_n
    }

    /// Encrypts and advances the sending chain. Durably persist the session before sending the result.
    pub fn encrypt(&mut self, rng: &mut impl Entropy, pt: &Plaintext) -> Result<Vec<u8>> {
        if !MESSAGE_TYPES.contains(&pt.kind.as_str()) {
            return Err(Error::Message("unknown message type"));
        }
        let padded = pad(&serde_json::to_vec(pt)?)?;
        let (mut mk, next) = step(&self.send_ck);
        let nonce: [u8; NONCE_LEN] = rng.bytes();
        let mut header = self.epoch.to_be_bytes().to_vec();
        header.extend_from_slice(&self.send_n.to_be_bytes());
        header.extend_from_slice(&nonce);
        let mut key = message_key(&mk);
        let ct = aead::encrypt(&key, &nonce, &aad(&self.me, &self.peer, &header), &padded);
        key.zeroize();
        mk.zeroize();
        self.send_ck = next;
        self.send_n += 1;
        let mut out = header;
        out.extend(ct);
        Ok(out)
    }

    /// Decrypts a message from the peer. State changes only if authentication succeeds; a message key is consumed
    /// once it authenticates, even if the plaintext then fails to parse.
    pub fn decrypt(&mut self, payload: &[u8], now: u64) -> Result<Plaintext> {
        if payload.len() < HEADER_LEN + 16 {
            return Err(Error::Message("payload too short"));
        }
        self.skipped.retain(|k| now.saturating_sub(k.stored_at) <= SKIPPED_KEY_TTL_MS);
        let (header, ct) = payload.split_at(HEADER_LEN);
        let epoch = u32::from_be_bytes(header[..4].try_into().unwrap());
        let n = u64::from_be_bytes(header[4..12].try_into().unwrap());
        let nonce: [u8; NONCE_LEN] = header[12..].try_into().unwrap();
        if epoch != self.epoch {
            return Err(Error::Message("unknown epoch"));
        }
        let aad = aad(&self.peer, &self.me, header);

        if n < self.recv_n {
            let idx =
                self.skipped.iter().position(|k| k.n == n).ok_or(Error::Message("duplicate or expired message"))?;
            let pt = open_with(&self.skipped[idx].mk, &aad, &nonce, ct)?;
            self.skipped.remove(idx);
            return parse_plaintext(&pt);
        }
        if n - self.recv_n > MAX_SKIP {
            return Err(Error::Message("too many skipped messages"));
        }

        let mut ck = self.recv_ck;
        let mut new_skipped = Vec::new();
        for i in self.recv_n..n {
            let (mk, next) = step(&ck);
            new_skipped.push(SkippedKey { n: i, stored_at: now, mk });
            ck = next;
        }
        let (mut mk, next) = step(&ck);
        ck.zeroize();
        let result = open_with(&mk, &aad, &nonce, ct);
        mk.zeroize();
        let pt = result?;

        self.recv_ck = next;
        self.recv_n = n + 1;
        self.skipped.extend(new_skipped);
        let excess = self.skipped.len().saturating_sub(MAX_SKIP as usize);
        self.skipped.drain(..excess);
        parse_plaintext(&pt)
    }
}

fn parse_plaintext(padded: &[u8]) -> Result<Plaintext> {
    let pt: Plaintext = serde_json::from_slice(unpad(padded)?)?;
    if !MESSAGE_TYPES.contains(&pt.kind.as_str()) {
        return Err(Error::Message("unknown message type"));
    }
    Ok(pt)
}
