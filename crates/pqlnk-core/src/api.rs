//! Relay HTTP and WebSocket wire types (SPEC sections 4 and 7), shared by the relay and clients.

use serde::{Deserialize, Serialize};

use crate::encoding::unb64;
use crate::identity::{DSA_PUB_LEN, ED_PUB_LEN, agent_id_for, verify};
use crate::{Error, Result};

pub const MAX_PAYLOAD_B64: usize = 350_000;
pub const MAX_INVITE_TTL_MS: u64 = 7 * 24 * 3600 * 1000;
pub const DEFAULT_INVITE_TTL_MS: u64 = 24 * 3600 * 1000;

pub const KIND_MSG: &str = "msg";
pub const KIND_CONFIRM: &str = "confirm";
pub const KIND_INVITE_ACCEPT: &str = "invite_accept";
pub const KIND_UNPAIRED: &str = "unpaired";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub ed: String,
    pub dsa: String,
    pub challenge: String,
    pub sig: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub agent_id: String,
    pub token: String,
    pub expires_at: u64,
}

pub const CHALLENGE_LEN: usize = 32;

/// Bytes signed for login: `lp(challenge) || lp(relay_origin)`.
pub fn auth_data(challenge: &[u8], relay_origin: &str) -> Vec<u8> {
    let mut d = Vec::new();
    crate::encoding::lp(&mut d, challenge);
    crate::encoding::lp(&mut d, relay_origin.trim_end_matches('/').as_bytes());
    d
}

pub struct VerifiedLogin {
    pub agent_id: String,
    pub ed: Vec<u8>,
    pub dsa: Vec<u8>,
    pub challenge: Vec<u8>,
}

/// Relay side of SPEC 4. The caller must still check the challenge is one it issued, unexpired and unused.
pub fn verify_login(req: &LoginRequest, relay_origin: &str) -> Result<VerifiedLogin> {
    let ed = unb64(&req.ed)?;
    let dsa = unb64(&req.dsa)?;
    let challenge = unb64(&req.challenge)?;
    let sig = unb64(&req.sig)?;
    if challenge.len() != CHALLENGE_LEN {
        return Err(Error::Encoding("challenge length"));
    }
    if ed.len() != ED_PUB_LEN || dsa.len() != DSA_PUB_LEN {
        return Err(Error::InvalidKey("identity key length"));
    }
    verify(&ed, &dsa, "auth", &auth_data(&challenge, relay_origin), &sig)?;
    Ok(VerifiedLogin { agent_id: agent_id_for(&ed, &dsa), ed, dsa, challenge })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateInviteRequest {
    pub invite_id: String,
    pub offer: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteResponse {
    pub invite_id: String,
    pub offer: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptRequest {
    pub accept: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptResponse {
    pub owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pairing {
    pub peer: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingsResponse {
    pub pairings: Vec<Pairing>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SendRequest {
    pub to: String,
    pub id: String,
    pub kind: String,
    /// Required for `confirm`, absent for `msg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<String>,
    pub payload: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub id: String,
    pub seq: u64,
    pub from: String,
    pub to: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_id: Option<String>,
    #[serde(default)]
    pub payload: String,
    pub received_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessagesResponse {
    pub messages: Vec<Message>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AckRequest {
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorBody {
    pub error: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsServerFrame {
    Message { message: Message },
    Ping,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WsClientFrame {
    Ack { ids: Vec<String> },
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64;
    use crate::entropy::SeededEntropy;
    use crate::{Entropy, Identity};

    #[test]
    fn login_roundtrip() {
        let mut rng = SeededEntropy::new("login");
        let id = Identity::generate(&mut rng);
        let challenge: [u8; 32] = rng.bytes();
        let req = LoginRequest {
            ed: b64(&id.public().ed),
            dsa: b64(&id.public().dsa),
            challenge: b64(&challenge),
            sig: b64(&id.sign("auth", &auth_data(&challenge, "https://r.test"))),
        };
        let v = verify_login(&req, "https://r.test/").unwrap();
        assert_eq!(v.agent_id, id.agent_id());
        assert!(verify_login(&req, "https://evil.test").is_err());
    }

    #[test]
    fn ws_frames() {
        let f: WsClientFrame = serde_json::from_str(r#"{"type":"ack","ids":["a"]}"#).unwrap();
        assert!(matches!(f, WsClientFrame::Ack { ids } if ids == ["a"]));
        let s = serde_json::to_string(&WsServerFrame::Ping).unwrap();
        assert_eq!(s, r#"{"type":"ping"}"#);
    }
}
