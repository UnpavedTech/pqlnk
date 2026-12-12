//! pqlnk protocol core. See `docs/SPEC.md`; section numbers in comments refer to it.

pub mod aead;
pub mod api;
pub mod encoding;
pub mod entropy;
pub mod identity;
pub mod pairing;
pub mod session;

pub use entropy::{Entropy, OsEntropy};
pub use identity::{Bundle, Identity, PublicIdentity, agent_id_for};
pub use session::{Plaintext, Session};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("encoding error: {0}")]
    Encoding(&'static str),
    #[error("invalid key: {0}")]
    InvalidKey(&'static str),
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid invite: {0}")]
    Invite(&'static str),
    #[error("invite expired")]
    Expired,
    #[error("message rejected: {0}")]
    Message(&'static str),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}
