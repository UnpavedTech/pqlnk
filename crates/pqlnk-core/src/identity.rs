//! Identities, hybrid signatures, bundles and X-Wing helpers (SPEC section 3).

use ed25519_dalek::Signer as _;
use ml_dsa::{B32, EncodedVerifyingKey, Keypair as _, MlDsa65};
use serde::{Deserialize, Serialize};
use x_wing::kem::{Decapsulate, Decapsulator, KeyExport};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::encoding::{b32, lp, serde_b64, serde_b64_32, sha256};
use crate::{Entropy, Error, Result};

pub const ED_PUB_LEN: usize = 32;
pub const DSA_PUB_LEN: usize = 1952;
pub const KEM_PUB_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub const KEM_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
pub const ED_SIG_LEN: usize = 64;
pub const DSA_SIG_LEN: usize = 3309;
pub const SIG_LEN: usize = ED_SIG_LEN + DSA_SIG_LEN;
pub const MAX_NAME_CHARS: usize = 64;
const DSA_CTX: &[u8] = b"pqlnk";

/// The 32-byte secret seeds an identity is derived from. This is what gets stored on disk.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct IdentitySeeds {
    #[serde(with = "serde_b64_32")]
    pub ed: [u8; 32],
    #[serde(with = "serde_b64_32")]
    pub dsa: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicIdentity {
    #[serde(with = "serde_b64")]
    pub ed: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub dsa: Vec<u8>,
}

pub struct Identity {
    seeds: IdentitySeeds,
    ed_sk: ed25519_dalek::SigningKey,
    dsa_sk: ml_dsa::SigningKey<MlDsa65>,
    public: PublicIdentity,
    agent_id: String,
}

impl Identity {
    pub fn generate(rng: &mut impl Entropy) -> Self {
        Self::from_seeds(IdentitySeeds { ed: rng.bytes(), dsa: rng.bytes() })
    }

    pub fn from_seeds(seeds: IdentitySeeds) -> Self {
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&seeds.ed);
        let dsa_sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&B32::from(seeds.dsa));
        let public = PublicIdentity {
            ed: ed_sk.verifying_key().to_bytes().to_vec(),
            dsa: dsa_sk.verifying_key().encode().to_vec(),
        };
        let agent_id = agent_id_for(&public.ed, &public.dsa);
        Self { seeds, ed_sk, dsa_sk, public, agent_id }
    }

    pub fn seeds(&self) -> &IdentitySeeds {
        &self.seeds
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn agent_id(&self) -> &str {
        &self.agent_id
    }

    /// SPEC 3.1 hybrid signature.
    pub fn sign(&self, label: &str, data: &[u8]) -> Vec<u8> {
        let m = sig_message(label, data);
        let mut sig = self.ed_sk.sign(&m).to_bytes().to_vec();
        let dsa = self.dsa_sk.expanded_key().sign_deterministic(&m, DSA_CTX).expect("context is short");
        sig.extend_from_slice(&dsa.encode());
        sig
    }

    /// Builds a signed bundle. `name` is truncated to 64 Unicode scalar values.
    pub fn bundle(&self, name: &str, relay: &str, created_at: u64) -> Bundle {
        let mut b = Bundle {
            v: 1,
            ed: self.public.ed.clone(),
            dsa: self.public.dsa.clone(),
            name: name.chars().take(MAX_NAME_CHARS).collect(),
            relay: relay.to_string(),
            created_at,
            sig: Vec::new(),
        };
        b.sig = self.sign("bundle", &b.tbs());
        b
    }
}

fn sig_message(label: &str, data: &[u8]) -> Vec<u8> {
    let mut m = b"pqlnk/v1/sig".to_vec();
    lp(&mut m, label.as_bytes());
    lp(&mut m, data);
    m
}

/// SPEC 3: `b32(H("pqlnk/v1/agent-id" || lp(ed) || lp(dsa)))`.
pub fn agent_id_for(ed: &[u8], dsa: &[u8]) -> String {
    let mut m = Vec::new();
    lp(&mut m, ed);
    lp(&mut m, dsa);
    b32(&sha256(&[b"pqlnk/v1/agent-id", &m]))
}

/// Human-facing fingerprint: the first 16 agent id characters (80 bits), e.g. `abcd-efgh-ijkl-mnop`.
pub fn fingerprint(agent_id: &str) -> String {
    let chars: Vec<char> = agent_id.chars().take(16).collect();
    chars.chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join("-")
}

/// SPEC 3.3 safety code for a pair: the same 20 digits on both sides, to compare out of band.
pub fn safety_code(agent_a: &str, agent_b: &str) -> String {
    let (lo, hi) = if agent_a <= agent_b { (agent_a, agent_b) } else { (agent_b, agent_a) };
    let mut m = Vec::new();
    lp(&mut m, lo.as_bytes());
    lp(&mut m, hi.as_bytes());
    let h = sha256(&[b"pqlnk/v1/safety", &m]);
    (0..4)
        .map(|i| format!("{:05}", u32::from_be_bytes(h[i * 4..i * 4 + 4].try_into().unwrap()) % 100_000))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Verify a SPEC 3.1 hybrid signature. Both halves must verify.
pub fn verify(ed: &[u8], dsa: &[u8], label: &str, data: &[u8], sig: &[u8]) -> Result<()> {
    if sig.len() != SIG_LEN {
        return Err(Error::BadSignature("length"));
    }
    let m = sig_message(label, data);
    let ed_pk: [u8; 32] = ed.try_into().map_err(|_| Error::InvalidKey("ed25519 length"))?;
    let ed_vk = ed25519_dalek::VerifyingKey::from_bytes(&ed_pk).map_err(|_| Error::InvalidKey("ed25519"))?;
    let ed_sig = ed25519_dalek::Signature::from_bytes(sig[..ED_SIG_LEN].try_into().unwrap());
    ed_vk.verify_strict(&m, &ed_sig).map_err(|_| Error::BadSignature("ed25519"))?;

    let enc = EncodedVerifyingKey::<MlDsa65>::try_from(dsa).map_err(|_| Error::InvalidKey("ml-dsa length"))?;
    let dsa_vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc);
    let dsa_sig = ml_dsa::Signature::<MlDsa65>::try_from(&sig[ED_SIG_LEN..])
        .map_err(|_| Error::BadSignature("ml-dsa encoding"))?;
    if !dsa_vk.verify_with_context(&m, DSA_CTX, &dsa_sig) {
        return Err(Error::BadSignature("ml-dsa"));
    }
    Ok(())
}

/// A fresh ephemeral X-Wing key pair: `(secret seed, public encapsulation key)`.
pub fn kem_keypair(rng: &mut impl Entropy) -> ([u8; 32], Vec<u8>) {
    let seed: [u8; 32] = rng.bytes();
    let dk = x_wing::DecapsulationKey::from(seed);
    (seed, dk.encapsulation_key().to_bytes().to_vec())
}

pub fn check_kem_pub(kem_pub: &[u8]) -> Result<()> {
    if kem_pub.len() != KEM_PUB_LEN {
        return Err(Error::InvalidKey("x-wing key length"));
    }
    x_wing::EncapsulationKey::try_from(kem_pub).map(|_| ()).map_err(|_| Error::InvalidKey("x-wing"))
}

/// X-Wing encapsulation: returns `(ciphertext, shared_secret)`.
pub fn encapsulate(rng: &mut impl Entropy, kem_pub: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    check_kem_pub(kem_pub)?;
    let ek = x_wing::EncapsulationKey::try_from(kem_pub).map_err(|_| Error::InvalidKey("x-wing"))?;
    let mut randomness = [0u8; x_wing::ENCAPSULATION_RANDOMNESS_SIZE];
    rng.fill(&mut randomness);
    let (ct, ss) = ek.encapsulate_deterministic(&randomness.into());
    randomness.zeroize();
    Ok((ct.to_vec(), ss.into()))
}

pub fn decapsulate(seed: &[u8; 32], ct: &[u8]) -> Result<[u8; 32]> {
    if ct.len() != KEM_CT_LEN {
        return Err(Error::InvalidKey("x-wing ciphertext length"));
    }
    let dk = x_wing::DecapsulationKey::from(*seed);
    let ss = dk.decapsulate_slice(ct).map_err(|_| Error::InvalidKey("x-wing ciphertext"))?;
    Ok(ss.into())
}

/// SPEC 3.2 signed public description of an identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub v: u32,
    #[serde(with = "serde_b64")]
    pub ed: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub dsa: Vec<u8>,
    #[serde(default)]
    pub name: String,
    pub relay: String,
    pub created_at: u64,
    #[serde(with = "serde_b64")]
    pub sig: Vec<u8>,
}

impl Bundle {
    pub fn tbs(&self) -> Vec<u8> {
        let mut m = Vec::new();
        lp(&mut m, &self.v.to_be_bytes());
        lp(&mut m, &self.ed);
        lp(&mut m, &self.dsa);
        lp(&mut m, self.name.as_bytes());
        lp(&mut m, self.relay.as_bytes());
        lp(&mut m, &self.created_at.to_be_bytes());
        m
    }

    pub fn hash(&self) -> [u8; 32] {
        sha256(&[&self.tbs()])
    }

    pub fn agent_id(&self) -> String {
        agent_id_for(&self.ed, &self.dsa)
    }

    /// Checks structure and self-signature; returns the agent id.
    pub fn verify(&self) -> Result<String> {
        if self.v != 1 {
            return Err(Error::InvalidKey("unsupported bundle version"));
        }
        if self.ed.len() != ED_PUB_LEN || self.dsa.len() != DSA_PUB_LEN {
            return Err(Error::InvalidKey("bundle key length"));
        }
        if self.name.chars().count() > MAX_NAME_CHARS {
            return Err(Error::InvalidKey("bundle name too long"));
        }
        verify(&self.ed, &self.dsa, "bundle", &self.tbs(), &self.sig)?;
        Ok(self.agent_id())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::SeededEntropy;

    #[test]
    fn sizes_and_roundtrip() {
        let id = Identity::generate(&mut SeededEntropy::new("id"));
        assert_eq!(id.public().ed.len(), ED_PUB_LEN);
        assert_eq!(id.public().dsa.len(), DSA_PUB_LEN);
        assert_eq!(id.agent_id().len(), 52);
        let again = Identity::from_seeds(id.seeds().clone());
        assert_eq!(again.public(), id.public());
        assert_eq!(fingerprint(id.agent_id()).len(), 19);
    }

    #[test]
    fn hybrid_signature() {
        let id = Identity::generate(&mut SeededEntropy::new("sig"));
        let p = id.public();
        let sig = id.sign("test", b"data");
        assert_eq!(sig.len(), SIG_LEN);
        verify(&p.ed, &p.dsa, "test", b"data", &sig).unwrap();
        assert!(verify(&p.ed, &p.dsa, "other", b"data", &sig).is_err());
        assert!(verify(&p.ed, &p.dsa, "test", b"datb", &sig).is_err());
        for i in [0, ED_SIG_LEN + 10] {
            let mut bad = sig.clone();
            bad[i] ^= 1;
            assert!(verify(&p.ed, &p.dsa, "test", b"data", &bad).is_err());
        }
    }

    #[test]
    fn kem_roundtrip() {
        let mut rng = SeededEntropy::new("kem");
        let (seed, pk) = kem_keypair(&mut rng);
        assert_eq!(pk.len(), KEM_PUB_LEN);
        let (ct, ss) = encapsulate(&mut rng, &pk).unwrap();
        assert_eq!(ct.len(), KEM_CT_LEN);
        assert_eq!(decapsulate(&seed, &ct).unwrap(), ss);
        assert!(decapsulate(&seed, &ct[1..]).is_err());
        assert!(encapsulate(&mut rng, &pk[1..]).is_err());
    }

    #[test]
    fn safety_code_is_symmetric() {
        let a = safety_code("aaaa", "bbbb");
        assert_eq!(a, safety_code("bbbb", "aaaa"));
        assert_eq!(a.len(), 23);
        assert_ne!(a, safety_code("aaaa", "cccc"));
    }

    #[test]
    fn bundle_verify() {
        let id = Identity::generate(&mut SeededEntropy::new("bundle"));
        let b = id.bundle("alice's agent", "https://relay.test", 1);
        assert_eq!(b.verify().unwrap(), id.agent_id());
        let json = serde_json::to_string(&b).unwrap();
        let b2: Bundle = serde_json::from_str(&json).unwrap();
        assert_eq!(b2.verify().unwrap(), id.agent_id());
        let mut tampered = b.clone();
        tampered.name = "mallory".into();
        assert!(tampered.verify().is_err());
    }
}
