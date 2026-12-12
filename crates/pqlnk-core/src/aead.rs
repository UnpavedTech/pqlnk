//! XChaCha20-Poly1305 sealing and plaintext padding (SPEC 5.1, 6.3).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::{Entropy, Error, Result};

pub const NONCE_LEN: usize = 24;
pub const MAX_PADDED: usize = 256 * 1024;

pub fn encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(*nonce);
    cipher.encrypt(&nonce, Payload { msg: pt, aad }).expect("encryption of bounded input cannot fail")
}

pub fn decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = XNonce::from(*nonce);
    cipher.decrypt(&nonce, Payload { msg: ct, aad }).map_err(|_| Error::Decrypt)
}

/// `seal(k, aad, pt) = nonce || ciphertext`, random nonce.
pub fn seal(rng: &mut impl Entropy, key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let nonce: [u8; NONCE_LEN] = rng.bytes();
    let mut out = nonce.to_vec();
    out.extend(encrypt(key, &nonce, aad, pt));
    out
}

pub fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(Error::Decrypt);
    }
    let (nonce, ct) = sealed.split_at(NONCE_LEN);
    decrypt(key, nonce.try_into().unwrap(), aad, ct)
}

fn bucket(len: usize) -> usize {
    for b in [256, 1024, 4096, 16384] {
        if len <= b {
            return b;
        }
    }
    len.div_ceil(16384) * 16384
}

/// `x || 0x80 || 0x00*` up to the next size bucket.
pub fn pad(pt: &[u8]) -> Result<Vec<u8>> {
    let target = bucket(pt.len() + 1);
    if target > MAX_PADDED {
        return Err(Error::Message("message too large"));
    }
    let mut out = Vec::with_capacity(target);
    out.extend_from_slice(pt);
    out.push(0x80);
    out.resize(target, 0);
    Ok(out)
}

pub fn unpad(padded: &[u8]) -> Result<&[u8]> {
    let end = padded.iter().rposition(|&b| b != 0).ok_or(Error::Message("bad padding"))?;
    if padded[end] != 0x80 {
        return Err(Error::Message("bad padding"));
    }
    Ok(&padded[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pad_roundtrip_and_buckets() {
        for len in [0, 1, 255, 256, 1000, 5000, 20000, 100_000] {
            let pt = vec![7u8; len];
            let p = pad(&pt).unwrap();
            assert!([256, 1024, 4096, 16384].contains(&p.len()) || p.len().is_multiple_of(16384));
            assert_eq!(unpad(&p).unwrap(), &pt[..]);
        }
        assert!(pad(&vec![0u8; MAX_PADDED]).is_err());
    }

    #[test]
    fn seal_open() {
        let mut rng = crate::entropy::SeededEntropy::new("aead");
        let key = [9u8; 32];
        let s = seal(&mut rng, &key, b"aad", b"hello");
        assert_eq!(open(&key, b"aad", &s).unwrap(), b"hello");
        assert!(open(&key, b"other", &s).is_err());
        let mut bad = s.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open(&key, b"aad", &bad).is_err());
    }
}
