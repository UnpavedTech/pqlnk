//! All protocol randomness flows through [`Entropy`] so test vectors can be generated deterministically.

pub trait Entropy {
    fn fill(&mut self, buf: &mut [u8]);

    fn bytes<const N: usize>(&mut self) -> [u8; N]
    where
        Self: Sized,
    {
        let mut b = [0u8; N];
        self.fill(&mut b);
        b
    }
}

/// Operating system randomness.
pub struct OsEntropy;

impl Entropy for OsEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        getrandom::fill(buf).expect("OS randomness unavailable");
    }
}

/// Deterministic stream for test vectors only: HKDF(seed, counter).
#[cfg(any(test, feature = "test-vectors"))]
pub struct SeededEntropy {
    seed: [u8; 32],
    counter: u64,
}

#[cfg(any(test, feature = "test-vectors"))]
impl SeededEntropy {
    pub fn new(label: &str) -> Self {
        Self { seed: crate::encoding::sha256(&[b"pqlnk/test-entropy", label.as_bytes()]), counter: 0 }
    }
}

#[cfg(any(test, feature = "test-vectors"))]
impl Entropy for SeededEntropy {
    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let block: [u8; 32] = crate::encoding::hkdf(&self.counter.to_be_bytes(), &self.seed, b"block");
            self.counter += 1;
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
    }
}
