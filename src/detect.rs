use sha2::{Digest, Sha256};

pub fn entropy(s: &str) -> f32 {
    let b = s.as_bytes();
    if b.is_empty() { return 0.0; }
    let mut c = [0u32; 256];
    for x in b { c[*x as usize] += 1; }
    let n = b.len() as f32;
    -c.iter().filter(|x| **x > 0).map(|x| { let p = *x as f32 / n; p * p.log2() }).sum::<f32>()
}

pub fn brainwallet(p: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(p.as_bytes());
    h.finalize().into()
}
