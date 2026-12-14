use hmac::{Hmac, Mac};
use once_cell::sync::Lazy;
use secp256k1::{All, PublicKey, Scalar, Secp256k1, SecretKey};
use sha2::Sha512;

type H = Hmac<Sha512>;
static CTX: Lazy<Secp256k1<All>> = Lazy::new(Secp256k1::new);
pub fn ctx() -> &'static Secp256k1<All> { &CTX }

pub struct Xprv { pub key: [u8; 32], pub chain: [u8; 32] }

pub fn master(seed: &[u8]) -> Xprv {
    let mut m = H::new_from_slice(b"Bitcoin seed").unwrap();
    m.update(seed);
    let o = m.finalize().into_bytes();
    let mut k = [0u8; 32]; k.copy_from_slice(&o[..32]);
    let mut c = [0u8; 32]; c.copy_from_slice(&o[32..]);
    Xprv { key: k, chain: c }
}

pub fn child(x: &Xprv, i: u32) -> Option<Xprv> {
    let mut m = H::new_from_slice(&x.chain).ok()?;
    if i >= 0x8000_0000 { m.update([0u8]); m.update(x.key); }
    else {
        let sk = SecretKey::from_slice(&x.key).ok()?;
        m.update(PublicKey::from_secret_key(ctx(), &sk).serialize());
    }
    m.update(i.to_be_bytes());
    let o = m.finalize().into_bytes();
    let il: [u8; 32] = o[..32].try_into().ok()?;
    let sc = Scalar::from_be_bytes(il).ok()?;
    let sk = SecretKey::from_slice(&x.key).ok()?;
    let sk2 = sk.add_tweak(&sc).ok()?;
    let mut c = [0u8; 32]; c.copy_from_slice(&o[32..]);
    Some(Xprv { key: sk2.secret_bytes(), chain: c })
}

pub fn parse_path(p: &str) -> Option<Vec<u32>> {
    let mut o = Vec::new();
    for s in p.split('/') {
        if s.is_empty() || s == "m" { continue; }
        let hard = s.ends_with('\'') || s.ends_with('h') || s.ends_with('H');
        let n: u32 = s.trim_end_matches(['\'', 'h', 'H']).parse().ok()?;
        o.push(if hard { n | 0x8000_0000 } else { n });
    }
    Some(o)
}

pub fn derive_secp(seed: &[u8], path: &str) -> Option<[u8; 32]> {
    let mut x = master(seed);
    for i in parse_path(path)? { x = child(&x, i)?; }
    Some(x.key)
}

pub struct Slip { pub key: [u8; 32], pub chain: [u8; 32] }

pub fn slip_master(seed: &[u8]) -> Slip {
    let mut m = H::new_from_slice(b"ed25519 seed").unwrap();
    m.update(seed);
    let o = m.finalize().into_bytes();
    let mut k = [0u8; 32]; k.copy_from_slice(&o[..32]);
    let mut c = [0u8; 32]; c.copy_from_slice(&o[32..]);
    Slip { key: k, chain: c }
}

pub fn slip_child(s: &Slip, i: u32) -> Slip {
    let i = i | 0x8000_0000;
    let mut m = H::new_from_slice(&s.chain).unwrap();
    m.update([0u8]); m.update(s.key); m.update(i.to_be_bytes());
    let o = m.finalize().into_bytes();
    let mut k = [0u8; 32]; k.copy_from_slice(&o[..32]);
    let mut c = [0u8; 32]; c.copy_from_slice(&o[32..]);
    Slip { key: k, chain: c }
}

pub fn derive_ed(seed: &[u8], path: &str) -> Option<[u8; 32]> {
    let mut s = slip_master(seed);
    for i in parse_path(path)? { s = slip_child(&s, i); }
    Some(s.key)
}
