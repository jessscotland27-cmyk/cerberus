use crate::hd::{ctx, derive_ed, derive_secp};
use bech32::{ToBase32, Variant};
use ripemd::Ripemd160;
use secp256k1::{PublicKey, SecretKey};
use sha2::{Digest, Sha256};
use sha3::Keccak256;

pub const BTC_PATHS: &[&str] = &[
    "m/84'/0'/0'/0/0", "m/44'/0'/0'/0/0", "m/49'/0'/0'/0/0",
    "m/84'/0'/0'/1/0", "m/44'/0'/0'/0/1", "m/86'/0'/0'/0/0",
    "m/0'/0/0", "m/0/0", "m/44'/0'/0'",
];
pub const EVM_PATHS: &[&str] = &[
    "m/44'/60'/0'/0/0", "m/44'/60'/0'/0/1", "m/44'/60'/0'/0/2",
    "m/44'/60'/0'/0/3", "m/44'/60'/0'/0/4", "m/44'/60'/0'/0/5",
    "m/44'/60'/0'/0/6", "m/44'/60'/0'/0/7", "m/44'/60'/0'/0/8",
    "m/44'/60'/0'/0/9", "m/44'/60'/0'", "m/44'/60'/0'/0/10",
];
pub const SOL_PATHS: &[&str] = &[
    "m/44'/501'/0'/0'", "m/44'/501'/1'/0'", "m/44'/501'/2'/0'",
    "m/44'/501'/3'/0'", "m/44'/501'/4'/0'", "m/44'/501'/0'",
];

fn eip55(a: &[u8; 20]) -> String {
    let hex: String = a.iter().map(|b| format!("{:02x}", b)).collect();
    let h = Keccak256::digest(hex.as_bytes());
    let mut o = String::with_capacity(42);
    o.push_str("0x");
    for (i, ch) in hex.chars().enumerate() {
        let nib = (h[i / 2] >> (if i % 2 == 0 { 4 } else { 0 })) & 0xf;
        if ch.is_ascii_alphabetic() && nib >= 8 { o.push(ch.to_ascii_uppercase()); }
        else { o.push(ch); }
    }
    o
}

pub fn evm(k: &[u8; 32]) -> Option<String> {
    let sk = SecretKey::from_slice(k).ok()?;
    let pk = PublicKey::from_secret_key(ctx(), &sk).serialize_uncompressed();
    let h = Keccak256::digest(&pk[1..]);
    let mut a = [0u8; 20]; a.copy_from_slice(&h[12..]);
    Some(eip55(&a))
}

pub fn btc(k: &[u8; 32]) -> Option<(String, String)> {
    let sk = SecretKey::from_slice(k).ok()?;
    let c = PublicKey::from_secret_key(ctx(), &sk).serialize();
    let h = Ripemd160::digest(Sha256::digest(&c));
    let legacy = bs58::encode([&[0u8][..], &h[..]].concat()).with_check().into_string();
    let seg = bech32::encode("bc", h.to_base32(), Variant::Bech32).ok()?;
    Some((legacy, seg))
}

pub fn sol(seed: &[u8; 32]) -> String {
    let sk = ed25519_dalek::SigningKey::from_bytes(seed);
    bs58::encode(sk.verifying_key().to_bytes()).into_string()
}

pub struct Targets { pub btc: Vec<(String, String)>, pub evm: Vec<(String, String)>, pub sol: Vec<String> }

pub fn build(seed: &[u8], want: (bool, bool, bool)) -> Targets {
    let mut t = Targets { btc: vec![], evm: vec![], sol: vec![] };
    if want.0 {
        for p in BTC_PATHS {
            if let Some(k) = derive_secp(seed, p) {
                if let Some((l, s)) = btc(&k) {
                    t.btc.push((l, p.to_string()));
                    t.btc.push((s, p.to_string()));
                }
            }
        }
    }
    if want.1 {
        for p in EVM_PATHS {
            if let Some(k) = derive_secp(seed, p) {
                if let Some(a) = evm(&k) { t.evm.push((a, p.to_string())); }
            }
        }
    }
    if want.2 {
        for p in SOL_PATHS {
            if let Some(k) = derive_ed(seed, p) { t.sol.push(sol(&k)); }
        }
    }
    t
}
