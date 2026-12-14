use bip39::Language;
use once_cell::sync::Lazy;
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub static WORDLIST: Lazy<Vec<&'static str>> = Lazy::new(|| Language::English.word_list().to_vec());
pub static INDEX: Lazy<HashMap<&'static str, u16>> = Lazy::new(|| {
    WORDLIST.iter().enumerate().map(|(i, w)| (*w, i as u16)).collect()
});

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Slot { Known(u16), NearMiss(u16), Unknown }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind { Mnemonic, HexPriv, Wif, KeystoreJson, Brainwallet }

#[derive(Clone, Debug)]
pub struct Candidate {
    pub raw: String,
    pub kind: Kind,
    pub slots: Vec<Slot>,
    pub source: &'static str,
    pub url: String,
    pub confidence: f32,
    pub ctx: f32,
}

impl Candidate {
    pub fn words(&self) -> usize { self.slots.len() }
    pub fn dead(&self) -> usize { self.slots.iter().filter(|s| matches!(s, Slot::Unknown)).count() }

    pub fn checksum_ok(&self) -> bool {
        let n = self.slots.len();
        if !matches!(n, 12 | 15 | 18 | 21 | 24) { return false; }
        let mut bits = Vec::with_capacity(n * 11);
        for s in &self.slots {
            let v = match s { Slot::Known(i) | Slot::NearMiss(i) => *i, Slot::Unknown => return false };
            for b in (0..11).rev() { bits.push((v >> b) & 1 == 1); }
        }
        let cs = n / 3;
        let ent = bits.len() - cs;
        let mut e = vec![0u8; ent / 8];
        for (i, bit) in bits[..ent].iter().enumerate() {
            if *bit { e[i / 8] |= 1 << (7 - (i % 8)); }
        }
        let d = Sha256::digest(&e);
        (0..cs).all(|i| (((d[i / 8] >> (7 - (i % 8))) & 1) == 1) == bits[ent + i])
    }

    pub fn phrase(&self) -> Option<String> {
        let mut o = String::with_capacity(self.slots.len() * 8);
        for s in &self.slots {
            match s {
                Slot::Known(i) | Slot::NearMiss(i) => {
                    if !o.is_empty() { o.push(' '); }
                    o.push_str(WORDLIST[*i as usize]);
                }
                Slot::Unknown => return None,
            }
        }
        Some(o)
    }
}
