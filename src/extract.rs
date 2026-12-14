use crate::norm;
use crate::phrase::{Candidate, INDEX, Kind, Slot};
use once_cell::sync::Lazy;
use regex::Regex;
use secp256k1::SecretKey;
use std::collections::HashMap;
use std::sync::Mutex;

static RE_JSON: Lazy<Regex> = Lazy::new(|| Regex::new(
    r#""(?:mnemonic|seed_?phrase|seedPhrase|recovery_?phrase|secret_?key|private_?key|priv|secretKey)"\s*:\s*"([^"]{20,400})""#
).unwrap());
static RE_ENV: Lazy<Regex> = Lazy::new(|| Regex::new(
    r#"(?m)^\s*(?:export\s+)?[A-Z0-9_]*(?:MNEMONIC|SEED|PRIVATE_KEY|PRIVKEY|SECRET_KEY|PK)[A-Z0-9_]*\s*=\s*["']?([^"'\r\n]{20,400})"#
).unwrap());
static RE_HEX64: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b(0x)?([0-9a-fA-F]{64})\b").unwrap());
static RE_WIF: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b").unwrap());
static RE_B58: Lazy<Regex> = Lazy::new(|| Regex::new(r"\b[1-9A-HJ-NP-Za-km-z]{86,90}\b").unwrap());
static RE_KS: Lazy<Regex> = Lazy::new(|| Regex::new(r#""crypto"\s*:\s*\{[\s\S]{0,2000}"cipherparams""#).unwrap());
static RE_NUM: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?:^|[\s,;|])\d{1,2}\s*[.):\-]\s*").unwrap());
static RE_CTX: Lazy<Regex> = Lazy::new(|| Regex::new(
    r"(?i)(private|priv|secret|seed|mnemonic|key|pk|signer|deployer|owner|wallet)"
).unwrap());

static CACHE: Lazy<Mutex<HashMap<String, Option<(u16, u8)>>>> = Lazy::new(|| Mutex::new(HashMap::new()));

const WINDOWS: [usize; 5] = [12, 15, 18, 21, 24];

fn lev1(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > 1 { return false; }
    if a.len() == b.len() { return a.iter().zip(&b).filter(|(x, y)| x != y).count() <= 1; }
    let (s, l) = if a.len() < b.len() { (&a, &b) } else { (&b, &a) };
    let (mut i, mut j, mut sk) = (0usize, 0usize, false);
    while i < s.len() && j < l.len() {
        if s[i] == l[j] { i += 1; j += 1; }
        else if sk { return false; }
        else { sk = true; j += 1; }
    }
    true
}

fn resolve(tok: &str) -> Option<(Slot, u8)> {
    if let Some(&hit) = CACHE.lock().unwrap().get(tok) {
        return hit.map(|(i, p)| (if p == 0 { Slot::Known(i) } else { Slot::NearMiss(i) }, p));
    }
    let mut r: Option<(u16, u8)> = None;
    if let Some(&i) = INDEX.get(tok) { r = Some((i, 0)); }
    else if (3..=8).contains(&tok.len()) && tok.chars().all(|c| c.is_ascii_alphabetic()) {
        let (mut pre, mut n) = (None, 0u8);
        for (w, i) in INDEX.iter() {
            if w.starts_with(tok) { pre = Some(*i); n += 1; if n > 1 { break; } }
        }
        if n == 1 { r = pre.map(|i| (i, 1)); }
        else {
            for (w, i) in INDEX.iter() {
                if w.len().abs_diff(tok.len()) > 1 { continue; }
                if lev1(tok, w) { r = Some((*i, 2)); break; }
            }
        }
    }
    CACHE.lock().unwrap().insert(tok.to_string(), r);
    r.map(|(i, p)| (if p == 0 { Slot::Known(i) } else { Slot::NearMiss(i) }, p))
}

fn tokenize(line: &str) -> Vec<&str> {
    let stripped = RE_NUM.replace_all(line, " ");
    stripped.split(|c: char| !c.is_ascii_alphabetic())
        .filter(|t| !t.is_empty())
        .map(|t| &*Box::leak(t.to_lowercase().into_boxed_str()))
        .collect()
}

fn scan(text: &str, src: &'static str, url: &str, boost: f32, out: &mut Vec<Candidate>) {
    for line in text.lines() {
        if line.len() < 40 { continue; }
        let toks = tokenize(line);
        if toks.len() < 12 { continue; }
        for &w in &WINDOWS {
            if toks.len() < w { continue; }
            for s in 0..=(toks.len() - w) {
                if INDEX.get(toks[s]).is_none() { continue; }
                let mut slots = Vec::with_capacity(w);
                let (mut hits, mut pen) = (0usize, 0u32);
                for t in &toks[s..s + w] {
                    match resolve(t) {
                        Some((sl, p)) => { hits += 1; pen += p as u32; slots.push(sl); }
                        None => slots.push(Slot::Unknown),
                    }
                }
                if hits * 4 < w * 3 { continue; }
                let conf = (hits as f32 / w as f32) * (1.0 - (pen as f32 * 0.03).min(0.5));
                out.push(Candidate { raw: toks[s..s + w].join(" "), kind: Kind::Mnemonic,
                    slots, source: src, url: url.to_string(), confidence: conf, ctx: boost });
            }
        }
    }
}

fn anchored(text: &str, src: &'static str, url: &str, out: &mut Vec<Candidate>) {
    let mut grab = |cap: &str, b: f32| {
        let mut t = Vec::new();
        scan(cap, src, url, b, &mut t);
        out.extend(t);
    };
    for c in RE_JSON.captures_iter(text) { grab(&c[1], 1.0); }
    for c in RE_ENV.captures_iter(text) { grab(&c[1], 0.95); }
}

fn back(s: &str, mut i: usize) -> usize {
    while i > 0 && !s.is_char_boundary(i) { i -= 1; }
    i
}
fn fwd(s: &str, mut i: usize) -> usize {
    let n = s.len();
    if i > n { i = n; }
    while i < n && !s.is_char_boundary(i) { i += 1; }
    i
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    let b = s.as_bytes();
    if b.len() != 64 { return None; }
    let h = |c: u8| -> Option<u8> {
        match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10),
                  b'A'..=b'F' => Some(c - b'A' + 10), _ => None }
    };
    let mut o = [0u8; 32];
    for i in 0..32 { o[i] = (h(b[i*2])? << 4) | h(b[i*2+1])?; }
    Some(o)
}

fn keys(text: &str, src: &'static str, url: &str, out: &mut Vec<Candidate>) {
    for c in RE_HEX64.captures_iter(text) {
        let has_0x = c.get(1).is_some();
        let hex = &c[2];
        let st = c.get(0).unwrap().start();
        let lo = back(text, st.saturating_sub(96));
        let hi = fwd(text, text.len().min(st + 96));
        if !(has_0x || RE_CTX.is_match(&text[lo..hi])) { continue; }
        let Some(bytes) = hex32(hex) else { continue };
        if SecretKey::from_slice(&bytes).is_err() { continue; }
        out.push(Candidate { raw: format!("0x{}", hex), kind: Kind::HexPriv,
            slots: hex.chars().map(|x| Slot::Known(x as u16)).collect(),
            source: src, url: url.to_string(),
            confidence: if has_0x { 0.95 } else { 0.7 }, ctx: if has_0x { 1.0 } else { 0.6 } });
    }
    for m in RE_WIF.find_iter(text) {
        out.push(Candidate { raw: m.as_str().into(), kind: Kind::Wif, slots: vec![],
            source: src, url: url.to_string(), confidence: 0.9, ctx: 0.7 });
    }
    for m in RE_B58.find_iter(text) {
        if let Ok(d) = bs58::decode(m.as_str()).into_vec() {
            if d.len() == 64 {
                out.push(Candidate { raw: m.as_str().into(), kind: Kind::Wif, slots: vec![],
                    source: src, url: url.to_string(), confidence: 0.6, ctx: 0.5 });
            }
        }
    }
    if RE_KS.is_match(text) {
        out.push(Candidate { raw: text[..fwd(text, text.len().min(4096))].into(), kind: Kind::KeystoreJson,
            slots: vec![], source: src, url: url.to_string(), confidence: 1.0, ctx: 1.0 });
    }
}

pub fn run(blob: &str, src: &'static str, url: &str, out: &mut Vec<Candidate>) {
    for (depth, layer) in norm::normalize(blob).into_iter().enumerate() {
        let b = if depth == 0 { 0.5 } else { 0.8 };
        anchored(&layer, src, url, out);
        scan(&layer, src, url, b, out);
        keys(&layer, src, url, out);
    }
}

pub fn simhash(words: &[u16]) -> u64 {
    let mut v = [0i32; 64];
    for w in words {
        let h = blake3::hash(&w.to_be_bytes());
        let b = h.as_bytes();
        for i in 0..64 {
            if (b[i / 8] >> (i % 8)) & 1 == 1 { v[i] += 1; } else { v[i] -= 1; }
        }
    }
    let mut o = 0u64;
    for i in 0..64 { if v[i] > 0 { o |= 1 << i; } }
    o
}

pub fn words_of(c: &Candidate) -> Vec<u16> {
    c.slots.iter().filter_map(|s| match s {
        Slot::Known(i) | Slot::NearMiss(i) => Some(*i), Slot::Unknown => None
    }).collect()
}
