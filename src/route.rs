use once_cell::sync::Lazy;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Chain { Btc, Eth, Bsc, Polygon, Sol }

pub struct Ep {
    pub url: &'static str,
    pub chain: Chain,
    pub cap: usize,
    pub inflight: AtomicUsize,
    pub ok: AtomicU64,
    pub err: AtomicU64,
    pub consec: AtomicU64,
    pub lat: AtomicU64,
    pub cool: AtomicU64,
}

fn now() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

macro_rules! ep { ($u:expr, $c:expr, $cap:expr) => {
    Ep { url: $u, chain: $c, cap: $cap, inflight: AtomicUsize::new(0), ok: AtomicU64::new(0),
         err: AtomicU64::new(0), consec: AtomicU64::new(0), lat: AtomicU64::new(400), cool: AtomicU64::new(0) }
}; }

static EPS: Lazy<Vec<Ep>> = Lazy::new(|| vec![
    ep!("https://blockstream.info/api/address/", Chain::Btc, 12),
    ep!("https://mempool.space/api/address/", Chain::Btc, 12),
    ep!("https://cloudflare-eth.com", Chain::Eth, 8),
    ep!("https://ethereum-rpc.publicnode.com", Chain::Eth, 8),
    ep!("https://eth.llamarpc.com", Chain::Eth, 6),
    ep!("https://rpc.ankr.com/eth", Chain::Eth, 6),
    ep!("https://1rpc.io/eth", Chain::Eth, 4),
    ep!("https://bsc-dataseed.binance.org", Chain::Bsc, 8),
    ep!("https://bsc-rpc.publicnode.com", Chain::Bsc, 8),
    ep!("https://binance.llamarpc.com", Chain::Bsc, 6),
    ep!("https://bsc-dataseed1.defibit.io", Chain::Bsc, 6),
    ep!("https://1rpc.io/bnb", Chain::Bsc, 4),
    ep!("https://polygon-rpc.com", Chain::Polygon, 8),
    ep!("https://polygon-bor-rpc.publicnode.com", Chain::Polygon, 8),
    ep!("https://polygon.llamarpc.com", Chain::Polygon, 6),
    ep!("https://1rpc.io/matic", Chain::Polygon, 4),
    ep!("https://api.mainnet-beta.solana.com", Chain::Sol, 6),
    ep!("https://solana-rpc.publicnode.com", Chain::Sol, 6),
    ep!("https://rpc.ankr.com/solana", Chain::Sol, 4),
]);

fn health(e: &Ep) -> i64 {
    let (o, x, l) = (e.ok.load(Relaxed) as i64, e.err.load(Relaxed) as i64, e.lat.load(Relaxed) as i64);
    (o + 1) * 1000 / (o + x + 2) - l - e.inflight.load(Relaxed) as i64 * 40
}

pub fn ranked(c: Chain, n: usize) -> Vec<usize> {
    let t = now();
    let mut v: Vec<(i64, usize)> = EPS.iter().enumerate()
        .filter(|(_, e)| e.chain == c)
        .filter(|(_, e)| { let k = e.cool.load(Relaxed); k == 0 || t >= k })
        .filter(|(_, e)| e.inflight.load(Relaxed) < e.cap)
        .map(|(i, e)| (health(e), i)).collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    v.into_iter().take(n).map(|(_, i)| i).collect()
}

pub fn url(i: usize) -> &'static str { EPS[i].url }

pub fn acquire(i: usize) -> bool {
    let e = &EPS[i];
    loop {
        let c = e.inflight.load(Relaxed);
        if c >= e.cap { return false; }
        if e.inflight.compare_exchange_weak(c, c + 1, Relaxed, Relaxed).is_ok() { return true; }
    }
}
pub fn release(i: usize) { EPS[i].inflight.fetch_sub(1, Relaxed); }

pub fn good(i: usize, ms: u64) {
    let e = &EPS[i];
    e.ok.fetch_add(1, Relaxed);
    e.consec.store(0, Relaxed);
    e.lat.store((e.lat.load(Relaxed) * 3 + ms * 7) / 10, Relaxed);
    e.cool.store(0, Relaxed);
}

pub fn bad(i: usize) {
    let e = &EPS[i];
    e.err.fetch_add(1, Relaxed);
    let c = e.consec.fetch_add(1, Relaxed) + 1;
    let cool = (400u64 << c.min(6)) .min(60_000) + (now() % 250);
    e.cool.store(now() + cool, Relaxed);
    e.lat.store((e.lat.load(Relaxed) * 9 + 4000) / 10, Relaxed);
}

pub fn snapshot() -> Vec<(&'static str, u64, u64, u64)> {
    EPS.iter().map(|e| (e.url, e.ok.load(Relaxed), e.err.load(Relaxed), e.lat.load(Relaxed))).collect()
}
