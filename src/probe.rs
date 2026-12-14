use crate::route::{self, Chain};
use futures::future::select_ok;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

pub struct Pool { client: reqwest::Client }

type Attempt = Pin<Box<dyn Future<Output = Result<Value, ()>> + Send>>;
type Keyed = Pin<Box<dyn Future<Output = (usize, Result<Value, ()>)> + Send>>;

impl Pool {
    pub fn new(_c: usize) -> Self {
        Self { client: reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent("cerberus/3.0.1")
            .build().expect("client") }
    }

    fn attempt(&self, idx: usize, body: Value, stagger: u64, post: bool) -> Attempt {
        let c = self.client.clone();
        let url = route::url(idx).to_string();
        let fut: Attempt = Box::pin(async move {
            if stagger > 0 { tokio::time::sleep(Duration::from_millis(stagger)).await; }
            if !route::acquire(idx) { return Err(()); }
            let t0 = Instant::now();
            let r = if post { c.post(&url).json(&body).send().await } else { c.get(&url).send().await };
            let ms = t0.elapsed().as_millis() as u64;
            match r {
                Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                    Ok(v) => { route::good(idx, ms); route::release(idx); Ok(v) }
                    Err(_) => { route::bad(idx); route::release(idx); Err(()) }
                },
                _ => { route::bad(idx); route::release(idx); Err(()) }
            }
        });
        fut
    }

    async fn race(&self, chain: Chain, body: Value) -> Option<Value> {
        let cands = route::ranked(chain, 3);
        if cands.is_empty() { return None; }
        let mut futs: Vec<Attempt> = Vec::new();
        for (n, i) in cands.iter().enumerate() {
            futs.push(self.attempt(*i, body.clone(), n as u64 * 220, true));
        }
        match select_ok(futs).await { Ok((v, _)) => Some(v), Err(_) => None }
    }

    pub async fn evm_batch(&self, chain: Chain, addrs: &[String]) -> Vec<u128> {
        let mut out = vec![0u128; addrs.len()];
        if addrs.is_empty() { return out; }
        let body: Vec<Value> = addrs.iter().enumerate().map(|(i, a)| json!({
            "jsonrpc": "2.0", "id": i, "method": "eth_getBalance", "params": [a, "latest"]
        })).collect();
        let Some(v) = self.race(chain, json!(body)).await else { return out };
        let Some(arr) = v.as_array() else { return out };
        for e in arr {
            let i = e["id"].as_u64().unwrap_or(u64::MAX) as usize;
            if i >= out.len() { continue; }
            if let Some(h) = e["result"].as_str() {
                out[i] = u128::from_str_radix(h.trim_start_matches("0x"), 16).unwrap_or(0);
            }
        }
        out
    }

    pub async fn sol_batch(&self, addrs: &[String]) -> Vec<u64> {
        let mut out = vec![0u64; addrs.len()];
        if addrs.is_empty() { return out; }
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "getMultipleAccounts",
                           "params": [addrs, {"encoding": "base64"}] });
        let Some(v) = self.race(Chain::Sol, body).await else { return out };
        let Some(arr) = v["result"]["value"].as_array() else { return out };
        for (i, e) in arr.iter().enumerate() {
            if i >= out.len() { break; }
            out[i] = e["lamports"].as_u64().unwrap_or(0);
        }
        out
    }

    pub async fn btc_many(&self, addrs: &[String]) -> Vec<(u64, u64)> {
        let mut out: Vec<(u64, u64)> = vec![(0, 0); addrs.len()];
        for (ci, chunk) in addrs.chunks(16).enumerate() {
            let base = ci * 16;
            let mut done = false;
            for _ in 0..2 {
                let Some(ep) = route::ranked(Chain::Btc, 1).first().copied() else { break };
                let mut futs: Vec<Keyed> = Vec::new();
                for (k, a) in chunk.iter().enumerate() {
                    let body = json!(format!("{}{}", route::url(ep), a));
                    let f = self.attempt(ep, body, 0, false);
                    let key = base + k;
                    let kf: Keyed = Box::pin(async move { (key, f.await) });
                    futs.push(kf);
                }
                for (k, r) in futures::future::join_all(futs).await {
                    if let Ok(v) = r {
                        let f = v["chain_stats"]["funded_txo_sum"].as_u64().unwrap_or(0);
                        let s = v["chain_stats"]["spent_txo_sum"].as_u64().unwrap_or(0);
                        let t = v["chain_stats"]["tx_count"].as_u64().unwrap_or(0);
                        out[k] = (f.saturating_sub(s), t);
                        done = true;
                    }
                }
                if done { break; }
            }
        }
        out
    }
}
