use serde_json::Value;
use std::time::Duration;

pub struct Blob { pub text: String, pub url: String, pub source: &'static str }

const Q: &[&str] = &[
    "mnemonic+privateKey", "seed+phrase+wallet", "PRIVATE_KEY%3D", "wallet+privkey",
    "new+Wallet%28", "hardhat+accounts+mnemonic", "BIP39+mnemonic",
];

fn cli() -> reqwest::Client {
    reqwest::Client::builder().timeout(Duration::from_secs(15))
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) cerberus/3.0").build().unwrap()
}

fn strip(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    let mut t = false;
    for c in s.chars() {
        match c { '<' => t = true, '>' => { t = false; o.push(' '); } _ if !t => o.push(c), _ => {} }
    }
    o
}

pub async fn grepapp(c: &reqwest::Client) -> Vec<Blob> {
    let mut out = Vec::new();
    for q in Q {
        let Ok(r) = c.get(format!("https://grep.app/api/search?q={}", q)).send().await else { continue };
        let Ok(v) = r.json::<Value>().await else { continue };
        if let Some(hs) = v["hits"]["hits"].as_array() {
            for h in hs.iter().take(10) {
                out.push(Blob {
                    text: strip(h["content"]["snippet"].as_str().unwrap_or("")),
                    url: format!("https://github.com/{}/blob/{}",
                        h["repo"]["raw"].as_str().unwrap_or(""), h["path"]["raw"].as_str().unwrap_or("")),
                    source: "grepapp",
                });
            }
        }
    }
    out
}

pub async fn searchcode(c: &reqwest::Client) -> Vec<Blob> {
    let mut out = Vec::new();
    for q in Q.iter().take(3) {
        let Ok(r) = c.get(format!("https://searchcode.com/api/codesearch_I/?q={}&per_page=10", q)).send().await else { continue };
        let Ok(v) = r.json::<Value>().await else { continue };
        if let Some(rs) = v["results"].as_array() {
            for x in rs {
                out.push(Blob { text: x["lines"].to_string(),
                    url: x["url"].as_str().unwrap_or("").into(), source: "searchcode" });
            }
        }
    }
    out
}

pub async fn psbdmp(c: &reqwest::Client) -> Vec<Blob> {
    let mut out = Vec::new();
    let Ok(r) = c.get("https://psbdmp.ws/api/v3/browse?count=25").send().await else { return out };
    let Ok(v) = r.json::<Value>().await else { return out };
    let Some(list) = v.as_array() else { return out };
    for id in list.iter().take(25).filter_map(|e| e["id"].as_str()) {
        let Ok(r) = c.get(format!("https://psbdmp.ws/api/v3/dump/{}", id)).send().await else { continue };
        let Ok(v) = r.json::<Value>().await else { continue };
        if let Some(t) = v["data"].as_str() {
            out.push(Blob { text: t.chars().take(65536).collect(),
                url: format!("https://pastebin.com/{}", id), source: "psbdmp" });
        }
    }
    out
}

pub async fn sourcegraph(c: &reqwest::Client) -> Vec<Blob> {
    let mut out = Vec::new();
    for q in Q.iter().take(2) {
        let Ok(r) = c.get(format!(
            "https://sourcegraph.com/search/stream?q=context:global+{}&v=V3&t=literal&display=20", q
        )).send().await else { continue };
        let Ok(txt) = r.text().await else { continue };
        for line in txt.lines() {
            let Some(rest) = line.strip_prefix("data: ") else { continue };
            let Ok(v) = serde_json::from_str::<Value>(rest) else { continue };
            if let Some(items) = v.as_array() {
                for it in items {
                    if let Some(s) = it["lineMatches"][0]["preview"].as_str() {
                        out.push(Blob { text: strip(s),
                            url: it["repository"].as_str().unwrap_or("").into(), source: "sourcegraph" });
                    }
                }
            }
        }
    }
    out
}

pub fn seed_corpus() -> Vec<Blob> {
    const S: &[&str] = &[
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
        "gravity machine north sort system female filter attitude volume fold club stay feature office ecology stable narrow fog",
        "scheme spot photo card baby mountain device kick cradle pact join borrow",
        "horn tenant knee talent sponsor spell gate clip pulse soap slush warm silver nephew swap uncle crack brave",
        "cat swing flag economy stadium alone churn speed unique patch report train",
        "all hour make first leader extend hole alien behind guard gospel lava path output census museum junior mass reopen famous sing advance salt reform",
        "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318",
        "0x0123456789012345678901234567890123456789012345678901234567890123",
        "L1aW4aubDFB7yfras2S1mN3bqg9nwySY8nkoLmJebSLD5BWv3ENZJ36xuEiTxcTz",
        "5Kd3NBUAdUnhyzenEwVLy9pBKxSwXvE9FMPyR4UKZvpe6E3AgLr",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
        "test test test test test test test test test test test junk",
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk",
        "poverty kid prison cash pull elephant surprise crane novel silent differ roast",
        "salon zoo engage submit smile frost later nurse during improve payment dinner",
    ];
    S.iter().map(|s| Blob { text: s.to_string(), url: "builtin://seed".into(), source: "seed" }).collect()
}
