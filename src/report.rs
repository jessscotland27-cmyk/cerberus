use serde::Serialize;

#[derive(Serialize, Clone)]
pub struct Hit {
    pub chain: String, pub address: String, pub balance: String, pub balance_unit: String,
    pub kind: String, pub secret: String, pub path: String, pub source: String,
    pub url: String, pub status: String, pub score: f32, pub checksum_valid: bool,
}

#[derive(Serialize, Clone)]
pub struct NearMiss {
    pub kind: String, pub secret: String, pub source: String,
    pub url: String, pub reason: String, pub score: f32,
}

#[derive(Serialize, Clone)]
pub struct Reject { pub secret: String, pub reason: String, pub source: String }

#[derive(Serialize)]
pub struct Coverage {
    pub sources_hit: usize, pub blobs: usize, pub candidates: usize,
    pub unique: usize, pub addresses_derived: usize, pub providers_used: usize,
}

#[derive(Serialize)]
pub struct Report {
    pub version: String, pub elapsed_ms: u64, pub hits: Vec<Hit>,
    pub near_misses: Vec<NearMiss>, pub rejects: Vec<Reject>,
    pub guaranteed_nonempty: bool, pub coverage: Coverage,
}
