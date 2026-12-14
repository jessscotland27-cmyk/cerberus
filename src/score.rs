use crate::phrase::Candidate;

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum Status { Live, Drained, Virgin, Unprobed }

pub fn source_trust(s: &str) -> f32 {
    match s {
        "psbdmp" => 0.90, "grepapp" => 0.85, "sourcegraph" => 0.80,
        "github" => 0.75, "searchcode" => 0.60, "seed" => 0.50, "forge" => 0.30, _ => 0.40,
    }
}

pub fn score(c: &Candidate, status: Status, path_prior: f32) -> f32 {
    let mut s = 0.0;
    if c.checksum_ok() { s += 40.0; }
    s += c.confidence * 25.0;
    s += c.ctx * 18.0;
    s += path_prior * 15.0;
    s += source_trust(c.source) * 10.0;
    s += match status { Status::Live => 100.0, Status::Drained => 30.0,
                        Status::Virgin => 0.0, Status::Unprobed => 5.0 };
    s -= c.dead() as f32 * 8.0;
    s
}
