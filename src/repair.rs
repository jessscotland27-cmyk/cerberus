use crate::deadline::Deadline;
use crate::phrase::{Candidate, Slot};
use rayon::prelude::*;

pub fn repair(c: &Candidate, dl: &Deadline) -> Vec<Candidate> {
    let dead: Vec<usize> = c.slots.iter().enumerate()
        .filter(|(_, s)| matches!(s, Slot::Unknown)).map(|(i, _)| i).collect();
    if dead.is_empty() || dead.len() > 2 || dl.expired() { return vec![]; }
    let total: u64 = 2048u64.pow(dead.len() as u32);
    (0..total).into_par_iter().filter_map(|n| {
        if dl.expired() { return None; }
        let mut c2 = c.clone();
        let mut r = n;
        for &p in &dead { c2.slots[p] = Slot::Known((r % 2048) as u16); r /= 2048; }
        if c2.checksum_ok() { Some(c2) } else { None }
    }).collect()
}

/// No dead slots, bad checksum. Try the last word first, then every position.
pub fn sweep(c: &Candidate, dl: &Deadline) -> Vec<Candidate> {
    if c.dead() != 0 || c.checksum_ok() || dl.expired() { return vec![]; }
    let n = c.slots.len();
    if n < 12 { return vec![]; }
    for pos in std::iter::once(n - 1).chain(0..n - 1) {
        if dl.expired() { break; }
        let hits: Vec<Candidate> = (0..2048u16).into_par_iter().filter_map(|w| {
            let mut c2 = c.clone();
            c2.slots[pos] = Slot::Known(w);
            if c2.checksum_ok() { Some(c2) } else { None }
        }).collect();
        if !hits.is_empty() { return hits; }
    }
    vec![]
}
