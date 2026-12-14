use std::collections::HashMap;
use std::sync::Mutex;

pub struct Stat { pub bytes: u64, pub cands: u64, pub rounds: u64, pub dead: bool }

pub struct Scheduler { map: Mutex<HashMap<&'static str, Stat>> }

impl Scheduler {
    pub fn new(ids: &[&'static str]) -> Self {
        Self { map: Mutex::new(ids.iter()
            .map(|i| (*i, Stat { bytes: 0, cands: 0, rounds: 0, dead: false })).collect()) }
    }
    pub fn record(&self, id: &'static str, bytes: u64, cands: u64) {
        if let Some(s) = self.map.lock().unwrap().get_mut(id) {
            s.bytes += bytes; s.cands += cands; s.rounds += 1;
            if s.rounds >= 2 && s.cands == 0 { s.dead = true; }
        }
    }
    pub fn ranked(&self) -> Vec<&'static str> {
        let g = self.map.lock().unwrap();
        let mut v: Vec<(f32, &'static str)> = g.iter().filter(|(_, s)| !s.dead)
            .map(|(id, s)| {
                let y = (s.cands as f32 + 1.0) / ((s.bytes as f32 / 1024.0) + 1.0);
                let e = (s.rounds as f32 + 1.0).ln().sqrt() / (s.cands as f32 + 1.0);
                (y + e * 0.6, *id)
            }).collect();
        v.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        v.into_iter().map(|(_, i)| i).collect()
    }
    pub fn alive(&self) -> usize { self.map.lock().unwrap().values().filter(|s| !s.dead).count() }
}
