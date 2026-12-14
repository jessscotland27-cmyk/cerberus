use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub struct Deadline { start: Instant, total: Duration, hit: AtomicU64 }

impl Deadline {
    pub fn new(ms: u64) -> Self {
        Self { start: Instant::now(), total: Duration::from_millis(ms), hit: AtomicU64::new(0) }
    }
    pub fn elapsed_ms(&self) -> u64 { self.start.elapsed().as_millis() as u64 }
    pub fn left(&self) -> Duration { self.total.saturating_sub(self.start.elapsed()) }
    pub fn expired(&self) -> bool { self.left().is_zero() }
    pub fn bump(&self) { self.hit.fetch_add(1, Ordering::Relaxed); }
    pub fn hits(&self) -> u64 { self.hit.load(Ordering::Relaxed) }
    pub fn target_reached(&self, t: u64) -> bool { self.hits() >= t }

    pub async fn stage<F, T>(&self, ms: u64, f: F) -> Option<T>
    where F: std::future::Future<Output = T> {
        let budget = self.left().min(Duration::from_millis(ms));
        if budget.is_zero() { return None; }
        tokio::select! {
            v = f => Some(v),
            _ = tokio::time::sleep(budget) => None,
        }
    }
}
