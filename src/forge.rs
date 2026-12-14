use bip39::{Language, Mnemonic};
use rand::RngCore;

#[derive(Clone, Copy)]
pub enum Mode { Csprng, TimestampSeed, LcgSeed }

pub fn forge(mode: Mode, words: usize) -> Option<String> {
    let bytes = match words { 12 => 16, 15 => 20, 18 => 24, 21 => 28, _ => 32 };
    let mut e = vec![0u8; bytes];
    match mode {
        Mode::Csprng => rand::thread_rng().fill_bytes(&mut e),
        Mode::TimestampSeed => {
            let ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_millis();
            let mut s = ms as u32;
            for b in e.iter_mut() {
                s = s.wrapping_mul(1_103_515_245).wrapping_add(12345);
                *b = (s >> 16) as u8;
            }
        }
        Mode::LcgSeed => {
            let mut s = rand::thread_rng().next_u32();
            for b in e.iter_mut() {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (s >> 24) as u8;
            }
        }
    }
    Mnemonic::from_entropy_in(Language::English, &e).ok().map(|m| m.to_string())
}
