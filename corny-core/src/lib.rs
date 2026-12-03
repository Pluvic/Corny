use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
pub mod sites;

pub mod vault;
pub mod recovery;
pub mod messages;
pub mod proto;
pub mod client;
pub mod daemon;
pub mod nm;

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_+=?";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub length: usize,
    pub lower: bool,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for Profile {
    fn default() -> Self {
        Profile { length: 20, lower: true, upper: true, digits: true, symbols: true }
    }
}

#[derive(Debug, PartialEq)]
pub enum Error {
    NoCharacterClass,
    LengthTooShort,
    LengthTooLong,
}

/// Flux déterministe d'octets pseudo-aléatoires dérivé d'une clé.
struct Stream {
    prk: [u8; 32],
    counter: u32,
    buf: Vec<u8>,
    pos: usize,
}

impl Stream {
    fn new(prk: [u8; 32]) -> Self {
        Stream { prk, counter: 0, buf: Vec::new(), pos: 0 }
    }

    fn next_byte(&mut self) -> u8 {
        if self.pos >= self.buf.len() {
            let mut mac = HmacSha256::new_from_slice(&self.prk).unwrap();
            mac.update(&self.counter.to_be_bytes());
            self.buf = mac.finalize().into_bytes().to_vec();
            self.counter += 1;
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        b
    }

    /// Entier uniforme dans [0, n), sans biais (échantillonnage par rejet).
    fn uniform(&mut self, n: usize) -> usize {
        debug_assert!(n > 0 && n <= 256);
        let limit = 256 - (256 % n);
        loop {
            let b = self.next_byte() as usize;
            if b < limit {
                return b % n;
            }
        }
    }
}

fn push_field(buf: &mut Vec<u8>, field: &[u8]) {
    buf.extend_from_slice(&(field.len() as u32).to_be_bytes());
    buf.extend_from_slice(field);
}

pub fn derive(secret: &[u8; 32], domain: &str, memo: &str, version: u32, profile: &Profile,) -> Result<String, Error> {
    // Classes activées
    let mut classes: Vec<&[u8]> = Vec::new();
    if profile.lower { classes.push(LOWER); }
    if profile.upper { classes.push(UPPER); }
    if profile.digits { classes.push(DIGITS); }
    if profile.symbols { classes.push(SYMBOLS); }
    if classes.is_empty() { return Err(Error::NoCharacterClass); }
    if profile.length < classes.len() { return Err(Error::LengthTooShort); }
    if profile.length > 128 { return Err(Error::LengthTooLong); }

    // 1. Message avec séparation non ambiguë des champs
    let mut msg = Vec::new();
    let memo: String = memo.nfc().collect(); // Normalisation Unicode : "é" saisi de deux façons donne le même résultat

    push_field(&mut msg, b"corny/v1");
    push_field(&mut msg, domain.as_bytes());
    push_field(&mut msg, memo.as_bytes());
    push_field(&mut msg, &version.to_be_bytes());
    // Le profil fait partie de la dérivation : changer de règles change le résultat
    push_field(&mut msg, &(profile.length as u32).to_be_bytes());
    push_field(&mut msg, &[profile.lower as u8, profile.upper as u8,
                           profile.digits as u8, profile.symbols as u8]);

    // 2. Clé de dérivation
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(&msg);
    let prk: [u8; 32] = mac.finalize().into_bytes().into();
    let mut stream = Stream::new(prk);

    // 3. Un caractère de chaque classe, puis remplissage avec l'union
    let all: Vec<u8> = classes.iter().flat_map(|c| c.iter().copied()).collect();
    let mut chars: Vec<u8> = classes.iter().map(|c| c[stream.uniform(c.len())]).collect();
    while chars.len() < profile.length {
        chars.push(all[stream.uniform(all.len())]);
    }

    // 4. Mélange de Fisher-Yates pour cacher la position des caractères garantis
    for i in (1..chars.len()).rev() {
        let j = stream.uniform(i + 1);
        chars.swap(i, j);
    }

    Ok(String::from_utf8(chars).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7u8; 32];

    // Test de base pour vérifier que la dérivation est déterministe et sensible aux entrées.
    #[test]
    fn deterministic() {
        let p = Profile::default();
        let a = derive(&SECRET, "example.com", "memo", 1, &p).unwrap();
        let b = derive(&SECRET, "example.com", "memo", 1, &p).unwrap();
        assert_eq!(a, b);
    }

    // Test pour vérifier que chaque champ d'entrée modifie le résultat.
    #[test]
    fn each_input_changes_output() {
        let p = Profile::default();
        let base = derive(&SECRET, "example.com", "memo", 1, &p).unwrap();
        assert_ne!(base, derive(&SECRET, "exarnple.com", "memo", 1, &p).unwrap());
        assert_ne!(base, derive(&SECRET, "example.com", "memo2", 1, &p).unwrap());
        assert_ne!(base, derive(&SECRET, "example.com", "memo", 2, &p).unwrap());
        assert_ne!(base, derive(&[8u8; 32], "example.com", "memo", 1, &p).unwrap());
    }

    // Test pour vérifier qu'il n'y a pas d'ambiguïté dans la séparation des champs.
    #[test]
    fn no_field_ambiguity() {
        let p = Profile::default();
        let a = derive(&SECRET, "ab", "c", 1, &p).unwrap();
        let b = derive(&SECRET, "a", "bc", 1, &p).unwrap();
        assert_ne!(a, b);
    }

    // Test pour vérifier que la longueur et les classes de caractères sont respectées.
    #[test]
    fn respects_length_and_classes() {
        for len in [4, 8, 16, 64, 128] {
            let p = Profile { length: len, ..Profile::default() };
            let pw = derive(&SECRET, "example.com", "memo", 1, &p).unwrap();
            assert_eq!(pw.len(), len);
            assert!(pw.bytes().any(|c| LOWER.contains(&c)));
            assert!(pw.bytes().any(|c| UPPER.contains(&c)));
            assert!(pw.bytes().any(|c| DIGITS.contains(&c)));
            assert!(pw.bytes().any(|c| SYMBOLS.contains(&c)));
        }
    }

    // Test pour vérifier que les profils invalides sont rejetés correctement.
    #[test]
    fn rejects_bad_profiles() {
        let none = Profile { lower: false, upper: false, digits: false, symbols: false, ..Profile::default() };
        assert_eq!(derive(&SECRET, "a", "b", 1, &none), Err(Error::NoCharacterClass));
        let short = Profile { length: 3, ..Profile::default() };
        assert_eq!(derive(&SECRET, "a", "b", 1, &short), Err(Error::LengthTooShort));
    }

    // Test pour vérifier que le profil sans symboles ne produit pas de symboles.
    #[test]
    fn no_symbols_profile() {
        let p = Profile { symbols: false, ..Profile::default() };
        let pw = derive(&SECRET, "example.com", "memo", 1, &p).unwrap();
        assert!(!pw.bytes().any(|c| SYMBOLS.contains(&c)));
    }

    // Test pour vérifier que la normalisation Unicode fonctionne correctement.
    #[test]
    fn unicode_normalization() {
        let p = Profile::default();
        let a = derive(&SECRET, "example.com", "caf\u{e9}", 1, &p).unwrap();      // é composé
        let b = derive(&SECRET, "example.com", "cafe\u{301}", 1, &p).unwrap();    // e + accent
        assert_eq!(a, b);
    }
}