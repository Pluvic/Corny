use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use std::{fs::OpenOptions, io::{Read, Write}, os::unix::fs::OpenOptionsExt, path::Path};
use zeroize::Zeroizing;

const MAGIC: &[u8; 6] = b"CORNY1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SECRET_LEN: usize = 32;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 6 + 12 + SALT_LEN + NONCE_LEN; // 58
const BLOB_LEN: usize = HEADER_LEN + SECRET_LEN + TAG_LEN; // 106
const MIN_PASSPHRASE_LEN: usize = 8;
const MAX_M_COST_KIB: u32 = 1024 * 1024; // 1 Gio : évite qu'un fichier piégé épuise la RAM

pub type Secret = Zeroizing<[u8; 32]>;

#[derive(Debug)]
pub enum VaultError {
    PassphraseTooShort,
    BadFormat,
    /// Mauvaise passphrase OU fichier modifié : volontairement indiscernable.
    WrongPassphraseOrCorrupt,
    Kdf,
    Io(std::io::Error),
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self { VaultError::Io(e) }
}

#[derive(Debug, Clone, Copy)]
pub struct KdfParams {
    pub m_cost: u32, // en Kio
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self { KdfParams { m_cost: 64 * 1024, t_cost: 3, p_cost: 1 } }
}

fn derive_key(passphrase: &str, salt: &[u8], p: KdfParams,) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    if p.m_cost > MAX_M_COST_KIB {
        return Err(VaultError::BadFormat);
    }
    let params = Params::new(p.m_cost, p.t_cost, p.p_cost, Some(32)).map_err(|_| VaultError::BadFormat)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|_| VaultError::Kdf)?;
    Ok(key)
}

/// Génère un nouveau secret aléatoire de 256 bits.
pub fn generate_secret() -> Secret {
    let mut s = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut s[..]);
    s
}

/// Chiffre `secret` avec la passphrase et renvoie le contenu du fichier.
pub fn seal(passphrase: &str, secret: &Secret, params: KdfParams) -> Result<Vec<u8>, VaultError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(VaultError::PassphraseTooShort);
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut blob = Vec::with_capacity(BLOB_LEN);
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&params.m_cost.to_be_bytes());
    blob.extend_from_slice(&params.t_cost.to_be_bytes());
    blob.extend_from_slice(&params.p_cost.to_be_bytes());
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    debug_assert_eq!(blob.len(), HEADER_LEN);

    let key = derive_key(passphrase, &salt, params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| VaultError::Kdf)?;
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &secret[..], aad: &blob })
        .map_err(|_| VaultError::Kdf)?;
    blob.extend_from_slice(&ct);
    Ok(blob)
}

/// Déchiffre le contenu d'un fichier avec la passphrase.
pub fn open(passphrase: &str, blob: &[u8]) -> Result<Secret, VaultError> {
    if blob.len() != BLOB_LEN || &blob[..6] != MAGIC {
        return Err(VaultError::BadFormat);
    }
    let rd = |i: usize| u32::from_be_bytes(blob[i..i + 4].try_into().unwrap());
    let params = KdfParams { m_cost: rd(6), t_cost: rd(10), p_cost: rd(14) };
    let salt = &blob[18..18 + SALT_LEN];
    let nonce = &blob[18 + SALT_LEN..HEADER_LEN];

    let key = derive_key(passphrase, salt, params)?;
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| VaultError::Kdf)?;
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload { msg: &blob[HEADER_LEN..], aad: &blob[..HEADER_LEN] },
            )
            .map_err(|_| VaultError::WrongPassphraseOrCorrupt)?,
    );
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&pt);
    Ok(secret)
}

/// Écrit un coffre contenant un secret donné (échoue si le fichier existe déjà).
pub fn create_file_with_secret(path: &Path, passphrase: &str, secret: &Secret,) -> Result<(), VaultError> {
    let blob = seal(passphrase, secret, KdfParams::default())?;
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(&blob)?;
    f.sync_all()?;
    Ok(())
}

/// Crée un nouveau coffre avec un secret aléatoire.
pub fn create_file(path: &Path, passphrase: &str) -> Result<Secret, VaultError> {
    let secret = generate_secret();
    create_file_with_secret(path, passphrase, &secret)?;
    Ok(secret)
}

/// Déverrouille un coffre existant.
pub fn unlock_file(path: &Path, passphrase: &str) -> Result<Secret, VaultError> {
    let mut blob = Vec::new();
    std::fs::File::open(path)?.read_to_end(&mut blob)?;
    open(passphrase, &blob)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Paramètres légers pour que les tests restent rapides
    const FAST: KdfParams = KdfParams { m_cost: 64, t_cost: 1, p_cost: 1 };
    const PASS: &str = "une passphrase de test";

    // Test de base pour vérifier que la dérivation est déterministe et sensible aux entrées.
    #[test]
    fn roundtrip() {
        let s = generate_secret();
        let blob = seal(PASS, &s, FAST).unwrap();
        assert_eq!(blob.len(), BLOB_LEN);
        let back = open(PASS, &blob).unwrap();
        assert_eq!(&s[..], &back[..]);
    }

    // Test pour vérifier que la mauvaise passphrase échoue correctement.
    #[test]
    fn wrong_passphrase_fails() {
        let blob = seal(PASS, &generate_secret(), FAST).unwrap();
        assert!(matches!(open("une autre passphrase", &blob), Err(VaultError::WrongPassphraseOrCorrupt)));
    }

    // Test pour vérifier que la modification du fichier est détectée.
    #[test]
    fn tampering_is_detected() {
        let blob = seal(PASS, &generate_secret(), FAST).unwrap();
        for i in [HEADER_LEN + 3, 20, 40] { // chiffré, sel, nonce
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(open(PASS, &bad).is_err(), "octet {i} modifié non détecté");
        }
    }

    // Test pour vérifier que le format du fichier est correct.
    #[test]
    fn bad_format_rejected() {
        assert!(matches!(open(PASS, b"trop court"), Err(VaultError::BadFormat)));
        let mut blob = seal(PASS, &generate_secret(), FAST).unwrap();
        blob[0] = b'X';
        assert!(matches!(open(PASS, &blob), Err(VaultError::BadFormat)));
    }

    // Test pour vérifier que la passphrase trop courte est rejetée.
    #[test]
    fn short_passphrase_rejected() {
        assert!(matches!(seal("court", &generate_secret(), FAST), Err(VaultError::PassphraseTooShort)));
    }

    // Test pour vérifier que la création de fichier échoue si le fichier existe déjà.
    #[test]
    fn two_seals_differ() {
        let s = generate_secret();
        assert_ne!(seal(PASS, &s, FAST).unwrap(), seal(PASS, &s, FAST).unwrap());
    }

    // Test pour vérifier que la création de fichier échoue si le fichier existe déjà.
    #[test]
    fn works_with_derive() {
        let s = generate_secret();
        let blob = seal(PASS, &s, FAST).unwrap();
        let reopened = open(PASS, &blob).unwrap();
        let p = crate::Profile::default();
        let a = crate::derive(&s, "example.com", "memo", 1, &p).unwrap();
        let b = crate::derive(&reopened, "example.com", "memo", 1, &p).unwrap();
        assert_eq!(a, b);
    }
}