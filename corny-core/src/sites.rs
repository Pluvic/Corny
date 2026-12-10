use crate::{vault::Secret, Profile};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
};
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const MAGIC: &[u8; 6] = b"CSITE1";
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_FILE_LEN: u64 = 16 * 1024 * 1024; // le fichier est une entrée non fiable

pub const DUMP: &str = "Dump";
const MAX_FOLDER_LEN: usize = 64;

#[derive(Debug)]
pub enum SitesError {
    BadFormat,
    /// Mauvais secret OU fichier modifié : volontairement indiscernable.
    WrongSecretOrCorrupt,
    AlreadyExists,
    NotFound,
    Invalid(&'static str),
    Json,
    Io(std::io::Error),
}

impl From<std::io::Error> for SitesError {
    fn from(e: std::io::Error) -> Self { SitesError::Io(e) }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Site {
    pub username: Option<String>,
    #[serde(default)]
    pub folder: Option<String>, // None = Dump
    pub version: u32,
    pub profile: Profile,
}

#[derive(Serialize, Deserialize, Default, Debug, Clone)]
pub struct SiteDb {
    sites: BTreeMap<String, Site>,
    #[serde(default)]
    folders: Vec<String>,
}

impl SiteDb {
    pub fn add(&mut self, domain: &str, site: Site) -> Result<(), SitesError> {
        if self.sites.contains_key(domain) {
            return Err(SitesError::AlreadyExists);
        }
        self.sites.insert(domain.to_string(), site);
        Ok(())
    }
    pub fn replace(&mut self, domain: &str, site: Site) -> Result<(), SitesError> {
        match self.sites.get_mut(domain) {
            Some(s) => { *s = site; Ok(()) }
            None => Err(SitesError::NotFound),
        }
    }
    pub fn remove(&mut self, domain: &str) -> bool { self.sites.remove(domain).is_some() }
    pub fn get(&self, domain: &str) -> Option<&Site> { self.sites.get(domain) }
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Site)> { self.sites.iter() }
    pub fn folders(&self) -> &[String] { &self.folders }

    /// Valide un nom de dossier, l'ajoute à la liste s'il est nouveau et renvoie
    /// son orthographe canonique. `None` (ou « Dump ») = pas de dossier.
    pub fn resolve_folder(&mut self, folder: Option<&str>) -> Result<Option<String>, SitesError> {
        let Some(raw) = folder else { return Ok(None) };
        let name = raw.trim();
        if name.is_empty() || name.to_lowercase() == DUMP.to_lowercase() {
            return Ok(None);
        }
        if name.chars().count() > MAX_FOLDER_LEN || name.chars().any(|c| c.is_control()) {
            return Err(SitesError::Invalid(
                "Nom de dossier invalide (64 caractères maximum, sans caractères de contrôle).",
            ));
        }
        let lower = name.to_lowercase();
        if let Some(existing) = self.folders.iter().find(|f| f.to_lowercase() == lower) {
            return Ok(Some(existing.clone()));
        }
        self.folders.push(name.to_string());
        Ok(Some(name.to_string()))
    }
}

/// Domaine tel que saisi : espaces retirés, minuscules, point final retiré.
pub fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_lowercase()
}

fn sites_key(secret: &Secret) -> Zeroizing<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(&secret[..]).unwrap();
    mac.update(b"corny/sites-key/v1");
    Zeroizing::new(mac.finalize().into_bytes().into())
}

/// Charge la base. Un fichier absent donne une base vide.
pub fn load(path: &Path, secret: &Secret) -> Result<SiteDb, SitesError> {
    if !path.exists() {
        return Ok(SiteDb::default());
    }
    if fs::metadata(path)?.len() > MAX_FILE_LEN {
        return Err(SitesError::BadFormat);
    }
    let blob = fs::read(path)?;
    if blob.len() < MAGIC.len() + NONCE_LEN + TAG_LEN || &blob[..6] != MAGIC {
        return Err(SitesError::BadFormat);
    }
    let nonce = &blob[6..6 + NONCE_LEN];
    let key = sites_key(secret);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).unwrap();
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload { msg: &blob[6 + NONCE_LEN..], aad: MAGIC },
            )
            .map_err(|_| SitesError::WrongSecretOrCorrupt)?,
    );
    serde_json::from_slice(&pt).map_err(|_| SitesError::Json)
}

/// Sauvegarde atomique : écriture dans un fichier temporaire puis rename.
pub fn save(path: &Path, secret: &Secret, db: &SiteDb) -> Result<(), SitesError> {
    let json = Zeroizing::new(serde_json::to_vec(db).map_err(|_| SitesError::Json)?);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let key = sites_key(secret);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..]).unwrap();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &json, aad: MAGIC })
        .map_err(|_| SitesError::BadFormat)?;

    let mut blob = Vec::with_capacity(6 + NONCE_LEN + ct.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);

    let tmp = path.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::generate_secret;
    use std::os::unix::fs::PermissionsExt;

    fn site() -> Site {
        Site { username: Some("alice".into()), folder: None, version: 2, profile: Profile::default() }
    }

    #[test]
    fn roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sites");
        let s = generate_secret();
        let mut db = SiteDb::default();
        db.add("example.com", site()).unwrap();
        save(&path, &s, &db).unwrap();
        let back = load(&path, &s).unwrap();
        assert_eq!(back.get("example.com"), Some(&site()));
    }

    #[test]
    fn missing_file_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        let db = load(&dir.path().join("nope"), &generate_secret()).unwrap();
        assert_eq!(db.iter().count(), 0);
    }

    #[test]
    fn wrong_secret_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sites");
        save(&path, &generate_secret(), &SiteDb::default()).unwrap();
        assert!(matches!(load(&path, &generate_secret()), Err(SitesError::WrongSecretOrCorrupt)));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sites");
        let s = generate_secret();
        save(&path, &s, &SiteDb::default()).unwrap();
        for i in [10, 40] { // nonce, chiffré
            let mut blob = fs::read(&path).unwrap();
            blob[i] ^= 1;
            fs::write(&path, &blob).unwrap();
            assert!(load(&path, &s).is_err());
            blob[i] ^= 1;
            fs::write(&path, &blob).unwrap();
        }
    }

    #[test]
    fn plaintext_not_visible_and_perms_ok() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.sites");
        let mut db = SiteDb::default();
        db.add("example.com", site()).unwrap();
        save(&path, &generate_secret(), &db).unwrap();
        let raw = fs::read(&path).unwrap();
        assert!(!raw.windows(11).any(|w| w == b"example.com"));
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn duplicate_and_remove() {
        let mut db = SiteDb::default();
        db.add("a.com", site()).unwrap();
        assert!(matches!(db.add("a.com", site()), Err(SitesError::AlreadyExists)));
        assert!(db.remove("a.com"));
        assert!(!db.remove("a.com"));
    }

    #[test]
    fn domain_normalization() {
        assert_eq!(normalize_domain("  Example.COM. "), "example.com");
    }
    #[test]
    fn legacy_file_without_folder_loads() {
        let json = r#"{"sites":{"a.com":{"username":null,"version":1,
            "profile":{"length":20,"lower":true,"upper":true,"digits":true,"symbols":true}}}}"#;
        let db: SiteDb = serde_json::from_str(json).unwrap();
        assert_eq!(db.get("a.com").unwrap().folder, None);
        assert!(db.folders().is_empty());
    }

    #[test]
    fn folder_rules() {
        let mut db = SiteDb::default();
        assert_eq!(db.resolve_folder(None).unwrap(), None);
        assert_eq!(db.resolve_folder(Some("  dump ")).unwrap(), None);
        assert_eq!(db.resolve_folder(Some("Perso")).unwrap(), Some("Perso".into()));
        assert_eq!(db.resolve_folder(Some("perso")).unwrap(), Some("Perso".into()));
        assert_eq!(db.folders(), ["Perso"]);
        assert!(db.resolve_folder(Some("a\nb")).is_err());
        assert!(db.resolve_folder(Some(&"x".repeat(65))).is_err());
    }

    #[test]
    fn replace_requires_existing_site() {
        let mut db = SiteDb::default();
        assert!(matches!(db.replace("a.com", site()), Err(SitesError::NotFound)));
        db.add("a.com", site()).unwrap();
        let mut s = site();
        s.version = 3;
        db.replace("a.com", s).unwrap();
        assert_eq!(db.get("a.com").unwrap().version, 3);
    }
}