use crate::Profile;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Taille maximale d'une ligne échangée (requête ou réponse).
pub const MAX_LINE: u64 = 64 * 1024;

/// Options de génération qui s'appliquent par-dessus le profil enregistré.
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct Overrides {
    pub version: Option<u32>,
    pub length: Option<usize>,
    pub no_lower: bool,
    pub no_upper: bool,
    pub no_digits: bool,
    pub no_symbols: bool,
}

impl Overrides {
    pub fn apply(&self, version: &mut u32, p: &mut Profile) {
        if let Some(v) = self.version { *version = v; }
        if let Some(l) = self.length { p.length = l; }
        if self.no_lower { p.lower = false; }
        if self.no_upper { p.upper = false; }
        if self.no_digits { p.digits = false; }
        if self.no_symbols { p.symbols = false; }
    }
}

/// Données modifiables d'un site (le domaine, lui, est fixé à la création).
#[derive(Serialize, Deserialize, Clone)]
pub struct SiteSpec {
    pub username: Option<String>,
    pub folder: Option<String>,
    pub version: u32,
    pub profile: Profile,
}


#[derive(Serialize, Deserialize)]
pub enum Request {
    Status,
    Unlock { passphrase: Zeroizing<String> },
    Lock,
    Get { domain: String, memo: Zeroizing<String>, overrides: Overrides },
    List,
    Add { domain: String, username: Option<String>, overrides: Overrides },
    Create { domain: String, spec: SiteSpec },
    Edit { domain: String, spec: SiteSpec },
    Remove { domain: String },
    ListFolders,
    CreateFolder { name: String },
    RenameFolder { old: String, new: String },
    DeleteFolder { name: String },
}

#[derive(Serialize, Deserialize)]
pub struct SiteInfo {
    pub domain: String,
    pub username: Option<String>,
    pub folder: Option<String>,
    pub version: u32,
    pub profile: Profile,
}

#[derive(Serialize, Deserialize)]
pub enum Response {
    Ok,
    Locked,
    Error(String),
    Status { unlocked: bool, seconds_left: u64 },
    Password { password: Zeroizing<String>, username: Option<String>, registered: bool },
    Sites(Vec<SiteInfo>),
    Saved { password_changed: bool },
    Folders(Vec<String>),
    /// Nombre de sites revenus dans Dump après la suppression d'un dossier.
    Moved { sites: usize },
}

pub fn default_socket() -> Result<PathBuf, String> {
    let dir = std::env::var_os("XDG_RUNTIME_DIR")
        .ok_or("XDG_RUNTIME_DIR n'est pas défini : utilise --socket <chemin>.")?;
    Ok(PathBuf::from(dir).join("corny.sock"))
}