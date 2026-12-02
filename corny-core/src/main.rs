use clap::{Parser, Subcommand};
use corny_core::vault::{self, VaultError};
use corny_core::Profile;
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "corny", about = "Corny : make your password cornier")]
struct Cli {
    /// Chemin du coffre (par défaut : ~/.local/share/corny/vault.bin)
    #[arg(long, global = true)]
    vault: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Crée un nouveau coffre protégé par une passphrase
    Init,
    /// Génère le mot de passe d'un site
    Get {
        /// Domaine du site, par exemple example.com
        domain: String,
        /// Compteur de version (à incrémenter pour changer de mot de passe)
        #[arg(long, default_value_t = 1)]
        version: u32,
        /// Longueur du mot de passe
        #[arg(long, default_value_t = 20)]
        length: usize,
        #[arg(long)]
        no_lower: bool,
        #[arg(long)]
        no_upper: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
    },
}

fn vault_msg(e: VaultError) -> String {
    match e {
        VaultError::PassphraseTooShort => "Passphrase trop courte (8 caractères minimum).".into(),
        VaultError::BadFormat => "Fichier de coffre invalide.".into(),
        VaultError::WrongPassphraseOrCorrupt => "Passphrase incorrecte ou coffre corrompu.".into(),
        VaultError::Kdf => "Erreur de dérivation de clé.".into(),
        VaultError::Io(e) => format!("Erreur d'accès au fichier : {e}"),
    }
}

fn default_vault_path() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or("Impossible de trouver le dossier de données.")?;
    Ok(base.join("corny").join("vault.bin"))
}

/// Saisie masquée (rien ne s'affiche).
fn ask_hidden(prompt: &str) -> Result<Zeroizing<String>, String> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("Lecture impossible : {e}"))
}

/// Saisie visible. C'est la seule fonction à changer pour masquer le mémo.
fn ask_visible(prompt: &str) -> Result<Zeroizing<String>, String> {
    eprint!("{prompt}");
    io::stderr().flush().ok();
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("Lecture impossible : {e}"))?;
    Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string()))
}

fn init(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("Un coffre existe déjà : {}", path.display()));
    }
    let p1 = ask_hidden("Nouvelle passphrase : ")?;
    let p2 = ask_hidden("Confirmation : ")?;
    if *p1 != *p2 {
        return Err("Les deux passphrases sont différentes.".into());
    }
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("Création du dossier impossible : {e}"))?;
    }
    vault::create_file(path, &p1).map_err(vault_msg)?; // le secret retourné est effacé au drop
    eprintln!("Coffre créé : {}", path.display());
    eprintln!("Attention : sans ce fichier et sa passphrase, tes mots de passe sont irrécupérables.");
    Ok(())
}

fn get(path: &Path, domain: &str, version: u32, profile: Profile) -> Result<(), String> {
    if !path.exists() {
        return Err("Aucun coffre trouvé. Lance d'abord : corny init".into());
    }
    let domain = domain.trim().to_lowercase();
    if domain.is_empty() {
        return Err("Domaine vide.".into());
    }
    let pass = ask_hidden("Passphrase : ")?;
    let secret = vault::unlock_file(path, &pass).map_err(vault_msg)?;
    let memo = ask_visible("Mémo : ")?;
    let pw = Zeroizing::new(
        corny_core::derive(&secret, &domain, &memo, version, &profile)
            .map_err(|e| format!("Profil invalide : {e:?}"))?,
    );
    println!("{}", *pw);
    Ok(())
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let path = match cli.vault {
        Some(p) => p,
        None => default_vault_path()?,
    };
    match cli.command {
        Command::Init => init(&path),
        Command::Get { domain, version, length, no_lower, no_upper, no_digits, no_symbols } => {
            let profile = Profile {
                length,
                lower: !no_lower,
                upper: !no_upper,
                digits: !no_digits,
                symbols: !no_symbols,
            };
            get(&path, &domain, version, profile)
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Erreur : {e}");
            ExitCode::FAILURE
        }
    }
}