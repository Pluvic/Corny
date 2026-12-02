use clap::{Args, Parser, Subcommand};
use corny_core::sites::{self, normalize_domain, Site, SitesError};
use corny_core::vault::{self, Secret, VaultError};
use corny_core::recovery;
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

/// Options de génération, communes à `add` et `get`.
#[derive(Args)]
struct Opts {
    /// Compteur de version (à incrémenter pour changer de mot de passe)
    #[arg(long)]
    version: Option<u32>,
    /// Longueur du mot de passe
    #[arg(long)]
    length: Option<usize>,
    #[arg(long)]
    no_lower: bool,
    #[arg(long)]
    no_upper: bool,
    #[arg(long)]
    no_digits: bool,
    #[arg(long)]
    no_symbols: bool,
}

impl Opts {
    fn apply(&self, version: &mut u32, p: &mut Profile) {
        if let Some(v) = self.version { *version = v; }
        if let Some(l) = self.length { p.length = l; }
        if self.no_lower { p.lower = false; }
        if self.no_upper { p.upper = false; }
        if self.no_digits { p.digits = false; }
        if self.no_symbols { p.symbols = false; }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Crée un nouveau coffre protégé par une passphrase
    Init,

    /// Enregistre un site (sans mémo ni mot de passe)
    Add {
        domain: String,
        #[arg(long)]
        username: Option<String>,
        #[command(flatten)]
        opts: Opts,
    },

    /// Liste les sites enregistrés
    List,

    /// Supprime un site enregistré
    Remove { domain: String },

    /// Génère le mot de passe d'un site
    Get {
        domain: String,
        #[command(flatten)]
        opts: Opts,
    },
    
    /// Affiche la phrase de récupération (24 mots)
    Backup,
    
    /// Vérifie qu'une phrase de récupération correspond bien à ce coffre
    VerifyBackup,
    
    /// Recrée un coffre à partir d'une phrase de récupération
    Restore,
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

fn sites_msg(e: SitesError) -> String {
    match e {
        SitesError::BadFormat => "Fichier des sites invalide.".into(),
        SitesError::WrongSecretOrCorrupt => {
            "Fichier des sites illisible avec ce coffre (autre coffre ou fichier corrompu).".into()
        }
        SitesError::AlreadyExists => "Ce site est déjà enregistré (fais d'abord : corny remove).".into(),
        SitesError::Json => "Contenu des sites invalide.".into(),
        SitesError::Io(e) => format!("Erreur d'accès au fichier : {e}"),
    }
}

fn default_vault_path() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or("Impossible de trouver le dossier de données.")?;
    Ok(base.join("corny").join("vault.bin"))
}

fn sites_path(vault: &Path) -> PathBuf {
    vault.with_extension("sites")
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

fn unlock(path: &Path) -> Result<Secret, String> {
    if !path.exists() {
        return Err("Aucun coffre trouvé. Lance d'abord : corny init".into());
    }
    let pass = ask_hidden("Passphrase : ")?;
    vault::unlock_file(path, &pass).map_err(vault_msg)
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
    vault::create_file(path, &p1).map_err(vault_msg)?;
    eprintln!("Coffre créé : {}", path.display());
    eprintln!("Attention : sans ce fichier et sa passphrase, tes mots de passe sont irrécupérables.");
    Ok(())
}

fn add(path: &Path, domain: &str, username: Option<String>, opts: &Opts) -> Result<(), String> {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return Err("Domaine vide.".into());
    }
    let secret = unlock(path)?;
    let spath = sites_path(path);
    let mut db = sites::load(&spath, &secret).map_err(sites_msg)?;
    let mut version = 1;
    let mut profile = Profile::default();
    opts.apply(&mut version, &mut profile);
    db.add(&domain, Site { username, version, profile }).map_err(sites_msg)?;
    sites::save(&spath, &secret, &db).map_err(sites_msg)?;
    eprintln!("Site enregistré : {domain}");
    Ok(())
}

fn list(path: &Path) -> Result<(), String> {
    let secret = unlock(path)?;
    let db = sites::load(&sites_path(path), &secret).map_err(sites_msg)?;
    let mut n = 0;
    for (domain, s) in db.iter() {
        println!(
            "{domain}\t{}\tv{}\tlongueur {}",
            s.username.as_deref().unwrap_or("-"),
            s.version,
            s.profile.length
        );
        n += 1;
    }
    if n == 0 {
        eprintln!("Aucun site enregistré.");
    }
    Ok(())
}

fn remove(path: &Path, domain: &str) -> Result<(), String> {
    let domain = normalize_domain(domain);
    let secret = unlock(path)?;
    let spath = sites_path(path);
    let mut db = sites::load(&spath, &secret).map_err(sites_msg)?;
    if !db.remove(&domain) {
        return Err(format!("Site inconnu : {domain}"));
    }
    sites::save(&spath, &secret, &db).map_err(sites_msg)?;
    eprintln!("Site supprimé : {domain}");
    Ok(())
}

fn get(path: &Path, domain: &str, opts: &Opts) -> Result<(), String> {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return Err("Domaine vide.".into());
    }
    let secret = unlock(path)?;
    let db = sites::load(&sites_path(path), &secret).map_err(sites_msg)?;

    let (mut version, mut profile) = match db.get(&domain) {
        Some(s) => {
            if let Some(u) = &s.username {
                eprintln!("Site enregistré, identifiant : {u}");
            }
            (s.version, s.profile.clone())
        }
        None => {
            eprintln!("Site non enregistré : paramètres par défaut.");
            (1, Profile::default())
        }
    };
    opts.apply(&mut version, &mut profile);

    let memo = ask_visible("Mémo : ")?;
    let pw = Zeroizing::new(
        corny_core::derive(&secret, &domain, &memo, version, &profile)
            .map_err(|e| format!("Profil invalide : {e:?}"))?,
    );
    println!("{}", *pw);
    Ok(())
}

fn ensure_parent(path: &Path) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("Création du dossier impossible : {e}"))?;
    }
    Ok(())
}

fn backup(path: &Path) -> Result<(), String> {
    let secret = unlock(path)?;
    let phrase = recovery::secret_to_phrase(&secret);
    eprintln!("\nPhrase de récupération : note ces 24 mots sur papier, dans l'ordre.\n");
    eprintln!("{}", phrase.as_str());
    eprintln!("\nQuiconque possède ces mots possède ton secret. Ne les photographie pas,");
    eprintln!("ne les enregistre pas sur l'ordinateur. Tape `clear` pour vider le terminal.");
    eprintln!("Cette phrase ne contient pas tes mémos : ils restent dans ta tête.");
    Ok(())
}

fn verify_backup(path: &Path) -> Result<(), String> {
    let secret = unlock(path)?;
    let phrase = ask_hidden("Phrase de récupération : ")?;
    let typed = recovery::phrase_to_secret(&phrase)
        .map_err(|_| "Phrase invalide (mot inconnu, faute ou mauvaise longueur).".to_string())?;
    if typed[..] == secret[..] {
        eprintln!("OK : la phrase correspond à ce coffre.");
        Ok(())
    } else {
        Err("La phrase est valide mais ne correspond PAS à ce coffre.".into())
    }
}

fn restore(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!("Un coffre existe déjà : {}", path.display()));
    }
    let phrase = ask_hidden("Phrase de récupération : ")?;
    let secret = recovery::phrase_to_secret(&phrase)
        .map_err(|_| "Phrase invalide (mot inconnu, faute ou mauvaise longueur).".to_string())?;
    let p1 = ask_hidden("Nouvelle passphrase : ")?;
    let p2 = ask_hidden("Confirmation : ")?;
    if *p1 != *p2 {
        return Err("Les deux passphrases sont différentes.".into());
    }
    ensure_parent(path)?;
    vault::create_file_with_secret(path, &p1, &secret).map_err(vault_msg)?;
    eprintln!("Coffre restauré : {}", path.display());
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
        Command::Add { domain, username, opts } => add(&path, &domain, username, &opts),
        Command::List => list(&path),
        Command::Remove { domain } => remove(&path, &domain),
        Command::Get { domain, opts } => get(&path, &domain, &opts),
        Command::Backup => backup(&path),
        Command::VerifyBackup => verify_backup(&path),
        Command::Restore => restore(&path),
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