use clap::{Args, Parser, Subcommand};
use corny_core::messages::vault_msg;
use corny_core::proto::{self, Overrides, Request, Response};
use corny_core::vault::{self, Secret};
use corny_core::{client, daemon, recovery};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "corny", about = "Corny : make your password cornier")]
struct Cli {
    /// Chemin du coffre (par défaut : ~/.local/share/corny/vault.bin)
    #[arg(long, global = true)]
    vault: Option<PathBuf>,
    /// Chemin du socket du démon (par défaut : $XDG_RUNTIME_DIR/corny.sock)
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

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
    fn overrides(&self) -> Overrides {
        Overrides {
            version: self.version,
            length: self.length,
            no_lower: self.no_lower,
            no_upper: self.no_upper,
            no_digits: self.no_digits,
            no_symbols: self.no_symbols,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Crée un nouveau coffre protégé par une passphrase
    Init,
    /// Affiche la phrase de récupération (24 mots)
    Backup,
    /// Vérifie qu'une phrase de récupération correspond bien à ce coffre
    VerifyBackup,
    /// Recrée un coffre à partir d'une phrase de récupération
    Restore,
    /// Lance le démon (reste au premier plan)
    Daemon {
        /// Minutes d'inactivité avant verrouillage automatique
        #[arg(long, default_value_t = 15)]
        timeout: u64,
    },
    /// Déverrouille le coffre dans le démon
    Unlock,
    /// Verrouille le coffre immédiatement
    Lock,
    /// État du démon
    Status,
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
}

fn default_vault_path() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or("Impossible de trouver le dossier de données.")?;
    Ok(base.join("corny").join("vault.bin"))
}

fn socket_path(opt: &Option<PathBuf>) -> Result<PathBuf, String> {
    match opt {
        Some(p) => Ok(p.clone()),
        None => proto::default_socket(),
    }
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

// ---------- Commandes autonomes (sans démon) ----------

fn unlock_local(path: &Path) -> Result<Secret, String> {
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
    ensure_parent(path)?;
    vault::create_file(path, &p1).map_err(vault_msg)?;
    eprintln!("Coffre créé : {}", path.display());
    eprintln!("Attention : sans ce fichier et sa passphrase, tes mots de passe sont irrécupérables.");
    eprintln!("Pense à noter ta phrase de récupération : corny backup");
    Ok(())
}

fn backup(path: &Path) -> Result<(), String> {
    let secret = unlock_local(path)?;
    let phrase = recovery::secret_to_phrase(&secret);
    eprintln!("\nPhrase de récupération : note ces 24 mots sur papier, dans l'ordre.\n");
    for (i, row) in phrase.split(' ').collect::<Vec<_>>().chunks(4).enumerate() {
        let line: String = row
            .iter()
            .enumerate()
            .map(|(j, w)| format!("{:>2}. {:<10}", i * 4 + j + 1, w))
            .collect();
        eprintln!("  {line}");
    }
    eprintln!("\nQuiconque possède ces mots possède ton secret. Ne les photographie pas,");
    eprintln!("ne les enregistre pas sur l'ordinateur. Tape `clear` pour vider le terminal.");
    eprintln!("Cette phrase ne contient pas tes mémos : ils restent dans ta tête.");
    Ok(())
}

fn verify_backup(path: &Path) -> Result<(), String> {
    let secret = unlock_local(path)?;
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

// ---------- Commandes qui passent par le démon ----------

/// Appel au démon, avec les réponses d'erreur converties en messages.
fn call(sock: &Path, req: &Request) -> Result<Response, String> {
    match client::call(sock, req)? {
        Response::Locked => Err("Coffre verrouillé. Lance : corny unlock".into()),
        Response::Error(e) => Err(e),
        r => Ok(r),
    }
}

fn ensure_unlocked(sock: &Path) -> Result<(), String> {
    match client::call(sock, &Request::Status)? {
        Response::Status { unlocked: true, .. } => Ok(()),
        Response::Status { .. } => Err("Coffre verrouillé. Lance : corny unlock".into()),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

fn unlock_cmd(sock: &Path) -> Result<(), String> {
    let pass = ask_hidden("Passphrase : ")?;
    call(sock, &Request::Unlock { passphrase: pass })?;
    eprintln!("Déverrouillé.");
    Ok(())
}

fn status_cmd(sock: &Path) -> Result<(), String> {
    match client::call(sock, &Request::Status)? {
        Response::Status { unlocked: true, seconds_left } => {
            println!(
                "Déverrouillé (verrouillage automatique dans {} min {} s).",
                seconds_left / 60,
                seconds_left % 60
            );
            Ok(())
        }
        Response::Status { .. } => {
            println!("Verrouillé.");
            Ok(())
        }
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

fn get_cmd(sock: &Path, domain: &str, opts: &Opts) -> Result<(), String> {
    ensure_unlocked(sock)?; // évite de taper un mémo pour rien
    let memo = ask_visible("Mémo : ")?;
    let req = Request::Get { domain: domain.to_string(), memo, overrides: opts.overrides() };
    match call(sock, &req)? {
        Response::Password { password, username, registered } => {
            if registered {
                if let Some(u) = username {
                    eprintln!("Site enregistré, identifiant : {u}");
                }
            } else {
                eprintln!("Site non enregistré : paramètres par défaut.");
            }
            println!("{}", *password);
            Ok(())
        }
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

fn list_cmd(sock: &Path) -> Result<(), String> {
    match call(sock, &Request::List)? {
        Response::Sites(sites) => {
            if sites.is_empty() {
                eprintln!("Aucun site enregistré.");
            }
            for s in sites {
                println!(
                    "{}\t{}\tv{}\tlongueur {}",
                    s.domain,
                    s.username.as_deref().unwrap_or("-"),
                    s.version,
                    s.profile.length
                );
            }
            Ok(())
        }
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let socket = cli.socket;
    let path = match cli.vault {
        Some(p) => p,
        None => default_vault_path()?,
    };
    match cli.command {
        Command::Init => init(&path),
        Command::Backup => backup(&path),
        Command::VerifyBackup => verify_backup(&path),
        Command::Restore => restore(&path),
        Command::Daemon { timeout } => {
            if timeout == 0 {
                return Err("Le délai doit être d'au moins 1 minute.".into());
            }
            daemon::run(daemon::Config {
                vault: path,
                socket: socket_path(&socket)?,
                idle: Duration::from_secs(timeout * 60),
            })
        }
        Command::Unlock => unlock_cmd(&socket_path(&socket)?),
        Command::Lock => {
            call(&socket_path(&socket)?, &Request::Lock)?;
            eprintln!("Verrouillé.");
            Ok(())
        }
        Command::Status => status_cmd(&socket_path(&socket)?),
        Command::Add { domain, username, opts } => {
            let req = Request::Add { domain: domain.clone(), username, overrides: opts.overrides() };
            call(&socket_path(&socket)?, &req)?;
            eprintln!("Site enregistré : {domain}");
            Ok(())
        }
        Command::List => list_cmd(&socket_path(&socket)?),
        Command::Remove { domain } => {
            call(&socket_path(&socket)?, &Request::Remove { domain: domain.clone() })?;
            eprintln!("Site supprimé : {domain}");
            Ok(())
        }
        Command::Get { domain, opts } => get_cmd(&socket_path(&socket)?, &domain, &opts),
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