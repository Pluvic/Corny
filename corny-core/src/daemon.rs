use crate::messages::{sites_msg, vault_msg};
use crate::proto::{Overrides, Request, Response, SiteInfo, SiteSpec, MAX_LINE};
use crate::sites::{self, normalize_domain, Site, SiteDb, SitesError};
use crate::vault::{self, Secret, VaultError};
use crate::{derive, Profile};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::PermissionsExt,
        io::AsRawFd,
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct Config {
    pub vault: PathBuf,
    pub socket: PathBuf,
    /// Délai d'inactivité avant verrouillage automatique.
    pub idle: Duration,
}

struct Unlocked {
    secret: Secret,
    db: SiteDb,
}

struct State {
    unlocked: Option<Unlocked>,
    deadline: Instant,
}

struct Shared {
    cfg: Config,
    state: Mutex<State>,
    /// Sérialise les tentatives de déverrouillage (frein à la force brute).
    unlock_gate: Mutex<()>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn sites_path(vault: &Path) -> PathBuf {
    vault.with_extension("sites")
}

fn harden() {
    // Pas de core dump, et ptrace refusé aux processus non privilégiés
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong,
                    0 as libc::c_ulong, 0 as libc::c_ulong);
    }
}

/// UID du processus à l'autre bout du socket (fourni par le noyau, non falsifiable).
fn peer_uid(s: &UnixStream) -> Option<u32> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r == 0 { Some(cred.uid) } else { None }
}

pub fn run(cfg: Config) -> Result<(), String> {
    harden();

    // Socket restant d'un ancien démon : on le supprime s'il ne répond plus
    if cfg.socket.exists() {
        if UnixStream::connect(&cfg.socket).is_ok() {
            return Err("Un démon Corny tourne déjà.".into());
        }
        fs::remove_file(&cfg.socket).map_err(|e| format!("Suppression de l'ancien socket : {e}"))?;
    }
    let listener = UnixListener::bind(&cfg.socket)
        .map_err(|e| format!("Création du socket impossible : {e}"))?;
    fs::set_permissions(&cfg.socket, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Permissions du socket : {e}"))?;

    eprintln!("Démon Corny à l'écoute : {}", cfg.socket.display());
    eprintln!("Verrouillage automatique après {} s d'inactivité.", cfg.idle.as_secs());

    let shared = Arc::new(Shared {
        cfg,
        state: Mutex::new(State { unlocked: None, deadline: Instant::now() }),
        unlock_gate: Mutex::new(()),
    });

    // Thread de surveillance : efface le secret quand le délai est écoulé
    let watch = Arc::clone(&shared);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(1));
        let mut st = watch.state();
        if st.unlocked.is_some() && Instant::now() >= st.deadline {
            st.unlocked = None; // le drop efface le secret (Zeroizing)
            eprintln!("Verrouillage automatique (inactivité).");
        }
    });

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let sh = Arc::clone(&shared);
                thread::spawn(move || handle(s, &sh));
            }
            Err(e) => eprintln!("Connexion refusée : {e}"),
        }
    }
    Ok(())
}

fn handle(stream: UnixStream, sh: &Shared) {
    if peer_uid(&stream) != Some(unsafe { libc::getuid() }) {
        return; // un autre utilisateur : on ferme sans répondre
    }
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

    let mut reader = BufReader::new(&stream);
    let mut line = Zeroizing::new(Vec::new());
    match reader.by_ref().take(MAX_LINE).read_until(b'\n', &mut line) {
        Ok(n) if n > 0 && line.last() == Some(&b'\n') => {}
        _ => return,
    }

    let resp = match serde_json::from_slice::<Request>(&line) {
        Ok(req) => dispatch(req, sh),
        Err(_) => Response::Error("Requête invalide.".into()),
    };
    if let Ok(mut out) = serde_json::to_vec(&resp).map(Zeroizing::new) {
        out.push(b'\n');
        let _ = (&stream).write_all(&out);
    }
}

fn dispatch(req: Request, sh: &Shared) -> Response {
    match req {
        Request::Status => {
            let st = sh.state();
            let left = st.deadline.saturating_duration_since(Instant::now()).as_secs();
            let unlocked = st.unlocked.is_some();
            Response::Status { unlocked, seconds_left: if unlocked { left } else { 0 } }
        }
        Request::Unlock { passphrase } => do_unlock(&passphrase, sh),
        Request::Lock => {
            sh.state().unlocked = None;
            Response::Ok
        }
        Request::Get { domain, memo, overrides } => {
            with_unlocked(sh, |u| get(u, &domain, &memo, &overrides))
        }
        Request::List => with_unlocked(sh, |u| {
            Response::Sites(
                u.db.iter()
                    .map(|(d, s)| SiteInfo {
                        domain: d.clone(),
                        username: s.username.clone(),
                        folder: s.folder.clone(),
                        version: s.version,
                        profile: s.profile.clone(),
                    })
                    .collect(),
            )
        }),
        Request::Create { domain, spec } => {
            with_unlocked(sh, |u| create(u, &sh.cfg.vault, &domain, spec))
        }
        Request::Edit { domain, spec } => {
            with_unlocked(sh, |u| edit(u, &sh.cfg.vault, &domain, spec))
        }
        Request::Add { domain, username, overrides } => {
            with_unlocked(sh, |u| add(u, &sh.cfg.vault, &domain, username, &overrides))
        }
        Request::Remove { domain } => with_unlocked(sh, |u| remove(u, &sh.cfg.vault, &domain)),

        Request::ListFolders => {
            with_unlocked(sh, |u| Response::Folders(u.db.folders().to_vec()))
        }
        Request::CreateFolder { name } => with_unlocked(sh, |u| {
            mutate(u, &sh.cfg.vault, |db| db.create_folder(&name).map(|_| Response::Ok))
        }),
        Request::RenameFolder { old, new } => with_unlocked(sh, |u| {
            mutate(u, &sh.cfg.vault, |db| db.rename_folder(&old, &new).map(|_| Response::Ok))
        }),
        Request::DeleteFolder { name } => with_unlocked(sh, |u| {
            mutate(u, &sh.cfg.vault, |db| {
                db.delete_folder(&name).map(|n| Response::Moved { sites: n })
            })
        }),
    }
}

fn do_unlock(pass: &str, sh: &Shared) -> Response {
    let _gate = sh.unlock_gate.lock().unwrap_or_else(|e| e.into_inner());
    if sh.state().unlocked.is_some() {
        return Response::Ok;
    }
    if !sh.cfg.vault.exists() {
        return Response::Error("Aucun coffre trouvé. Lance d'abord : corny init".into());
    }
    // Argon2 est lent : on le calcule sans tenir le verrou de l'état
    let secret = match vault::unlock_file(&sh.cfg.vault, pass) {
        Ok(s) => s,
        Err(e) => {
            if matches!(e, VaultError::WrongPassphraseOrCorrupt) {
                thread::sleep(Duration::from_secs(1));
            }
            return Response::Error(vault_msg(e));
        }
    };
    let db = match sites::load(&sites_path(&sh.cfg.vault), &secret) {
        Ok(d) => d,
        Err(e) => return Response::Error(sites_msg(e)),
    };
    let mut st = sh.state();
    st.unlocked = Some(Unlocked { secret, db });
    st.deadline = Instant::now() + sh.cfg.idle;
    Response::Ok
}

/// Exécute `f` si le coffre est déverrouillé, et repousse le délai d'inactivité.
fn with_unlocked<F: FnOnce(&mut Unlocked) -> Response>(sh: &Shared, f: F) -> Response {
    let mut guard = sh.state();
    let st = &mut *guard;
    match st.unlocked.as_mut() {
        None => Response::Locked,
        Some(u) => {
            let r = f(u);
            st.deadline = Instant::now() + sh.cfg.idle;
            r
        }
    }
}

fn get(u: &Unlocked, domain: &str, memo: &str, ov: &Overrides) -> Response {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return Response::Error("Domaine vide.".into());
    }
    let (mut version, mut profile, username, registered) = match u.db.get(&domain) {
        Some(s) => (s.version, s.profile.clone(), s.username.clone(), true),
        None => (1, Profile::default(), None, false),
    };
    ov.apply(&mut version, &mut profile);
    match derive(&u.secret, &domain, memo, version, &profile) {
        Ok(pw) => Response::Password { password: Zeroizing::new(pw), username, registered },
        Err(e) => Response::Error(format!("Profil invalide : {e:?}")),
    }
}

fn add(u: &mut Unlocked, vault: &Path, domain: &str, username: Option<String>, ov: &Overrides) -> Response {
    let domain = normalize_domain(domain);
    if domain.is_empty() {
        return Response::Error("Domaine vide.".into());
    }
    let mut version = 1;
    let mut profile = Profile::default();
    ov.apply(&mut version, &mut profile);
    // Valide le profil dès maintenant plutôt qu'au premier `get`
    if let Err(e) = derive(&[0u8; 32], "x", "x", version, &profile) {
        return Response::Error(format!("Profil invalide : {e:?}"));
    }
    // On modifie une copie : si la sauvegarde échoue, la mémoire reste cohérente avec le disque
    let mut new_db = u.db.clone();
    if let Err(e) = new_db.add(&domain, Site { username, folder: None, version, profile }) {
        return Response::Error(sites_msg(e));
    }
    if let Err(e) = sites::save(&sites_path(vault), &u.secret, &new_db) {
        return Response::Error(sites_msg(e));
    }
    u.db = new_db;
    Response::Ok
}

fn remove(u: &mut Unlocked, vault: &Path, domain: &str) -> Response {
    let domain = normalize_domain(domain);
    let mut new_db = u.db.clone();
    if !new_db.remove(&domain) {
        return Response::Error(format!("Site inconnu : {domain}"));
    }
    if let Err(e) = sites::save(&sites_path(vault), &u.secret, &new_db) {
        return Response::Error(sites_msg(e));
    }
    u.db = new_db;
    Response::Ok
}

fn validate_spec(spec: &SiteSpec) -> Result<(), String> {
    if spec.version == 0 {
        return Err("La version doit être au moins 1.".into());
    }
    if spec.username.as_ref().is_some_and(|u| u.chars().count() > 256) {
        return Err("Identifiant trop long (256 caractères maximum).".into());
    }
    // Même validation de profil que `derive`, sans toucher au vrai secret
    derive(&[0u8; 32], "x", "x", spec.version, &spec.profile)
        .map(|_| ())
        .map_err(|e| format!("Profil invalide : {e:?}"))
}

fn build_site(db: &mut SiteDb, spec: SiteSpec) -> Result<Site, String> {
    validate_spec(&spec)?;
    let folder = db.resolve_folder(spec.folder.as_deref()).map_err(sites_msg)?;
    let username = spec.username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
    Ok(Site { username, folder, version: spec.version, profile: spec.profile })
}

fn create(u: &mut Unlocked, vault: &Path, domain: &str, spec: SiteSpec) -> Response {
    let domain = normalize_domain(domain);
    if domain.is_empty() || domain.len() > 253 {
        return Response::Error("Domaine invalide.".into());
    }
    let mut new_db = u.db.clone();
    let site = match build_site(&mut new_db, spec) {
        Ok(s) => s,
        Err(e) => return Response::Error(e),
    };
    if let Err(e) = new_db.add(&domain, site) {
        return Response::Error(sites_msg(e));
    }
    if let Err(e) = sites::save(&sites_path(vault), &u.secret, &new_db) {
        return Response::Error(sites_msg(e));
    }
    u.db = new_db;
    Response::Ok
}

fn edit(u: &mut Unlocked, vault: &Path, domain: &str, spec: SiteSpec) -> Response {
    let domain = normalize_domain(domain);
    let old = match u.db.get(&domain) {
        Some(s) => s.clone(),
        None => return Response::Error(format!("Site inconnu : {domain}")),
    };
    let mut new_db = u.db.clone();
    let site = match build_site(&mut new_db, spec) {
        Ok(s) => s,
        Err(e) => return Response::Error(e),
    };
    // Seuls la version et le profil entrent dans la dérivation
    let password_changed = old.version != site.version || old.profile != site.profile;
    if let Err(e) = new_db.replace(&domain, site) {
        return Response::Error(sites_msg(e));
    }
    if let Err(e) = sites::save(&sites_path(vault), &u.secret, &new_db) {
        return Response::Error(sites_msg(e));
    }
    u.db = new_db;
    Response::Saved { password_changed }
}

fn folder_msg(e: SitesError) -> String {
    match e {
        SitesError::AlreadyExists => "Ce dossier existe déjà.".into(),
        SitesError::NotFound => "Dossier inconnu.".into(),
        e => sites_msg(e),
    }
}

fn mutate<F>(u: &mut Unlocked, vault: &Path, f: F) -> Response
where
    F: FnOnce(&mut SiteDb) -> Result<Response, SitesError>,
{
    let mut new_db = u.db.clone();
    let resp = match f(&mut new_db) {
        Ok(r) => r,
        Err(e) => return Response::Error(folder_msg(e)),
    };
    if let Err(e) = sites::save(&sites_path(vault), &u.secret, &new_db) {
        return Response::Error(sites_msg(e));
    }
    u.db = new_db;
    resp
}