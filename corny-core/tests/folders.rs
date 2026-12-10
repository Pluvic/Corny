use corny_core::proto::*;
use corny_core::{client, daemon, derive, vault, Profile};
use std::{fs, path::{Path, PathBuf}, thread, time::Duration};
use zeroize::Zeroizing;

const PASS: &str = "passphrase de test";

fn start() -> (tempfile::TempDir, PathBuf, vault::Secret) {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("v.bin");
    let sock = dir.path().join("c.sock");
    let secret = vault::generate_secret();
    let fast = vault::KdfParams { m_cost: 64, t_cost: 1, p_cost: 1 };
    fs::write(&vault_path, vault::seal(PASS, &secret, fast).unwrap()).unwrap();
    let cfg = daemon::Config { vault: vault_path, socket: sock.clone(), idle: Duration::from_secs(60) };
    thread::spawn(move || { daemon::run(cfg).unwrap(); });
    for _ in 0..50 {
        if client::call(&sock, &Request::Status).is_ok() { break; }
        thread::sleep(Duration::from_millis(100));
    }
    client::call(&sock, &Request::Unlock { passphrase: Zeroizing::new(PASS.into()) }).unwrap();
    (dir, sock, secret)
}

fn call(sock: &Path, r: Request) -> Response { client::call(sock, &r).unwrap() }
fn is_error(r: Response) -> bool { matches!(r, Response::Error(_)) }

fn spec(folder: Option<&str>) -> SiteSpec {
    SiteSpec { username: None, folder: folder.map(String::from), version: 1, profile: Profile::default() }
}

fn folders(sock: &Path) -> Vec<String> {
    match call(sock, Request::ListFolders) {
        Response::Folders(v) => v,
        _ => panic!("dossiers attendus"),
    }
}

fn folder_of(sock: &Path, domain: &str) -> Option<String> {
    match call(sock, Request::List) {
        Response::Sites(v) => v.into_iter().find(|s| s.domain == domain).unwrap().folder,
        _ => panic!("liste attendue"),
    }
}

fn password(sock: &Path, domain: &str) -> String {
    match call(sock, Request::Get {
        domain: domain.into(),
        memo: Zeroizing::new("m".into()),
        overrides: Overrides::default(),
    }) {
        Response::Password { password, .. } => password.to_string(),
        _ => panic!("mot de passe attendu"),
    }
}

#[test]
fn folder_flow() {
    let (_dir, sock, secret) = start();

    // Création : espaces retirés ; doublon (casse ignorée), Dump, vide et contrôle refusés
    assert!(matches!(call(&sock, Request::CreateFolder { name: "  Perso ".into() }), Response::Ok));
    for bad in ["perso", "dump", "DUMP", "   ", "a\nb"] {
        assert!(is_error(call(&sock, Request::CreateFolder { name: bad.into() })), "accepté à tort : {bad:?}");
    }
    assert_eq!(folders(&sock), ["Perso"]);

    for (d, f) in [("a.com", Some("Perso")), ("b.com", Some("Perso")), ("c.com", None)] {
        assert!(matches!(call(&sock, Request::Create { domain: d.into(), spec: spec(f) }), Response::Ok));
    }
    let pw_a = password(&sock, "a.com");
    assert_eq!(pw_a, derive(&secret, "a.com", "m", 1, &Profile::default()).unwrap());

    // Renommage : les sites suivent, le mot de passe ne change pas
    assert!(matches!(
        call(&sock, Request::RenameFolder { old: "Perso".into(), new: "Travail".into() }),
        Response::Ok
    ));
    assert_eq!(folder_of(&sock, "a.com").as_deref(), Some("Travail"));
    assert_eq!(folder_of(&sock, "b.com").as_deref(), Some("Travail"));
    assert_eq!(folder_of(&sock, "c.com"), None);
    assert_eq!(folders(&sock), ["Travail"]);
    assert_eq!(password(&sock, "a.com"), pw_a);

    // Changement de casse seul : autorisé
    assert!(matches!(
        call(&sock, Request::RenameFolder { old: "Travail".into(), new: "travail".into() }),
        Response::Ok
    ));
    assert_eq!(folders(&sock), ["travail"]);
    call(&sock, Request::RenameFolder { old: "travail".into(), new: "Travail".into() });

    // Conflits et cas invalides : rien ne bouge
    call(&sock, Request::CreateFolder { name: "Autre".into() });
    assert!(is_error(call(&sock, Request::RenameFolder { old: "Travail".into(), new: "autre".into() })));
    assert!(is_error(call(&sock, Request::RenameFolder { old: "Inconnu".into(), new: "X".into() })));
    assert!(is_error(call(&sock, Request::RenameFolder { old: "Travail".into(), new: "Dump".into() })));
    assert_eq!(folders(&sock), ["Travail", "Autre"]);
    assert_eq!(folder_of(&sock, "a.com").as_deref(), Some("Travail"));

    // Déplacement d'un site par Edit : le mot de passe ne change pas
    let r = call(&sock, Request::Edit { domain: "c.com".into(), spec: spec(Some("Autre")) });
    assert!(matches!(r, Response::Saved { password_changed: false }));
    assert_eq!(folder_of(&sock, "c.com").as_deref(), Some("Autre"));

    // Suppression : les sites reviennent dans Dump, le mot de passe ne change pas
    match call(&sock, Request::DeleteFolder { name: "Travail".into() }) {
        Response::Moved { sites } => assert_eq!(sites, 2),
        _ => panic!("Moved attendu"),
    }
    assert_eq!(folder_of(&sock, "a.com"), None);
    assert_eq!(folder_of(&sock, "b.com"), None);
    assert_eq!(password(&sock, "a.com"), pw_a);
    assert_eq!(folders(&sock), ["Autre"]);
    assert!(is_error(call(&sock, Request::DeleteFolder { name: "Travail".into() })));
    assert!(is_error(call(&sock, Request::DeleteFolder { name: "Dump".into() })));
}