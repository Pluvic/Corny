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

fn spec(username: Option<&str>, folder: Option<&str>, version: u32, profile: Profile) -> SiteSpec {
    SiteSpec { username: username.map(String::from), folder: folder.map(String::from), version, profile }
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

fn is_error(r: Response) -> bool { matches!(r, Response::Error(_)) }

#[test]
fn edit_flow() {
    let (_dir, sock, secret) = start();
    let p = Profile::default();

    assert!(matches!(
        call(&sock, Request::Create { domain: "Example.com".into(),
            spec: spec(Some("alice"), Some("Travail"), 1, p.clone()) }),
        Response::Ok
    ));
    let base = password(&sock, "example.com");
    assert_eq!(base, derive(&secret, "example.com", "m", 1, &p).unwrap());

    // Identifiant et dossier : le mot de passe ne change PAS
    let r = call(&sock, Request::Edit { domain: "example.com".into(),
        spec: spec(Some("bob"), Some("Perso"), 1, p.clone()) });
    assert!(matches!(r, Response::Saved { password_changed: false }));
    assert_eq!(password(&sock, "example.com"), base);

    // Version : le mot de passe change
    let r = call(&sock, Request::Edit { domain: "example.com".into(),
        spec: spec(Some("bob"), Some("Perso"), 2, p.clone()) });
    assert!(matches!(r, Response::Saved { password_changed: true }));
    assert_eq!(password(&sock, "example.com"), derive(&secret, "example.com", "m", 2, &p).unwrap());

    // Profil : le mot de passe change
    let short = Profile { length: 12, symbols: false, ..p.clone() };
    let r = call(&sock, Request::Edit { domain: "example.com".into(),
        spec: spec(Some("bob"), Some("Perso"), 2, short.clone()) });
    assert!(matches!(r, Response::Saved { password_changed: true }));
    let pw = password(&sock, "example.com");
    assert_eq!(pw, derive(&secret, "example.com", "m", 2, &short).unwrap());
    assert_eq!(pw.len(), 12);

    // Liste : champs à jour
    match call(&sock, Request::List) {
        Response::Sites(v) => {
            assert_eq!(v.len(), 1);
            assert_eq!(v[0].username.as_deref(), Some("bob"));
            assert_eq!(v[0].folder.as_deref(), Some("Perso"));
            assert_eq!(v[0].profile.length, 12);
        }
        _ => panic!("liste attendue"),
    }

    // Dossier : casse canonique, « dump » = aucun dossier
    call(&sock, Request::Create { domain: "b.com".into(), spec: spec(None, Some("perso"), 1, p.clone()) });
    call(&sock, Request::Create { domain: "c.com".into(), spec: spec(None, Some("DUMP"), 1, p.clone()) });
    match call(&sock, Request::List) {
        Response::Sites(v) => {
            let f = |d: &str| v.iter().find(|s| s.domain == d).unwrap().folder.clone();
            assert_eq!(f("b.com").as_deref(), Some("Perso"));
            assert_eq!(f("c.com"), None);
        }
        _ => panic!("liste attendue"),
    }

    // Refus : doublon, site inconnu, version 0, profil absurde, dossier invalide.
    // Aucun ne doit modifier le site existant.
    assert!(is_error(call(&sock, Request::Create { domain: "example.com".into(), spec: spec(None, None, 1, p.clone()) })));
    assert!(is_error(call(&sock, Request::Edit { domain: "inconnu.com".into(), spec: spec(None, None, 1, p.clone()) })));
    assert!(is_error(call(&sock, Request::Edit { domain: "example.com".into(), spec: spec(None, None, 0, p.clone()) })));
    let bad = Profile { length: 3, ..p.clone() };
    assert!(is_error(call(&sock, Request::Edit { domain: "example.com".into(), spec: spec(None, None, 1, bad) })));
    assert!(is_error(call(&sock, Request::Edit { domain: "example.com".into(), spec: spec(None, Some("a\nb"), 1, p.clone()) })));
    assert_eq!(password(&sock, "example.com"), pw);

    // Suppression : le site redevient « non enregistré »
    assert!(matches!(call(&sock, Request::Remove { domain: "example.com".into() }), Response::Ok));
    match call(&sock, Request::Get { domain: "example.com".into(),
        memo: Zeroizing::new("m".into()), overrides: Overrides::default() }) {
        Response::Password { registered, .. } => assert!(!registered),
        _ => panic!("mot de passe attendu"),
    }
}