use corny_core::proto::*;
use corny_core::{client, daemon, derive, vault, Profile};
use std::{fs, os::unix::fs::PermissionsExt, path::Path, thread, time::Duration};
use zeroize::Zeroizing;

const PASS: &str = "passphrase de test";

fn call(sock: &Path, r: Request) -> Response {
    client::call(sock, &r).unwrap()
}

fn unlock(sock: &Path, pass: &str) -> Response {
    call(sock, Request::Unlock { passphrase: Zeroizing::new(pass.to_string()) })
}

fn get(sock: &Path, domain: &str, memo: &str) -> Response {
    call(sock, Request::Get {
        domain: domain.into(),
        memo: Zeroizing::new(memo.into()),
        overrides: Overrides::default(),
    })
}

#[test]
fn full_flow() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = dir.path().join("v.bin");
    let sock = dir.path().join("c.sock");

    let secret = vault::generate_secret();
    let fast = vault::KdfParams { m_cost: 64, t_cost: 1, p_cost: 1 };
    fs::write(&vault_path, vault::seal(PASS, &secret, fast).unwrap()).unwrap();

    let cfg = daemon::Config { vault: vault_path, socket: sock.clone(), idle: Duration::from_secs(2) };
    thread::spawn(move || {
        daemon::run(cfg).unwrap();
    });
    for _ in 0..50 {
        if client::call(&sock, &Request::Status).is_ok() { break; }
        thread::sleep(Duration::from_millis(100));
    }

    // Socket en 0600
    assert_eq!(fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);

    // Verrouillé au départ
    assert!(matches!(call(&sock, Request::Status), Response::Status { unlocked: false, .. }));
    assert!(matches!(get(&sock, "example.com", "m"), Response::Locked));

    // Mauvaise puis bonne passphrase
    assert!(matches!(unlock(&sock, "mauvaise passphrase"), Response::Error(_)));
    assert!(matches!(get(&sock, "example.com", "m"), Response::Locked));
    assert!(matches!(unlock(&sock, PASS), Response::Ok));

    // Ajout d'un site (16 caractères), doublon refusé
    let add = |s: &Path| call(s, Request::Add {
        domain: "Example.COM".into(),
        username: Some("alice".into()),
        overrides: Overrides { length: Some(16), ..Overrides::default() },
    });
    assert!(matches!(add(&sock), Response::Ok));
    assert!(matches!(add(&sock), Response::Error(_)));

    // Le démon donne le même résultat que le moteur appelé directement
    let expected = derive(&secret, "example.com", "m", 1, &Profile { length: 16, ..Profile::default() }).unwrap();
    match get(&sock, "example.com", "m") {
        Response::Password { password, registered, username } => {
            assert_eq!(password.as_str(), expected);
            assert!(registered);
            assert_eq!(username.as_deref(), Some("alice"));
        }
        _ => panic!("mot de passe attendu"),
    }

    // Liste et suppression
    match call(&sock, Request::List) {
        Response::Sites(v) => {
            assert_eq!(v.len(), 1);
            assert_eq!(v[0].domain, "example.com");
        }
        _ => panic!("liste attendue"),
    }
    assert!(matches!(call(&sock, Request::Remove { domain: "example.com".into() }), Response::Ok));
    assert!(matches!(call(&sock, Request::Remove { domain: "example.com".into() }), Response::Error(_)));

    // Verrouillage manuel
    assert!(matches!(call(&sock, Request::Lock), Response::Ok));
    assert!(matches!(get(&sock, "example.com", "m"), Response::Locked));

    // Verrouillage automatique après inactivité (2 s + marge du thread de surveillance)
    assert!(matches!(unlock(&sock, PASS), Response::Ok));
    thread::sleep(Duration::from_secs(4));
    assert!(matches!(call(&sock, Request::Status), Response::Status { unlocked: false, .. }));
}