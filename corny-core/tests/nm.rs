use corny_core::proto::*;
use corny_core::{client, daemon, derive, nm, vault, Profile};
use std::{fs, path::Path, thread, time::Duration};
use zeroize::Zeroizing;

const PASS: &str = "passphrase de test";

fn ask(sock: &Path, json: &str) -> serde_json::Value {
    serde_json::from_slice(&nm::handle(sock, json.as_bytes())).unwrap()
}

#[test]
fn bridge_flow() {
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

    // Verrouillé : code "locked"
    let r = ask(&sock, r#"{"cmd":"get","domain":"example.com","memo":"m"}"#);
    assert_eq!(r["ok"], false);
    assert_eq!(r["code"], "locked");

    client::call(&sock, &Request::Unlock { passphrase: Zeroizing::new(PASS.into()) }).unwrap();

    let r = ask(&sock, r#"{"cmd":"status"}"#);
    assert_eq!(r["ok"], true);
    assert_eq!(r["unlocked"], true);

    // Même résultat que le moteur appelé directement
    let expected = derive(&secret, "example.com", "m", 1, &Profile::default()).unwrap();
    let r = ask(&sock, r#"{"cmd":"get","domain":"example.com","memo":"m"}"#);
    assert_eq!(r["ok"], true);
    assert_eq!(r["password"], expected.as_str());
    assert_eq!(r["registered"], false);

    // Enregistrement : le mot de passe ne change pas, le doublon est refusé
    let r = ask(&sock, r#"{"cmd":"add","domain":"example.com","username":"alice"}"#);
    assert_eq!(r["ok"], true);
    let r = ask(&sock, r#"{"cmd":"get","domain":"example.com","memo":"m"}"#);
    assert_eq!(r["password"], expected.as_str());
    assert_eq!(r["registered"], true);
    assert_eq!(r["username"], "alice");
    assert_eq!(ask(&sock, r#"{"cmd":"add","domain":"example.com"}"#)["ok"], false);
    assert_eq!(ask(&sock, r#"{"cmd":"add","domain":""}"#)["code"], "bad_request");

    // Profil personnalisé : 12 caractères, sans symboles
    let strict = Profile { length: 12, symbols: false, ..Profile::default() };
    let r = ask(&sock, r#"{"cmd":"add","domain":"strict.com","username":null,
        "profile":{"length":12,"lower":true,"upper":true,"digits":true,"symbols":false}}"#);
    assert_eq!(r["ok"], true);
    let r = ask(&sock, r#"{"cmd":"get","domain":"strict.com","memo":"m"}"#);
    assert_eq!(r["password"], derive(&secret, "strict.com", "m", 1, &strict).unwrap().as_str());
    assert_eq!(r["password"].as_str().unwrap().len(), 12);
    assert_eq!(r["registered"], true);

    // Profils absurdes : refusés, et rien n'est enregistré
    for (i, p) in [
        r#"{"length":3,"lower":true,"upper":true,"digits":true,"symbols":true}"#,
        r#"{"length":129,"lower":true,"upper":true,"digits":true,"symbols":true}"#,
        r#"{"length":20,"lower":false,"upper":false,"digits":false,"symbols":false}"#,
    ].iter().enumerate() {
        let domain = format!("bad{i}.com");
        let msg = format!(r#"{{"cmd":"add","domain":"{domain}","profile":{p}}}"#);
        assert_eq!(ask(&sock, &msg)["code"], "bad_request");
        let g = ask(&sock, &format!(r#"{{"cmd":"get","domain":"{domain}","memo":"m"}}"#));
        assert_eq!(g["registered"], false);
    }

    // La liste blanche refuse tout le reste, en particulier unlock
    for bad in [
        r#"{"cmd":"unlock","passphrase":"x"}"#,
        r#"{"cmd":"list"}"#,
        r#"{"cmd":"lock"}"#,
        r#"pas du json"#,
        r#"{"cmd":"get","domain":"","memo":"m"}"#,
    ] {
        assert_eq!(ask(&sock, bad)["code"], "bad_request", "accepté à tort : {bad}");
    }
}

#[test]
fn daemon_down() {
    let r = ask(Path::new("/nonexistent/corny.sock"), r#"{"cmd":"status"}"#);
    assert_eq!(r["ok"], false);
    assert_eq!(r["code"], "daemon");
}