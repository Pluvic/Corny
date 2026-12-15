use corny_core::proto::*;
use corny_core::{client, daemon, nm, vault};
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

const PASS: &str = "passphrase de test";
static LAUNCHES: AtomicUsize = AtomicUsize::new(0);

fn counting() -> Result<(), String> { LAUNCHES.fetch_add(1, Ordering::SeqCst); Ok(()) }
fn failing() -> Result<(), String> { Err("échec".into()) }

fn ask(sock: &Path, launch: nm::Launcher) -> serde_json::Value {
    serde_json::from_slice(&nm::handle_with(sock, br#"{"cmd":"open_unlock"}"#, launch)).unwrap()
}

#[test]
fn open_unlock_flow() {
    // Démon absent : erreur "daemon", rien n'est lancé
    let r = ask(Path::new("/nonexistent/corny.sock"), counting);
    assert_eq!(r["code"], "daemon");
    assert_eq!(LAUNCHES.load(Ordering::SeqCst), 0);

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

    // Verrouillé : la fenêtre est lancée une fois
    let r = ask(&sock, counting);
    assert_eq!(r["ok"], true);
    assert_eq!(r["unlocked"], false);
    assert_eq!(LAUNCHES.load(Ordering::SeqCst), 1);

    // Échec du lancement, ou hôte sans lanceur : code "launch"
    assert_eq!(ask(&sock, failing)["code"], "launch");
    let r: serde_json::Value =
        serde_json::from_slice(&nm::handle(&sock, br#"{"cmd":"open_unlock"}"#)).unwrap();
    assert_eq!(r["code"], "launch");

    // Déverrouillé : rien n'est lancé
    client::call(&sock, &Request::Unlock { passphrase: Zeroizing::new(PASS.into()) }).unwrap();
    let r = ask(&sock, counting);
    assert_eq!(r["ok"], true);
    assert_eq!(r["unlocked"], true);
    assert_eq!(LAUNCHES.load(Ordering::SeqCst), 1);
}