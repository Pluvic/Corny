use corny_core::{nm, proto};
use std::{
    io,
    os::unix::process::CommandExt,
    process::{Command, ExitCode, Stdio},
};

/// Lance `corny-gui`, qui doit se trouver dans le même dossier que `corny-host`
/// (jamais de recherche dans le PATH). Rien ne doit sortir sur stdout : c'est le protocole.
fn launch_gui() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Chemin de l'hôte introuvable : {e}"))?;
    let gui = exe
        .parent()
        .ok_or("Dossier de l'hôte introuvable.")?
        .join("corny-gui");
    if !gui.is_file() {
        return Err("corny-gui est introuvable à côté de corny-host.".into());
    }
    let mut child = Command::new(gui)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0) // propre groupe : survit à l'arrêt de l'hôte par le navigateur
        .spawn()
        .map_err(|e| format!("Lancement impossible : {e}"))?;
    // Récupère le processus si l'hôte vit encore quand il se termine (évite un zombie)
    std::thread::spawn(move || { let _ = child.wait(); });
    Ok(())
}

fn main() -> ExitCode {
    let socket = match proto::default_socket() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("corny-host : {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    loop {
        match nm::read_message(&mut stdin, nm::MAX_IN) {
            Ok(Some(raw)) => {
                let out = nm::handle_with(&socket, &raw, launch_gui);
                if nm::write_message(&mut stdout, &out).is_err() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    ExitCode::SUCCESS
}