// Sans effet sous Linux ; évite la console sous Windows plus tard
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use corny_core::proto::{self, Request, Response, SiteInfo, SiteSpec};
use serde::Serialize;
use zeroize::Zeroizing;
use tauri::Manager;

#[derive(Serialize)]
struct StatusDto {
    unlocked: bool,
    seconds_left: u64,
}

/// Appel au démon sur un thread dédié, avec les erreurs converties en messages.
async fn call(req: Request) -> Result<Response, String> {
    let socket = proto::default_socket()?;
    let resp = tauri::async_runtime::spawn_blocking(move || corny_core::client::call(&socket, &req))
        .await
        .map_err(|e| e.to_string())??;
    match resp {
        Response::Error(e) => Err(e),
        Response::Locked => Err("Coffre verrouillé.".into()),
        r => Ok(r),
    }
}

#[tauri::command]
async fn status() -> Result<StatusDto, String> {
    match call(Request::Status).await? {
        Response::Status { unlocked, seconds_left } => Ok(StatusDto { unlocked, seconds_left }),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

#[tauri::command]
async fn unlock(passphrase: Zeroizing<String>) -> Result<(), String> {
    call(Request::Unlock { passphrase }).await.map(|_| ())
}

#[tauri::command]
async fn lock() -> Result<(), String> {
    call(Request::Lock).await.map(|_| ())
}

#[tauri::command]
async fn list_sites() -> Result<Vec<SiteInfo>, String> {
    match call(Request::List).await? {
        Response::Sites(v) => Ok(v),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

#[tauri::command]
async fn list_folders() -> Result<Vec<String>, String> {
    match call(Request::ListFolders).await? {
        Response::Folders(v) => Ok(v),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

#[tauri::command]
async fn create_folder(name: String) -> Result<(), String> {
    call(Request::CreateFolder { name }).await.map(|_| ())
}

#[tauri::command]
async fn rename_folder(old: String, new: String) -> Result<(), String> {
    call(Request::RenameFolder { old, new }).await.map(|_| ())
}

/// Renvoie le nombre de sites revenus dans Dump.
#[tauri::command]
async fn delete_folder(name: String) -> Result<usize, String> {
    match call(Request::DeleteFolder { name }).await? {
        Response::Moved { sites } => Ok(sites),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

fn main() {
    tauri::Builder::default()
        // Doit être le premier plugin enregistré. Un second lancement ramène
        // la fenêtre existante au premier plan, puis se termine.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(w) = app.get_webview_window("main") {
                let _ = w.unminimize();
                let _ = w.show();
                let _ = w.set_focus();
            }
        }))
        .invoke_handler(tauri::generate_handler![
            status, unlock, lock, list_sites, create_site, edit_site, remove_site,
            list_folders, create_folder, rename_folder, delete_folder
        ])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de Corny");
}

#[tauri::command]
async fn create_site(domain: String, spec: SiteSpec) -> Result<(), String> {
    call(Request::Create { domain, spec }).await.map(|_| ())
}

/// Renvoie true si le mot de passe du site a changé.
#[tauri::command]
async fn edit_site(domain: String, spec: SiteSpec) -> Result<bool, String> {
    match call(Request::Edit { domain, spec }).await? {
        Response::Saved { password_changed } => Ok(password_changed),
        _ => Err("Réponse inattendue du démon.".into()),
    }
}

#[tauri::command]
async fn remove_site(domain: String) -> Result<(), String> {
    call(Request::Remove { domain }).await.map(|_| ())
}