// Sans effet sous Linux ; évite la console sous Windows plus tard
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use corny_core::proto::{self, Request, Response, SiteInfo};
use serde::Serialize;
use zeroize::Zeroizing;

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

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![status, unlock, lock, list_sites])
        .run(tauri::generate_context!())
        .expect("erreur au lancement de Corny");
}