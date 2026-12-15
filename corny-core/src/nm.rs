use crate::client;
use crate::proto::{Overrides, Request, Response};
use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Action qui ouvre la fenêtre de déverrouillage (fournie par le binaire hôte).
pub type Launcher = fn() -> Result<(), String>;

fn no_launcher() -> Result<(), String> {
    Err("Ouverture de la fenêtre non disponible.".into())
}

/// Taille maximale d'un message venant du navigateur.
pub const MAX_IN: usize = 64 * 1024;
/// Limite imposée par Firefox/Chrome pour un message vers le navigateur.
const MAX_OUT: usize = 1024 * 1024;

/// Lit un message. `None` = fin de flux (le navigateur a fermé).
pub fn read_message<R: Read>(r: &mut R, max: usize) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_ne_bytes(len) as usize;
    if n > max {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message trop grand"));
    }
    let mut buf = Zeroizing::new(vec![0u8; n]);
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_message<W: Write>(w: &mut W, msg: &[u8]) -> io::Result<()> {
    if msg.len() > MAX_OUT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message trop grand"));
    }
    w.write_all(&(msg.len() as u32).to_ne_bytes())?;
    w.write_all(msg)?;
    w.flush()
}


#[derive(Deserialize)]
#[serde(tag = "cmd", rename_all = "lowercase")]
enum ExtRequest {
    Status,
    Get { domain: String, memo: Zeroizing<String> },
    Add { domain: String, username: Option<String>, profile: Option<ExtProfile> },
    #[serde(rename = "open_unlock")]
    OpenUnlock,
}

#[derive(Deserialize)]
struct ExtProfile {
    length: usize,
    lower: bool,
    upper: bool,
    digits: bool,
    symbols: bool,
}

impl ExtProfile {
    /// None si le profil est absurde (hors limites ou aucune classe).
    fn to_overrides(&self) -> Option<Overrides> {
        let any = self.lower || self.upper || self.digits || self.symbols;
        if !(4..=128).contains(&self.length) || !any {
            return None;
        }
        Some(Overrides {
            length: Some(self.length),
            no_lower: !self.lower,
            no_upper: !self.upper,
            no_digits: !self.digits,
            no_symbols: !self.symbols,
            ..Default::default()
        })
    }
}

#[derive(Serialize, Default)]
struct ExtResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unlocked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    seconds_left: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: Option<Zeroizing<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registered: Option<bool>,
}

impl ExtResponse {
    fn err(code: &'static str, msg: &str) -> Self {
        ExtResponse { ok: false, code: Some(code), error: Some(msg.to_string()), ..Default::default() }
    }
}

/// Traduit un message du navigateur en requête au démon, et renvoie la réponse en JSON.
pub fn handle(socket: &Path, raw: &[u8]) -> Zeroizing<Vec<u8>> {
    handle_with(socket, raw, no_launcher)
}

/// Traduit un message du navigateur en requête au démon, et renvoie la réponse en JSON.
pub fn handle_with(socket: &Path, raw: &[u8], launch: Launcher) -> Zeroizing<Vec<u8>> {
    let resp = match serde_json::from_slice::<ExtRequest>(raw) {
        Err(_) => ExtResponse::err("bad_request", "Requête invalide."),
        Ok(req) => process(socket, req, launch),
    };
    let bytes = serde_json::to_vec(&resp)
        .unwrap_or_else(|_| br#"{"ok":false,"code":"error"}"#.to_vec());
    Zeroizing::new(bytes)
}

fn process(socket: &Path, req: ExtRequest, launch: Launcher) -> ExtResponse {
    let proto_req = match req {
        ExtRequest::Status => Request::Status,
        ExtRequest::Get { domain, memo } => {
            if domain.is_empty() || domain.len() > 253 || memo.len() > 1024 {
                return ExtResponse::err("bad_request", "Domaine ou mémo invalide.");
            }
            Request::Get { domain, memo, overrides: Overrides::default() }
        }
        ExtRequest::Add { domain, username, profile } => {
            let username = username.map(|u| u.trim().to_string()).filter(|u| !u.is_empty());
            if domain.is_empty()
                || domain.len() > 253
                || username.as_ref().is_some_and(|u| u.chars().count() > 256)
            {
                return ExtResponse::err("bad_request", "Domaine ou identifiant invalide.");
            }
            let overrides = match profile {
                None => Overrides::default(),
                Some(p) => match p.to_overrides() {
                    Some(o) => o,
                    None => return ExtResponse::err("bad_request", "Profil invalide."),
                },
            };
            Request::Add { domain, username, overrides }
        }
        ExtRequest::OpenUnlock => {
            return match client::call(socket, &Request::Status) {
                Err(e) => ExtResponse::err("daemon", &e),
                Ok(Response::Status { unlocked: true, .. }) => {
                    ExtResponse { ok: true, unlocked: Some(true), ..Default::default() }
                }
                Ok(Response::Status { .. }) => match launch() {
                    Ok(()) => ExtResponse { ok: true, unlocked: Some(false), ..Default::default() },
                    Err(e) => ExtResponse::err("launch", &e),
                },
                Ok(_) => ExtResponse::err("error", "Réponse inattendue du démon."),
            };
        }
    };
    match client::call(socket, &proto_req) {
        Err(e) => ExtResponse::err("daemon", &e),
        Ok(Response::Locked) => ExtResponse::err("locked", "Coffre verrouillé."),
        Ok(Response::Error(e)) => ExtResponse::err("error", &e),
        Ok(Response::Status { unlocked, seconds_left }) => ExtResponse {
            ok: true,
            unlocked: Some(unlocked),
            seconds_left: Some(seconds_left),
            ..Default::default()
        },
        Ok(Response::Password { password, username, registered }) => ExtResponse {
            ok: true,
            password: Some(password),
            username,
            registered: Some(registered),
            ..Default::default()
        },
        Ok(Response::Ok) => ExtResponse { ok: true, ..Default::default() },
        Ok(_) => ExtResponse::err("error", "Réponse inattendue du démon."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip() {
        let mut buf = Vec::new();
        write_message(&mut buf, b"{\"a\":1}").unwrap();
        assert_eq!(&buf[..4], &7u32.to_ne_bytes());
        let got = read_message(&mut &buf[..], 1024).unwrap().unwrap();
        assert_eq!(&got[..], b"{\"a\":1}");
    }

    #[test]
    fn eof_is_none() {
        assert!(read_message(&mut &b""[..], 10).unwrap().is_none());
    }

    #[test]
    fn oversized_and_truncated_rejected() {
        let mut big = 100u32.to_ne_bytes().to_vec();
        big.extend([0u8; 100]);
        assert!(read_message(&mut &big[..], 10).is_err());

        let mut cut = 10u32.to_ne_bytes().to_vec();
        cut.extend([0u8; 3]);
        assert!(read_message(&mut &cut[..], 100).is_err());
    }
}