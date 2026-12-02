use crate::proto::{Request, Response, MAX_LINE};
use std::{
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    time::Duration,
};
use zeroize::Zeroizing;

/// Envoie une requête au démon et attend la réponse.
pub fn call(socket: &Path, req: &Request) -> Result<Response, String> {
    let stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            "Le démon ne tourne pas. Lance-le dans un autre terminal : corny daemon".to_string()
        }
        _ => format!("Connexion au démon impossible : {e}"),
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();

    // La requête peut contenir passphrase ou mémo : tampon effacé au drop
    let mut out = Zeroizing::new(serde_json::to_vec(req).map_err(|e| e.to_string())?);
    out.push(b'\n');
    (&stream).write_all(&out).map_err(|e| format!("Envoi impossible : {e}"))?;

    let mut reader = BufReader::new(&stream);
    let mut line = Zeroizing::new(Vec::new());
    reader
        .by_ref()
        .take(MAX_LINE)
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("Lecture impossible : {e}"))?;
    if line.last() != Some(&b'\n') {
        return Err("Réponse du démon incomplète.".into());
    }
    serde_json::from_slice(&line).map_err(|_| "Réponse du démon invalide.".to_string())
}