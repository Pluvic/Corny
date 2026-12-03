use corny_core::{nm, proto};
use std::{io, process::ExitCode};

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
    // Sur stdout : uniquement le protocole. Les diagnostics vont sur stderr.
    loop {
        match nm::read_message(&mut stdin, nm::MAX_IN) {
            Ok(Some(raw)) => {
                let out = nm::handle(&socket, &raw);
                if nm::write_message(&mut stdout, &out).is_err() {
                    break;
                }
            }
            Ok(None) | Err(_) => break,
        }
    }
    ExitCode::SUCCESS
}