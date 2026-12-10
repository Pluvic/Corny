use crate::sites::SitesError;
use crate::vault::VaultError;

pub fn vault_msg(e: VaultError) -> String {
    match e {
        VaultError::PassphraseTooShort => "Passphrase trop courte (8 caractères minimum).".into(),
        VaultError::BadFormat => "Fichier de coffre invalide.".into(),
        VaultError::WrongPassphraseOrCorrupt => "Passphrase incorrecte ou coffre corrompu.".into(),
        VaultError::Kdf => "Erreur de dérivation de clé.".into(),
        VaultError::Io(e) => format!("Erreur d'accès au fichier : {e}"),
    }
}

pub fn sites_msg(e: SitesError) -> String {
    match e {
        SitesError::BadFormat => "Fichier des sites invalide.".into(),
        SitesError::WrongSecretOrCorrupt => {
            "Fichier des sites illisible avec ce coffre (autre coffre ou fichier corrompu).".into()
        }
        SitesError::AlreadyExists => "Ce site est déjà enregistré (fais d'abord : corny remove).".into(),
        SitesError::Json => "Contenu des sites invalide.".into(),
        SitesError::Io(e) => format!("Erreur d'accès au fichier : {e}"),
        SitesError::NotFound => "Site inconnu.".into(),
        SitesError::Invalid(m) => m.to_string(),
    }
}