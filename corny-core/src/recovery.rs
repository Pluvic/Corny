use crate::vault::Secret;
use bip39::Mnemonic;
use zeroize::Zeroizing;

#[derive(Debug, PartialEq)]
pub enum RecoveryError {
    /// Mot inconnu, somme de contrôle fausse, ou mauvaise longueur.
    InvalidPhrase,
}

/// Convertit le secret en 24 mots.
pub fn secret_to_phrase(secret: &Secret) -> Zeroizing<String> {
    let m = Mnemonic::from_entropy(&secret[..]).expect("32 octets est une longueur valide");
    Zeroizing::new(m.to_string())
}

/// Reconstruit le secret depuis 24 mots.
pub fn phrase_to_secret(phrase: &str) -> Result<Secret, RecoveryError> {
    // Tolérance : minuscules, espaces multiples et retours à la ligne ignorés
    let cleaned = Zeroizing::new(
        phrase.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase(),
    );
    let m = Mnemonic::parse(cleaned.as_str()).map_err(|_| RecoveryError::InvalidPhrase)?;
    let entropy = Zeroizing::new(m.to_entropy());
    if entropy.len() != 32 {
        return Err(RecoveryError::InvalidPhrase); // refuse les phrases de 12 mots, etc.
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(&entropy);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::generate_secret;

    #[test]
    fn roundtrip() {
        let s = generate_secret();
        let phrase = secret_to_phrase(&s);
        assert_eq!(phrase.split(' ').count(), 24);
        let back = phrase_to_secret(&phrase).unwrap();
        assert_eq!(&s[..], &back[..]);
    }

    #[test]
    fn known_vector() {
        // Vecteur officiel BIP39 : 32 octets à zéro
        let s: Secret = Zeroizing::new([0u8; 32]);
        let expected = format!("{}art", "abandon ".repeat(23));
        assert_eq!(secret_to_phrase(&s).as_str(), expected);
    }

    #[test]
    fn tolerant_to_case_and_spaces() {
        let s = generate_secret();
        let messy = format!("  {}\n", secret_to_phrase(&s).to_uppercase().replace(' ', "  "));
        assert_eq!(&phrase_to_secret(&messy).unwrap()[..], &s[..]);
    }

    #[test]
    fn detects_typo_and_bad_length() {
        let s = generate_secret();
        let phrase = secret_to_phrase(&s);
        // On échange deux mots : la somme de contrôle doit échouer
        let mut words: Vec<&str> = phrase.split(' ').collect();
        words.swap(0, 1);
        if words.join(" ") != *phrase {
            assert_eq!(phrase_to_secret(&words.join(" ")), Err(RecoveryError::InvalidPhrase));
        }
        // Phrase de 12 mots valide BIP39, mais pas 256 bits
        let twelve = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        assert_eq!(phrase_to_secret(twelve), Err(RecoveryError::InvalidPhrase));
        assert_eq!(phrase_to_secret("n'importe quoi"), Err(RecoveryError::InvalidPhrase));
    }
}