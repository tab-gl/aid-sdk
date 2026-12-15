use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::errors::{AidError, AidResult};

/// Generate a cryptographically random base64url string from `num_bytes` bytes of OS entropy.
pub fn random_string(num_bytes: usize) -> AidResult<String> {
    if num_bytes < 16 {
        return Err(AidError::configuration(
            "random_string requires at least 16 bytes of entropy",
        ));
    }
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

/// Generate an RFC 7636 PKCE `code_verifier` (43–128 characters).
pub fn create_code_verifier(num_bytes: usize) -> AidResult<String> {
    if !(32..=96).contains(&num_bytes) {
        return Err(AidError::configuration(
            "PKCE code_verifier byte length must be between 32 and 96",
        ));
    }
    random_string(num_bytes)
}

/// Compute the RFC 7636 S256 `code_challenge` for a `code_verifier`.
pub fn create_code_challenge(verifier: &str) -> AidResult<String> {
    if !(43..=128).contains(&verifier.len()) {
        return Err(AidError::configuration(
            "PKCE code_verifier must be between 43 and 128 characters",
        ));
    }
    let digest = Sha256::digest(verifier.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(digest))
}
