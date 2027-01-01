//! Demonstrating Proof-of-Possession (RFC 9449) support.
//!
//! Proofs are minted with an in-memory EC P-256 key. The private key is
//! never serialized, persisted, or logged: losing it simply means the next
//! token request mints a new pair and previously bound tokens stop working,
//! which is the correct failure mode for a sender-constrained token.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use rand::rngs::OsRng;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;

use crate::errors::{AidError, AidResult};
use crate::pkce::random_string;

/// Lifetime embedded in every DPoP proof this SDK mints (fresh `jti`/`iat`
/// per request). Matches the value used by every other Ace ID SDK.
pub const DPOP_PROOF_TTL_SECONDS: i64 = 60;

/// The `typ` header of every proof minted here.
pub const DPOP_TYP: &str = "dpop+jwt";

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// RFC 7638 SHA-256 thumbprint of an EC JWK. Matches the `cnf.jkt` value a
/// DPoP-bound deployment publishes.
pub fn jwk_thumbprint(jwk: &Map<String, Value>) -> String {
    let get = |key: &str| jwk.get(key).and_then(Value::as_str).unwrap_or("");
    // RFC 7638 canonical form: members sorted lexicographically, no
    // whitespace. Constructed manually so member order cannot drift with
    // serde_json feature flags.
    let canonical = format!(
        "{{\"crv\":{},\"kty\":{},\"x\":{},\"y\":{}}}",
        serde_json::to_string(get("crv")).unwrap_or_default(),
        serde_json::to_string(get("kty")).unwrap_or_default(),
        serde_json::to_string(get("x")).unwrap_or_default(),
        serde_json::to_string(get("y")).unwrap_or_default(),
    );
    b64url(&Sha256::digest(canonical.as_bytes()))
}

/// Whether a `token_type` marks the access token as sender-constrained by
/// a proof-of-possession key (RFC 9449 §7.1).
pub fn is_dpop_bound_token(token_type: &str) -> bool {
    token_type.trim().eq_ignore_ascii_case("DPoP")
}

/// The `Authorization` scheme for a token: `DPoP` for proof-bound tokens,
/// `Bearer` otherwise.
pub fn authorization_scheme(token_type: &str) -> &'static str {
    if is_dpop_bound_token(token_type) {
        "DPoP"
    } else {
        "Bearer"
    }
}

/// An in-memory EC P-256 key pair for DPoP proofs.
pub struct DpopKeyPair {
    signing_key: SigningKey,
    public_jwk: Map<String, Value>,
    thumbprint: String,
}

impl fmt::Debug for DpopKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never render key material, even in debug output.
        f.debug_struct("DpopKeyPair")
            .field("algorithm", &"ES256")
            .field("crv", &"P-256")
            .finish_non_exhaustive()
    }
}

/// Generate a new in-memory EC P-256 key pair.
pub fn create_dpop_key_pair() -> AidResult<DpopKeyPair> {
    let signing_key = SigningKey::random(&mut OsRng);
    let encoded = signing_key.verifying_key().to_encoded_point(false);
    let x = encoded.x().ok_or_else(|| {
        AidError::token("Generated DPoP key has no public x coordinate")
    })?;
    let y = encoded.y().ok_or_else(|| {
        AidError::token("Generated DPoP key has no public y coordinate")
    })?;
    let mut public_jwk = Map::new();
    public_jwk.insert("kty".to_string(), Value::String("EC".to_string()));
    public_jwk.insert("crv".to_string(), Value::String("P-256".to_string()));
    public_jwk.insert("x".to_string(), Value::String(b64url(x)));
    public_jwk.insert("y".to_string(), Value::String(b64url(y)));
    let thumbprint = jwk_thumbprint(&public_jwk);
    Ok(DpopKeyPair {
        signing_key,
        public_jwk,
        thumbprint,
    })
}

impl DpopKeyPair {
    /// The public JWK embedded in every proof (never contains `kid` or any
    /// private component).
    pub fn public_jwk(&self) -> Map<String, Value> {
        self.public_jwk.clone()
    }

    /// RFC 7638 thumbprint of the public key.
    pub fn thumbprint(&self) -> &str {
        &self.thumbprint
    }

    /// Mint a DPoP proof JWT (RFC 9449 §4.2) bound to `htm`/`htu`. When an
    /// access token is sent with the proof, `ath` binds the proof to it.
    /// `now_ms` anchors the `iat` claim.
    pub fn create_dpop_proof(
        &self,
        method: &str,
        url: &str,
        access_token: &str,
        now_ms: i64,
    ) -> AidResult<String> {
        let mut claims = Map::new();
        claims.insert("jti".to_string(), Value::String(random_string(32)?));
        claims.insert(
            "htm".to_string(),
            Value::String(method.to_ascii_uppercase()),
        );
        claims.insert("htu".to_string(), Value::String(url.to_string()));
        claims.insert("iat".to_string(), json!(now_ms / 1000));
        if !access_token.is_empty() {
            claims.insert(
                "ath".to_string(),
                Value::String(b64url(&Sha256::digest(access_token.as_bytes()))),
            );
        }

        let header = json!({
            "typ": DPOP_TYP,
            "alg": "ES256",
            "jwk": Value::Object(self.public_jwk.clone()),
        });
        let header_json = serde_json::to_string(&header)
            .map_err(|e| AidError::token("Failed to encode DPoP proof header").with_detail(e))?;
        let claims_json = serde_json::to_string(&Value::Object(claims))
            .map_err(|e| AidError::token("Failed to encode DPoP proof claims").with_detail(e))?;
        let signing_input = format!("{}.{}", b64url(header_json.as_bytes()), b64url(claims_json.as_bytes()));

        // `Signer::sign` hashes the signing input with SHA-256 (the ES256
        // digest) and returns the fixed-size raw r||s signature.
        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            b64url(signature.to_bytes().as_slice())
        ))
    }
}
