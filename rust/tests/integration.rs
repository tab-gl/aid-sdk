use ace_id::{
    assert_callback_url, create_code_challenge, create_code_verifier, create_mock_session,
    create_mock_storage, normalize_issuer, normalize_return_to, open_payload, redact_json,
    redact_url, resolve_signing_algorithms, seal_payload, verify_id_token, AidAuthorizationOptions,
    AidClient, AidConfig, AidErrorCategory, AidErrorCode, AidServerClient, AidServerConfig,
    AidSessionHealth, AidSessionStatus, AidStorage, FileStorage, JwksCache, MemoryStorage,
    PrefixedStorage, VerifyIdTokenOptions,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use reqwest::Method;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// RFC 8037 Appendix A.1 Ed25519 test vector (public test fixture only).
const RFC8037_SEED_B64: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
const RFC8037_PUB_B64: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";

fn rfc8037_encoding_key() -> EncodingKey {
    let seed = URL_SAFE_NO_PAD.decode(RFC8037_SEED_B64).expect("valid seed");
    let pub_key = URL_SAFE_NO_PAD.decode(RFC8037_PUB_B64).expect("valid pub");
    let mut der = Vec::with_capacity(83);
    der.extend_from_slice(&[
        0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    der.extend_from_slice(&seed);
    der.extend_from_slice(&[0x81, 0x21, 0x00]);
    der.extend_from_slice(&pub_key);
    EncodingKey::from_ed_der(&der)
}

fn sign_eddsa_jwt(claims: &Value) -> String {
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("ed-1".to_string());
    encode(&header, claims, &rfc8037_encoding_key()).expect("encode EdDSA JWT")
}

fn now_sec() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

struct MockOidcState {
    issuer: String,
    client_id: String,
    codes: Mutex<HashMap<String, (String, String)>>,
    token_calls: AtomicUsize,
    userinfo_calls: AtomicUsize,
    api_calls: AtomicUsize,
}

async fn start_mock_oidc() -> Arc<MockOidcState> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let issuer = format!("http://127.0.0.1:{port}");
    let state = Arc::new(MockOidcState {
        issuer,
        client_id: "rust-client".to_string(),
        codes: Mutex::new(HashMap::new()),
        token_calls: AtomicUsize::new(0),
        userinfo_calls: AtomicUsize::new(0),
        api_calls: AtomicUsize::new(0),
    });

    let server_state = state.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let st = server_state.clone();
            tokio::spawn(async move {
                let mut raw_req = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end: Option<usize> = None;
                let mut content_len: usize = 0;
                loop {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw_req.extend_from_slice(&tmp[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = raw_req.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            header_end = Some(end);
                            let hdr_str = String::from_utf8_lossy(&raw_req[..pos]);
                            for line in hdr_str.lines() {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end {
                        if raw_req.len() >= end + content_len {
                            break;
                        }
                    }
                }
                if raw_req.is_empty() {
                    return;
                }
                let req_str = String::from_utf8_lossy(&raw_req);
                let mut lines = req_str.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/").split('?').next().unwrap_or("/");
                let body = req_str.split("\r\n\r\n").nth(1).unwrap_or("");

                let (status, payload) = match (method, path) {
                    ("GET", "/.well-known/openid-configuration") => (
                        200,
                        json!({
                            "issuer": st.issuer,
                            "authorization_endpoint": format!("{}/authorize", st.issuer),
                            "token_endpoint": format!("{}/token", st.issuer),
                            "userinfo_endpoint": format!("{}/userinfo", st.issuer),
                            "jwks_uri": format!("{}/jwks", st.issuer),
                            "revocation_endpoint": format!("{}/revoke", st.issuer),
                            "end_session_endpoint": format!("{}/logout", st.issuer),
                            "response_types_supported": ["code"],
                            "grant_types_supported": ["authorization_code", "refresh_token"],
                            "code_challenge_methods_supported": ["S256"],
                            "id_token_signing_alg_values_supported": ["EdDSA"],
                        }),
                    ),
                    ("GET", "/jwks") => (
                        200,
                        json!({
                            "keys": [{
                                "kty": "OKP",
                                "crv": "Ed25519",
                                "kid": "ed-1",
                                "alg": "EdDSA",
                                "use": "sig",
                                "x": RFC8037_PUB_B64,
                            }]
                        }),
                    ),
                    ("POST", "/token") => {
                        let gen = st.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        let form: HashMap<String, String> = url::Url::parse(&format!(
                            "https://example.invalid/?{body}"
                        ))
                        .map(|u| {
                            u.query_pairs()
                                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                                .collect()
                        })
                        .unwrap_or_default();
                        let now = now_sec();
                        match form.get("grant_type").map(String::as_str) {
                            Some("authorization_code") => {
                                let code = form.get("code").cloned().unwrap_or_default();
                                let entry = st.codes.lock().unwrap().get(&code).cloned();
                                let nonce = entry
                                    .as_ref()
                                    .map(|(_, n)| n.clone())
                                    .unwrap_or_else(|| "n".to_string());
                                if let Some((expected_ch, _)) = entry {
                                    let verifier =
                                        form.get("code_verifier").map(String::as_str).unwrap_or("");
                                    if create_code_challenge(verifier).ok().as_deref()
                                        != Some(expected_ch.as_str())
                                    {
                                        let resp_body =
                                            json!({"error": "invalid_grant"}).to_string();
                                        let raw = format!(
                                            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            resp_body.len(),
                                            resp_body
                                        );
                                        let _ = stream.write_all(raw.as_bytes()).await;
                                        return;
                                    }
                                }
                                let id_tok = sign_eddsa_jwt(&json!({
                                    "iss": st.issuer,
                                    "sub": "user-rust-1",
                                    "aud": st.client_id,
                                    "iat": now,
                                    "exp": now + 300,
                                    "auth_time": now - 5,
                                    "nonce": nonce,
                                    "email": "rust@example.test",
                                    "name": "Rust Tester",
                                }));
                                (
                                    200,
                                    json!({
                                        "access_token": format!("access-{gen}"),
                                        "refresh_token": format!("refresh-{gen}"),
                                        "id_token": id_tok,
                                        "token_type": "Bearer",
                                        "expires_in": 3600,
                                        "scope": "openid profile email",
                                    }),
                                )
                            }
                            Some("refresh_token") => {
                                let id_tok = sign_eddsa_jwt(&json!({
                                    "iss": st.issuer,
                                    "sub": "user-rust-1",
                                    "aud": st.client_id,
                                    "iat": now,
                                    "exp": now + 300,
                                    "auth_time": now - 5,
                                }));
                                (
                                    200,
                                    json!({
                                        "access_token": format!("refreshed-access-{gen}"),
                                        "refresh_token": format!("refreshed-refresh-{gen}"),
                                        "id_token": id_tok,
                                        "token_type": "Bearer",
                                        "expires_in": 3600,
                                    }),
                                )
                            }
                            _ => (400, json!({"error": "unsupported_grant_type"})),
                        }
                    }
                    ("GET", "/userinfo") => {
                        st.userinfo_calls.fetch_add(1, Ordering::SeqCst);
                        (
                            200,
                            json!({
                                "sub": "user-rust-1",
                                "name": "Updated Rust User",
                                "email": "updated@example.test",
                            }),
                        )
                    }
                    ("GET", "/protected") => {
                        let c = st.api_calls.fetch_add(1, Ordering::SeqCst) + 1;
                        if c == 1 {
                            (401, json!({"error": "expired"}))
                        } else {
                            (200, json!({"ok": true}))
                        }
                    }
                    ("POST", "/revoke") => (200, json!({})),
                    _ => (404, json!({"error": "not_found"})),
                };

                let body_str = payload.to_string();
                let reason = match status {
                    200 => "OK",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    _ => "Not Found",
                };
                let raw = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_str.len(),
                    body_str
                );
                let _ = stream.write_all(raw.as_bytes()).await;
            });
        }
    });

    state
}

#[test]
fn pkce_redirect_redaction_and_errors() {
    let verifier = create_code_verifier(32).expect("verifier");
    assert_eq!(verifier.len(), 43);
    let challenge = create_code_challenge(&verifier).expect("challenge");
    assert_eq!(challenge.len(), 43);
    assert_ne!(verifier, challenge);

    assert_eq!(
        normalize_issuer("https://id.example.com/").unwrap(),
        "https://id.example.com"
    );
    assert!(normalize_issuer("http://id.example.com").is_err());
    assert!(normalize_return_to(
        Some("https://evil.example.com"),
        "https://app.example.com/cb",
        &[]
    )
    .is_err());
    assert!(assert_callback_url(
        "https://app.example.com/cb?code=1&code=2&state=s",
        "https://app.example.com/cb",
        &[]
    )
    .is_err());

    let red = redact_json(&json!({
        "access_token": "secret",
        "jwt": "aaaaaaaa.bbbbbbbb.cccccccc",
        "safe": "ok"
    }));
    assert_eq!(red["access_token"], "[redacted]");
    assert_eq!(red["jwt"], "[redacted]");
    assert_eq!(red["safe"], "ok");
    assert!(!redact_url("https://app.example.com/cb?code=secret#frag").contains("secret"));

    assert_eq!(
        resolve_signing_algorithms(
            &["EdDSA".to_string(), "HS256".to_string()],
            None
        )
        .unwrap(),
        vec!["EdDSA".to_string()]
    );
    assert!(resolve_signing_algorithms(&["HS256".to_string()], None).is_err());

    let err = ace_id::AidError::profile("failed").with_retryable(true);
    assert_eq!(err.code, AidErrorCode::ProfileError);
    assert_eq!(err.category, AidErrorCategory::Profile);
    assert!(err.retryable);
    assert!(!err.recovery.is_empty());
}

#[test]
fn sealed_payload_and_storage_adapters() {
    let secret = "rust-server-session-secret-01234";
    let sealed = seal_payload(secret, &json!({"sub": "u1"}), Duration::from_secs(60)).unwrap();
    let opened: Option<Value> = open_payload(secret, &sealed).unwrap();
    assert_eq!(opened.unwrap()["sub"], "u1");

    let tampered = format!("{}AA", &sealed[..sealed.len() - 2]);
    let bad: Option<Value> = open_payload(secret, &tampered).unwrap();
    assert!(bad.is_none());

    let tmp_path = std::env::temp_dir().join(format!(
        "ace-id-rust-test-{}.json",
        now_sec()
    ));
    let fstore = Arc::new(FileStorage::new(&tmp_path));
    let pstore = PrefixedStorage::new(fstore.clone(), "app");
    pstore.set("k", "v").unwrap();
    assert_eq!(fstore.get("app:k").unwrap().as_deref(), Some("v"));
    let _ = std::fs::remove_file(&tmp_path);

    let mock_sess = create_mock_session("u-mock", Some(-10));
    let mock_store = create_mock_storage(Some(&mock_sess), "aid");
    assert!(mock_store.get("aid:session").unwrap().is_some());
}

#[tokio::test]
async fn full_pkce_flow_jwt_verification_authorized_request_and_server_client() {
    let oidc = start_mock_oidc().await;
    let storage = Arc::new(MemoryStorage::new());
    let mut cfg = AidConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        format!("{}/callback", oidc.issuer),
    );
    cfg.storage = Some(storage);

    let client = AidClient::new(cfg).expect("client");
    let req = client
        .create_authorization_request(Some(&AidAuthorizationOptions {
            return_to: Some("/dashboard".to_string()),
            max_age: Some(120),
            ..Default::default()
        }))
        .await
        .expect("auth req");
    oidc.codes
        .lock()
        .unwrap()
        .insert("good-code".to_string(), (req.code_challenge.clone(), req.nonce.clone()));

    let cb = client
        .handle_callback(&format!(
            "{}/callback?code=good-code&state={}&iss={}",
            oidc.issuer, req.state, oidc.issuer
        ))
        .await
        .expect("callback");
    assert_eq!(cb.session.user.sub, "user-rust-1");
    assert_eq!(cb.return_to.as_deref(), Some(format!("{}/dashboard", oidc.issuer).as_str()));

    let info = client.introspect_session();
    assert!(info.authenticated);
    assert_eq!(info.health, AidSessionHealth::Valid);
    assert_eq!(info.status, AidSessionStatus::Authenticated);
    assert_eq!(info.subject.as_deref(), Some("user-rust-1"));

    let claims = client.get_id_token_claims().expect("cached claims");
    assert_eq!(claims.get("sub").and_then(Value::as_str), Some("user-rust-1"));

    let profile = client.fetch_user_profile(false).await.expect("profile");
    assert_eq!(profile.name.as_deref(), Some("Updated Rust User"));

    // Authorized request retries once on 401 after refresh
    let resp = client
        .authorized_request(
            Method::GET,
            &format!("{}/protected", oidc.issuer),
            Some(&[oidc.issuer.clone()]),
            &[],
            None,
            true,
        )
        .await
        .expect("authorized request");
    assert_eq!(resp.status, 200);
    assert_eq!(oidc.api_calls.load(Ordering::SeqCst), 2);

    // Reject HS256 token during direct verification
    let hs_token = encode(
        &Header::new(Algorithm::HS256),
        &json!({"iss": oidc.issuer, "sub": "x", "aud": oidc.client_id, "iat": now_sec(), "exp": now_sec() + 300}),
        &EncodingKey::from_secret(b"shared-secret"),
    )
    .unwrap();
    let cache = JwksCache::new(Duration::from_secs(5), reqwest::Client::new());
    let algs = vec!["EdDSA".to_string()];
    assert!(verify_id_token(
        &VerifyIdTokenOptions {
            id_token: &hs_token,
            jwks_uri: &format!("{}/jwks", oidc.issuer),
            issuer: &oidc.issuer,
            audience: &oidc.client_id,
            nonce: None,
            nonce_required: false,
            clock_tolerance_seconds: 60,
            max_age_seconds: None,
            algorithms: &algs,
        },
        &cache
    )
    .await
    .is_err());

    let report = client.validate_configuration().await;
    assert!(report.ok, "report failed: {}", report.summary);

    let logout_url = client
        .sign_out(Some(&format!("{}/", oidc.issuer)))
        .await
        .expect("sign_out");
    assert!(logout_url.unwrap().contains("/logout"));
    assert!(client.get_session().is_none());

    // Confidential server client
    let srv = AidServerClient::new(AidServerConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        "rust-secret",
    ))
    .expect("server client");
    let verifier = create_code_verifier(32).unwrap();
    let challenge = create_code_challenge(&verifier).unwrap();
    oidc.codes
        .lock()
        .unwrap()
        .insert("srv-code".to_string(), (challenge, "srv-nonce".to_string()));
    let tokens = srv
        .exchange_code("srv-code", &format!("{}/cb", oidc.issuer), Some(&verifier))
        .await
        .expect("exchange");
    let user = srv
        .verify_id_token(
            tokens.id_token.as_deref().unwrap(),
            Some("srv-nonce"),
            true,
            60,
            None,
        )
        .await
        .expect("verify");
    assert_eq!(user.sub, "user-rust-1");
}
