use ace_id::{
    assert_callback_url, create_code_challenge, create_code_verifier, create_mock_session,
    create_mock_storage, normalize_issuer, normalize_return_to, open_payload, redact_json,
    redact_url, resolve_signing_algorithms, seal_payload, verify_id_token, AidAuthorizationOptions,
    AidClient, AidConfig, AidErrorCategory, AidErrorCode, AidSignOutOptions, AidTokens,
    AidServerClient, AidServerConfig, AidSessionHealth, AidSessionStatus, AidStorage, FileStorage,
    JwksCache, MemoryStorage, PrefixedStorage, VerifyIdTokenOptions, DevicePollOptions,
    DevicePollStatus,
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
    device_poll_errors: Mutex<Vec<String>>,
    device_token_type: Mutex<String>,
    advertise_par: Mutex<bool>,
    par_requests: Mutex<HashMap<String, HashMap<String, String>>>,
    token_dpop_proofs: Mutex<Vec<Option<String>>>,
    revoked_tokens: Mutex<Vec<String>>,
    device_polls: Mutex<HashMap<String, usize>>,
    userinfo_auths: Mutex<Vec<String>>,
}

fn header_value(req_str: &str, name: &str) -> Option<String> {
    req_str.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim().to_string())
        } else {
            None
        }
    })
}

fn parse_form_body(body: &str) -> HashMap<String, String> {
    url::Url::parse(&format!("https://example.invalid/?{body}"))
        .map(|u| {
            u.query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        })
        .unwrap_or_default()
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
        device_poll_errors: Mutex::new(Vec::new()),
        device_token_type: Mutex::new("Bearer".to_string()),
        advertise_par: Mutex::new(false),
        par_requests: Mutex::new(HashMap::new()),
        token_dpop_proofs: Mutex::new(Vec::new()),
        revoked_tokens: Mutex::new(Vec::new()),
        device_polls: Mutex::new(HashMap::new()),
        userinfo_auths: Mutex::new(Vec::new()),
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
                    ("GET", "/.well-known/openid-configuration") => {
                        let mut doc = json!({
                            "issuer": st.issuer,
                            "authorization_endpoint": format!("{}/authorize", st.issuer),
                            "token_endpoint": format!("{}/token", st.issuer),
                            "userinfo_endpoint": format!("{}/userinfo", st.issuer),
                            "jwks_uri": format!("{}/jwks", st.issuer),
                            "revocation_endpoint": format!("{}/revoke", st.issuer),
                            "end_session_endpoint": format!("{}/logout", st.issuer),
                            "device_authorization_endpoint": format!("{}/device/auth", st.issuer),
                            "response_types_supported": ["code"],
                            "grant_types_supported": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
                            "code_challenge_methods_supported": ["S256"],
                            "id_token_signing_alg_values_supported": ["EdDSA"],
                        });
                        if *st.advertise_par.lock().unwrap() {
                            doc["pushed_authorization_request_endpoint"] =
                                json!(format!("{}/par", st.issuer));
                        }
                        (200, doc)
                    }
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
                        st.token_dpop_proofs
                            .lock()
                            .unwrap()
                            .push(header_value(&req_str, "DPoP"));
                        match form.get("grant_type").map(String::as_str) {
                            Some("urn:ietf:params:oauth:grant-type:device_code") => {
                                let device_code =
                                    form.get("device_code").cloned().unwrap_or_default();
                                let idx = {
                                    let mut polls = st.device_polls.lock().unwrap();
                                    let entry = polls.entry(device_code).or_insert(0);
                                    let current = *entry;
                                    *entry += 1;
                                    current
                                };
                                let errors = st.device_poll_errors.lock().unwrap().clone();
                                if idx < errors.len() {
                                    (400, json!({ "error": errors[idx] }))
                                } else {
                                    let id_tok = sign_eddsa_jwt(&json!({
                                        "iss": st.issuer,
                                        "sub": "user-rust-1",
                                        "aud": st.client_id,
                                        "iat": now,
                                        "exp": now + 300,
                                        "auth_time": now - 5,
                                        "email": "rust@example.test",
                                        "name": "Rust Tester",
                                    }));
                                    let token_type =
                                        st.device_token_type.lock().unwrap().clone();
                                    (
                                        200,
                                        json!({
                                            "access_token": format!("device-access-{gen}"),
                                            "refresh_token": format!("device-refresh-{gen}"),
                                            "id_token": id_tok,
                                            "token_type": token_type,
                                            "expires_in": 3600,
                                            "scope": "openid profile email",
                                        }),
                                    )
                                }
                            }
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
                        if let Some(auth) = header_value(&req_str, "Authorization") {
                            st.userinfo_auths.lock().unwrap().push(auth);
                        }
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
                    ("POST", "/device/auth") => {
                        st.device_polls
                            .lock()
                            .unwrap()
                            .insert("device-code-1".to_string(), 0);
                        (
                            200,
                            json!({
                                "device_code": "device-code-1",
                                "user_code": "ABCD1234",
                                "verification_uri": format!("{}/device", st.issuer),
                                "verification_uri_complete": format!(
                                    "{}/device?user_code=ABCD-1234",
                                    st.issuer
                                ),
                                "expires_in": 600,
                                "interval": 1,
                            }),
                        )
                    }
                    ("POST", "/par") => {
                        let form = parse_form_body(body);
                        let request_uri =
                            "urn:ietf:params:oauth:request_uri:fixture".to_string();
                        st.par_requests
                            .lock()
                            .unwrap()
                            .insert(request_uri.clone(), form);
                        (201, json!({ "request_uri": request_uri, "expires_in": 60 }))
                    }
                    ("POST", "/revoke") => {
                        let form = parse_form_body(body);
                        if let Some(token) = form.get("token") {
                            st.revoked_tokens.lock().unwrap().push(token.clone());
                        }
                        (200, json!({}))
                    }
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

fn new_device_client(oidc: &MockOidcState, storage: Arc<MemoryStorage>) -> AidClient {
    let mut cfg = AidConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        format!("{}/callback", oidc.issuer),
    );
    cfg.storage = Some(storage);
    AidClient::new(cfg).expect("device client")
}

fn import_tokens_for(oidc: &MockOidcState, aud: &str, token_type: &str) -> AidTokens {
    let now = now_sec();
    let id_token = sign_eddsa_jwt(&json!({
        "iss": oidc.issuer,
        "sub": "user-rust-1",
        "aud": aud,
        "iat": now,
        "exp": now + 300,
        "auth_time": now - 5,
        "email": "rust@example.test",
        "name": "Rust Tester",
    }));
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    AidTokens {
        access_token: "external-access".to_string(),
        token_type: token_type.to_string(),
        id_token: Some(id_token),
        refresh_token: Some("external-refresh".to_string()),
        expires_in: Some(3600.0),
        expires_at: Some(now_ms + 3600 * 1000),
        obtained_at: now_ms,
        scope: Some("openid profile email".to_string()),
    }
}

#[tokio::test]
async fn device_request_poll_pending_approved_and_restart() {
    let oidc = start_mock_oidc().await;
    *oidc.device_poll_errors.lock().unwrap() =
        vec!["authorization_pending".to_string(), "authorization_pending".to_string()];
    let storage = Arc::new(MemoryStorage::new());
    let client = new_device_client(&oidc, storage.clone());

    let auth = client.request_device_authorization().await.expect("device auth");
    assert_eq!(auth.user_code, "ABCD1234");
    assert_eq!(auth.formatted_user_code, "ABCD-1234");
    assert!(auth.verification_uri_complete.ends_with("user_code=ABCD-1234"));
    assert_eq!(auth.interval_seconds, 1.0);
    assert!(auth.expires_at > 0);

    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = seen.clone();
    let options = DevicePollOptions {
        interval_seconds: Some(0.01),
        on_poll: Some(Arc::new(move |u| {
            seen_cb.lock().unwrap().push(u.status);
        })),
    };
    let session = client
        .poll_device_token(&auth, Some(&options))
        .await
        .expect("poll approved");
    assert_eq!(session.user.sub, "user-rust-1");
    assert!(session.tokens.access_token.starts_with("device-access"));
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            DevicePollStatus::Pending,
            DevicePollStatus::Pending,
            DevicePollStatus::Pending,
            DevicePollStatus::ApprovedOnPhone,
        ]
    );

    let restarted = new_device_client(&oidc, storage);
    let restored = restarted.get_session().expect("stored session");
    assert_eq!(restored.user.sub, "user-rust-1");
    assert!(restarted.is_authenticated());
}

#[tokio::test]
async fn device_poll_slow_down_reports_then_cancels() {
    let oidc = start_mock_oidc().await;
    *oidc.device_poll_errors.lock().unwrap() = vec!["slow_down".to_string()];
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));
    let auth = client.request_device_authorization().await.expect("device auth");

    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_cb = seen.clone();
    let cancelling_client = client.clone();
    let options = DevicePollOptions {
        interval_seconds: Some(0.01),
        on_poll: Some(Arc::new(move |u| {
            seen_cb
                .lock()
                .unwrap()
                .push((u.status, u.interval_seconds));
            if u.status == DevicePollStatus::SlowDown {
                assert!(cancelling_client.cancel_device_authorization());
            }
        })),
    };
    let err = client
        .poll_device_token(&auth, Some(&options))
        .await
        .expect_err("poll cancelled during slow_down wait");
    assert_eq!(err.code, AidErrorCode::NetworkError);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].0, DevicePollStatus::Pending);
    assert_eq!(seen[1].0, DevicePollStatus::SlowDown);
    assert!((seen[1].1 - 5.01).abs() < 0.001);
    assert!(client.get_session().is_none());
}

#[tokio::test]
async fn device_poll_denied_and_expired_are_typed_token_errors() {
    let oidc = start_mock_oidc().await;
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));

    *oidc.device_poll_errors.lock().unwrap() = vec!["access_denied".to_string()];
    let auth = client.request_device_authorization().await.expect("auth 1");
    let err = client
        .poll_device_token(
            &auth,
            Some(&DevicePollOptions {
                interval_seconds: Some(0.01),
                ..Default::default()
            }),
        )
        .await
        .expect_err("denied");
    assert_eq!(err.code, AidErrorCode::TokenError);
    assert_eq!(err.oauth_error.as_deref(), Some("access_denied"));
    assert!(client.get_session().is_none());

    *oidc.device_poll_errors.lock().unwrap() = vec!["expired_token".to_string()];
    let auth = client.request_device_authorization().await.expect("auth 2");
    let err = client
        .poll_device_token(
            &auth,
            Some(&DevicePollOptions {
                interval_seconds: Some(0.01),
                ..Default::default()
            }),
        )
        .await
        .expect_err("expired");
    assert_eq!(err.oauth_error.as_deref(), Some("expired_token"));
    assert!(client.get_session().is_none());
}

#[tokio::test]
async fn cancel_device_authorization_stops_background_poll() {
    let oidc = start_mock_oidc().await;
    *oidc.device_poll_errors.lock().unwrap() =
        vec!["authorization_pending".to_string(); 16];
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));
    let auth = client.request_device_authorization().await.expect("device auth");

    let poll_client = client.clone();
    let auth_clone = auth.clone();
    let handle = tokio::spawn(async move {
        let options = DevicePollOptions {
            interval_seconds: Some(30.0),
            ..Default::default()
        };
        poll_client.poll_device_token(&auth_clone, Some(&options)).await
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let polls = oidc
            .device_polls
            .lock()
            .unwrap()
            .get("device-code-1")
            .copied()
            .unwrap_or(0);
        if polls >= 1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "first poll never ran");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(client.cancel_device_authorization());
    let joined = tokio::time::timeout(Duration::from_secs(5), handle)
        .await
        .expect("poll task finished")
        .expect("poll task panicked");
    let err = joined.expect_err("cancelled poll errors");
    assert_eq!(err.code, AidErrorCode::NetworkError);
    assert!(!client.cancel_device_authorization());
    assert!(client.get_session().is_none());
}

#[tokio::test]
async fn import_session_verifies_audience_and_subject() {
    let oidc = start_mock_oidc().await;
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));

    let session = client
        .import_session(import_tokens_for(&oidc, &oidc.client_id, "Bearer"), None)
        .await
        .expect("import");
    assert_eq!(session.user.sub, "user-rust-1");

    let mut wrong_user = session.user.clone();
    wrong_user.sub = "someone-else".to_string();
    let err = client
        .import_session(
            import_tokens_for(&oidc, &oidc.client_id, "Bearer"),
            Some(&wrong_user),
        )
        .await
        .expect_err("subject mismatch");
    assert_eq!(err.code, AidErrorCode::TokenError);

    let fresh = new_device_client(&oidc, Arc::new(MemoryStorage::new()));
    assert!(fresh
        .import_session(import_tokens_for(&oidc, "other-client", "Bearer"), None)
        .await
        .is_err());
    assert!(fresh.get_session().is_none());
}

#[tokio::test]
async fn pushed_authorization_request_when_advertised() {
    let oidc = start_mock_oidc().await;
    *oidc.advertise_par.lock().unwrap() = true;
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));

    let req = client
        .create_authorization_request(None)
        .await
        .expect("auth request");
    assert!(req.authorization_url.contains("request_uri="), "{}", req.authorization_url);
    assert!(
        !req.authorization_url.contains("code_challenge="),
        "{}",
        req.authorization_url
    );
    let par_requests = oidc.par_requests.lock().unwrap();
    assert_eq!(par_requests.len(), 1);
    let pushed = par_requests.values().next().expect("pushed params");
    assert!(!pushed["code_challenge"].is_empty());
    assert_eq!(pushed["response_type"], "code");
}

#[tokio::test]
async fn dpop_proof_sent_on_device_poll_and_server_flows() {
    let oidc = start_mock_oidc().await;
    let mut cfg = AidConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        format!("{}/callback", oidc.issuer),
    );
    cfg.storage = Some(Arc::new(MemoryStorage::new()));
    cfg.dpop = true;
    let client = AidClient::new(cfg).expect("dpop client");

    let auth = client.request_device_authorization().await.expect("device auth");
    client
        .poll_device_token(
            &auth,
            Some(&DevicePollOptions {
                interval_seconds: Some(0.01),
                ..Default::default()
            }),
        )
        .await
        .expect("poll");
    let proof = oidc
        .token_dpop_proofs
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .expect("dpop proof on token poll");
    let header_segment = proof.split('.').next().expect("header segment");
    let raw = URL_SAFE_NO_PAD.decode(header_segment).expect("header b64");
    let header: Value = serde_json::from_slice(&raw).expect("header json");
    assert_eq!(header["typ"], "dpop+jwt");
    assert_eq!(header["alg"], "ES256");
    assert!(!header.as_object().unwrap().contains_key("kid"));
    assert_eq!(header["jwk"]["crv"], "P-256");

    // Bound token uses the DPoP scheme on authorized requests.
    let bound_client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));
    bound_client
        .import_session(import_tokens_for(&oidc, &oidc.client_id, "DPoP"), None)
        .await
        .expect("import bound");
    bound_client
        .authorized_request(
            Method::GET,
            &format!("{}/userinfo", oidc.issuer),
            Some(&[oidc.issuer.clone()]),
            &[],
            None,
            true,
        )
        .await
        .expect("authorized userinfo");
    assert_eq!(
        oidc.userinfo_auths.lock().unwrap().last().cloned().as_deref(),
        Some("DPoP external-access")
    );

    // Server client sends proofs too when enabled.
    let mut server_cfg = AidServerConfig::new(&oidc.issuer, &oidc.client_id, "rust-secret");
    server_cfg.dpop = true;
    let server = AidServerClient::new(server_cfg).expect("server client");
    server.refresh("some-refresh", None).await.expect("server refresh");
    assert!(oidc
        .token_dpop_proofs
        .lock()
        .unwrap()
        .last()
        .cloned()
        .flatten()
        .is_some());
    server
        .user_info_with_token_type("bound-access", Some("DPoP"))
        .await
        .expect("server userinfo");
    assert_eq!(
        oidc.userinfo_auths.lock().unwrap().last().cloned().as_deref(),
        Some("DPoP bound-access")
    );
}

#[tokio::test]
async fn session_expiry_observability_fields() {
    let oidc = start_mock_oidc().await;
    let mut cfg = AidConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        format!("{}/callback", oidc.issuer),
    );
    cfg.storage = Some(Arc::new(MemoryStorage::new()));
    cfg.leeway_seconds = 5;
    cfg.expiry_warning_seconds = Some(60);
    let client = AidClient::new(cfg).expect("client");

    let mut tokens = import_tokens_for(&oidc, &oidc.client_id, "Bearer");
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_millis() as i64;
    tokens.expires_at = Some(now_ms + 30_000);
    client.import_session(tokens, None).await.expect("import");

    let info = client.introspect_session();
    let remaining = info.seconds_remaining.expect("seconds_remaining");
    assert!((29..=30).contains(&remaining), "remaining={remaining}");
    assert!(info.can_refresh);
    assert!(info.expiring_soon);
    assert!(info.authenticated);
}

#[tokio::test]
async fn proactive_refresh_fires_with_observer() {
    let oidc = start_mock_oidc().await;
    let mut seeded = create_mock_session("user-rust-1", Some(121));
    seeded.issuer = Some(oidc.issuer.clone());
    seeded.client_id = Some(oidc.client_id.clone());
    let storage = create_mock_storage(Some(&seeded), "aid");
    let mut cfg = AidConfig::new(
        &oidc.issuer,
        &oidc.client_id,
        format!("{}/callback", oidc.issuer),
    );
    cfg.storage = Some(storage);
    let client = AidClient::new(cfg).expect("client");

    let listener_id = client.on_auth_state_change(|_| {});
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    loop {
        if oidc.token_calls.load(Ordering::SeqCst) >= 1 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "proactive refresh never fired");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    client.unsubscribe_state(listener_id);
}

#[tokio::test]
async fn sign_out_revocation_reported_and_skippable() {
    let oidc = start_mock_oidc().await;
    let client = new_device_client(&oidc, Arc::new(MemoryStorage::new()));

    client
        .import_session(import_tokens_for(&oidc, &oidc.client_id, "Bearer"), None)
        .await
        .expect("import 1");
    client.sign_out(None).await.expect("sign out");
    assert!(client.last_sign_out_revoked());
    assert!(oidc
        .revoked_tokens
        .lock()
        .unwrap()
        .iter()
        .any(|t| t == "external-refresh"));
    assert!(client.get_session().is_none());

    client
        .import_session(import_tokens_for(&oidc, &oidc.client_id, "Bearer"), None)
        .await
        .expect("import 2");
    let before = oidc.revoked_tokens.lock().unwrap().len();
    client
        .sign_out_with_options(&AidSignOutOptions {
            redirect_to: None,
            revoke: false,
        })
        .await
        .expect("sign out without revoke");
    assert!(!client.last_sign_out_revoked());
    assert_eq!(oidc.revoked_tokens.lock().unwrap().len(), before);
}
