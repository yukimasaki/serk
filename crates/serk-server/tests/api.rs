//! 認証・Vault・アイテム・差分同期 API の統合テスト。
//!
//! クライアント側の処理（鍵導出・Vault Key のラップ・アイテムの暗号化）は `serk-core` で実際に行い、
//! サーバが暗号文だけを預かって往復できることを確かめる。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{
    Envelope, ItemPayload, KdfParams, MasterKey, SecretKey, SymmetricKey, VaultMetadata,
    decrypt_item, decrypt_vault_metadata, derive_keys, encrypt_item, encrypt_vault_metadata,
    generate_vault_key, unwrap_vault_key, wrap_vault_key,
};
use serk_server::config::Settings;
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use tower::ServiceExt as _;

struct TestApp {
    router: Router,
    pool: SqlitePool,
}

async fn app_with(settings: Settings) -> TestApp {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(pool.clone(), settings).await.unwrap();
    TestApp {
        router: router(state),
        pool,
    }
}

async fn app() -> TestApp {
    app_with(Settings::for_tests()).await
}

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
    raw: String,
}

impl TestApp {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        if_match: Option<i64>,
        body: Option<Value>,
    ) -> Res {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        if let Some(v) = if_match {
            req = req.header(header::IF_MATCH, format!("\"{v}\""));
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        self.send(req).await
    }

    async fn send(&self, req: Request<Body>) -> Res {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let raw = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Res {
            status,
            headers,
            body,
            raw,
        }
    }
}

/// テスト用のクライアント（鍵はクライアントの中だけにある）。
struct Client {
    email: String,
    secret_key: SecretKey,
    kdf: KdfParams,
    master_key: MasterKey,
    auth_key_b64: String,
}

const PASSWORD: &[u8] = b"correct horse battery staple";

fn new_client(email: &str) -> Client {
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).unwrap();
    let kdf = KdfParams {
        salt,
        ..KDF_VECTOR.params()
    };
    let secret_key = SecretKey::generate().unwrap();
    let keys = derive_keys(PASSWORD, &secret_key, &kdf).unwrap();
    Client {
        email: email.to_owned(),
        secret_key,
        kdf,
        auth_key_b64: URL_SAFE_NO_PAD.encode(keys.auth_key.as_bytes()),
        master_key: keys.master_key,
    }
}

fn register_body(c: &Client) -> Value {
    json!({
        "email": c.email,
        "kdf": {
            "memory_kib": c.kdf.memory_kib,
            "iterations": c.kdf.iterations,
            "parallelism": c.kdf.parallelism,
            "salt": URL_SAFE_NO_PAD.encode(&c.kdf.salt),
        },
        "auth_key": c.auth_key_b64,
    })
}

async fn register(app: &TestApp, c: &Client) {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(c)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

async fn login(app: &TestApp, c: &Client) -> Value {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64, "device_name": "test" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
}

/// 登録してログインし、アクセストークンを返す。
async fn signup(app: &TestApp, email: &str) -> (Client, String) {
    let c = new_client(email);
    register(app, &c).await;
    let tokens = login(app, &c).await;
    (c, tokens["access_token"].as_str().unwrap().to_owned())
}

/// Vault Key を作ってラップし、Vault を作る。
async fn create_vault(app: &TestApp, c: &Client, token: &str, vault_id: &str) -> SymmetricKey {
    let vk = generate_vault_key().unwrap();
    let wrapped = wrap_vault_key(&c.master_key, vault_id, &vk).unwrap();
    let meta = encrypt_vault_metadata(
        &vk,
        vault_id,
        &VaultMetadata {
            name: format!("{vault_id} name"),
            description: String::new(),
        },
    )
    .unwrap();
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(token),
            None,
            Some(json!({
                "id": vault_id,
                "encrypted_metadata": meta.to_string(),
                "wrapped_key": wrapped.to_string(),
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.headers[header::ETAG], "\"1\"");
    vk
}

fn payload(title: &str, secret: &str) -> ItemPayload {
    let mut item = ItemPayload::new("api_credential", title);
    item.sections.push(serk_core::Section {
        name: String::new(),
        fields: vec![serk_core::Field {
            name: "TOKEN".into(),
            value: secret.into(),
            field_type: serk_core::FieldType::Hidden,
            protected: false,
        }],
    });
    item
}

async fn create_item(
    app: &TestApp,
    token: &str,
    vk: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    secret: &str,
) -> Res {
    let env = encrypt_item(vk, vault_id, item_id, &payload("t", secret)).unwrap();
    app.call(
        Method::POST,
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(token),
        None,
        Some(json!({ "id": item_id, "encrypted_payload": env.to_string() })),
    )
    .await
}

async fn put_item(
    app: &TestApp,
    token: &str,
    vk: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    if_match: Option<i64>,
    secret: &str,
) -> Res {
    let env = encrypt_item(vk, vault_id, item_id, &payload("t", secret)).unwrap();
    app.call(
        Method::PUT,
        &format!("/api/v1/vaults/{vault_id}/items/{item_id}"),
        Some(token),
        if_match,
        Some(json!({ "encrypted_payload": env.to_string() })),
    )
    .await
}

fn secret_of(vk: &SymmetricKey, vault_id: &str, item_id: &str, envelope: &Value) -> String {
    let env: Envelope = envelope.as_str().unwrap().parse().unwrap();
    let item = decrypt_item(vk, vault_id, item_id, &env).unwrap();
    item.field("", "TOKEN").unwrap().value.clone()
}

// ---------------------------------------------------------------------------
// 認証
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_login_and_logout() {
    let app = app().await;
    let c = new_client("Alice@Example.com");
    register(&app, &c).await;

    // 同じメールアドレス（大文字小文字違い）は 409。
    let mut dup = register_body(&c);
    dup["email"] = json!("alice@example.com");
    let res = app
        .call(Method::POST, "/api/v1/auth/register", None, None, Some(dup))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);

    // ログイン前に KDF パラメータとソルトを受け取り、同じ鍵を導出できる。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/kdf-params",
            None,
            None,
            Some(json!({ "email": "alice@example.com" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let salt = URL_SAFE_NO_PAD
        .decode(res.body["salt"].as_str().unwrap())
        .unwrap();
    assert_eq!(salt, c.kdf.salt);
    let params = KdfParams {
        memory_kib: u32::try_from(res.body["memory_kib"].as_u64().unwrap()).unwrap(),
        iterations: u32::try_from(res.body["iterations"].as_u64().unwrap()).unwrap(),
        parallelism: u32::try_from(res.body["parallelism"].as_u64().unwrap()).unwrap(),
        salt,
    };
    let keys = derive_keys(PASSWORD, &c.secret_key, &params).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(keys.auth_key.as_bytes()),
        c.auth_key_b64
    );

    // 違う Auth Key は 401。
    let wrong = derive_keys(b"wrong password", &c.secret_key, &c.kdf).unwrap();
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "email": c.email,
                "auth_key": URL_SAFE_NO_PAD.encode(wrong.auth_key.as_bytes()),
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);

    let tokens = login(&app, &c).await;
    let access = tokens["access_token"].as_str().unwrap();
    assert!(access.starts_with("serk_at_"));
    assert!(
        tokens["refresh_token"]
            .as_str()
            .unwrap()
            .starts_with("serk_rt_")
    );

    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(access), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK);

    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/logout",
            Some(access),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(access), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn server_stores_only_verifier_and_token_hashes() {
    let app = app().await;
    let c = new_client("bob@example.com");
    register(&app, &c).await;
    let tokens = login(&app, &c).await;

    let auth_key = URL_SAFE_NO_PAD.decode(&c.auth_key_b64).unwrap();
    let (verifier, verifier_salt): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT verifier, verifier_salt FROM users WHERE email = ?")
            .bind("bob@example.com")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(verifier.len(), 32);
    assert_ne!(verifier, auth_key);
    assert_eq!(verifier_salt.len(), 16);

    // DB のどこにも Auth Key・Master Key・トークンの生値が無い。
    let dump: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT CAST(email AS BLOB) || kdf_salt || verifier || verifier_salt FROM users
         UNION ALL
         SELECT access_token_hash || refresh_token_hash || CAST(id AS BLOB) FROM sessions",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    let all: Vec<u8> = dump.into_iter().flat_map(|(b,)| b).collect();
    let contains = |needle: &[u8]| all.windows(needle.len()).any(|w| w == needle);
    assert!(!contains(&auth_key));
    assert!(!contains(c.master_key.as_bytes()));
    for t in ["access_token", "refresh_token"] {
        assert!(!contains(tokens[t].as_str().unwrap().as_bytes()), "{t}");
    }
}

#[tokio::test]
async fn kdf_params_do_not_reveal_unknown_accounts() {
    let app = app().await;
    register(&app, &new_client("real@example.com")).await;

    let ask = |email: &'static str| {
        let app = &app;
        async move {
            app.call(
                Method::POST,
                "/api/v1/auth/kdf-params",
                None,
                None,
                Some(json!({ "email": email })),
            )
            .await
        }
    };
    let real = ask("real@example.com").await;
    let ghost1 = ask("ghost@example.com").await;
    let ghost2 = ask("Ghost@Example.com").await;
    let other = ask("other@example.com").await;
    assert_eq!(real.status, StatusCode::OK);
    assert_eq!(ghost1.status, StatusCode::OK);
    // 同じメールアドレスには同じダミーを返し、形も実在アカウントと同じ。
    assert_eq!(ghost1.body, ghost2.body);
    assert_ne!(ghost1.body["salt"], other.body["salt"]);
    let keys = |v: &Value| {
        let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(keys(&real.body), keys(&ghost1.body));
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(ghost1.body["salt"].as_str().unwrap())
            .unwrap()
            .len(),
        16
    );

    // 存在しないアカウントへのログインも、同じ 401 を返す。
    let c = new_client("ghost@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.body, json!({ "error": "unauthorized" }));
}

#[tokio::test]
async fn refresh_rotates_tokens_and_detects_reuse() {
    let app = app().await;
    let c = new_client("carol@example.com");
    register(&app, &c).await;
    let first = login(&app, &c).await;

    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            None,
            Some(json!({ "refresh_token": first["refresh_token"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let second = res.body;
    assert_ne!(second["access_token"], first["access_token"]);
    assert_ne!(second["refresh_token"], first["refresh_token"]);
    assert_eq!(second["session_id"], first["session_id"]);

    // 古いアクセストークンはもう使えず、新しいほうは使える。
    let old = first["access_token"].as_str().unwrap();
    let new = second["access_token"].as_str().unwrap();
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(old), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(new), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK);

    // 使用済みのリフレッシュトークンを再提示すると、盗用とみなしてセッションごと失効する。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            None,
            Some(json!({ "refresh_token": first["refresh_token"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(new), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            None,
            Some(json!({ "refresh_token": second["refresh_token"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn sessions_can_be_listed_and_revoked_per_device() {
    let app = app().await;
    let c = new_client("dave@example.com");
    register(&app, &c).await;
    let laptop = login(&app, &c).await;
    let phone = login(&app, &c).await;
    let laptop_token = laptop["access_token"].as_str().unwrap();
    let phone_token = phone["access_token"].as_str().unwrap();

    let res = app
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(laptop_token),
            None,
            None,
        )
        .await;
    let sessions = res.body["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    assert_eq!(sessions.iter().filter(|s| s["current"] == true).count(), 1);

    // 端末を指定して失効させると、その端末だけが使えなくなる。
    let res = app
        .call(
            Method::DELETE,
            &format!(
                "/api/v1/auth/sessions/{}",
                phone["session_id"].as_str().unwrap()
            ),
            Some(laptop_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(phone_token), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults",
            Some(laptop_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn login_is_rate_limited_per_email() {
    let app = app_with(Settings {
        login_max_failures: 3,
        ..Settings::for_tests()
    })
    .await;
    let c = new_client("erin@example.com");
    register(&app, &c).await;
    let wrong = new_client("erin@example.com");

    for email in ["erin@example.com", "nobody@example.com"] {
        for _ in 0..3 {
            let res = app
                .call(
                    Method::POST,
                    "/api/v1/auth/login",
                    None,
                    None,
                    Some(json!({ "email": email, "auth_key": wrong.auth_key_b64 })),
                )
                .await;
            assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        }
        let key = if email == c.email {
            &c.auth_key_b64
        } else {
            &wrong.auth_key_b64
        };
        // ロック中は、正しい Auth Key でも 429。存在しないアカウントも同じ扱い。
        let res = app
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({ "email": email, "auth_key": key })),
            )
            .await;
        assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{email}");
        assert!(res.headers.contains_key(header::RETRY_AFTER));
    }
}

#[tokio::test]
async fn endpoints_require_authentication() {
    let app = app().await;
    for (method, uri) in [
        (Method::GET, "/api/v1/vaults"),
        (Method::POST, "/api/v1/vaults"),
        (Method::GET, "/api/v1/vaults/v1"),
        (Method::GET, "/api/v1/vaults/v1/items"),
        (Method::GET, "/api/v1/vaults/v1/items/i1/revisions"),
        (Method::GET, "/api/v1/sync"),
        (Method::POST, "/api/v1/auth/logout"),
        (Method::GET, "/api/v1/auth/sessions"),
    ] {
        let res = app.call(method.clone(), uri, None, None, None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        let res = app
            .call(method.clone(), uri, Some("serk_at_bogus"), None, None)
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{method} {uri}");
    }
}

#[tokio::test]
async fn rejects_malformed_input_without_echoing_it() {
    let app = app().await;
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(json!({ "email": "x@example.com", "auth_key": "hunter2-secret" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert!(!res.raw.contains("hunter2"));

    let (_, token) = signup(&app, "frank@example.com").await;
    // 暗号エンベロープでない値（平文の誤送信）は保存しない。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(&token),
            None,
            Some(json!({
                "id": "v1",
                "encrypted_metadata": "API_TOKEN=hunter2",
                "wrapped_key": "hunter2",
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.body["error"], "invalid_envelope");
    assert!(!res.raw.contains("hunter2"));

    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(&token),
            None,
            Some(json!({ "id": "../x", "encrypted_metadata": "", "wrapped_key": "" })),
        )
        .await;
    assert_eq!(res.body["error"], "invalid_id");
}

// ---------------------------------------------------------------------------
// Vault とアイテム
// ---------------------------------------------------------------------------

#[tokio::test]
async fn encrypted_round_trip_through_server() {
    let app = app().await;
    let (c, token) = signup(&app, "grace@example.com").await;
    create_vault(&app, &c, &token, "vault-a").await;

    // 別の端末を想定し、サーバから受け取ったラップ済み鍵だけで Vault Key を取り出す。
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/vault-a",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let wrapped: Envelope = res.body["wrapped_key"].as_str().unwrap().parse().unwrap();
    let vk = unwrap_vault_key(&c.master_key, "vault-a", &wrapped).unwrap();
    let meta: Envelope = res.body["encrypted_metadata"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        decrypt_vault_metadata(&vk, "vault-a", &meta).unwrap().name,
        "vault-a name"
    );

    let res = create_item(&app, &token, &vk, "vault-a", "item-1", "s3cr3t").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.body["version"], 1);

    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/vault-a/items/item-1",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.headers[header::ETAG], "\"1\"");
    assert_eq!(
        secret_of(&vk, "vault-a", "item-1", &res.body["encrypted_payload"]),
        "s3cr3t"
    );
    assert!(!res.raw.contains("s3cr3t"));

    // 同じ ID は 409。
    let res = create_item(&app, &token, &vk, "vault-a", "item-1", "x").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn updates_require_matching_if_match() {
    let app = app().await;
    let (c, token) = signup(&app, "heidi@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "i", "one").await;

    let res = put_item(&app, &token, &vk, "v", "i", None, "two").await;
    assert_eq!(res.status, StatusCode::PRECONDITION_REQUIRED);

    let res = put_item(&app, &token, &vk, "v", "i", Some(1), "two").await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body["version"], 2);
    assert_eq!(res.headers[header::ETAG], "\"2\"");

    // 別の端末が古い版のまま書こうとすると 409 で、現在の版を返す。
    let res = put_item(&app, &token, &vk, "v", "i", Some(1), "stale").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "version_conflict");
    assert_eq!(res.body["current_version"], 2);

    // 削除・復元・Vault の更新と削除も If-Match が要る。
    for (method, uri) in [
        (Method::DELETE, "/api/v1/vaults/v/items/i"),
        (Method::POST, "/api/v1/vaults/v/items/i/restore"),
        (Method::DELETE, "/api/v1/vaults/v"),
    ] {
        let res = app
            .call(method.clone(), uri, Some(&token), None, None)
            .await;
        assert_eq!(
            res.status,
            StatusCode::PRECONDITION_REQUIRED,
            "{method} {uri}"
        );
        let res = app
            .call(method.clone(), uri, Some(&token), Some(99), None)
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{method} {uri}");
    }

    let wrapped = wrap_vault_key(&c.master_key, "v", &vk).unwrap();
    let patch = json!({ "wrapped_key": wrapped.to_string() });
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            Some(5),
            Some(patch.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            Some(1),
            Some(patch),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body["version"], 2);
}

#[tokio::test]
async fn keeps_latest_twenty_revisions() {
    let app = app().await;
    let (c, token) = signup(&app, "ivan@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "i", "secret-1").await;
    for n in 2..=26 {
        let res = put_item(
            &app,
            &token,
            &vk,
            "v",
            "i",
            Some(n - 1),
            &format!("secret-{n}"),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK);
    }

    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/i/revisions",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    let revs = res.body["revisions"].as_array().unwrap();
    assert_eq!(revs.len(), 20);
    // 新しい順。現行は version 26 なので、履歴は 25〜6。
    assert_eq!(revs[0]["revision_number"], 25);
    assert_eq!(revs[19]["revision_number"], 6);
    for rev in revs {
        let n = rev["revision_number"].as_i64().unwrap();
        assert_eq!(
            secret_of(&vk, "v", "i", &rev["encrypted_payload"]),
            format!("secret-{n}")
        );
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM item_revisions")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 20);
}

#[tokio::test]
async fn revision_limit_is_configurable() {
    let app = app_with(Settings {
        item_revision_limit: 3,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "judy@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "i", "s1").await;
    for n in 2..=6 {
        put_item(&app, &token, &vk, "v", "i", Some(n - 1), "s").await;
    }
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/i/revisions",
            Some(&token),
            None,
            None,
        )
        .await;
    let numbers: Vec<i64> = res.body["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["revision_number"].as_i64().unwrap())
        .collect();
    assert_eq!(numbers, vec![5, 4, 3]);
}

#[tokio::test]
async fn trash_restore_and_purge() {
    let app = app().await;
    let (c, token) = signup(&app, "ken@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "i", "one").await;
    put_item(&app, &token, &vk, "v", "i", Some(1), "two").await;

    // ソフトデリート：一覧から消え、ゴミ箱（include_deleted）には残る。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i",
            Some(&token),
            Some(2),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["deleted_at"].is_i64());
    assert_eq!(res.body["version"], 3);

    let list = |q: &'static str| {
        let app = &app;
        let token = token.clone();
        async move {
            app.call(
                Method::GET,
                &format!("/api/v1/vaults/v/items{q}"),
                Some(&token),
                None,
                None,
            )
            .await
            .body["items"]
                .as_array()
                .unwrap()
                .len()
        }
    };
    assert_eq!(list("").await, 0);
    assert_eq!(list("?include_deleted=true").await, 1);

    // ゴミ箱のアイテムは更新できない。
    let res = put_item(&app, &token, &vk, "v", "i", Some(3), "x").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "item_deleted");

    // 復元すると中身も履歴もそのまま戻る。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items/i/restore",
            Some(&token),
            Some(3),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["deleted_at"].is_null());
    assert_eq!(
        secret_of(&vk, "v", "i", &res.body["encrypted_payload"]),
        "two"
    );
    assert_eq!(list("").await, 1);
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items/i/restore",
            Some(&token),
            Some(4),
            None,
        )
        .await;
    assert_eq!(res.body["error"], "item_not_deleted");

    // 完全削除すると、アイテムも履歴も消える。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i?purge=true",
            Some(&token),
            Some(4),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/i",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM item_revisions")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

// ---------------------------------------------------------------------------
// 差分同期
// ---------------------------------------------------------------------------

async fn sync(app: &TestApp, token: &str, since: i64) -> Res {
    app.call(
        Method::GET,
        &format!("/api/v1/sync?since={since}"),
        Some(token),
        None,
        None,
    )
    .await
}

fn ids(v: &Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
async fn delta_sync_returns_only_changes_since_cursor() {
    let app = app().await;
    let (c, token) = signup(&app, "liz@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "a", "a1").await;
    create_item(&app, &token, &vk, "v", "b", "b1").await;
    create_item(&app, &token, &vk, "v", "c", "c1").await;

    // 初回は全部。
    let full = sync(&app, &token, 0).await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(ids(&full.body, "vaults"), vec!["v"]);
    assert_eq!(ids(&full.body, "items"), vec!["a", "b", "c"]);
    let cursor = full.body["cursor"].as_i64().unwrap();
    assert_eq!(full.body["vaults"][0]["sync_cursor"], cursor);

    // 変化が無ければ空。
    let none = sync(&app, &token, cursor).await;
    assert_eq!(none.body["cursor"], cursor);
    assert!(ids(&none.body, "items").is_empty());
    assert!(ids(&none.body, "vaults").is_empty());

    // 更新・ソフトデリート・完全削除が差分に出る。
    put_item(&app, &token, &vk, "v", "a", Some(1), "a2").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/b",
        Some(&token),
        Some(1),
        None,
    )
    .await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/c?purge=true",
        Some(&token),
        Some(1),
        None,
    )
    .await;
    let delta = sync(&app, &token, cursor).await;
    assert_eq!(ids(&delta.body, "items"), vec!["a", "b"]);
    assert!(ids(&delta.body, "vaults").is_empty());
    let items = delta.body["items"].as_array().unwrap();
    assert_eq!(
        secret_of(&vk, "v", "a", &items[0]["encrypted_payload"]),
        "a2"
    );
    assert!(items[1]["deleted_at"].is_i64());
    assert_eq!(
        delta.body["deleted"],
        json!([{
            "vault_id": "v",
            "item_id": "c",
            "change_seq": delta.body["deleted"][0]["change_seq"],
            "deleted_at": delta.body["deleted"][0]["deleted_at"],
        }])
    );
    let cursor2 = delta.body["cursor"].as_i64().unwrap();
    assert!(cursor2 > cursor);

    // Vault を削除すると、Vault ごとの削除記録だけが残る。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v",
            Some(&token),
            Some(1),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let delta = sync(&app, &token, cursor2).await;
    let deleted = delta.body["deleted"].as_array().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0]["vault_id"], "v");
    assert!(deleted[0]["item_id"].is_null());
    let full = sync(&app, &token, 0).await;
    assert!(ids(&full.body, "items").is_empty());

    // サーバより先のカーソルは 410（全件を取り直す）。
    let res = sync(&app, &token, 1_000_000).await;
    assert_eq!(res.status, StatusCode::GONE);
}

// ---------------------------------------------------------------------------
// 認可（IDOR 防止）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn users_cannot_touch_each_others_data() {
    let app = app().await;
    let (alice, a_token) = signup(&app, "alice@example.com").await;
    let (mallory, m_token) = signup(&app, "mallory@example.com").await;
    let vk = create_vault(&app, &alice, &a_token, "shared-id").await;
    create_item(&app, &a_token, &vk, "shared-id", "item", "alice-secret").await;
    put_item(&app, &a_token, &vk, "shared-id", "item", Some(1), "alice-2").await;

    let mallory_vk = generate_vault_key().unwrap();
    let foreign = encrypt_item(&mallory_vk, "shared-id", "item", &payload("t", "evil")).unwrap();
    let body = json!({ "encrypted_payload": foreign.to_string() });
    let cases: Vec<(Method, &str, Option<i64>, Option<Value>)> = vec![
        (Method::GET, "/api/v1/vaults/shared-id", None, None),
        (
            Method::PATCH,
            "/api/v1/vaults/shared-id",
            Some(1),
            Some(json!({ "wrapped_key": foreign.to_string() })),
        ),
        (Method::DELETE, "/api/v1/vaults/shared-id", Some(1), None),
        (Method::GET, "/api/v1/vaults/shared-id/items", None, None),
        (
            Method::POST,
            "/api/v1/vaults/shared-id/items",
            None,
            Some(json!({ "id": "new", "encrypted_payload": foreign.to_string() })),
        ),
        (
            Method::GET,
            "/api/v1/vaults/shared-id/items/item",
            None,
            None,
        ),
        (
            Method::PUT,
            "/api/v1/vaults/shared-id/items/item",
            Some(2),
            Some(body),
        ),
        (
            Method::DELETE,
            "/api/v1/vaults/shared-id/items/item",
            Some(2),
            None,
        ),
        (
            Method::DELETE,
            "/api/v1/vaults/shared-id/items/item?purge=true",
            Some(2),
            None,
        ),
        (
            Method::POST,
            "/api/v1/vaults/shared-id/items/item/restore",
            Some(2),
            None,
        ),
        (
            Method::GET,
            "/api/v1/vaults/shared-id/items/item/revisions",
            None,
            None,
        ),
    ];
    for (method, uri, if_match, body) in cases {
        let res = app
            .call(method.clone(), uri, Some(&m_token), if_match, body)
            .await;
        // 存在を明かさないよう、他人の Vault / Item は 404。
        assert_eq!(res.status, StatusCode::NOT_FOUND, "{method} {uri}");
        assert!(!res.raw.contains("alice"), "{method} {uri}");
    }

    // 他人の Vault は一覧にも同期にも出ない。
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(&m_token), None, None)
        .await;
    assert!(ids(&res.body, "vaults").is_empty());
    let res = sync(&app, &m_token, 0).await;
    assert!(ids(&res.body, "vaults").is_empty());
    assert!(ids(&res.body, "items").is_empty());
    assert_eq!(res.body["cursor"], 0);

    // 同じ ID の Vault を作っても、別物として扱われる。
    create_vault(&app, &mallory, &m_token, "shared-id").await;
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/shared-id/items/item",
            Some(&m_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    // 他人のセッションは失効させられない。
    let a_sessions = app
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(&a_token),
            None,
            None,
        )
        .await;
    let a_session = a_sessions.body["sessions"][0]["id"].as_str().unwrap();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{a_session}"),
            Some(&m_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    // Alice のデータは何も変わっていない。
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/shared-id/items/item",
            Some(&a_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body["version"], 2);
    assert!(res.body["deleted_at"].is_null());
    assert_eq!(
        secret_of(&vk, "shared-id", "item", &res.body["encrypted_payload"]),
        "alice-2"
    );
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/shared-id/items",
            Some(&a_token),
            None,
            None,
        )
        .await;
    assert_eq!(ids(&res.body, "items"), vec!["item"]);
}
