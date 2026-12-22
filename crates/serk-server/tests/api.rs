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
    decrypt_item, decrypt_item_revision, decrypt_vault_metadata, derive_keys, encrypt_item,
    encrypt_item_revision, encrypt_vault_metadata, generate_vault_key, unwrap_vault_key,
    wrap_vault_key,
};
use serk_server::config::Settings;
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use tower::ServiceExt as _;

#[derive(Clone)]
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
    let wrapped = wrap_vault_key(&c.master_key, vault_id, 1, &vk).unwrap();
    let meta = encrypt_vault_metadata(
        &vk,
        vault_id,
        &VaultMetadata {
            name: format!("{vault_id} name"),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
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
    assert_eq!(
        res.headers[header::ETAG],
        format!("\"{}\"", res.body["version"]).as_str()
    );
    vk
}

/// アイテムの現在の版（ETag）。
async fn item_version(app: &TestApp, token: &str, vault_id: &str, item_id: &str) -> i64 {
    let res = app
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}/items/{item_id}"),
            Some(token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["version"].as_i64().unwrap()
}

/// Vault の現在の状態。
async fn vault_info(app: &TestApp, token: &str, vault_id: &str) -> Value {
    let res = app
        .call(
            Method::GET,
            &format!("/api/v1/vaults/{vault_id}"),
            Some(token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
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
            extra: Default::default(),
        }],
        extra: Default::default(),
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
    let env = encrypt_item(vk, vault_id, item_id, 1, &payload("t", secret)).unwrap();
    let generation = vault_info(app, token, vault_id).await["generation"].clone();
    app.call(
        Method::POST,
        &format!("/api/v1/vaults/{vault_id}/items"),
        Some(token),
        None,
        Some(json!({
            "id": item_id,
            "encrypted_payload": env.to_string(),
            "revision": 1,
            "vault_generation": generation,
            "key_epoch": 1,
        })),
    )
    .await
}

/// Vault を削除する（`If-Match` に `version`、`?sync_cursor=` に `sync_cursor`）。
async fn delete_vault(
    app: &TestApp,
    token: &str,
    vault_id: &str,
    version: Option<i64>,
    sync_cursor: Option<i64>,
) -> Res {
    let uri = match sync_cursor {
        Some(c) => format!("/api/v1/vaults/{vault_id}?sync_cursor={c}"),
        None => format!("/api/v1/vaults/{vault_id}"),
    };
    app.call(Method::DELETE, &uri, Some(token), version, None)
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
    put_item_at(app, token, vk, vault_id, item_id, if_match, secret, 1).await
}

/// [`put_item`] を、鍵の世代 `key_epoch` の Vault Key で行う。
#[allow(clippy::too_many_arguments)]
async fn put_item_at(
    app: &TestApp,
    token: &str,
    vk: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    if_match: Option<i64>,
    secret: &str,
    key_epoch: i64,
) -> Res {
    // クライアントの手順：いまの中身を履歴用（版番号は更新前の revision）に暗号化し直し、
    // 新しい中身を次の版番号（更新前の revision + 1）で暗号化して一緒に送る。
    let uri = format!("/api/v1/vaults/{vault_id}/items/{item_id}");
    let current = app.call(Method::GET, &uri, Some(token), None, None).await;
    let current_revision = current.body["revision"]
        .as_u64()
        .filter(|n| *n > 0)
        .unwrap_or(1);
    let previous = current.body["encrypted_payload"]
        .as_str()
        .and_then(|e| e.parse::<Envelope>().ok())
        .and_then(|e| decrypt_item(vk, vault_id, item_id, current_revision, &e).ok())
        .unwrap_or_else(|| payload("t", "unknown"));
    let revision =
        encrypt_item_revision(vk, vault_id, item_id, current_revision, &previous).unwrap();
    let next = current_revision + 1;
    let env = encrypt_item(vk, vault_id, item_id, next, &payload("t", secret)).unwrap();
    app.call(
        Method::PUT,
        &uri,
        Some(token),
        if_match,
        Some(json!({
            "encrypted_payload": env.to_string(),
            "revision": next,
            "encrypted_revision": revision.to_string(),
            "key_epoch": key_epoch,
        })),
    )
    .await
}

/// アイテム（API の JSON）の版番号で復号し、`TOKEN` の値を返す。
fn secret_of_item(vk: &SymmetricKey, item: &Value) -> String {
    let revision = item["revision"].as_u64().unwrap();
    let env: Envelope = item["encrypted_payload"].as_str().unwrap().parse().unwrap();
    let vault_id = item["vault_id"].as_str().unwrap();
    let item_id = item["id"].as_str().unwrap();
    let payload = decrypt_item(vk, vault_id, item_id, revision, &env).unwrap();
    payload.field("", "TOKEN").unwrap().value.clone()
}

// ---------------------------------------------------------------------------
// 認証
// ---------------------------------------------------------------------------

/// 登録を閉じたサーバ（`SERK_SIGNUPS_ALLOWED=false`）は、登録と登録の前の問い合わせを 403 で断り、
/// 登録済みのアカウントのログインは今までどおり通す。
#[tokio::test]
async fn closed_signups_reject_registration_but_allow_login() {
    let pool = db::connect_in_memory().await.unwrap();
    let open = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let open = TestApp {
        router: router(open),
        pool: pool.clone(),
    };
    let existing = new_client("existing@example.com");
    register(&open, &existing).await;

    let closed = AppState::new(
        pool.clone(),
        Settings {
            signups_allowed: false,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let closed = TestApp {
        router: router(closed),
        pool,
    };
    let newcomer = new_client("new@example.com");
    let res = closed
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(&newcomer)),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body, json!({ "error": "registration_closed" }));
    // 登録済みのメールアドレスでも同じ応答にし、登録済みかどうかを答えない。
    let res = closed
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(&existing)),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    let res = closed
        .call(
            Method::GET,
            "/api/v1/auth/registration-params",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body, json!({ "error": "registration_closed" }));

    let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(&closed.pool)
        .await
        .unwrap();
    assert_eq!(users, 1);
    login(&closed, &existing).await;
}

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
    // コストもソルトの長さも、実在アカウントと同じ。
    for k in ["memory_kib", "iterations", "parallelism"] {
        assert_eq!(real.body[k], ghost1.body[k], "{k}");
    }
    let salt_len = |v: &Value| {
        URL_SAFE_NO_PAD
            .decode(v["salt"].as_str().unwrap())
            .unwrap()
            .len()
    };
    assert_eq!(salt_len(&real.body), salt_len(&ghost1.body));
    assert_eq!(salt_len(&ghost1.body), 16);

    // 既定と違うコストやソルトの長さでは登録できない（応答の値で見分けられないように）。
    let c = new_client("custom@example.com");
    let mut costly = register_body(&c);
    costly["kdf"]["iterations"] = json!(c.kdf.iterations + 1);
    let mut long_salt = register_body(&c);
    long_salt["kdf"]["salt"] = json!(URL_SAFE_NO_PAD.encode([7u8; 32]));
    for body in [costly, long_salt] {
        let res = app
            .call(
                Method::POST,
                "/api/v1/auth/register",
                None,
                None,
                Some(body),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
        assert_eq!(res.body["error"], "invalid_kdf_params");
    }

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

/// 端末の名前から制御文字と書式文字を取り除いて保存し、空なら既定の名前にする（#221）。
/// パスワードでのログインと拡張用のセッションの両方で確かめる。
#[tokio::test]
async fn device_names_are_normalized_before_they_are_stored() {
    let app = app().await;
    let c = new_client("names@example.com");
    register(&app, &c).await;
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({
                "email": c.email,
                "auth_key": c.auth_key_b64,
                "device_name": " \u{202E}lap\u{200B}top\n ",
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["access_token"].as_str().unwrap().to_owned();
    // device_name を付けないログインは、既定の名前にする。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    create_vault(&app, &c, &token, "v").await;
    // 拡張用のセッションの device_name は serde(default) で、付けなければ空になる。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/extension-sessions",
            Some(&token),
            None,
            Some(json!({ "vault_ids": ["v"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    let res = app
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(&token),
            None,
            None,
        )
        .await;
    let mut names: Vec<&str> = res.body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["device_name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["laptop", "不明な端末", "不明な端末"]);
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

async fn refresh_with(app: &TestApp, refresh_token: &Value) -> Res {
    app.call(
        Method::POST,
        "/api/v1/auth/refresh",
        None,
        None,
        Some(json!({ "refresh_token": refresh_token })),
    )
    .await
}

#[tokio::test]
async fn reuse_of_older_rotated_refresh_token_revokes_session() {
    let app = app().await;
    let c = new_client("olivia@example.com");
    register(&app, &c).await;
    let t1 = login(&app, &c).await;
    let t2 = refresh_with(&app, &t1["refresh_token"]).await.body;
    let t3 = refresh_with(&app, &t2["refresh_token"]).await.body;
    let t4 = refresh_with(&app, &t3["refresh_token"]).await.body;
    let current = t4["access_token"].as_str().unwrap();
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(current), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK);

    // 3 世代前の使用済みトークンでも、再提示されたらセッションごと失効する。
    let res = refresh_with(&app, &t1["refresh_token"]).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(current), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = refresh_with(&app, &t4["refresh_token"]).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn key_verification_concurrency_is_capped() {
    // 上限 0：計算を始める前に 503 で断る（登録もログインも）。
    let app = app_with(Settings {
        max_concurrent_kdf: 0,
        ..Settings::for_tests()
    })
    .await;
    let c = new_client("pat@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(&c)),
        )
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.body["error"], "busy");
    assert!(res.headers.contains_key(header::RETRY_AFTER));
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);

    // 上限 1 で同時に 8 本送る。どれが先に枠を取るかは決まらないが、少なくとも 1 本は通り、
    // 通らなかったものは計算をせずに 503 で返る。
    let app = app_with(Settings {
        max_concurrent_kdf: 1,
        ..Settings::for_tests()
    })
    .await;
    let c = new_client("quinn@example.com");
    register(&app, &c).await;
    let body = json!({ "email": c.email, "auth_key": c.auth_key_b64 });
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let router = app.router.clone();
        let body = body.clone();
        tasks.push(tokio::spawn(async move {
            let req = Request::post("/api/v1/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            router.oneshot(req).await.unwrap().status()
        }));
    }
    let mut statuses = Vec::new();
    for t in tasks {
        statuses.push(t.await.unwrap());
    }
    assert!(statuses.contains(&StatusCode::OK), "{statuses:?}");
    assert!(
        statuses
            .iter()
            .all(|s| *s == StatusCode::OK || *s == StatusCode::SERVICE_UNAVAILABLE),
        "{statuses:?}"
    );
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
    let body = vault_info(&app, &token, "vault-a").await;
    let wrapped: Envelope = body["wrapped_key"].as_str().unwrap().parse().unwrap();
    let vk = unwrap_vault_key(&c.master_key, "vault-a", 1, &wrapped).unwrap();
    let meta: Envelope = body["encrypted_metadata"]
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
    let version = res.body["version"].as_i64().unwrap();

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
    assert_eq!(res.headers[header::ETAG], format!("\"{version}\"").as_str());
    assert_eq!(secret_of_item(&vk, &res.body), "s3cr3t");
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
    let v1 = create_item(&app, &token, &vk, "v", "i", "one").await.body["version"]
        .as_i64()
        .unwrap();

    let res = put_item(&app, &token, &vk, "v", "i", None, "two").await;
    assert_eq!(res.status, StatusCode::PRECONDITION_REQUIRED);

    let res = put_item(&app, &token, &vk, "v", "i", Some(v1), "two").await;
    assert_eq!(res.status, StatusCode::OK);
    let v2 = res.body["version"].as_i64().unwrap();
    assert!(v2 > v1);
    assert_eq!(res.headers[header::ETAG], format!("\"{v2}\"").as_str());

    // 別の端末が古い版のまま書こうとすると 409 で、現在の版を返す。
    let res = put_item(&app, &token, &vk, "v", "i", Some(v1), "stale").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "version_conflict");
    assert_eq!(res.body["current_version"], v2);

    // 履歴の暗号文が無い更新は受け付けない。
    let env = encrypt_item(&vk, "v", "i", 3, &payload("t", "x")).unwrap();
    let res = app
        .call(
            Method::PUT,
            "/api/v1/vaults/v/items/i",
            Some(&token),
            Some(v2),
            Some(json!({ "encrypted_payload": env.to_string(), "revision": 3 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // 削除・復元・Vault の削除も If-Match が要る。
    for (method, uri) in [
        (Method::DELETE, "/api/v1/vaults/v/items/i"),
        (Method::POST, "/api/v1/vaults/v/items/i/restore"),
        (Method::DELETE, "/api/v1/vaults/v?sync_cursor=1"),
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
            .call(method.clone(), uri, Some(&token), Some(999_999), None)
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{method} {uri}");
    }

    let vault = vault_info(&app, &token, "v").await;
    let version = vault["version"].as_i64().unwrap();
    let wrapped = wrap_vault_key(&c.master_key, "v", 1, &vk).unwrap();
    let patch = json!({ "wrapped_key": wrapped.to_string(), "key_epoch": 1 });
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            Some(version + 1000),
            Some(patch.clone()),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            Some(version),
            Some(patch),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["version"].as_i64().unwrap() > version);
}

#[tokio::test]
async fn recreated_item_and_vault_do_not_reuse_old_etags() {
    let app = app().await;
    let (c, token) = signup(&app, "mike@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let old = create_item(&app, &token, &vk, "v", "i", "old").await.body["version"]
        .as_i64()
        .unwrap();
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i?purge=true",
            Some(&token),
            Some(old),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // 同じ ID で作り直しても、削除前の ETag は通らない。
    let new = create_item(&app, &token, &vk, "v", "i", "new").await.body["version"]
        .as_i64()
        .unwrap();
    assert_ne!(new, old);
    let res = put_item(&app, &token, &vk, "v", "i", Some(old), "x").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i?purge=true",
            Some(&token),
            Some(old),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);

    // Vault も同じ。
    let before = vault_info(&app, &token, "v").await;
    let res = delete_vault(
        &app,
        &token,
        "v",
        before["version"].as_i64(),
        before["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    create_vault(&app, &c, &token, "v").await;
    let after = vault_info(&app, &token, "v").await;
    assert_ne!(after["version"], before["version"]);
    assert_ne!(after["generation"], before["generation"]);
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            before["version"].as_i64(),
            Some(json!({ "wrapped_key": before["wrapped_key"], "key_epoch": 1 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    let res = delete_vault(
        &app,
        &token,
        "v",
        before["version"].as_i64(),
        before["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
}

#[tokio::test]
async fn item_create_rejects_stale_vault_generation() {
    let app = app().await;
    let (c, token) = signup(&app, "olga@example.com").await;
    let old_vk = create_vault(&app, &c, &token, "v").await;
    let old = vault_info(&app, &token, "v").await;

    // 別の端末が Vault を消し、同じ ID・新しい Vault Key で作り直した。
    let res = delete_vault(
        &app,
        &token,
        "v",
        old["version"].as_i64(),
        old["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let new_vk = create_vault(&app, &c, &token, "v").await;
    let new = vault_info(&app, &token, "v").await;

    // 同期前の端末が古い鍵で暗号化したアイテムは 409 で断られ、保存されない。
    let env = encrypt_item(&old_vk, "v", "i", 1, &payload("t", "stale")).unwrap();
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items",
            Some(&token),
            None,
            Some(json!({
                "id": "i",
                "encrypted_payload": env.to_string(),
                "revision": 1,
                "vault_generation": old["generation"],
                "key_epoch": 1,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "vault_generation_mismatch");
    let list = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items",
            Some(&token),
            None,
            None,
        )
        .await;
    assert!(ids(&list.body, "items").is_empty());

    // 世代を書かない作成は受け付けない。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items",
            Some(&token),
            None,
            Some(json!({ "id": "i", "encrypted_payload": env.to_string() })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // 同期して新しい鍵で暗号化し直せば作れる。
    let res = create_item(&app, &token, &new_vk, "v", "i", "fresh").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(
        new["generation"],
        vault_info(&app, &token, "v").await["generation"]
    );
}

#[tokio::test]
async fn vault_delete_detects_unseen_item_changes() {
    let app = app().await;
    let (c, token) = signup(&app, "nina@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let seen = vault_info(&app, &token, "v").await;
    let cursor = seen["sync_cursor"].as_i64().unwrap();

    // 別の端末がアイテムを足した。Vault 自身の版は変わらないが、sync_cursor は進む。
    create_item(&app, &token, &vk, "v", "new-item", "x").await;
    let now = vault_info(&app, &token, "v").await;
    assert_eq!(now["version"], seen["version"]);
    assert!(now["sync_cursor"].as_i64().unwrap() > cursor);

    // 古い状態を見たまま削除しようとしても 409。現在の値を両方返す。
    let res = delete_vault(&app, &token, "v", seen["version"].as_i64(), Some(cursor)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["current_version"], now["version"]);
    assert_eq!(res.body["current_sync_cursor"], now["sync_cursor"]);
    assert!(item_version(&app, &token, "v", "new-item").await > 0);

    // sync_cursor を書かない削除は受け付けない。
    let res = delete_vault(&app, &token, "v", now["version"].as_i64(), None).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);

    // 取得し直した Vault の ETag と sync_cursor をそのまま渡せば、アイテムを変えたあとでも消せる。
    let res = app
        .call(Method::GET, "/api/v1/vaults/v", Some(&token), None, None)
        .await;
    let etag = res.headers[header::ETAG]
        .to_str()
        .unwrap()
        .trim_matches('"');
    assert_ne!(res.body["version"], res.body["sync_cursor"]);
    let res = delete_vault(
        &app,
        &token,
        "v",
        Some(etag.parse().unwrap()),
        res.body["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn keeps_latest_twenty_revisions() {
    let app = app().await;
    let (c, token) = signup(&app, "ivan@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let created = create_item(&app, &token, &vk, "v", "i", "secret-1").await;
    let mut version = created.body["version"].as_i64().unwrap();
    assert_eq!(created.body["revision"], 1);
    // 版ごとの中身を覚えておく（revision → secret）。
    let mut history = vec![(1, "secret-1".to_owned())];
    for n in 2..=26 {
        let secret = format!("secret-{n}");
        let res = put_item(&app, &token, &vk, "v", "i", Some(version), &secret).await;
        assert_eq!(res.status, StatusCode::OK);
        version = res.body["version"].as_i64().unwrap();
        assert_eq!(res.body["revision"], n);
        history.push((n, secret));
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
    // 新しい順。現行（26 番目）を除いた直近 20 世代（25 番目〜6 番目）。
    let expected: Vec<&(i64, String)> = history[5..25].iter().rev().collect();
    for (rev, (number, secret)) in revs.iter().zip(expected) {
        assert_eq!(rev["revision_number"], *number);
        let env: Envelope = rev["encrypted_payload"].as_str().unwrap().parse().unwrap();
        let n = u64::try_from(*number).unwrap();
        let item = decrypt_item_revision(&vk, "v", "i", n, &env).unwrap();
        assert_eq!(&item.field("", "TOKEN").unwrap().value, secret);
        // 別の世代の番号では復号できない（サーバによる世代の差し替えを検知できる）。
        assert!(decrypt_item_revision(&vk, "v", "i", n + 1, &env).is_err());
        // 同じ版番号の現行のアイテムとしても読めない（現行と履歴の取り違えを検知できる）。
        assert!(decrypt_item(&vk, "v", "i", n, &env).is_err());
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
    let mut version = create_item(&app, &token, &vk, "v", "i", "s1").await.body["version"]
        .as_i64()
        .unwrap();
    for _ in 2..=6 {
        version = put_item(&app, &token, &vk, "v", "i", Some(version), "s")
            .await
            .body["version"]
            .as_i64()
            .unwrap();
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
    // 履歴の番号は更新前の revision（現行は 6）。
    assert_eq!(numbers, vec![5, 4, 3]);
}

#[tokio::test]
async fn trash_restore_and_purge() {
    let app = app().await;
    let (c, token) = signup(&app, "ken@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let v1 = create_item(&app, &token, &vk, "v", "i", "one").await.body["version"]
        .as_i64()
        .unwrap();
    let v2 = put_item(&app, &token, &vk, "v", "i", Some(v1), "two")
        .await
        .body["version"]
        .as_i64()
        .unwrap();

    // ソフトデリート：一覧から消え、ゴミ箱（include_deleted）には残る。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i",
            Some(&token),
            Some(v2),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["deleted_at"].is_i64());
    let v3 = res.body["version"].as_i64().unwrap();
    assert!(v3 > v2);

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
    let res = put_item(&app, &token, &vk, "v", "i", Some(v3), "x").await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "item_deleted");

    // 復元すると中身も履歴もそのまま戻る。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items/i/restore",
            Some(&token),
            Some(v3),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["deleted_at"].is_null());
    assert_eq!(secret_of_item(&vk, &res.body), "two");
    let v4 = res.body["version"].as_i64().unwrap();
    assert_eq!(list("").await, 1);
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items/i/restore",
            Some(&token),
            Some(v4),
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
            Some(v4),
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

#[tokio::test]
async fn expired_trash_is_purged_and_synced() {
    let app = app().await;
    let (c, token) = signup(&app, "oscar@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let old = create_item(&app, &token, &vk, "v", "old", "x").await.body["version"]
        .as_i64()
        .unwrap();
    let fresh = create_item(&app, &token, &vk, "v", "fresh", "y").await.body["version"]
        .as_i64()
        .unwrap();
    create_item(&app, &token, &vk, "v", "live", "z").await;
    for (id, v) in [("old", old), ("fresh", fresh)] {
        let res = app
            .call(
                Method::DELETE,
                &format!("/api/v1/vaults/v/items/{id}"),
                Some(&token),
                Some(v),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
    }
    // old だけを 31 日前にゴミ箱へ入れたことにする。
    let day = 24 * 60 * 60 * 1000_i64;
    sqlx::query("UPDATE items SET deleted_at = deleted_at - ? WHERE id = 'old'")
        .bind(31 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    let cursor = sync(&app, &token, 0).await.body["cursor"].as_i64().unwrap();

    let purged = serk_server::api::items::purge_expired_trash(
        &app.pool,
        std::time::Duration::from_secs(30 * 24 * 60 * 60),
        0,
    )
    .await
    .unwrap();
    assert_eq!(purged, 1);

    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items?include_deleted=true",
            Some(&token),
            None,
            None,
        )
        .await;
    let mut left = ids(&res.body, "items");
    left.sort();
    assert_eq!(left, vec!["fresh", "live"]);
    // 明示的な完全削除と同じく、差分同期に削除記録が出る。
    let delta = sync(&app, &token, cursor).await;
    let deleted = delta.body["deleted"].as_array().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0]["item_id"], "old");
    assert_eq!(ids(&delta.body, "vaults"), vec!["v"]);
}

/// 期限切れのゴミ箱は、バッチに分けて消してもすべて消え、削除記録の上限の整理も
/// バッチごとに当たる。
#[tokio::test]
async fn expired_trash_is_purged_in_batches() {
    let app = app().await;
    let (c, token) = signup(&app, "batch@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..5 {
        create_item(&app, &token, &vk, "v", &format!("t{i}"), "x").await;
    }
    create_item(&app, &token, &vk, "v", "keep", "y").await;
    for i in 0..5 {
        let id = format!("t{i}");
        let v = item_version(&app, &token, "v", &id).await;
        let res = app
            .call(
                Method::DELETE,
                &format!("/api/v1/vaults/v/items/{id}"),
                Some(&token),
                Some(v),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
    }
    // 5 件とも 31 日前にゴミ箱へ入れたことにする。
    sqlx::query("UPDATE items SET deleted_at = deleted_at - ? WHERE deleted_at IS NOT NULL")
        .bind(31 * 24 * 60 * 60 * 1000_i64)
        .execute(&app.pool)
        .await
        .unwrap();

    // バッチ 2 件で 5 件を消す（3 バッチにまたがる）。上限 2 件の整理もバッチごとに当たる。
    let purged = serk_server::api::items::purge_expired_trash_with_batch(
        &app.pool,
        std::time::Duration::from_secs(30 * 24 * 60 * 60),
        2,
        2,
    )
    .await
    .unwrap();
    assert_eq!(purged, 5);
    let trash: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items WHERE deleted_at IS NOT NULL")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(trash, 0);
    let live: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(live, 1);
    let tombstones: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tombstones")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(tombstones, 2);
    let floor: i64 = sqlx::query_scalar("SELECT tombstone_floor FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(floor > 0);
}

/// 保持期間 0 は、何も消さない（0 は「すぐ消す」ではなく、自動では消さないの意味）。
/// 削除記録の下限も進まない。
#[tokio::test]
async fn zero_retention_purges_nothing() {
    let app = app().await;
    let (c, token) = signup(&app, "zero@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "trash", "x").await;
    create_item(&app, &token, &vk, "v", "gone", "y").await;
    let v = item_version(&app, &token, "v", "trash").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/trash",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    let v = item_version(&app, &token, "v", "gone").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/gone?purge=true",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    // ゴミ箱のアイテムも削除記録も、期限をとっくに過ぎたことにする。
    sqlx::query("UPDATE items SET deleted_at = deleted_at - ? WHERE deleted_at IS NOT NULL")
        .bind(100 * 24 * 60 * 60 * 1000_i64)
        .execute(&app.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(100 * 24 * 60 * 60 * 1000_i64)
        .execute(&app.pool)
        .await
        .unwrap();

    let purged =
        serk_server::api::items::purge_expired_trash(&app.pool, std::time::Duration::ZERO, 0)
            .await
            .unwrap();
    assert_eq!(purged, 0);
    let purged =
        serk_server::api::sync::purge_expired_tombstones(&app.pool, std::time::Duration::ZERO)
            .await
            .unwrap();
    assert_eq!(purged, 0);
    let floor: (i64, i64) = sqlx::query_as("SELECT tombstone_floor, tombstone_floor_at FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(floor, (0, 0));
    let items: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM items")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(items, 1);
    let records: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM tombstones")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(records, 1);

    // 0 でない保持期間なら、同じ行が消える（防御は 0 のときだけ効く）。
    let purged = serk_server::api::items::purge_expired_trash(
        &app.pool,
        std::time::Duration::from_secs(30 * 24 * 60 * 60),
        0,
    )
    .await
    .unwrap();
    assert_eq!(purged, 1);
    let purged = serk_server::api::sync::purge_expired_tombstones(
        &app.pool,
        std::time::Duration::from_secs(90 * 24 * 60 * 60),
    )
    .await
    .unwrap();
    assert_eq!(purged, 1);
    let floor: i64 = sqlx::query_scalar("SELECT tombstone_floor FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(floor > 0);
}

// ---------------------------------------------------------------------------
// 差分同期
// ---------------------------------------------------------------------------

async fn sync(app: &TestApp, token: &str, since: i64) -> Res {
    sync_cont(app, token, since, None).await
}

/// 全件の取り直しの続きのトークンをヘッダーに添えて差分同期を呼ぶ。
async fn sync_cont(app: &TestApp, token: &str, since: i64, continuation: Option<&str>) -> Res {
    let mut req = Request::builder()
        .method(Method::GET)
        .uri(format!("/api/v1/sync?since={since}"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"));
    if let Some(c) = continuation {
        req = req.header("x-serk-sync-continuation", c);
    }
    app.send(req.body(Body::empty()).unwrap()).await
}

/// 応答の継続トークン。
fn continuation_of(res: &Res) -> Option<String> {
    res.body["continuation"].as_str().map(str::to_owned)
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
    let va = item_version(&app, &token, "v", "a").await;
    let vb = item_version(&app, &token, "v", "b").await;
    let vc = item_version(&app, &token, "v", "c").await;
    put_item(&app, &token, &vk, "v", "a", Some(va), "a2").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/b",
        Some(&token),
        Some(vb),
        None,
    )
    .await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/c?purge=true",
        Some(&token),
        Some(vc),
        None,
    )
    .await;
    let delta = sync(&app, &token, cursor).await;
    assert_eq!(ids(&delta.body, "items"), vec!["a", "b"]);
    let items = delta.body["items"].as_array().unwrap();
    assert_eq!(secret_of_item(&vk, &items[0]), "a2");
    assert!(items[1]["deleted_at"].is_i64());
    let deleted = delta.body["deleted"].as_array().unwrap();
    assert_eq!(deleted.len(), 1);
    assert_eq!(deleted[0]["vault_id"], "v");
    assert_eq!(deleted[0]["item_id"], "c");
    let cursor2 = delta.body["cursor"].as_i64().unwrap();
    assert!(cursor2 > cursor);

    // アイテムだけが変わった Vault も、最新の sync_cursor 付きで差分に出る。
    assert_eq!(ids(&delta.body, "vaults"), vec!["v"]);
    assert_eq!(delta.body["vaults"][0]["sync_cursor"], cursor2);

    // Vault を削除すると、Vault ごとの削除記録だけが残る。
    let res = delete_vault(
        &app,
        &token,
        "v",
        delta.body["vaults"][0]["version"].as_i64(),
        Some(cursor2),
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
    let v1 = create_item(&app, &a_token, &vk, "shared-id", "item", "alice-secret")
        .await
        .body["version"]
        .as_i64()
        .unwrap();
    let v2 = put_item(
        &app,
        &a_token,
        &vk,
        "shared-id",
        "item",
        Some(v1),
        "alice-2",
    )
    .await
    .body["version"]
        .as_i64()
        .unwrap();
    let vault = vault_info(&app, &a_token, "shared-id").await;
    let vault_version = vault["version"].as_i64();
    let vault_cursor = vault["sync_cursor"].as_i64();

    let mallory_vk = generate_vault_key().unwrap();
    let foreign = encrypt_item(&mallory_vk, "shared-id", "item", 2, &payload("t", "evil")).unwrap();
    let body = json!({
        "encrypted_payload": foreign.to_string(),
        "revision": 2,
        "encrypted_revision": foreign.to_string(),
        "key_epoch": 1,
    });
    let delete_uri = format!(
        "/api/v1/vaults/shared-id?sync_cursor={}",
        vault_cursor.unwrap()
    );
    let cases: Vec<(Method, &str, Option<i64>, Option<Value>)> = vec![
        (Method::GET, "/api/v1/vaults/shared-id", None, None),
        (
            Method::PATCH,
            "/api/v1/vaults/shared-id",
            vault_version,
            Some(json!({ "wrapped_key": foreign.to_string(), "key_epoch": 1 })),
        ),
        (Method::DELETE, &delete_uri, vault_version, None),
        (Method::GET, "/api/v1/vaults/shared-id/items", None, None),
        (
            Method::POST,
            "/api/v1/vaults/shared-id/items",
            None,
            Some(json!({
                "id": "new",
                "encrypted_payload": foreign.to_string(),
                "revision": 1,
                "vault_generation": vault["generation"],
                "key_epoch": 1,
            })),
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
            Some(v2),
            Some(body),
        ),
        (
            Method::DELETE,
            "/api/v1/vaults/shared-id/items/item",
            Some(v2),
            None,
        ),
        (
            Method::DELETE,
            "/api/v1/vaults/shared-id/items/item?purge=true",
            Some(v2),
            None,
        ),
        (
            Method::POST,
            "/api/v1/vaults/shared-id/items/item/restore",
            Some(v2),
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
    assert_eq!(res.body["version"], v2);
    assert!(res.body["deleted_at"].is_null());
    assert_eq!(secret_of_item(&vk, &res.body), "alice-2");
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

#[tokio::test]
async fn maintenance_removes_revoked_sessions() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let c = new_client("rita@example.com");
    register(&app, &c).await;
    let t1 = login(&app, &c).await;
    let t2 = refresh_with(&app, &t1["refresh_token"]).await.body;
    let access = t2["access_token"].as_str().unwrap();
    app.call(
        Method::POST,
        "/api/v1/auth/logout",
        Some(access),
        None,
        None,
    )
    .await;

    serk_server::run_maintenance(&state).await.unwrap();
    let count = |table: &'static str| {
        let pool = app.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(format!(
                "SELECT COUNT(*) FROM {table}"
            )))
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(count("sessions").await, 0);
    assert_eq!(count("used_refresh_tokens").await, 0);
}

/// 定期処理の手順が 1 つ失敗しても、後ろの掃除（セッションの掃除など）は続け、最後に
/// エラーを返す。
#[tokio::test]
async fn maintenance_continues_after_a_failed_step() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let c = new_client("steps@example.com");
    register(&app, &c).await;
    login(&app, &c).await;
    // 期限切れのセッションにする。
    sqlx::query("UPDATE sessions SET refresh_expires_at = ?")
        .bind(serk_server::db::now_ms() - 1000)
        .execute(&app.pool)
        .await
        .unwrap();
    // 削除記録の表を壊して、その掃除だけを失敗させる。
    sqlx::query("DROP TABLE tombstones")
        .execute(&app.pool)
        .await
        .unwrap();

    let res = serk_server::run_maintenance(&state).await;
    assert!(res.is_err());
    // 失敗した手順より後ろの、セッションの掃除は走っている。
    let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(sessions, 0);
}

#[tokio::test]
async fn large_items_can_be_updated_with_history() {
    let app = app().await;
    let (c, token) = signup(&app, "pia@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;

    // 暗号化後に約 1.2 MiB のアイテム。更新では暗号文を 2 つ（約 2.4 MiB）送る。
    let big = "x".repeat(900 * 1024);
    let res = create_item(&app, &token, &vk, "v", "big", &big).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let len = res.body["encrypted_payload"].as_str().unwrap().len();
    assert!(len > 1024 * 1024, "{len}");
    let v1 = res.body["version"].as_i64();
    let res = put_item(&app, &token, &vk, "v", "big", v1, &big).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 暗号文 1 つの上限を超えるものは、作成も更新も 413。
    let huge = "x".repeat(1200 * 1024);
    let res = create_item(&app, &token, &vk, "v", "huge", &huge).await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", res.raw);
    let v2 = item_version(&app, &token, "v", "big").await;
    let res = put_item(&app, &token, &vk, "v", "big", Some(v2), &huge).await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", res.raw);
}

#[tokio::test]
async fn auth_bodies_are_checked_without_echoing_input() {
    let app = app().await;
    let raw = |uri: &str, content_type: &str, body: String| {
        Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, content_type)
            .body(Body::from(body))
            .unwrap()
    };
    let secret = "c2VjcmV0LWF1dGgta2V5LXNob3VsZC1ub3QtbGVhaw";
    for uri in [
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
    ] {
        // 壊れた JSON は 400。入力の断片を応答に含めない。
        let res = app
            .send(raw(
                uri,
                "application/json",
                format!("{{\"auth_key\": \"{secret}"),
            ))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}");
        assert!(!res.raw.contains(secret), "{uri}");

        // JSON 以外の Content-Type は 415。
        let res = app.send(raw(uri, "text/plain", "{}".into())).await;
        assert_eq!(res.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{uri}");

        // 上限を超える本文は 413。
        let big = format!("{{\"pad\": \"{}\"}}", "x".repeat(70 * 1024));
        let res = app.send(raw(uri, "application/json", big)).await;
        assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE, "{uri}");
    }
}

#[tokio::test]
async fn delta_sync_pages_by_count_and_bytes() {
    for (max_changes, max_bytes) in [(3, usize::MAX), (500, 4 * 1024)] {
        let app = app_with(Settings {
            page_max_changes: max_changes,
            page_max_bytes: max_bytes,
            ..Settings::for_tests()
        })
        .await;
        let (c, token) = signup(&app, "quinn@example.com").await;
        let vk = create_vault(&app, &c, &token, "v").await;
        for i in 0..8 {
            let res = create_item(&app, &token, &vk, "v", &format!("i{i}"), &"s".repeat(800)).await;
            assert_eq!(res.status, StatusCode::CREATED);
        }
        let v = item_version(&app, &token, "v", "i0").await;
        put_item(&app, &token, &vk, "v", "i0", Some(v), "changed").await;
        let res = app
            .call(
                Method::DELETE,
                "/api/v1/vaults/v/items/i1?purge=true",
                Some(&token),
                Some(item_version(&app, &token, "v", "i1").await),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);
        let server_seq: i64 = sqlx::query_scalar("SELECT sync_seq FROM users")
            .fetch_one(&app.pool)
            .await
            .unwrap();

        // 続きがなくなるまでページを取り、全件を集める。
        let mut since = 0;
        let mut pages = 0;
        let mut items = std::collections::BTreeMap::new();
        let mut deleted = Vec::new();
        loop {
            let res = sync(&app, &token, since).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
            pages += 1;
            let cursor = res.body["cursor"].as_i64().unwrap();
            assert!(cursor >= since);
            for d in res.body["deleted"].as_array().unwrap() {
                items.remove(d["item_id"].as_str().unwrap());
                deleted.push(d["item_id"].as_str().unwrap().to_owned());
            }
            for it in res.body["items"].as_array().unwrap() {
                let version = it["version"].as_i64().unwrap();
                assert!(version > since && version <= cursor);
                items.insert(it["id"].as_str().unwrap().to_owned(), version);
            }
            since = cursor;
            if !res.body["has_more"].as_bool().unwrap() {
                break;
            }
            assert!(pages < 50);
        }
        assert!(
            pages > 1,
            "ページに分かれるはず（{max_changes}, {max_bytes}）"
        );
        assert_eq!(since, server_seq);
        assert_eq!(deleted, vec!["i1"]);
        let expected: Vec<String> = (0..8)
            .filter(|i| *i != 1)
            .map(|i| format!("i{i}"))
            .collect();
        assert_eq!(items.keys().cloned().collect::<Vec<_>>(), expected);
        assert!(items["i0"] > items["i2"]);

        // 最後のカーソルからは何も返らない。
        let res = sync(&app, &token, since).await;
        assert_eq!(res.body["has_more"], false);
        assert!(ids(&res.body, "items").is_empty());
    }
}

#[tokio::test]
async fn escaped_secret_fields_are_read_correctly() {
    let app = app().await;
    let c = new_client("rita@example.com");
    register(&app, &c).await;
    // Auth Key の全文字を \uXXXX で書いても、同じ鍵として読める。
    let escaped: String = c
        .auth_key_b64
        .chars()
        .map(|ch| format!("\\u{:04x}", u32::from(ch)))
        .collect();
    let body = format!(r#"{{"email": "rita@example.com", "auth_key": "{escaped}"}}"#);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body))
        .unwrap();
    let res = app.send(req).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 文字列でない値は 400。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            None,
            Some(json!({ "email": "rita@example.com", "auth_key": 12 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn item_list_pages_by_count_and_bytes() {
    for (max_changes, max_bytes) in [(3, usize::MAX), (500, 4 * 1024)] {
        let app = app_with(Settings {
            page_max_changes: max_changes,
            page_max_bytes: max_bytes,
            ..Settings::for_tests()
        })
        .await;
        let (c, token) = signup(&app, "sara@example.com").await;
        let vk = create_vault(&app, &c, &token, "v").await;
        for i in 0..7 {
            create_item(&app, &token, &vk, "v", &format!("i{i}"), &"s".repeat(800)).await;
        }
        // 1 つをゴミ箱へ。
        let v = item_version(&app, &token, "v", "i3").await;
        app.call(
            Method::DELETE,
            "/api/v1/vaults/v/items/i3",
            Some(&token),
            Some(v),
            None,
        )
        .await;

        for include_deleted in [false, true] {
            let mut after = 0;
            let mut seen = Vec::new();
            let mut pages = 0;
            loop {
                let res = app
                    .call(
                        Method::GET,
                        &format!(
                            "/api/v1/vaults/v/items?after={after}&include_deleted={include_deleted}"
                        ),
                        Some(&token),
                        None,
                        None,
                    )
                    .await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
                pages += 1;
                seen.extend(ids(&res.body, "items"));
                after = res.body["cursor"].as_i64().unwrap();
                if !res.body["has_more"].as_bool().unwrap() {
                    break;
                }
                assert!(pages < 50);
            }
            assert!(
                pages > 1,
                "ページに分かれるはず（{max_changes}, {max_bytes}）"
            );
            seen.sort();
            let mut expected: Vec<String> = (0..7)
                .filter(|i| include_deleted || *i != 3)
                .map(|i| format!("i{i}"))
                .collect();
            expected.sort();
            assert_eq!(seen, expected, "include_deleted={include_deleted}");
        }
    }
}

/// どのページでも、アイテムの Vault は同じページか前のページで届いている。
#[tokio::test]
async fn delta_sync_pages_include_the_vaults_their_items_need() {
    let app = app_with(Settings {
        page_max_changes: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "tina@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..5 {
        create_item(&app, &token, &vk, "v", &format!("a{i}"), "x").await;
    }
    // 途中まで同期した端末のカーソル。
    let mid = sync(&app, &token, 0).await.body["cursor"].as_i64().unwrap();

    // 別の端末が Vault を消し、同じ ID で作り直してアイテムを足した。
    let info = vault_info(&app, &token, "v").await;
    delete_vault(
        &app,
        &token,
        "v",
        info["version"].as_i64(),
        info["sync_cursor"].as_i64(),
    )
    .await;
    let vk2 = create_vault(&app, &c, &token, "v").await;
    let w = create_vault(&app, &c, &token, "w").await;
    for i in 0..5 {
        create_item(&app, &token, &vk2, "v", &format!("b{i}"), "y").await;
        create_item(&app, &token, &w, "w", &format!("c{i}"), "z").await;
    }

    for start in [0, mid] {
        // クライアントの手順：deleted → vaults → items の順に、ページごとに当てる。
        let mut known: std::collections::BTreeMap<String, i64> = Default::default();
        if start == mid {
            known.insert("v".into(), info["generation"].as_i64().unwrap());
        }
        let mut since = start;
        let mut pages = 0;
        loop {
            let res = sync(&app, &token, since).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
            pages += 1;
            for d in res.body["deleted"].as_array().unwrap() {
                if d["item_id"].is_null() {
                    known.remove(d["vault_id"].as_str().unwrap());
                }
            }
            for v in res.body["vaults"].as_array().unwrap() {
                known.insert(
                    v["id"].as_str().unwrap().to_owned(),
                    v["generation"].as_i64().unwrap(),
                );
            }
            for it in res.body["items"].as_array().unwrap() {
                let vault_id = it["vault_id"].as_str().unwrap();
                let generation = known.get(vault_id).copied();
                // アイテムの Vault を、いまの世代（新しい Vault Key）で持っている。
                let current = vault_info(&app, &token, vault_id).await["generation"].as_i64();
                assert_eq!(generation, current, "page {pages}: {vault_id}");
                let key = if vault_id == "w" { &w } else { &vk2 };
                secret_of_item(key, it);
            }
            since = res.body["cursor"].as_i64().unwrap();
            if !res.body["has_more"].as_bool().unwrap() {
                break;
            }
            assert!(pages < 100);
        }
        assert!(pages > 3);
    }
    let _ = vk;
}

/// Vault の一覧も、件数とバイト数の上限でページに分かれ、全件を一度だけたどれる。
#[tokio::test]
async fn vault_list_pages_by_count_and_bytes() {
    for (max_changes, max_bytes) in [(2, usize::MAX), (500, 1)] {
        let app = app_with(Settings {
            page_max_changes: max_changes,
            page_max_bytes: max_bytes,
            ..Settings::for_tests()
        })
        .await;
        let (c, token) = signup(&app, "uma@example.com").await;
        for i in 0..5 {
            create_vault(&app, &c, &token, &format!("v{i}")).await;
        }
        let mut after = 0;
        let mut seen = Vec::new();
        let mut pages = 0;
        loop {
            let res = app
                .call(
                    Method::GET,
                    &format!("/api/v1/vaults?after={after}"),
                    Some(&token),
                    None,
                    None,
                )
                .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
            pages += 1;
            seen.extend(ids(&res.body, "vaults"));
            after = res.body["cursor"].as_i64().unwrap();
            if !res.body["has_more"].as_bool().unwrap() {
                break;
            }
            assert!(pages < 50);
        }
        assert!(
            pages > 2,
            "ページに分かれるはず（{max_changes}, {max_bytes}）"
        );
        seen.sort();
        let expected: Vec<String> = (0..5).map(|i| format!("v{i}")).collect();
        assert_eq!(seen, expected);

        let bad = app
            .call(
                Method::GET,
                "/api/v1/vaults?after=-1",
                Some(&token),
                None,
                None,
            )
            .await;
        assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    }
}

/// 長さや末尾の文字がおかしい Auth Key は 400 で断り、正しい鍵ならログインでき、
/// トークンの応答は JSON で返る。
#[tokio::test]
async fn malformed_auth_keys_are_rejected_and_tokens_come_back_as_json() {
    let app = app().await;
    let c = new_client("vera@example.com");
    register(&app, &c).await;
    let good = c.auth_key_b64.clone();
    let mut bad_tail = good[..good.len() - 1].to_owned();
    bad_tail.push('!');
    for key in [
        bad_tail,
        format!("{good}AAAA"),
        good[..good.len() - 4].to_owned(),
        String::new(),
    ] {
        let res = app
            .call(
                Method::POST,
                "/api/v1/auth/login",
                None,
                None,
                Some(json!({ "email": c.email, "auth_key": key, "device_name": "t" })),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{key}: {}", res.raw);
        assert_eq!(res.body["error"], "invalid_auth_key", "{}", res.raw);
    }
    let tokens = login(&app, &c).await;
    assert!(tokens["access_token"].as_str().unwrap().len() > 40);
    assert!(tokens["refresh_token"].as_str().unwrap().len() > 40);
}

// ---------------------------------------------------------------------------
// 削除記録の保持期間（#15）と KDF の既定の固定（#17）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn expired_tombstones_are_purged_and_old_cursors_get_410() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "tomb@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "old", "x").await;
    create_item(&app, &token, &vk, "v", "new", "y").await;
    create_item(&app, &token, &vk, "v", "live", "z").await;
    // 削除の前に同期した端末のカーソル。
    let before = sync(&app, &token, 0).await.body["cursor"].as_i64().unwrap();
    for id in ["old", "new"] {
        let v = item_version(&app, &token, "v", id).await;
        let res = app
            .call(
                Method::DELETE,
                &format!("/api/v1/vaults/v/items/{id}?purge=true"),
                Some(&token),
                Some(v),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT);
    }
    let old_seq: i64 =
        sqlx::query_scalar("SELECT change_seq FROM tombstones WHERE item_id = 'old'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    // old の削除記録だけを 91 日前のものにする。
    let day = 24 * 60 * 60 * 1000_i64;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ? WHERE item_id = 'old'")
        .bind(91 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    let latest: i64 = sqlx::query_scalar("SELECT sync_seq FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();

    serk_server::run_maintenance(&state).await.unwrap();
    let left: Vec<String> = sqlx::query_scalar("SELECT item_id FROM tombstones")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, vec!["new"]);

    // 消した記録より前のカーソルは 410。全件の取り直し（since=0）は通る。
    let res = sync(&app, &token, before).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);
    assert_eq!(res.body["error"], "cursor_expired");
    let full = sync(&app, &token, 0).await;
    assert_eq!(full.status, StatusCode::OK);
    assert_eq!(ids(&full.body, "items"), vec!["live"]);
    // 消した記録の番号ちょうどからは、残っている削除記録を受け取れる。
    let res = sync(&app, &token, old_seq).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let deleted: Vec<&str> = res.body["deleted"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["item_id"].as_str().unwrap())
        .collect();
    assert_eq!(deleted, vec!["new"]);
    assert_eq!(sync(&app, &token, latest).await.status, StatusCode::OK);

    // 掃除をもう一度流しても、下限は下がらない。
    serk_server::run_maintenance(&state).await.unwrap();
    assert_eq!(sync(&app, &token, before).await.status, StatusCode::GONE);
}

#[tokio::test]
async fn tombstones_are_kept_when_retention_is_off() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            tombstone_retention: None,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "keep@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "a", "x").await;
    let before = sync(&app, &token, 0).await.body["cursor"].as_i64().unwrap();
    let v = item_version(&app, &token, "v", "a").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/a?purge=true",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    sqlx::query("UPDATE tombstones SET deleted_at = 0")
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();
    let res = sync(&app, &token, before).await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body["deleted"].as_array().unwrap().len(), 1);
}

/// KDF の既定を後から変えても、存在しないアカウントへの `kdf-params` の応答は登録済みの
/// アカウントと同じコストのまま（DB に記録した既定を使う）。
#[tokio::test]
async fn changing_the_kdf_default_does_not_reveal_registered_accounts() {
    let pool = db::connect_in_memory().await.unwrap();
    let first = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let app = TestApp {
        router: router(first),
        pool: pool.clone(),
    };
    register(&app, &new_client("early@example.com")).await;

    // 既定を変えて起動し直す。
    let mut changed = Settings::for_tests();
    changed.default_client_kdf.iterations += 1;
    let second = AppState::new(pool.clone(), changed).await.unwrap();
    let app = TestApp {
        router: router(second),
        pool,
    };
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
            .body
        }
    };
    let real = ask("early@example.com").await;
    let ghost = ask("ghost@example.com").await;
    for k in ["memory_kib", "iterations", "parallelism"] {
        assert_eq!(real[k], ghost[k], "{k}");
    }
    // 登録も、記録した既定のコストで受け付ける。
    let c = new_client("late@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(&c)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

/// `has_more` が `false` になるまで差分同期を続ける（応答の継続トークンを次のページで送る）。
/// 途中で 200 以外が返ればその状態を返す。成功したら、最後のカーソル・集めたアイテムの ID・
/// 各ページのカーソルを返す。
async fn sync_all(
    app: &TestApp,
    token: &str,
    since: i64,
) -> Result<(i64, std::collections::BTreeSet<String>, Vec<i64>), StatusCode> {
    sync_all_from(app, token, since, None).await
}

async fn sync_all_from(
    app: &TestApp,
    token: &str,
    since: i64,
    continuation: Option<String>,
) -> Result<(i64, std::collections::BTreeSet<String>, Vec<i64>), StatusCode> {
    let mut since = since;
    let mut continuation = continuation;
    let mut items = std::collections::BTreeSet::new();
    let mut cursors = Vec::new();
    for _ in 0..200 {
        let res = sync_cont(app, token, since, continuation.as_deref()).await;
        if res.status != StatusCode::OK {
            return Err(res.status);
        }
        for d in res.body["deleted"].as_array().unwrap() {
            if let Some(id) = d["item_id"].as_str() {
                items.remove(id);
            }
        }
        for it in res.body["items"].as_array().unwrap() {
            items.insert(it["id"].as_str().unwrap().to_owned());
        }
        since = res.body["cursor"].as_i64().unwrap();
        continuation = continuation_of(&res);
        cursors.push(since);
        if !res.body["has_more"].as_bool().unwrap() {
            return Ok((since, items, cursors));
        }
    }
    panic!("同期が終わらない");
}

/// 削除記録の下限より前に、何ページ分も現存するデータがあっても、全件の取り直しは最後まで
/// 続けられる。古い差分のカーソルと、取り直しのあとに送り直された古いカーソルは 410。
#[tokio::test]
async fn full_sync_spanning_the_tombstone_floor_completes() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "floor@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let expected: std::collections::BTreeSet<String> = (0..6).map(|i| format!("a{i}")).collect();
    for id in &expected {
        create_item(&app, &token, &vk, "v", id, "x").await;
    }
    // この端末は、ここまで同期した（このカーソルは、どのページ分けでもページの境目になる）。
    let (stale, _, _) = sync_all(&app, &token, 0).await.unwrap();

    create_item(&app, &token, &vk, "v", "z", "gone").await;
    let v = item_version(&app, &token, "v", "z").await;
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/z?purge=true",
            Some(&token),
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let day = 24 * 60 * 60 * 1000_i64;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(91 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();
    let floor: i64 = sqlx::query_scalar("SELECT tombstone_floor FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(floor > stale);

    // 古いカーソルは 410。全件の取り直しは、下限より前のカーソルのページを通って最後まで進む。
    assert_eq!(sync(&app, &token, stale).await.status, StatusCode::GONE);
    let (cursor, items, cursors) = sync_all(&app, &token, 0).await.unwrap();
    assert_eq!(items, expected);
    assert!(
        cursors.iter().filter(|c| **c < floor).count() > 2,
        "{cursors:?}"
    );
    assert!(cursor >= floor);
    // 取り直しが途中で失敗して、保存してあった古いカーソルを送り直しても 410。
    assert_eq!(sync(&app, &token, stale).await.status, StatusCode::GONE);

    // 別の端末（別のセッション）は、取り直しを始めていなければ下限より前のカーソルで続けられない。
    // ほかのセッションの継続トークンも使えない。
    let first = sync(&app, &token, 0).await;
    let theirs = continuation_of(&first).expect("継続トークン");
    let next = first.body["cursor"].as_i64().unwrap();
    let other = login(&app, &c).await;
    let other = other["access_token"].as_str().unwrap();
    assert_eq!(sync(&app, other, cursors[1]).await.status, StatusCode::GONE);
    assert_eq!(
        sync_cont(&app, other, next, Some(&theirs)).await.status,
        StatusCode::GONE
    );
    // 取り直しを始めれば、最後まで続けられる。
    let (_, items, _) = sync_all(&app, other, 0).await.unwrap();
    assert_eq!(items, expected);
}

/// 既定の記録が無い DB（この仕組みより前に作った DB）では、登録済みのアカウントのコストを引き継ぐ。
#[tokio::test]
async fn kdf_default_of_an_existing_db_follows_registered_accounts() {
    let pool = db::connect_in_memory().await.unwrap();
    let first = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let app = TestApp {
        router: router(first),
        pool: pool.clone(),
    };
    register(&app, &new_client("before@example.com")).await;
    sqlx::query("DELETE FROM server_settings WHERE key = 'client_kdf_default'")
        .execute(&pool)
        .await
        .unwrap();

    let mut changed = Settings::for_tests();
    changed.default_client_kdf.iterations += 1;
    let second = AppState::new(pool.clone(), changed).await.unwrap();
    assert_eq!(
        second.settings.default_client_kdf,
        Settings::for_tests().default_client_kdf
    );

    // アカウントの無い DB は、起動時の設定を記録する。
    let empty = db::connect_in_memory().await.unwrap();
    let third = AppState::new(empty, changed_settings()).await.unwrap();
    assert_eq!(
        third.settings.default_client_kdf,
        changed_settings().default_client_kdf
    );
}

fn changed_settings() -> Settings {
    let mut s = Settings::for_tests();
    s.default_client_kdf.iterations += 1;
    s
}

/// 同じセッションで 2 つの同期が並んでも、全件の取り直しの継続トークンは、古い差分のカーソルを
/// 通さない。古いカーソルが、取り直しの続きの位置とちょうど同じ値でも 410（#50）。トークンは
/// 使ったら消え、期限を過ぎたものも、位置が合わないものも使えない。
#[tokio::test]
async fn concurrent_full_sync_does_not_let_an_expired_cursor_through() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "twin@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..6 {
        create_item(&app, &token, &vk, "v", &format!("a{i}"), "x").await;
    }
    // 古いキャッシュを持つ同期（B）のカーソル。この先の削除をまだ受け取っていない。
    let (stale, _, _) = sync_all(&app, &token, 0).await.unwrap();
    create_item(&app, &token, &vk, "v", "z", "gone").await;
    let v = item_version(&app, &token, "v", "z").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/z?purge=true",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    let day = 24 * 60 * 60 * 1000_i64;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(91 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();

    // 同期 A が、同じセッションで全件の取り直しを始め、B の古いカーソルと同じ位置まで進む
    // （1 ページに 1 件なので、どの番号もページの境目になる）。
    let mut next = 0;
    let mut cont: Option<String> = None;
    while next != stale {
        let res = sync_cont(&app, &token, next, cont.as_deref()).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        assert_eq!(res.body["has_more"], true);
        next = res.body["cursor"].as_i64().unwrap();
        cont = continuation_of(&res);
        assert!(next <= stale, "{next} > {stale}");
    }
    let cont = cont.expect("継続トークン");
    // 同期 B の古いカーソルは、A の続きの位置と同じ値でも、トークンが無いので 410。
    let res = sync(&app, &token, stale).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);
    assert_eq!(res.body["error"], "cursor_expired");
    // 位置が合わないトークンも 410。
    assert_eq!(
        sync_cont(&app, &token, stale - 1, Some(&cont)).await.status,
        StatusCode::GONE
    );

    // A は続けられ、最後まで進む。
    sync_all_from(&app, &token, next, Some(cont.clone()))
        .await
        .unwrap();
    // 使った継続トークンは、もう一度は使えない。
    assert_eq!(
        sync_cont(&app, &token, next, Some(&cont)).await.status,
        StatusCode::GONE
    );

    // 期限（24 時間）を過ぎた継続トークンも使えない。
    let first = sync(&app, &token, 0).await;
    let next = first.body["cursor"].as_i64().unwrap();
    let cont = continuation_of(&first).expect("継続トークン");
    sqlx::query("UPDATE sync_continuations SET created_at = created_at - ?")
        .bind(day + 1)
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(
        sync_cont(&app, &token, next, Some(&cont)).await.status,
        StatusCode::GONE
    );
}

/// 下限より後のカーソルの応答と、全件の取り直しが下限を越えたあとの応答には、継続トークンが無い。
/// 取り直しの途中で掃除が走って下限が上がると、続きは 410 になる（クライアントは最初から取り直す）。
///
/// 時刻はどれも過去の値に置き、テストの実行の速さで結果が変わらないようにする。
#[tokio::test]
async fn continuation_is_issued_only_below_the_floor_and_dies_with_a_new_purge() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "again@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..4 {
        create_item(&app, &token, &vk, "v", &format!("a{i}"), "x").await;
    }
    // 下限が 0 のあいだは、全件の取り直しでも継続トークンを出さない。
    let first = sync(&app, &token, 0).await;
    assert_eq!(first.body["has_more"], true);
    assert!(first.body["continuation"].is_null(), "{}", first.raw);

    let purge = |id: &'static str| {
        let app = &app;
        let token = &token;
        let vk = &vk;
        async move {
            create_item(app, token, vk, "v", id, "gone").await;
            let v = item_version(app, token, "v", id).await;
            app.call(
                Method::DELETE,
                &format!("/api/v1/vaults/v/items/{id}?purge=true"),
                Some(token),
                Some(v),
                None,
            )
            .await;
        }
    };
    let day = 24 * 60 * 60 * 1000_i64;
    let now = serk_server::db::now_ms();
    let set_deleted_at = |id: &'static str, at: i64| {
        let pool = &app.pool;
        async move {
            sqlx::query("UPDATE tombstones SET deleted_at = ? WHERE item_id = ?")
                .bind(at)
                .bind(id)
                .execute(pool)
                .await
                .unwrap();
        }
    };
    // 1 回目の掃除：200 日前の削除記録を消す（下限の時刻は 200 日前）。
    purge("z1").await;
    set_deleted_at("z1", now - 200 * day).await;
    serk_server::run_maintenance(&state).await.unwrap();

    // 取り直しの 1 ページ目。このトークンの取り直しは 150 日前に始めたことにする。
    let first = sync(&app, &token, 0).await;
    let next = first.body["cursor"].as_i64().unwrap();
    let cont = continuation_of(&first).expect("継続トークン");
    sqlx::query("UPDATE sync_continuations SET full_sync_started_at = ?")
        .bind(now - 150 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    // 2 回目の掃除：91 日前の削除記録を消す。下限の時刻（91 日前）が、取り直しを始めた時刻
    // （150 日前）より後になるので、続きは 410。
    purge("z2").await;
    set_deleted_at("z2", now - 91 * day).await;
    serk_server::run_maintenance(&state).await.unwrap();
    let floor_at: i64 = sqlx::query_scalar("SELECT tombstone_floor_at FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(floor_at, now - 91 * day);
    let res = sync_cont(&app, &token, next, Some(&cont)).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);

    // 最初から取り直せば（今始めるので下限の時刻より後）最後まで進み、下限を越えたあとの
    // ページには継続トークンが無い。
    let floor: i64 = sqlx::query_scalar("SELECT tombstone_floor FROM users")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let mut since = 0;
    let mut cont: Option<String> = None;
    loop {
        let res = sync_cont(&app, &token, since, cont.as_deref()).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        since = res.body["cursor"].as_i64().unwrap();
        cont = continuation_of(&res);
        assert_eq!(
            cont.is_some(),
            res.body["has_more"] == true && since < floor,
            "{}",
            res.raw
        );
        if res.body["has_more"] == false {
            break;
        }
    }
}

/// 継続トークンは、URL のクエリでは受け付けない（アクセスログに残さないため、ヘッダーだけで受ける）。
/// 最初のページを何度取り直しても、未使用の継続トークンはセッションごとに決まった件数しか残らず、
/// 最後に受け取ったトークンは使える。
#[tokio::test]
async fn continuation_is_read_from_the_header_and_capped_per_session() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "cap@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..4 {
        create_item(&app, &token, &vk, "v", &format!("a{i}"), "x").await;
    }
    create_item(&app, &token, &vk, "v", "z", "gone").await;
    let v = item_version(&app, &token, "v", "z").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/z?purge=true",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(91 * 24 * 60 * 60 * 1000_i64)
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();

    // URL のクエリに入れたトークンは見ない。
    let first = sync(&app, &token, 0).await;
    let next = first.body["cursor"].as_i64().unwrap();
    let cont = continuation_of(&first).expect("継続トークン");
    let res = app
        .call(
            Method::GET,
            &format!("/api/v1/sync?since={next}&continuation={cont}"),
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);

    // 最初のページを何度も取り直す（応答が届かなかったなど）。
    let mut last = None;
    for _ in 0..20 {
        let res = sync(&app, &token, 0).await;
        last = continuation_of(&res);
    }
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM sync_continuations")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(
        left <= serk_server::api::sync::MAX_CONTINUATIONS_PER_SESSION,
        "{left}"
    );
    let res = sync_cont(&app, &token, next, last.as_deref()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

/// 同じ継続トークンで 2 つの同期が本当に並んだときも、使えるのは 1 つだけ（1 回は 200、
/// もう 1 回は 410 `cursor_expired`）。トークンの消費は書き込みのトランザクションの中で
/// 1 行だけ消せたかを確かめるので、並んだ要求でも二重に使えない。
#[tokio::test]
async fn concurrent_sync_with_the_same_continuation_consumes_it_once() {
    let dir = std::env::temp_dir().join(format!(
        "serk-continuation-once-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("c.db").display()))
        .await
        .unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "once@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for i in 0..4 {
        create_item(&app, &token, &vk, "v", &format!("a{i}"), "x").await;
    }
    create_item(&app, &token, &vk, "v", "z", "gone").await;
    let v = item_version(&app, &token, "v", "z").await;
    app.call(
        Method::DELETE,
        "/api/v1/vaults/v/items/z?purge=true",
        Some(&token),
        Some(v),
        None,
    )
    .await;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(91 * 24 * 60 * 60 * 1000_i64)
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();

    let first = sync(&app, &token, 0).await;
    let next = first.body["cursor"].as_i64().unwrap();
    let cont = continuation_of(&first).expect("継続トークン");

    // 書き込みのロックを握る。2 つの要求はどちらもトークンを読んでから、書き込みで待つ。
    let hold = db::begin_write(&app.pool).await.unwrap();
    let run = |app: TestApp, token: String, cont: String| {
        tokio::spawn(async move { sync_cont(&app, &token, next, Some(&cont)).await })
    };
    let a = run(app.clone(), token.clone(), cont.clone());
    let b = run(app.clone(), token.clone(), cont);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    hold.rollback().await.unwrap();
    let a = a.await.unwrap();
    let b = b.await.unwrap();

    let statuses = [a.status, b.status];
    assert!(statuses.contains(&StatusCode::OK), "{statuses:?}");
    assert!(statuses.contains(&StatusCode::GONE), "{statuses:?}");
    let gone = if a.status == StatusCode::GONE { a } else { b };
    assert_eq!(gone.body["error"], "cursor_expired");
    app.pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------
// Vault Key のローテーション（ADR 0013）
// ---------------------------------------------------------------------------

fn strs(v: &Value, key: &str) -> Vec<String> {
    v[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

/// ローテーションを始める（新しい鍵を作り、世代 `epoch` でラップする）。
async fn begin_rotation(
    app: &TestApp,
    c: &Client,
    token: &str,
    vault_id: &str,
    epoch: u64,
) -> (SymmetricKey, Res) {
    let new_vk = generate_vault_key().unwrap();
    let wrapped = wrap_vault_key(&c.master_key, vault_id, epoch, &new_vk).unwrap();
    let meta = encrypt_vault_metadata(
        &new_vk,
        vault_id,
        &VaultMetadata {
            name: format!("{vault_id} name"),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        },
    )
    .unwrap();
    let version = vault_info(app, token, vault_id).await["version"].as_i64();
    let res = app
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/rotation"),
            Some(token),
            version,
            Some(json!({
                "key_epoch": epoch,
                "wrapped_key": wrapped.to_string(),
                "encrypted_metadata": meta.to_string(),
            })),
        )
        .await;
    (new_vk, res)
}

/// 保留中のローテーションの ID。
async fn rotation_id(app: &TestApp, token: &str, vault_id: &str) -> Value {
    app.call(
        Method::GET,
        &format!("/api/v1/vaults/{vault_id}/rotation"),
        Some(token),
        None,
        None,
    )
    .await
    .body["rotation_id"]
        .as_str()
        // 保留中のものが無いときは、どれにも当たらない ID を送る。
        .map_or_else(|| json!("rot_none"), |id| json!(id))
}

/// アイテムの現行と履歴を、古い鍵で復号して新しい鍵で暗号化し直し、かけらとして送る。
async fn stage_item(
    app: &TestApp,
    token: &str,
    old: &SymmetricKey,
    new: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
) -> Res {
    let uri = format!("/api/v1/vaults/{vault_id}/items/{item_id}");
    let item = app
        .call(Method::GET, &uri, Some(token), None, None)
        .await
        .body;
    let revision = item["revision"].as_u64().unwrap();
    let env: Envelope = item["encrypted_payload"].as_str().unwrap().parse().unwrap();
    let payload = decrypt_item(old, vault_id, item_id, revision, &env).unwrap();
    let mut pieces = vec![json!({
        "id": item_id,
        "version": item["version"],
        "encrypted_payload": encrypt_item(new, vault_id, item_id, revision, &payload)
            .unwrap()
            .to_string(),
    })];
    let revs = app
        .call(
            Method::GET,
            &format!("{uri}/revisions"),
            Some(token),
            None,
            None,
        )
        .await;
    for r in revs.body["revisions"].as_array().unwrap() {
        let n = r["revision_number"].as_u64().unwrap();
        let env: Envelope = r["encrypted_payload"].as_str().unwrap().parse().unwrap();
        let p = decrypt_item_revision(old, vault_id, item_id, n, &env).unwrap();
        pieces.push(json!({
            "id": item_id,
            "version": item["version"],
            "revision_number": n,
            "encrypted_payload": encrypt_item_revision(new, vault_id, item_id, n, &p)
                .unwrap()
                .to_string(),
        }));
    }
    let rid = rotation_id(app, token, vault_id).await;
    app.call(
        Method::PUT,
        &format!("/api/v1/vaults/{vault_id}/rotation/items"),
        Some(token),
        None,
        Some(json!({ "rotation_id": rid, "pieces": pieces })),
    )
    .await
}

async fn commit_rotation(app: &TestApp, token: &str, vault_id: &str) -> Res {
    let rid = rotation_id(app, token, vault_id).await;
    commit_rotation_as(app, token, vault_id, &rid).await
}

async fn commit_rotation_as(app: &TestApp, token: &str, vault_id: &str, rid: &Value) -> Res {
    let version = vault_info(app, token, vault_id).await["version"].as_i64();
    app.call(
        Method::POST,
        &format!("/api/v1/vaults/{vault_id}/rotation/commit"),
        Some(token),
        version,
        Some(json!({ "rotation_id": rid })),
    )
    .await
}

#[tokio::test]
async fn rotation_replaces_items_history_and_key_at_once() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &old, "v", "a", "a1").await;
    let v = create_item(&app, &token, &old, "v", "b", "b1").await.body["version"]
        .as_i64()
        .unwrap();
    put_item(&app, &token, &old, "v", "b", Some(v), "b2").await;
    let c3 = create_item(&app, &token, &old, "v", "c", "c1").await;
    // ゴミ箱のアイテムも暗号化し直す。
    let trashed = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/c",
            Some(&token),
            c3.body["version"].as_i64(),
            None,
        )
        .await;
    assert_eq!(trashed.status, StatusCode::OK);
    let before = vault_info(&app, &token, "v").await;
    assert_eq!(before["key_epoch"], 1);

    // 世代を飛ばしては始められない。
    let (_, res) = begin_rotation(&app, &c, &token, "v", 3).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "vault_key_changed");

    let (new, res) = begin_rotation(&app, &c, &token, "v", 2).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(strs(&res.body, "missing").len(), 3);
    // 始めただけでは何も変わらない。
    assert_eq!(vault_info(&app, &token, "v").await["key_epoch"], 1);

    for id in ["a", "b"] {
        let res = stage_item(&app, &token, &old, &new, "v", id).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        assert!(res.body["stale"].as_array().unwrap().is_empty());
    }
    // そろっていなければ切り替えない。足りないアイテムを返す。
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "rotation_incomplete");
    assert_eq!(strs(&res.body, "missing"), ["c"]);
    assert_eq!(vault_info(&app, &token, "v").await["key_epoch"], 1);

    // 途中から続ける端末は、保留中の鍵と足りないアイテムを取れる。
    let status = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(status.body["key_epoch"], 2);
    assert_eq!(strs(&status.body, "missing"), ["c"]);
    let pending: Envelope = status.body["wrapped_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_vault_key(&c.master_key, "v", 2, &pending).unwrap(),
        new
    );

    stage_item(&app, &token, &old, &new, "v", "c").await;
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["key_epoch"], 2);
    assert_eq!(res.body["generation"], before["generation"]);

    // ラップ済み鍵・アイテム・履歴は新しい鍵の暗号文だけになる。
    let wrapped: Envelope = res.body["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key(&c.master_key, "v", 2, &wrapped).unwrap(),
        new
    );
    assert!(unwrap_vault_key(&c.master_key, "v", 1, &wrapped).is_err());
    let list = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items?include_deleted=true",
            Some(&token),
            None,
            None,
        )
        .await;
    let items = list.body["items"].as_array().unwrap();
    assert_eq!(items.len(), 3);
    let vault_seq = res.body["sync_cursor"].as_i64().unwrap();
    for it in items {
        let n = it["revision"].as_u64().unwrap();
        let env: Envelope = it["encrypted_payload"].as_str().unwrap().parse().unwrap();
        let id = it["id"].as_str().unwrap();
        assert!(decrypt_item(&new, "v", id, n, &env).is_ok(), "{id}");
        assert!(decrypt_item(&old, "v", id, n, &env).is_err(), "{id}");
        // 中身は変わらないので版番号はそのまま。同期の変更番号は Vault の行より前に進む。
        assert!(it["version"].as_i64().unwrap() < vault_seq);
        assert!(it["version"].as_i64().unwrap() > before["sync_cursor"].as_i64().unwrap());
    }
    assert_eq!(secret_of_item(&new, &items[1]), "b2");
    let revs = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/b/revisions",
            Some(&token),
            None,
            None,
        )
        .await;
    let r = &revs.body["revisions"][0];
    let env: Envelope = r["encrypted_payload"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        decrypt_item_revision(&new, "v", "b", 1, &env)
            .unwrap()
            .field("", "TOKEN")
            .unwrap()
            .value,
        "b1"
    );
    assert!(decrypt_item_revision(&old, "v", "b", 1, &env).is_err());
    let meta: Envelope = res.body["encrypted_metadata"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(decrypt_vault_metadata(&new, "v", &meta).is_ok());

    // 差分同期で、暗号化し直したアイテムと、最後に新しいラップ済み鍵が届く。
    let page = sync(&app, &token, before["sync_cursor"].as_i64().unwrap()).await;
    assert_eq!(ids(&page.body, "items").len(), 3);
    assert_eq!(page.body["vaults"][0]["key_epoch"], 2);
    // 保留中のローテーションは消える。
    let status = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(status.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn rotation_needs_the_current_version_of_every_item() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate2@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    let v1 = create_item(&app, &token, &old, "v", "a", "a1").await.body["version"]
        .as_i64()
        .unwrap();
    let (new, _) = begin_rotation(&app, &c, &token, "v", 2).await;
    stage_item(&app, &token, &old, &new, "v", "a").await;

    // 送ったあとにアイテムが変わった（ほかの端末が古い鍵で更新した）。
    put_item(&app, &token, &old, "v", "a", Some(v1), "a2").await;
    // 古い version のかけらは残さない。
    let rid = rotation_id(&app, &token, "v").await;
    let res = app
        .call(
            Method::PUT,
            "/api/v1/vaults/v/rotation/items",
            Some(&token),
            None,
            Some(json!({ "rotation_id": rid, "pieces": [{
                "id": "a", "version": v1,
                "encrypted_payload": encrypt_item(&new, "v", "a", 1, &payload("t", "a1"))
                    .unwrap().to_string(),
            }] })),
        )
        .await;
    assert_eq!(strs(&res.body, "stale"), ["a"]);
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.body["error"], "rotation_incomplete");
    assert_eq!(strs(&res.body, "missing"), ["a"]);

    // 送り直せば切り替えられる。
    stage_item(&app, &token, &old, &new, "v", "a").await;
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let item = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(secret_of_item(&new, &item.body), "a2");
}

#[tokio::test]
async fn old_key_epoch_writes_are_refused_after_rotation() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate3@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    let v1 = create_item(&app, &token, &old, "v", "a", "a1").await.body["version"]
        .as_i64()
        .unwrap();
    let (new, _) = begin_rotation(&app, &c, &token, "v", 2).await;
    // 保留中のあいだは、今の（古い）鍵で読み書きを続けられる。
    let res = put_item(&app, &token, &old, "v", "a", Some(v1), "a2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    stage_item(&app, &token, &old, &new, "v", "a").await;
    assert_eq!(
        commit_rotation(&app, &token, "v").await.status,
        StatusCode::OK
    );

    // 切り替えたあと、古い鍵の世代で暗号化した書き込みは断る。
    let generation = vault_info(&app, &token, "v").await["generation"].clone();
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items",
            Some(&token),
            None,
            Some(json!({
                "id": "b",
                "encrypted_payload": encrypt_item(&old, "v", "b", 1, &payload("t", "x"))
                    .unwrap().to_string(),
                "revision": 1,
                "vault_generation": generation,
                "key_epoch": 1,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "vault_key_changed");
    let item = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            None,
            None,
        )
        .await;
    let res = app
        .call(
            Method::PUT,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            item.body["version"].as_i64(),
            Some(json!({
                "encrypted_payload": encrypt_item(&old, "v", "a", 3, &payload("t", "x"))
                    .unwrap().to_string(),
                "revision": 3,
                "encrypted_revision": encrypt_item_revision(&old, "v", "a", 2, &payload("t", "a2"))
                    .unwrap().to_string(),
                "key_epoch": 1,
            })),
        )
        .await;
    assert_eq!(res.body["error"], "vault_key_changed");
    let vault = vault_info(&app, &token, "v").await;
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            vault["version"].as_i64(),
            Some(json!({ "encrypted_metadata": vault["encrypted_metadata"], "key_epoch": 1 })),
        )
        .await;
    assert_eq!(res.body["error"], "vault_key_changed");
    drop(new);
}

#[tokio::test]
async fn rotation_can_be_aborted_restarted_and_goes_stale_on_metadata_changes() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate4@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &old, "v", "a", "a1").await;
    let (new, _) = begin_rotation(&app, &c, &token, "v", 2).await;
    stage_item(&app, &token, &old, &new, "v", "a").await;
    // 始め直すと、前の鍵で送ったかけらは消える。
    let (new2, res) = begin_rotation(&app, &c, &token, "v", 2).await;
    assert_eq!(strs(&res.body, "missing"), ["a"]);
    // 取りやめると何も残らない。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.body["error"], "no_rotation");
    let res = stage_item(&app, &token, &old, &new2, "v", "a").await;
    assert_eq!(res.body["error"], "no_rotation");

    // 始めたあとにメタデータが変わったら、切り替えずに始め直させる。
    let (new3, _) = begin_rotation(&app, &c, &token, "v", 2).await;
    stage_item(&app, &token, &old, &new3, "v", "a").await;
    let vault = vault_info(&app, &token, "v").await;
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/v",
            Some(&token),
            vault["version"].as_i64(),
            Some(json!({ "encrypted_metadata": vault["encrypted_metadata"], "key_epoch": 1 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "rotation_stale");
    assert_eq!(vault_info(&app, &token, "v").await["key_epoch"], 1);
}

/// 2 つの端末が同時にローテーションを始めても、先に始めた端末の暗号文を、あとから始めた端末の
/// 鍵で切り替えない（ローテーションの ID で照合する）。
#[tokio::test]
async fn rotation_pieces_and_commit_are_bound_to_the_rotation_id() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate5@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &old, "v", "a", "a1").await;
    // 端末 A が始め、端末 B が始め直す（同じ Vault の version から）。
    let (key_a, res_a) = begin_rotation(&app, &c, &token, "v", 2).await;
    let rid_a = res_a.body["rotation_id"].clone();
    let (key_b, res_b) = begin_rotation(&app, &c, &token, "v", 2).await;
    let rid_b = res_b.body["rotation_id"].clone();
    assert!(rid_a.as_str().unwrap().starts_with("rot_"));
    assert_ne!(rid_a, rid_b);

    // A の鍵で暗号化したかけらは、A の ID では受け付けない（B の鍵と取り違えない）。
    let item = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            None,
            None,
        )
        .await;
    let piece = json!({
        "id": "a",
        "version": item.body["version"],
        "encrypted_payload": encrypt_item(&key_a, "v", "a", 1, &payload("t", "a1"))
            .unwrap().to_string(),
    });
    let res = app
        .call(
            Method::PUT,
            "/api/v1/vaults/v/rotation/items",
            Some(&token),
            None,
            Some(json!({ "rotation_id": rid_a, "pieces": [piece] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "rotation_changed");
    stage_item(&app, &token, &old, &key_b, "v", "a").await;
    let res = commit_rotation_as(&app, &token, "v", &rid_a).await;
    assert_eq!(res.body["error"], "rotation_changed");

    // B は切り替えられ、アイテムは B の鍵で読める。
    let res = commit_rotation_as(&app, &token, "v", &rid_b).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let item = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(secret_of_item(&key_b, &item.body), "a1");
}

/// 無い版の履歴のかけらは残さない。
#[tokio::test]
async fn rotation_does_not_keep_pieces_of_missing_revisions() {
    let app = app().await;
    let (c, token) = signup(&app, "rotate6@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    let v = create_item(&app, &token, &old, "v", "a", "a1").await.body["version"].clone();
    let (new, res) = begin_rotation(&app, &c, &token, "v", 2).await;
    let res = app
        .call(
            Method::PUT,
            "/api/v1/vaults/v/rotation/items",
            Some(&token),
            None,
            Some(json!({ "rotation_id": res.body["rotation_id"], "pieces": [{
                "id": "a", "version": v, "revision_number": 99,
                "encrypted_payload": encrypt_item_revision(&new, "v", "a", 99, &payload("t", "x"))
                    .unwrap().to_string(),
            }] })),
        )
        .await;
    assert_eq!(strs(&res.body, "stale"), ["a"]);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM vault_rotation_revisions")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[tokio::test]
async fn pruned_revisions_also_drop_their_staged_rotation_pieces() {
    let app = app_with(Settings {
        item_revision_limit: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "rotate7@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    let mut version = create_item(&app, &token, &old, "v", "a", "a1").await.body["version"]
        .as_i64()
        .unwrap();
    for n in 2..=3 {
        version = put_item(
            &app,
            &token,
            &old,
            "v",
            "a",
            Some(version),
            &format!("a{n}"),
        )
        .await
        .body["version"]
            .as_i64()
            .unwrap();
    }
    // 履歴は版 2・1。保留中のローテーションに、2 つとも暗号化し直して残す。
    let (new, _) = begin_rotation(&app, &c, &token, "v", 2).await;
    assert_eq!(
        stage_item(&app, &token, &old, &new, "v", "a").await.status,
        StatusCode::OK
    );
    let staged = || async {
        let rows: Vec<i64> = sqlx::query_scalar(
            "SELECT revision_number FROM vault_rotation_revisions ORDER BY revision_number",
        )
        .fetch_all(&app.pool)
        .await
        .unwrap();
        rows
    };
    assert_eq!(staged().await, [1, 2]);
    // 保留したまま編集を 2 回すると、保持の上限（2）を超えた版 1・2 の履歴が消える。
    for n in 4..=5 {
        version = put_item(
            &app,
            &token,
            &old,
            "v",
            "a",
            Some(version),
            &format!("a{n}"),
        )
        .await
        .body["version"]
            .as_i64()
            .unwrap();
    }
    // 消えた履歴の一時保存も一緒に消える（残っている履歴は版 4・3 で、その一時保存はまだ無い）。
    assert_eq!(staged().await, Vec::<i64>::new());
}

#[tokio::test]
async fn revisions_can_be_paged() {
    let app = app().await;
    let (c, token) = signup(&app, "pages@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let mut version = create_item(&app, &token, &vk, "v", "i", "s1").await.body["version"]
        .as_i64()
        .unwrap();
    for n in 2..=6 {
        version = put_item(&app, &token, &vk, "v", "i", Some(version), &format!("s{n}"))
            .await
            .body["version"]
            .as_i64()
            .unwrap();
    }
    let page = |q: String| {
        let app = &app;
        let token = &token;
        async move {
            app.call(
                Method::GET,
                &format!("/api/v1/vaults/v/items/i/revisions{q}"),
                Some(token),
                None,
                None,
            )
            .await
        }
    };
    let numbers = |res: &Res| -> Vec<i64> {
        res.body["revisions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["revision_number"].as_i64().unwrap())
            .collect()
    };
    // 履歴は版 5〜1。2 件ずつ取る。
    let first = page("?limit=2".into()).await;
    assert_eq!(numbers(&first), [5, 4]);
    assert_eq!(first.body["has_more"], json!(true));
    let second = page("?limit=2&before=4".into()).await;
    assert_eq!(numbers(&second), [3, 2]);
    assert_eq!(second.body["has_more"], json!(true));
    let last = page("?limit=2&before=2".into()).await;
    assert_eq!(numbers(&last), [1]);
    assert_eq!(last.body["has_more"], json!(false));
    // `limit` が無ければ今までどおりすべて。
    let all = page(String::new()).await;
    assert_eq!(numbers(&all), [5, 4, 3, 2, 1]);
    assert_eq!(all.body["has_more"], json!(false));
    // 上限を超える `limit` と 0 は断る。
    assert_eq!(
        page("?limit=0".into()).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        page("?limit=101".into()).await.status,
        StatusCode::BAD_REQUEST
    );
}

// ---------------------------------------------------------------------------
// 拡張用のセッション（ADR 0014 の 2、#109）
// ---------------------------------------------------------------------------

/// 拡張用のセッションを発行する。
async fn issue_extension(
    app: &TestApp,
    token: &str,
    vault_ids: &[&str],
    replaces: Option<&str>,
) -> Res {
    let mut body = json!({ "vault_ids": vault_ids, "device_name": "chrome" });
    if let Some(old) = replaces {
        body["replaces"] = json!(old);
    }
    app.call(
        Method::POST,
        "/api/v1/auth/extension-sessions",
        Some(token),
        None,
        Some(body),
    )
    .await
}

/// Vault で絞った差分同期を、`has_more` が `false` になるまで呼ぶ。
/// 戻り値は、届いた Vault・アイテム・削除の記録の ID（削除の記録は `vault/item`）。
async fn sync_filtered_all(
    app: &TestApp,
    token: &str,
    filter: &str,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let (mut vaults, mut items, mut deleted) = (Vec::new(), Vec::new(), Vec::new());
    let mut since = 0;
    let mut continuation: Option<String> = None;
    loop {
        let mut req = Request::builder()
            .method(Method::GET)
            .uri(format!("/api/v1/sync?since={since}&vault_ids={filter}"))
            .header(header::AUTHORIZATION, format!("Bearer {token}"));
        if let Some(c) = &continuation {
            req = req.header("x-serk-sync-continuation", c);
        }
        let res = app.send(req.body(Body::empty()).unwrap()).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        vaults.extend(ids(&res.body, "vaults"));
        items.extend(ids(&res.body, "items"));
        for d in res.body["deleted"].as_array().unwrap() {
            deleted.push(format!(
                "{}/{}",
                d["vault_id"].as_str().unwrap(),
                d["item_id"].as_str().unwrap_or("")
            ));
        }
        since = res.body["cursor"].as_i64().unwrap();
        continuation = continuation_of(&res);
        if !res.body["has_more"].as_bool().unwrap() {
            break;
        }
    }
    vaults.sort();
    vaults.dedup();
    items.sort();
    deleted.sort();
    (vaults, items, deleted)
}

/// 拡張用のセッションは、範囲の Vault の読み取り・絞った差分同期・`master-kdf` の読み取り・
/// ログアウトだけに使える。ほかの route は 403。リフレッシュしても範囲は変わらない。
#[tokio::test]
async fn extension_session_is_limited_to_its_vaults_and_read_routes() {
    let app = app().await;
    let (c, token) = signup(&app, "ext@example.com").await;
    let vk_a = create_vault(&app, &c, &token, "a").await;
    let vk_b = create_vault(&app, &c, &token, "b").await;
    create_item(&app, &token, &vk_a, "a", "ia", "x").await;
    create_item(&app, &token, &vk_b, "b", "ib", "y").await;

    let issued = issue_extension(&app, &token, &["a"], None).await;
    assert_eq!(issued.status, StatusCode::CREATED, "{}", issued.raw);
    let ext = issued.body["access_token"].as_str().unwrap().to_owned();
    let ext_refresh = issued.body["refresh_token"].as_str().unwrap().to_owned();

    let check = |token: String| {
        let app = &app;
        async move {
            let get = |uri: &'static str| {
                let token = token.clone();
                async move {
                    app.call(Method::GET, uri, Some(&token), None, None)
                        .await
                        .status
                }
            };
            assert_eq!(get("/api/v1/vaults/a").await, StatusCode::OK);
            assert_eq!(get("/api/v1/account/master-kdf").await, StatusCode::OK);
            assert_eq!(get("/api/v1/sync?vault_ids=a").await, StatusCode::OK);
            for uri in [
                "/api/v1/vaults/b",
                "/api/v1/vaults",
                "/api/v1/vaults/a/items",
                "/api/v1/vaults/a/items/ia",
                "/api/v1/vaults/a/items/ia/revisions",
                "/api/v1/vaults/a/rotation",
                "/api/v1/sync",
                "/api/v1/sync?vault_ids=a,b",
                "/api/v1/sync?vault_ids=b",
                "/api/v1/auth/sessions",
                "/api/v1/account/passkeys",
                "/api/v1/account/recovery-codes",
            ] {
                assert_eq!(get(uri).await, StatusCode::FORBIDDEN, "{uri}");
            }
            for (method, uri) in [
                (Method::DELETE, "/api/v1/vaults/a"),
                (Method::PATCH, "/api/v1/vaults/a"),
                (Method::POST, "/api/v1/vaults"),
                (Method::POST, "/api/v1/vaults/a/items"),
                (Method::PUT, "/api/v1/vaults/a/items/ia"),
                (Method::DELETE, "/api/v1/vaults/a/items/ia"),
                (Method::POST, "/api/v1/vaults/a/items/ia/restore"),
                (Method::POST, "/api/v1/vaults/a/rotation"),
                (Method::POST, "/api/v1/account/master-kdf"),
                (Method::DELETE, "/api/v1/account/master-kdf/staged-vaults"),
                (Method::POST, "/api/v1/auth/extension-sessions"),
                (Method::DELETE, "/api/v1/auth/sessions/whatever"),
                (Method::POST, "/api/v1/account/passkeys"),
                (
                    Method::POST,
                    "/api/v1/account/passkeys/registration/options",
                ),
                (Method::PATCH, "/api/v1/account/passkeys/1"),
                (Method::DELETE, "/api/v1/account/passkeys/1"),
                (Method::POST, "/api/v1/account/step-up/options"),
                (Method::POST, "/api/v1/account/step-up"),
                (Method::POST, "/api/v1/account/recovery-codes"),
            ] {
                let res = app
                    .call(method.clone(), uri, Some(&token), Some(1), Some(json!({})))
                    .await;
                assert_eq!(res.status, StatusCode::FORBIDDEN, "{method} {uri}");
            }
        }
    };
    check(ext.clone()).await;

    // 範囲の Vault に絞った差分同期には、範囲の Vault とアイテムだけが入る。
    let (vaults, items, _) = sync_filtered_all(&app, &ext, "a").await;
    assert_eq!(vaults, ["a"]);
    assert_eq!(items, ["ia"]);
    // 範囲の外の操作は、断られて何も変わっていない。
    assert_eq!(vault_info(&app, &token, "b").await["id"], "b");

    // リフレッシュで発行し直したトークンも、同じ範囲だけに使える。
    let refreshed = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            None,
            Some(json!({ "refresh_token": ext_refresh })),
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.raw);
    let ext2 = refreshed.body["access_token"].as_str().unwrap().to_owned();
    check(ext2.clone()).await;

    // セッションの一覧に、拡張用のセッションとして出る。
    let list = app
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(&token),
            None,
            None,
        )
        .await;
    let kinds: Vec<&str> = list.body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["full", "extension"]);

    // 自分のログアウトはできる。
    let res = app
        .call(Method::POST, "/api/v1/auth/logout", Some(&ext2), None, None)
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = app
        .call(Method::GET, "/api/v1/vaults/a", Some(&ext2), None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

/// 発行し直すときに `replaces` を付けると、古い拡張用のセッションは同じ要求で失効する。
/// 普通のセッションや、無い Vault を指すと何も発行しない。
#[tokio::test]
async fn reissuing_an_extension_session_revokes_the_old_one() {
    let app = app().await;
    let (c, token) = signup(&app, "reissue@example.com").await;
    create_vault(&app, &c, &token, "a").await;
    create_vault(&app, &c, &token, "b").await;
    let count = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM sessions WHERE kind = 'extension' AND revoked_at IS NULL",
        )
        .fetch_one(&app.pool)
        .await
        .unwrap()
    };

    let old = issue_extension(&app, &token, &["a"], None).await;
    assert_eq!(old.status, StatusCode::CREATED, "{}", old.raw);
    let old_id = old.body["session_id"].as_str().unwrap();
    let old_access = old.body["access_token"].as_str().unwrap();
    let old_refresh = old.body["refresh_token"].as_str().unwrap();

    // 無い Vault、空の範囲、普通のセッションの置き換えは断り、古いセッションも残る。
    let res = issue_extension(&app, &token, &["a", "nope"], Some(old_id)).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let res = issue_extension(&app, &token, &[], Some(old_id)).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    let full_id: String = sqlx::query_scalar("SELECT id FROM sessions WHERE kind = 'full'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let res = issue_extension(&app, &token, &["b"], Some(&full_id)).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(count().await, 1);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/a",
            Some(old_access),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);

    // 範囲を変えて発行し直すと、古いセッションはアクセストークンもリフレッシュトークンも使えない。
    let new = issue_extension(&app, &token, &["b"], Some(old_id)).await;
    assert_eq!(new.status, StatusCode::CREATED, "{}", new.raw);
    assert_eq!(count().await, 1);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/a",
            Some(old_access),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            None,
            Some(json!({ "refresh_token": old_refresh })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let new_access = new.body["access_token"].as_str().unwrap();
    for (uri, status) in [
        ("/api/v1/vaults/b", StatusCode::OK),
        ("/api/v1/vaults/a", StatusCode::FORBIDDEN),
    ] {
        let res = app
            .call(Method::GET, uri, Some(new_access), None, None)
            .await;
        assert_eq!(res.status, status, "{uri}");
    }

    // 拡張用のセッションは、ほかの端末（普通のセッション）から失効できる。
    let new_id = new.body["session_id"].as_str().unwrap();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{new_id}"),
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(count().await, 0);
}

/// 差分同期を Vault で絞ると、その Vault の行・アイテム・削除の記録だけが届く。絞らない同期は
/// 今までどおり全 Vault を返す。
#[tokio::test]
async fn sync_can_be_filtered_by_vault() {
    let app = app().await;
    let (c, token) = signup(&app, "filter@example.com").await;
    let vk_a = create_vault(&app, &c, &token, "a").await;
    let vk_b = create_vault(&app, &c, &token, "b").await;
    create_vault(&app, &c, &token, "gone").await;
    for (vk, vault, item) in [
        (&vk_a, "a", "a1"),
        (&vk_a, "a", "a2"),
        (&vk_b, "b", "b1"),
        (&vk_b, "b", "b2"),
    ] {
        create_item(&app, &token, vk, vault, item, "x").await;
    }
    for (vault, item) in [("a", "a2"), ("b", "b1")] {
        let v = item_version(&app, &token, vault, item).await;
        let res = app
            .call(
                Method::DELETE,
                &format!("/api/v1/vaults/{vault}/items/{item}?purge=true"),
                Some(&token),
                Some(v),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    }
    let gone = vault_info(&app, &token, "gone").await;
    let res = delete_vault(
        &app,
        &token,
        "gone",
        gone["version"].as_i64(),
        gone["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);

    let (vaults, items, deleted) = sync_filtered_all(&app, &token, "a,gone").await;
    assert_eq!(vaults, ["a"]);
    assert_eq!(items, ["a1"]);
    assert_eq!(deleted, ["a/a2", "gone/"]);

    // 絞らない同期は、全 Vault を返す。
    let all = sync(&app, &token, 0).await;
    let mut vaults = ids(&all.body, "vaults");
    vaults.sort();
    assert_eq!(vaults, ["a", "b"]);
    let mut items = ids(&all.body, "items");
    items.sort();
    assert_eq!(items, ["a1", "b2"]);
    assert_eq!(all.body["deleted"].as_array().unwrap().len(), 3);

    // 重なりは 1 件にまとめてから上限と照らす。
    let dup = vec!["a"; 150].join(",");
    let res = app
        .call(
            Method::GET,
            &format!("/api/v1/sync?vault_ids={dup}"),
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let many: Vec<String> = (0..101).map(|i| format!("v{i}")).collect();
    for bad in ["", "a,", "a/b", &many.join(",")] {
        let res = app
            .call(
                Method::GET,
                &format!("/api/v1/sync?vault_ids={bad}"),
                Some(&token),
                None,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

/// 範囲の Vault を消して同じ ID で作り直した Vault は、拡張用のセッションの範囲に入らない。
/// 消したことは、絞った差分同期の削除の記録で届く。
#[tokio::test]
async fn recreated_vault_is_outside_the_extension_scope() {
    let app = app().await;
    let (c, token) = signup(&app, "recreate@example.com").await;
    create_vault(&app, &c, &token, "a").await;
    let issued = issue_extension(&app, &token, &["a"], None).await;
    let ext = issued.body["access_token"].as_str().unwrap().to_owned();

    let a = vault_info(&app, &token, "a").await;
    let res = delete_vault(
        &app,
        &token,
        "a",
        a["version"].as_i64(),
        a["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let vk = create_vault(&app, &c, &token, "a").await;
    create_item(&app, &token, &vk, "a", "new", "z").await;

    let res = app
        .call(Method::GET, "/api/v1/vaults/a", Some(&ext), None, None)
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let (vaults, items, deleted) = sync_filtered_all(&app, &ext, "a").await;
    assert!(vaults.is_empty(), "{vaults:?}");
    assert!(items.is_empty(), "{items:?}");
    assert_eq!(deleted, ["a/"]);
}

/// 全件の取り直しの継続トークンは、取り直しを始めたときの絞りでだけ使える。
#[tokio::test]
async fn continuation_is_bound_to_the_vault_filter() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            tombstone_retention: Some(std::time::Duration::from_secs(90 * 24 * 60 * 60)),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool,
    };
    let (c, token) = signup(&app, "contfilter@example.com").await;
    let vk = create_vault(&app, &c, &token, "a").await;
    create_vault(&app, &c, &token, "b").await;
    for id in ["a1", "a2", "a3"] {
        create_item(&app, &token, &vk, "a", id, "x").await;
    }
    create_item(&app, &token, &vk, "a", "z", "gone").await;
    let v = item_version(&app, &token, "a", "z").await;
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/a/items/z?purge=true",
            Some(&token),
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let day = 24 * 60 * 60 * 1000_i64;
    sqlx::query("UPDATE tombstones SET deleted_at = deleted_at - ?")
        .bind(91 * day)
        .execute(&app.pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();

    let first = app
        .call(
            Method::GET,
            "/api/v1/sync?since=0&vault_ids=a",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.raw);
    let cont = continuation_of(&first).expect("継続トークン");
    let next = first.body["cursor"].as_i64().unwrap();
    let send = |uri: String, cont: String| {
        let req = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("x-serk-sync-continuation", cont)
            .body(Body::empty())
            .unwrap();
        app.send(req)
    };
    // 絞らない同期と、別の絞りには使えない。
    for uri in [
        format!("/api/v1/sync?since={next}"),
        format!("/api/v1/sync?since={next}&vault_ids=a,b"),
    ] {
        assert_eq!(
            send(uri.clone(), cont.clone()).await.status,
            StatusCode::GONE,
            "{uri}"
        );
    }
    // 同じ絞りなら続けられる。
    let res = send(format!("/api/v1/sync?since={next}&vault_ids=a"), cont).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

/// 他人の拡張用のセッションの ID を `replaces` に入れても、そのセッションは失効しない。
#[tokio::test]
async fn replaces_does_not_touch_other_users_sessions() {
    let app = app().await;
    let (c1, t1) = signup(&app, "one@example.com").await;
    let (c2, t2) = signup(&app, "two@example.com").await;
    create_vault(&app, &c1, &t1, "a").await;
    create_vault(&app, &c2, &t2, "b").await;
    let theirs = issue_extension(&app, &t2, &["b"], None).await;
    let their_id = theirs.body["session_id"].as_str().unwrap();
    let their_access = theirs.body["access_token"].as_str().unwrap();
    let mine = issue_extension(&app, &t1, &["a"], Some(their_id)).await;
    assert_eq!(mine.status, StatusCode::CREATED, "{}", mine.raw);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/b",
            Some(their_access),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 自分の範囲に入れたつもりでも、他人の Vault の ID は無いものとして断る。
    let res = issue_extension(&app, &t1, &["b"], None).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
}

/// HEAD は GET の route に回るが、拡張用のセッションの一覧には無いので断る。
#[tokio::test]
async fn extension_session_rejects_head() {
    let app = app().await;
    let (c, token) = signup(&app, "head@example.com").await;
    create_vault(&app, &c, &token, "a").await;
    let ext = issue_extension(&app, &token, &["a"], None).await;
    let ext = ext.body["access_token"].as_str().unwrap();
    let res = app
        .call(Method::HEAD, "/api/v1/vaults/a", Some(ext), None, None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
}

/// Vault で絞った差分同期を 1 件ずつのページで取っても、絞りの Vault の変更を取りこぼさず、
/// ほかの Vault の変更は入らない（2 つの Vault の変更が交互に並ぶとき）。
#[tokio::test]
async fn filtered_sync_pages_do_not_skip_changes() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 1,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state),
        pool,
    };
    let (c, token) = signup(&app, "pages@example.com").await;
    let vk_a = create_vault(&app, &c, &token, "a").await;
    let vk_b = create_vault(&app, &c, &token, "b").await;
    let vk_c = create_vault(&app, &c, &token, "c").await;
    let mut expected = Vec::new();
    for i in 0..4 {
        create_item(&app, &token, &vk_a, "a", &format!("a{i}"), "x").await;
        create_item(&app, &token, &vk_b, "b", &format!("b{i}"), "x").await;
        create_item(&app, &token, &vk_c, "c", &format!("c{i}"), "x").await;
        expected.push(format!("a{i}"));
        expected.push(format!("c{i}"));
    }
    expected.sort();
    let mut since = 0;
    let mut items = Vec::new();
    let mut pages = 0;
    loop {
        let res = app
            .call(
                Method::GET,
                &format!("/api/v1/sync?since={since}&vault_ids=a,c"),
                Some(&token),
                None,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        let cursor = res.body["cursor"].as_i64().unwrap();
        assert!(cursor > since || !res.body["has_more"].as_bool().unwrap());
        items.extend(ids(&res.body, "items"));
        for v in ids(&res.body, "vaults") {
            assert!(v == "a" || v == "c", "{v}");
        }
        since = cursor;
        pages += 1;
        if !res.body["has_more"].as_bool().unwrap() {
            break;
        }
    }
    items.sort();
    items.dedup();
    assert_eq!(items, expected);
    assert!(pages > 4, "{pages}");
}

/// 絞るときは索引ごとの読み取りの上限を下げるが、ページを重ねれば、絞りの Vault の
/// アイテムと削除の記録をすべて受け取れる。
#[tokio::test]
async fn filtered_sync_with_reduced_source_limit_is_complete() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            page_max_changes: 20,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state),
        pool,
    };
    let (c, token) = signup(&app, "limit@example.com").await;
    let vk_a = create_vault(&app, &c, &token, "a").await;
    let vk_b = create_vault(&app, &c, &token, "b").await;
    let vk_c = create_vault(&app, &c, &token, "c").await;
    for i in 0..40 {
        create_item(&app, &token, &vk_a, "a", &format!("a{i:02}"), "x").await;
        if i % 4 == 0 {
            create_item(&app, &token, &vk_b, "b", &format!("b{i:02}"), "x").await;
            create_item(&app, &token, &vk_c, "c", &format!("c{i:02}"), "x").await;
        }
    }
    let mut expected_deleted = Vec::new();
    for i in (0..40).step_by(8) {
        for (vault, item) in [("c", format!("c{i:02}")), ("b", format!("b{i:02}"))] {
            let v = item_version(&app, &token, vault, &item).await;
            let res = app
                .call(
                    Method::DELETE,
                    &format!("/api/v1/vaults/{vault}/items/{item}?purge=true"),
                    Some(&token),
                    Some(v),
                    None,
                )
                .await;
            assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
            if vault == "c" {
                expected_deleted.push(format!("c/{item}"));
            }
        }
    }
    expected_deleted.sort();
    let mut expected_items: Vec<String> = (0..40).map(|i| format!("a{i:02}")).collect();
    expected_items.extend((4..40).step_by(8).map(|i| format!("c{i:02}")));
    expected_items.sort();

    let (vaults, mut items, deleted) = sync_filtered_all(&app, &token, "a,c").await;
    items.dedup();
    assert_eq!(vaults, ["a", "c"]);
    assert_eq!(items, expected_items);
    assert_eq!(deleted, expected_deleted);
}

/// Vault Key をローテーションしたあと、範囲の Vault に絞った差分同期で、新しい鍵の世代
/// （`key_epoch`）とラップ済み鍵が届く。拡張はそれで鍵が替わったことに気づく（ADR 0014 の 2）。
#[tokio::test]
async fn filtered_sync_delivers_the_rotated_key() {
    let app = app().await;
    let (c, token) = signup(&app, "extrotate@example.com").await;
    let old_a = create_vault(&app, &c, &token, "a").await;
    let old_b = create_vault(&app, &c, &token, "b").await;
    create_item(&app, &token, &old_a, "a", "ia", "secret-a").await;
    create_item(&app, &token, &old_b, "b", "ib", "secret-b").await;
    let issued = issue_extension(&app, &token, &["a"], None).await;
    let ext = issued.body["access_token"].as_str().unwrap().to_owned();

    // 拡張が、範囲の Vault を最後まで同期した。
    let first = app
        .call(
            Method::GET,
            "/api/v1/sync?since=0&vault_ids=a",
            Some(&ext),
            None,
            None,
        )
        .await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.raw);
    assert_eq!(first.body["vaults"][0]["key_epoch"], 1);
    let cursor = first.body["cursor"].as_i64().unwrap();

    // ほかの端末が、a と b の Vault Key をローテーションした。
    let mut new_a = None;
    for (vault, item, old) in [("a", "ia", &old_a), ("b", "ib", &old_b)] {
        let (new, res) = begin_rotation(&app, &c, &token, vault, 2).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
        let res = stage_item(&app, &token, old, &new, vault, item).await;
        assert!(res.status.is_success(), "{}", res.raw);
        let res = commit_rotation(&app, &token, vault).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        if vault == "a" {
            new_a = Some(new);
        }
    }
    let new_a = new_a.unwrap();

    // 続きの差分同期で、a の新しい鍵の世代とラップ済み鍵、暗号化し直したアイテムが届く。
    // b は届かない。
    let res = app
        .call(
            Method::GET,
            &format!("/api/v1/sync?since={cursor}&vault_ids=a"),
            Some(&ext),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(ids(&res.body, "vaults"), ["a"]);
    let vault = &res.body["vaults"][0];
    assert_eq!(vault["key_epoch"], 2);
    let wrapped: Envelope = vault["wrapped_key"].as_str().unwrap().parse().unwrap();
    let unwrapped = unwrap_vault_key(&c.master_key, "a", 2, &wrapped).unwrap();
    assert_eq!(unwrapped.as_bytes(), new_a.as_bytes());
    assert_eq!(ids(&res.body, "items"), ["ia"]);
    assert_eq!(secret_of_item(&new_a, &res.body["items"][0]), "secret-a");
}

// ---------------------------------------------------------------------------
// 招待（ADR 0016 の 1-2）
// ---------------------------------------------------------------------------

fn invite_settings() -> Settings {
    Settings {
        invite_only: true,
        ..Settings::for_tests()
    }
}

async fn new_invite(app: &TestApp, email: Option<&str>) -> String {
    let (_, code) =
        serk_server::api::invites::create(&app.pool, email, std::time::Duration::from_secs(3600))
            .await
            .unwrap();
    code.as_str().to_owned()
}

fn register_with_invite(c: &Client, code: &str) -> Value {
    let mut body = register_body(c);
    body["invite_code"] = json!(code);
    body
}

async fn check_invite(app: &TestApp, code: &str, email: &str) -> Res {
    app.call(
        Method::POST,
        "/api/v1/auth/registration-params",
        None,
        None,
        Some(json!({ "invite_code": code, "email": email })),
    )
    .await
}

#[tokio::test]
async fn invite_only_server_registers_only_with_a_valid_code() {
    let app = app_with(invite_settings()).await;
    let res = app
        .call(
            Method::GET,
            "/api/v1/auth/registration-params",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body, json!({ "error": "invite_required" }));

    let c = new_client("invited@example.com");
    // コードの無い登録と、無効なコードは断る。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_body(&c)),
        )
        .await;
    assert_eq!(
        res.body,
        json!({ "error": "invite_required" }),
        "{}",
        res.raw
    );
    let res = check_invite(&app, "AAAA-AAAA-AAAA-AAAA", &c.email).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body, json!({ "error": "invite_invalid" }));

    // 有効なコードは、表記の揺れ（小文字・区切りなし）でも通り、GET と同じ応答を返す。
    let code = new_invite(&app, None).await;
    let res = check_invite(&app, &code.to_lowercase().replace('-', ""), &c.email).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body, json!({ "master_kdf_target": null }));
    // コードは保存しない（ハッシュだけ）。
    let stored: Vec<u8> = sqlx::query_scalar("SELECT code_hash FROM invites")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_ne!(stored, code.as_bytes());

    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_with_invite(&c, &code)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    // 使ったコードは使い回せない。
    let again = new_client("second@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_with_invite(&again, &code)),
        )
        .await;
    assert_eq!(
        res.body,
        json!({ "error": "invite_invalid" }),
        "{}",
        res.raw
    );
    let used: (Option<i64>, Option<String>) = sqlx::query_as("SELECT used_at, email FROM invites")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert!(used.0.is_some());
}

#[tokio::test]
async fn invite_bound_to_an_address_and_kept_when_email_is_taken() {
    let app = app_with(invite_settings()).await;
    let first = new_client("first@example.com");
    let code = new_invite(&app, None).await;
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_with_invite(&first, &code)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // メールアドレスを付けた招待は、そのアドレスでだけ通る。違えば無効なコードと同じ応答。
    let bound = new_invite(&app, Some("Bound@Example.com")).await;
    let res = check_invite(&app, &bound, "other@example.com").await;
    assert_eq!(
        res.body,
        json!({ "error": "invite_invalid" }),
        "{}",
        res.raw
    );
    let res = check_invite(&app, &bound, "bound@example.com").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 登録済みのアドレスで登録すると 409 で、コードは使われずに残る。
    let taken = new_invite(&app, None).await;
    let dup = new_client("first@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(register_with_invite(&dup, &taken)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    let res = check_invite(&app, &taken, "someone@example.com").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 取り消した招待は使えない。使用済みの招待は取り消せない。
    let rows = serk_server::api::invites::list(&app.pool).await.unwrap();
    let used_id = rows.iter().find(|r| r.used_at.is_some()).unwrap().id;
    assert!(
        !serk_server::api::invites::revoke(&app.pool, used_id)
            .await
            .unwrap()
    );
    let taken_id = rows
        .iter()
        .find(|r| r.used_at.is_none() && r.email.is_none())
        .unwrap()
        .id;
    assert!(
        serk_server::api::invites::revoke(&app.pool, taken_id)
            .await
            .unwrap()
    );
    let res = check_invite(&app, &taken, "someone@example.com").await;
    assert_eq!(
        res.body,
        json!({ "error": "invite_invalid" }),
        "{}",
        res.raw
    );
}

/// 無効なコードは、送り元（#190 の `ClientSource`）ごとに数えて絞る。テストのルーターには接続元が無いので、
/// プロキシの背後（`trust_forwarded_for`）として `X-Forwarded-For` で送り元を分ける。
#[tokio::test]
async fn invalid_invite_codes_are_limited_per_source() {
    let app = app_with(Settings {
        invite_failures_per_source: 2,
        trust_forwarded_for: true,
        ..invite_settings()
    })
    .await;
    let check_from = |source: &'static str, code: String| {
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/auth/registration-params")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", source)
            .body(Body::from(
                json!({ "invite_code": code, "email": "a@example.com" }).to_string(),
            ))
            .unwrap();
        app.send(req)
    };
    for _ in 0..2 {
        let res = check_from("198.51.100.1", "AAAA-AAAA-AAAA-AAAA".into()).await;
        assert_eq!(res.body["error"], "invite_invalid", "{}", res.raw);
    }
    // 回数に達した送り元は、有効なコードでも 429。ほかの送り元は止めない。
    let code = new_invite(&app, None).await;
    let res = check_from("198.51.100.1", code.clone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.raw);
    let res = check_from("198.51.100.2", code.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 合ったコードは失敗に数えない（同じ送り元で続けて確かめられる）。
    for _ in 0..3 {
        let res = check_from("198.51.100.3", code.clone()).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    }
}

#[tokio::test]
async fn open_server_ignores_invite_codes_and_purges_old_invites() {
    let app = app_with(Settings::for_tests()).await;
    let res = check_invite(&app, "not-a-code", "a@example.com").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 期限が切れてから保存の期間を過ぎた招待は、定期処理で消す。
    sqlx::query(
        "INSERT INTO invites (code_hash, email, created_at, expires_at) VALUES (x'01', NULL, 0, 1)",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    new_invite(&app, None).await;
    let purged = serk_server::api::invites::purge(&app.pool, std::time::Duration::from_secs(60))
        .await
        .unwrap();
    assert_eq!(purged, 1);
}

// ---- アカウントごとの保存の上限（#192） ----

/// トリガーで持っている量が、テーブルから数え直した量と合うかを確かめる。
async fn assert_usage_matches_tables(app: &TestApp, email: &str) -> (i64, i64, i64) {
    let kept: (i64, i64, i64) =
        sqlx::query_as("SELECT item_count, stored_bytes, staged_bytes FROM users WHERE email = ?")
            .bind(email)
            .fetch_one(&app.pool)
            .await
            .unwrap();
    let counted: (i64, i64, i64) = sqlx::query_as(
        "SELECT
             (SELECT count(*) FROM items i WHERE i.user_id = u.id),
             (SELECT coalesce(sum(v.data_bytes), 0) FROM vaults v WHERE v.user_id = u.id)
             + (SELECT coalesce(sum(i.payload_bytes), 0) FROM items i WHERE i.user_id = u.id)
             + (SELECT coalesce(sum(length(CAST(r.encrypted_payload AS BLOB))), 0)
                FROM item_revisions r JOIN items i ON i.pk = r.item_pk WHERE i.user_id = u.id),
             (SELECT coalesce(sum(length(CAST(r.wrapped_key AS BLOB))
                                  + length(CAST(r.encrypted_metadata AS BLOB))), 0)
                FROM vault_rotations r JOIN vaults v ON v.pk = r.vault_pk WHERE v.user_id = u.id)
             + (SELECT coalesce(sum(length(CAST(s.encrypted_payload AS BLOB))), 0)
                FROM vault_rotation_items s JOIN items i ON i.pk = s.item_pk WHERE i.user_id = u.id)
             + (SELECT coalesce(sum(length(CAST(s.encrypted_payload AS BLOB))), 0)
                FROM vault_rotation_revisions s JOIN items i ON i.pk = s.item_pk
                WHERE i.user_id = u.id)
             + (SELECT coalesce(sum(length(CAST(m.wrapped_key AS BLOB))
                                    + length(CAST(m.vault_id AS BLOB))
                                    + length(CAST(m.attempt_id AS BLOB))
                                    + length(m.master_kdf_salt)), 0)
                FROM master_kdf_staged_vaults m WHERE m.user_id = u.id)
         FROM users u WHERE u.email = ?",
    )
    .bind(email)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(kept, counted, "保持している量とテーブルの量が違う");
    kept
}

fn limited(items: u64, bytes: u64) -> Settings {
    Settings {
        account_item_limit: items,
        account_storage_limit_bytes: bytes,
        ..Settings::for_tests()
    }
}

async fn purge(app: &TestApp, token: &str, vault_id: &str, item_id: &str) -> Res {
    let version = item_version(app, token, vault_id, item_id).await;
    app.call(
        Method::DELETE,
        &format!("/api/v1/vaults/{vault_id}/items/{item_id}?purge=true"),
        Some(token),
        Some(version),
        None,
    )
    .await
}

#[tokio::test]
async fn item_count_is_limited_per_account_including_trash() {
    let app = app_with(limited(3, 0)).await;
    let (c, token) = signup(&app, "count@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for id in ["a", "b", "c"] {
        let res = create_item(&app, &token, &vk, "v", id, "s").await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    }
    // 上限ちょうどまでは作れ、超える 1 件は断る。書いた分は残らない。
    let res = create_item(&app, &token, &vk, "v", "d", "s").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "item_limit_exceeded");
    assert_eq!(res.body["limit"], 3);
    let res = app
        .call(
            Method::GET,
            "/api/v1/vaults/v/items/d",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    assert_eq!(
        assert_usage_matches_tables(&app, "count@example.com")
            .await
            .0,
        3
    );

    // 上限に達していても、更新はできる（数は増えない）。
    let v = item_version(&app, &token, "v", "a").await;
    let res = put_item(&app, &token, &vk, "v", "a", Some(v), "s2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // ゴミ箱に入れても数は空かない（ディスクを使い続けるため）。
    let v = item_version(&app, &token, "v", "a").await;
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let res = create_item(&app, &token, &vk, "v", "d", "s").await;
    assert_eq!(res.body["error"], "item_limit_exceeded");
    // 復元も数を変えないのでできる。
    let v = item_version(&app, &token, "v", "a").await;
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/v/items/a/restore",
            Some(&token),
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 完全に削除すると空き、もう 1 件作れる。
    let res = purge(&app, &token, "v", "a").await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let res = create_item(&app, &token, &vk, "v", "d", "s").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 上限はアカウントごと。ほかのアカウントは影響を受けない。
    let (c2, token2) = signup(&app, "other@example.com").await;
    let vk2 = create_vault(&app, &c2, &token2, "v").await;
    let res = create_item(&app, &token2, &vk2, "v", "a", "s").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_usage_matches_tables(&app, "count@example.com").await;
    assert_usage_matches_tables(&app, "other@example.com").await;
}

/// Vault 1 つとアイテム 1 件（作るたびに同じ大きさの暗号文）で使うバイト数を量る。
async fn bytes_of_vault_and_one_item() -> i64 {
    let app = app().await;
    let (c, token) = signup(&app, "measure@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &vk, "v", "a", "s1").await;
    assert_usage_matches_tables(&app, "measure@example.com")
        .await
        .1
}

#[tokio::test]
async fn stored_bytes_are_limited_per_account_including_history() {
    let limit = bytes_of_vault_and_one_item().await;
    let app = app_with(limited(0, u64::try_from(limit).unwrap())).await;
    let (c, token) = signup(&app, "bytes@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    // 上限ちょうどまでは保存できる。
    let res = create_item(&app, &token, &vk, "v", "a", "s1").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(
        assert_usage_matches_tables(&app, "bytes@example.com")
            .await
            .1,
        limit
    );

    // 超える作成は断る。
    let res = create_item(&app, &token, &vk, "v", "b", "s1").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "storage_limit_exceeded");
    assert_eq!(res.body["limit"], limit);
    // 更新は履歴を 1 世代増やすので、同じ大きさの中身でも断る（履歴も数える）。
    let v = item_version(&app, &token, "v", "a").await;
    let res = put_item(&app, &token, &vk, "v", "a", Some(v), "s2").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "storage_limit_exceeded");
    // 断った更新は何も残さない。
    assert_eq!(item_version(&app, &token, "v", "a").await, v);
    assert_eq!(
        assert_usage_matches_tables(&app, "bytes@example.com")
            .await
            .1,
        limit
    );

    // 完全に削除すると空き、もう一度保存できる。
    let res = purge(&app, &token, "v", "a").await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let res = create_item(&app, &token, &vk, "v", "b", "s1").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_usage_matches_tables(&app, "bytes@example.com").await;
}

#[tokio::test]
async fn concurrent_creates_do_not_pass_the_limit() {
    let app = app_with(limited(5, 0)).await;
    let (c, token) = signup(&app, "race@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let generation = vault_info(&app, &token, "v").await["generation"].clone();
    let mut tasks = tokio::task::JoinSet::new();
    for n in 0..12 {
        let id = format!("i{n}");
        let env = encrypt_item(&vk, "v", &id, 1, &payload("t", "s")).unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri("/api/v1/vaults/v/items")
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(
                json!({
                    "id": id,
                    "encrypted_payload": env.to_string(),
                    "revision": 1,
                    "vault_generation": generation,
                    "key_epoch": 1,
                })
                .to_string(),
            ))
            .unwrap();
        let router = app.router.clone();
        tasks.spawn(async move { router.oneshot(req).await.unwrap().status() });
    }
    let mut created = 0;
    let mut refused = 0;
    while let Some(status) = tasks.join_next().await {
        match status.unwrap() {
            StatusCode::CREATED => created += 1,
            StatusCode::CONFLICT => refused += 1,
            other => panic!("{other}"),
        }
    }
    assert_eq!((created, refused), (5, 7));
    assert_eq!(
        assert_usage_matches_tables(&app, "race@example.com")
            .await
            .0,
        5
    );
}

/// ローテーションの一時保存は、保存している量とは別に数える。上限の近くのアカウントも
/// 鍵をローテーションでき、切り替え・取りやめ・Vault の削除のあとも数が合う。
#[tokio::test]
async fn rotation_staging_is_counted_separately_and_usage_stays_consistent() {
    let limit = bytes_of_vault_and_one_item().await;
    let app = app_with(limited(0, u64::try_from(limit).unwrap())).await;
    let email = "rotate-quota@example.com";
    let (c, token) = signup(&app, email).await;
    let old = create_vault(&app, &c, &token, "v").await;
    let res = create_item(&app, &token, &old, "v", "a", "s1").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    let (new, res) = begin_rotation(&app, &c, &token, "v", 2).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = stage_item(&app, &token, &old, &new, "v", "a").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 同じかけらを送り直しても、一時保存の量は増えない（置き換え）。
    let (_, _, staged) = assert_usage_matches_tables(&app, email).await;
    assert!(staged > 0);
    let res = stage_item(&app, &token, &old, &new, "v", "a").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(assert_usage_matches_tables(&app, email).await.2, staged);
    let res = commit_rotation(&app, &token, "v").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let (_, stored, staged) = assert_usage_matches_tables(&app, email).await;
    assert_eq!((stored, staged), (limit, 0));

    // 取りやめても一時保存の分は消える。
    let (_, res) = begin_rotation(&app, &c, &token, "v", 3).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert!(res.status.is_success(), "{}", res.raw);
    assert_eq!(assert_usage_matches_tables(&app, email).await.2, 0);

    // 履歴と一時保存のある Vault を消すと、すべて 0 に戻る（上限を外した設定で履歴を足す）。
    let unlimited = TestApp {
        router: router(
            AppState::new(app.pool.clone(), limited(0, 0))
                .await
                .unwrap(),
        ),
        pool: app.pool.clone(),
    };
    let v = item_version(&unlimited, &token, "v", "a").await;
    let res = put_item_at(&unlimited, &token, &new, "v", "a", Some(v), "s2", 2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let (newer, res) = begin_rotation(&unlimited, &c, &token, "v", 3).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = stage_item(&unlimited, &token, &new, &newer, "v", "a").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let (_, stored, staged) = assert_usage_matches_tables(&app, email).await;
    assert!(stored > limit && staged > 0);
    let info = vault_info(&app, &token, "v").await;
    let res = delete_vault(
        &app,
        &token,
        "v",
        info["version"].as_i64(),
        info["sync_cursor"].as_i64(),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(assert_usage_matches_tables(&app, email).await, (0, 0, 0));
}

/// 上限を下げて超えているアカウントも、更新・削除はでき、増やす書き込みだけを断る。
#[tokio::test]
async fn accounts_over_a_lowered_limit_can_still_update_and_delete() {
    let app = app().await;
    let (c, token) = signup(&app, "lowered@example.com").await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for id in ["a", "b", "c"] {
        create_item(&app, &token, &vk, "v", id, "s").await;
    }
    // 同じ DB のまま、上限を 1 件に下げて起動し直す。
    let app = TestApp {
        router: router(
            AppState::new(app.pool.clone(), limited(1, 0))
                .await
                .unwrap(),
        ),
        pool: app.pool.clone(),
    };
    let res = create_item(&app, &token, &vk, "v", "d", "s").await;
    assert_eq!(res.body["error"], "item_limit_exceeded", "{}", res.raw);
    let v = item_version(&app, &token, "v", "a").await;
    let res = put_item(&app, &token, &vk, "v", "a", Some(v), "s2").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let v = item_version(&app, &token, "v", "a").await;
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/v/items/a",
            Some(&token),
            Some(v),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let res = purge(&app, &token, "v", "a").await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(
        assert_usage_matches_tables(&app, "lowered@example.com")
            .await
            .0,
        2
    );
}

/// 削除記録はアイテムの数の上限までにし、超えたら古いものから消して差分同期の下限を上げる。
/// 下限より前のカーソルの差分同期は 410 になり、全件を取り直す。
#[tokio::test]
async fn tombstones_are_capped_at_the_item_limit() {
    let app = app_with(limited(2, 0)).await;
    let email = "tombstones@example.com";
    let (c, token) = signup(&app, email).await;
    let vk = create_vault(&app, &c, &token, "v").await;
    let start = sync(&app, &token, 0).await.body["cursor"].as_i64().unwrap();
    for id in ["a", "b", "c", "d"] {
        let res = create_item(&app, &token, &vk, "v", id, "s").await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
        let res = purge(&app, &token, "v", id).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    }
    let (kept, count, floor): (i64, i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM tombstones t WHERE t.user_id = u.id), tombstone_count,
                tombstone_floor
         FROM users u WHERE email = ?",
    )
    .bind(email)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!((kept, count), (2, 2));
    assert!(floor > start);
    // 消した記録より前から差分同期していた端末は、全件を取り直す。
    assert_eq!(sync(&app, &token, start).await.status, StatusCode::GONE);
    let ids: Vec<String> = sqlx::query_scalar("SELECT item_id FROM tombstones ORDER BY change_seq")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(ids, ["c", "d"]);
}

/// 一時保存の上限は、保存容量とは別のコードで断る（アイテムを消しても空かないため）。
#[tokio::test]
async fn rotation_staging_over_the_limit_has_its_own_code() {
    let limit = bytes_of_vault_and_one_item().await;
    let app = app_with(limited(0, u64::try_from(limit).unwrap())).await;
    let (c, token) = signup(&app, "staging@example.com").await;
    let old = create_vault(&app, &c, &token, "v").await;
    create_item(&app, &token, &old, "v", "a", "s1").await;
    let (new, res) = begin_rotation(&app, &c, &token, "v", 2).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    // 一時保存を上限ぎりぎりまで埋めた状態を、もう 1 つの Vault で作る代わりに、上限を
    // 一時保存の量より小さくした設定で起動し直す。
    let staged = assert_usage_matches_tables(&app, "staging@example.com")
        .await
        .2;
    let small = TestApp {
        router: router(
            AppState::new(app.pool.clone(), limited(0, u64::try_from(staged).unwrap()))
                .await
                .unwrap(),
        ),
        pool: app.pool.clone(),
    };
    let res = stage_item(&small, &token, &old, &new, "v", "a").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "staging_limit_exceeded");
}

/// 定期処理は、上限を超えた削除記録を、新しい完全削除が無いアカウントでも整理する。
#[tokio::test]
async fn maintenance_caps_tombstones_of_existing_accounts() {
    let app = app().await;
    let email = "old-tombstones@example.com";
    let (c, token) = signup(&app, email).await;
    let vk = create_vault(&app, &c, &token, "v").await;
    for id in ["a", "b", "c", "d"] {
        create_item(&app, &token, &vk, "v", id, "s").await;
        purge(&app, &token, "v", id).await;
    }
    let capped = serk_server::api::quota::cap_all_tombstones(&app.pool, 2)
        .await
        .unwrap();
    assert_eq!(capped, 1);
    let ids: Vec<String> = sqlx::query_scalar("SELECT item_id FROM tombstones ORDER BY change_seq")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(ids, ["c", "d"]);
    assert_eq!(
        serk_server::api::quota::cap_all_tombstones(&app.pool, 2)
            .await
            .unwrap(),
        0
    );
}

// ---------------------------------------------------------------------------
// トークンの取り替えの応答が失われたとき（ADR 0007 の 2-1、#343）
// ---------------------------------------------------------------------------

/// 登録してログインし、最初のトークンの組を返す。
async fn first_tokens(app: &TestApp, email: &str) -> Value {
    let c = new_client(email);
    register(app, &c).await;
    login(app, &c).await
}

/// アクセストークンで Vault の一覧を読む。
async fn read_with(app: &TestApp, tokens: &Value) -> Res {
    let token = tokens["access_token"].as_str().unwrap();
    app.call(Method::GET, "/api/v1/vaults", Some(token), None, None)
        .await
}

/// リフレッシュが成功することを確かめ、新しい組を返す。
async fn refreshed(app: &TestApp, tokens: &Value) -> Value {
    let res = refresh_with(app, &tokens["refresh_token"]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
}

/// `sessions` テーブルの「1 つ前」のリフレッシュトークンが残っているか。
async fn has_previous(app: &TestApp, tokens: &Value) -> bool {
    sqlx::query_scalar("SELECT previous_refresh_token_hash IS NOT NULL FROM sessions WHERE id = ?")
        .bind(tokens["session_id"].as_str().unwrap())
        .fetch_one(&app.pool)
        .await
        .unwrap()
}

/// 接続が複数あるファイル DB のアプリ。書き込みのロックの待ちを確かめるのに使う
/// （インメモリ DB は接続が 1 本なので、要求が並ばない）。
async fn file_app(label: &str) -> (TestApp, std::path::PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "serk-server-{label}-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("s.db").display()))
        .await
        .unwrap();
    let state = AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
    let app = TestApp {
        router: router(state),
        pool,
    };
    (app, dir)
}

/// 応答を受け取れなくても、手元の古いリフレッシュトークンで取り直せる。2 回続けて失っても同じ。
/// 有効な組はいつも 1 つで、新しい組を使ったあとに古いものを出せば、今までどおり失効させる。
#[tokio::test]
async fn a_lost_refresh_response_can_be_retried_until_the_new_tokens_are_used() {
    let app = app().await;
    let t1 = first_tokens(&app, "lost@example.com").await;
    let lost1 = refreshed(&app, &t1).await;
    let lost2 = refreshed(&app, &t1).await;
    let t2 = refreshed(&app, &t1).await;
    assert_eq!(t2["session_id"], t1["session_id"]);

    // 無効にした組のアクセストークンは 401。それだけでは、セッションは失効しない。
    for dead in [&t1, &lost1, &lost2] {
        assert_eq!(read_with(&app, dead).await.status, StatusCode::UNAUTHORIZED);
    }
    assert!(has_previous(&app, &t2).await);
    assert_eq!(read_with(&app, &t2).await.status, StatusCode::OK);
    assert!(!has_previous(&app, &t2).await);

    // 新しいアクセストークンを使ったあとの古いリフレッシュトークンは、盗用とみなす。
    let res = refresh_with(&app, &t1["refresh_token"]).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert_eq!(res.body["error"], "unauthorized");
    assert_eq!(read_with(&app, &t2).await.status, StatusCode::UNAUTHORIZED);
}

/// 新しいリフレッシュトークンを使ったあとも、2 つ前のものを出せば失効させる。
#[tokio::test]
async fn using_the_new_refresh_token_ends_the_retry_of_the_old_one() {
    let app = app().await;
    let t1 = first_tokens(&app, "next@example.com").await;
    let t2 = refreshed(&app, &t1).await;
    let t3 = refreshed(&app, &t2).await;
    assert_eq!(
        refresh_with(&app, &t1["refresh_token"]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(read_with(&app, &t3).await.status, StatusCode::UNAUTHORIZED);
}

/// 発行し直しで無効にした組のリフレッシュトークンが出されたら、セッションを失効させる。
#[tokio::test]
async fn a_refresh_token_replaced_by_a_retry_revokes_the_session() {
    let app = app().await;
    let t1 = first_tokens(&app, "replaced@example.com").await;
    let replaced = refreshed(&app, &t1).await;
    let t2 = refreshed(&app, &t1).await;
    assert_eq!(
        refresh_with(&app, &replaced["refresh_token"]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(read_with(&app, &t2).await.status, StatusCode::UNAUTHORIZED);
    // 失効したセッションでは、「1 つ前」も使えない。
    assert_eq!(
        refresh_with(&app, &t1["refresh_token"]).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// 「1 つ前」は、元のトークンの期限を過ぎたら使えない（期限は延びない）。新しい組はそのまま使える。
#[tokio::test]
async fn an_expired_previous_refresh_token_is_refused() {
    let app = app().await;
    let t1 = first_tokens(&app, "expired@example.com").await;
    let t2 = refreshed(&app, &t1).await;
    let expires: i64 = sqlx::query_scalar("SELECT previous_refresh_expires_at FROM sessions")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(json!(expires), t1["refresh_expires_at"]);
    for statement in [
        "UPDATE sessions SET previous_refresh_expires_at = 1",
        "UPDATE used_refresh_tokens SET expires_at = 1",
    ] {
        sqlx::query(statement).execute(&app.pool).await.unwrap();
    }
    assert_eq!(
        refresh_with(&app, &t1["refresh_token"]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(read_with(&app, &t2).await.status, StatusCode::OK);
}

/// 「1 つ前」のハッシュは、今のリフレッシュトークンのハッシュと同じにならず、索引で引く。
#[tokio::test]
async fn the_previous_refresh_token_is_indexed_and_differs_from_the_current_one() {
    let app = app().await;
    let t1 = first_tokens(&app, "index@example.com").await;
    let mut latest = t1.clone();
    // 発行し直し 2 回、続けてふだんの取り替え 1 回。
    for from in [&t1, &t1, &t1] {
        latest = refreshed(&app, from).await;
        assert_distinct(&app).await;
    }
    refreshed(&app, &latest).await;
    assert_distinct(&app).await;

    let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(
        "EXPLAIN QUERY PLAN SELECT id FROM sessions WHERE previous_refresh_token_hash = ?",
    )
    .bind(vec![0u8; 32])
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert!(
        plan[0].3.contains("sessions_previous_refresh_token"),
        "{plan:?}"
    );
}

async fn assert_distinct(app: &TestApp) {
    let distinct: Option<bool> = sqlx::query_scalar(
        "SELECT previous_refresh_token_hash <> refresh_token_hash FROM sessions",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(distinct, Some(true));
}

/// 拡張用のセッションでも取り直せる。範囲の外で 403 になった要求でも、新しい組が届いたことは分かるので、
/// 「1 つ前」を消す。
#[tokio::test]
async fn a_forbidden_request_still_proves_that_the_new_tokens_arrived() {
    let app = app().await;
    let (c, token) = signup(&app, "forbidden@example.com").await;
    create_vault(&app, &c, &token, "a").await;
    let t1 = issue_extension(&app, &token, &["a"], None).await.body;
    refreshed(&app, &t1).await;
    let t2 = refreshed(&app, &t1).await;
    let access = t2["access_token"].as_str().unwrap();
    let read = async || {
        app.call(Method::GET, "/api/v1/vaults/a", Some(access), None, None)
            .await
            .status
    };

    let res = app
        .call(Method::GET, "/api/v1/vaults", Some(access), None, None)
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert!(!has_previous(&app, &t2).await);
    assert_eq!(read().await, StatusCode::OK);
    assert_eq!(
        refresh_with(&app, &t1["refresh_token"]).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(read().await, StatusCode::UNAUTHORIZED);
}

/// 「1 つ前」を消せなかったら、その要求を通さない。
#[tokio::test]
async fn a_request_fails_when_the_previous_refresh_token_cannot_be_cleared() {
    let app = app().await;
    let t1 = first_tokens(&app, "write-error@example.com").await;
    let t2 = refreshed(&app, &t1).await;
    sqlx::query(
        "CREATE TRIGGER refuse_clear BEFORE UPDATE OF previous_refresh_token_hash ON sessions
         BEGIN SELECT RAISE(ABORT, 'refused'); END",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let res = read_with(&app, &t2).await;
    assert_eq!(res.status, StatusCode::INTERNAL_SERVER_ERROR, "{}", res.raw);
    assert!(has_previous(&app, &t2).await);
    sqlx::query("DROP TRIGGER refuse_clear")
        .execute(&app.pool)
        .await
        .unwrap();
    assert_eq!(read_with(&app, &t2).await.status, StatusCode::OK);
}

/// 取り替えの直後に並んで届いた要求は、どれも通る。書き込みのロックを外から持ち、どの要求も
/// 「1 つ前」がある行を読んでから、ロックを待つ形にする。
/// 「1 つ前」が無いふだんの要求は書き込みを起こさないので、ロックを待たない。
#[tokio::test]
async fn parallel_first_requests_all_pass_and_later_ones_do_not_write() {
    let (app, dir) = file_app("parallel-first").await;
    let t1 = first_tokens(&app, "parallel@example.com").await;
    let t2 = refreshed(&app, &t1).await;

    let lock = db::begin_write(&app.pool).await.unwrap();
    let requests: Vec<_> = (0..4)
        .map(|_| {
            let (app, tokens) = (app.clone(), t2.clone());
            tokio::spawn(async move { read_with(&app, &tokens).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(requests.iter().all(|r| !r.is_finished()));
    lock.rollback().await.unwrap();
    for request in requests {
        let res = request.await.unwrap();
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    }
    assert!(!has_previous(&app, &t2).await);

    // ロックを持ったままでも、すぐに通る（待つなら、ロックを離すまで終わらない）。
    let lock = db::begin_write(&app.pool).await.unwrap();
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), read_with(&app, &t2))
        .await
        .expect("ふだんの要求が、書き込みのロックを待っています");
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    lock.rollback().await.unwrap();

    app.pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 発行し直しと、新しいアクセストークンの最初の要求が重なっても、通るのは片方だけ。
#[tokio::test]
async fn a_retry_and_the_first_request_never_both_pass() {
    let (app, dir) = file_app("retry-race").await;
    for i in 0..6 {
        let t1 = first_tokens(&app, &format!("race{i}@example.com")).await;
        let t2 = refreshed(&app, &t1).await;
        // 両方を書き込みのロックの前で待たせてから、一度に放す（先に取る側は決まらない）。
        let lock = db::begin_write(&app.pool).await.unwrap();
        let first = tokio::spawn({
            let (app, tokens) = (app.clone(), t2.clone());
            async move { read_with(&app, &tokens).await }
        });
        let retry = tokio::spawn({
            let (app, tokens) = (app.clone(), t1.clone());
            async move { refresh_with(&app, &tokens["refresh_token"]).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        lock.rollback().await.unwrap();
        let (first, retry) = (first.await.unwrap(), retry.await.unwrap());
        match (first.status, retry.status) {
            // 最初の要求が先：古いリフレッシュトークンは盗用とみなし、セッションを失効させる。
            (StatusCode::OK, StatusCode::UNAUTHORIZED) => {
                assert_eq!(read_with(&app, &t2).await.status, StatusCode::UNAUTHORIZED);
            }
            // 発行し直しが先：前の組のアクセストークンは使えず、新しい組だけが使える。
            (StatusCode::UNAUTHORIZED, StatusCode::OK) => {
                assert_eq!(read_with(&app, &retry.body).await.status, StatusCode::OK);
            }
            other => panic!("片方だけが通るはず：{other:?}"),
        }
    }
    app.pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 同じリフレッシュトークンで 2 つの要求が同時に出ると、両方に組を返すが、使えるのは後に処理した
/// ほうだけ。先に処理したほうの組は使えず、そのリフレッシュトークンを出すとセッションが失効する
/// （ADR 0007 の 2-1 の「残ること」）。
#[tokio::test]
async fn parallel_refreshes_with_the_same_token_leave_one_usable_pair() {
    let (app, dir) = file_app("same-refresh").await;
    let t1 = first_tokens(&app, "same@example.com").await;
    let lock = db::begin_write(&app.pool).await.unwrap();
    let requests: Vec<_> = (0..2)
        .map(|_| {
            let (app, tokens) = (app.clone(), t1.clone());
            tokio::spawn(async move { refresh_with(&app, &tokens["refresh_token"]).await })
        })
        .collect();
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    lock.rollback().await.unwrap();
    // 両方の応答を受け取ってから使う（先に使うと、もう一方は使用済みのトークンの再提示になる）。
    let mut responses = Vec::new();
    for request in requests {
        responses.push(request.await.unwrap());
    }
    let mut usable = Vec::new();
    let mut replaced = Vec::new();
    for res in responses {
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        match read_with(&app, &res.body).await.status {
            StatusCode::OK => usable.push(res.body),
            StatusCode::UNAUTHORIZED => replaced.push(res.body),
            other => panic!("{other}"),
        }
    }
    assert_eq!((usable.len(), replaced.len()), (1, 1));

    assert_eq!(
        refresh_with(&app, &replaced[0]["refresh_token"])
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        read_with(&app, &usable[0]).await.status,
        StatusCode::UNAUTHORIZED
    );
    app.pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}
