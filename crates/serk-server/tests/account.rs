//! アカウントの基本機能（ADR 0016 の 2・3-3）の統合テスト：`GET /account`、マスターパスワードの変更、
//! 認証の鍵の世代（`auth_epoch`）、`users.id` を使い直さないこと。
//!
//! クライアント側の鍵導出とラップは `serk-core` で実際に行う。サーバは Auth Key と第 2 段の
//! パラメータとラップした Vault Key（暗号文）だけを受け取る。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{
    Envelope, KdfParams, MasterKdfParams, MasterKey, SecretKey, SymmetricKey, VaultMetadata,
    derive_first_stage, encrypt_vault_metadata, generate_vault_key, unwrap_vault_key,
    wrap_vault_key,
};
use serk_server::config::{Argon2Cost, Settings};
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use tower::ServiceExt as _;
use tracing::instrument::WithSubscriber as _;
use tracing_subscriber::prelude::*;

/// テストの目標（テスト用の範囲に収まる小さなコスト）。
const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 32,
    iterations: 1,
    parallelism: 1,
};

const OLD_PASSWORD: &[u8] = b"correct horse battery staple";
const NEW_PASSWORD: &[u8] = b"a new and different passphrase";

struct TestApp {
    router: Router,
}

async fn start(pool: &SqlitePool, target: Option<Argon2Cost>) -> TestApp {
    let settings = Settings {
        kdf_target: target,
        ..Settings::for_tests()
    };
    let state = AppState::new(pool.clone(), settings).await.unwrap();
    TestApp {
        router: router(state),
    }
}

struct Res {
    status: StatusCode,
    body: Value,
    raw: String,
}

impl TestApp {
    async fn call(
        &self,
        method: Method,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Res {
        let mut req = Request::builder().method(method).uri(uri);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let req = match body {
            Some(b) => req
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(b.to_string()))
                .unwrap(),
            None => req.body(Body::empty()).unwrap(),
        };
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let raw = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Res { status, body, raw }
    }
}

/// テスト用のクライアント。第 1 段のソルトと Secret Key は、パスワードを変えても同じ。
struct Client {
    email: String,
    secret_key: SecretKey,
    kdf: KdfParams,
}

impl Client {
    fn new(email: &str) -> Self {
        let mut salt = vec![0u8; 16];
        getrandom::getrandom(&mut salt).unwrap();
        Self {
            email: email.to_owned(),
            secret_key: SecretKey::generate().unwrap(),
            kdf: KdfParams {
                salt,
                ..KDF_VECTOR.params()
            },
        }
    }

    fn auth_key(&self, password: &[u8]) -> String {
        let stage = derive_first_stage(password, &self.secret_key, &self.kdf).unwrap();
        URL_SAFE_NO_PAD.encode(stage.auth_key().unwrap().as_bytes())
    }

    fn master_v1(&self, password: &[u8]) -> MasterKey {
        derive_first_stage(password, &self.secret_key, &self.kdf)
            .unwrap()
            .master_key_v1()
            .unwrap()
    }

    fn master_v2(&self, password: &[u8], params: &MasterKdfParams) -> MasterKey {
        derive_first_stage(password, &self.secret_key, &self.kdf)
            .unwrap()
            .master_key_v2(params)
            .unwrap()
    }

    fn register_body(&self, master: Option<&MasterKdfParams>) -> Value {
        let mut body = json!({
            "email": self.email,
            "kdf": {
                "memory_kib": self.kdf.memory_kib,
                "iterations": self.kdf.iterations,
                "parallelism": self.kdf.parallelism,
                "salt": URL_SAFE_NO_PAD.encode(&self.kdf.salt),
            },
            "auth_key": self.auth_key(OLD_PASSWORD),
        });
        if let Some(m) = master {
            body["master_kdf"] = master_json(m);
        }
        body
    }
}

fn master_json(m: &MasterKdfParams) -> Value {
    json!({
        "memory_kib": m.memory_kib,
        "iterations": m.iterations,
        "parallelism": m.parallelism,
        "salt": URL_SAFE_NO_PAD.encode(m.salt),
    })
}

fn params(cost: Argon2Cost) -> MasterKdfParams {
    MasterKdfParams::generate(cost.to_core()).unwrap()
}

async fn register(app: &TestApp, c: &Client, master: Option<&MasterKdfParams>) {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            Some(c.register_body(master)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

async fn login_with(app: &TestApp, c: &Client, password: &[u8]) -> Res {
    app.call(
        Method::POST,
        "/api/v1/auth/login",
        None,
        Some(json!({ "email": c.email, "auth_key": c.auth_key(password), "device_name": "test" })),
    )
    .await
}

async fn login(app: &TestApp, c: &Client) -> String {
    let res = login_with(app, c, OLD_PASSWORD).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["access_token"].as_str().unwrap().to_owned()
}

async fn create_vault(
    app: &TestApp,
    token: &str,
    master: &MasterKey,
    vault_id: &str,
    generation: i64,
) -> SymmetricKey {
    let vk = generate_vault_key().unwrap();
    let wrapped = wrap_vault_key(master, vault_id, 1, &vk).unwrap();
    let meta = encrypt_vault_metadata(
        &vk,
        vault_id,
        &VaultMetadata {
            name: vault_id.to_owned(),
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
            Some(json!({
                "id": vault_id,
                "encrypted_metadata": meta.to_string(),
                "wrapped_key": wrapped.to_string(),
                "master_key_generation": generation,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    vk
}

async fn sync_all(app: &TestApp, token: &str) -> Value {
    let res = app
        .call(Method::GET, "/api/v1/sync?since=0", Some(token), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
}

/// 差分同期の Vault を、新しい Master Key でラップし直した並び。
fn rewraps(sync: &Value, old: &MasterKey, new: &MasterKey) -> Vec<Value> {
    sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let id = v["id"].as_str().unwrap();
            let epoch = v["key_epoch"].as_u64().unwrap();
            let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
            let vk = unwrap_vault_key(old, id, epoch, &wrapped).unwrap();
            let rewrapped = wrap_vault_key(new, id, epoch, &vk).unwrap();
            json!({
                "vault_id": id,
                "generation": v["generation"],
                "version": v["version"],
                "key_epoch": v["key_epoch"],
                "wrapped_key": rewrapped.to_string(),
            })
        })
        .collect()
}

fn password_body(
    c: &Client,
    expected_generation: i64,
    params: &MasterKdfParams,
    vaults: Vec<Value>,
) -> Value {
    json!({
        "current_auth_key": c.auth_key(OLD_PASSWORD),
        "new_auth_key": c.auth_key(NEW_PASSWORD),
        "expected_generation": expected_generation,
        "master_kdf": master_json(params),
        "vaults": vaults,
    })
}

async fn change_password(app: &TestApp, token: &str, body: Value) -> Res {
    app.call(
        Method::POST,
        "/api/v1/account/password",
        Some(token),
        Some(body),
    )
    .await
}

async fn auth_epoch(pool: &SqlitePool, email: &str) -> i64 {
    sqlx::query_scalar("SELECT auth_epoch FROM users WHERE email = ?")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn change_password_rewraps_vaults_and_replaces_the_verifier() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("change@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let token = login(&app, &c).await;
    let other_device = login(&app, &c).await;
    let old_master = c.master_v2(OLD_PASSWORD, &first);
    let mut keys = Vec::new();
    for id in ["a", "b"] {
        keys.push((id, create_vault(&app, &token, &old_master, id, 1).await));
    }
    // 拡張用のセッションも失効させる対象に入る。
    let ext = app
        .call(
            Method::POST,
            "/api/v1/auth/extension-sessions",
            Some(&token),
            Some(json!({ "vault_ids": ["a"] })),
        )
        .await;
    assert_eq!(ext.status, StatusCode::CREATED, "{}", ext.raw);
    let ext_token = ext.body["access_token"].as_str().unwrap().to_owned();

    let next = params(TARGET);
    let new_master = c.master_v2(NEW_PASSWORD, &next);
    let sync = sync_all(&app, &token).await;
    let res = change_password(
        &app,
        &token,
        password_body(&c, 1, &next, rewraps(&sync, &old_master, &new_master)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 2);
    let new_token = res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(res.body["session"]["refresh_token"].is_string());
    assert_eq!(auth_epoch(&pool, &c.email).await, 1);

    // この要求のセッションも含め、拡張用を含むすべてのセッションが失効した。
    for t in [&token, &other_device, &ext_token] {
        let res = app.call(Method::GET, "/api/v1/vaults", Some(t), None).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
    }
    // 新しいセッションは、元のセッションの端末名を引き継ぐ。
    let device: String = sqlx::query_scalar(
        "SELECT device_name FROM sessions WHERE revoked_at IS NULL AND user_id =
             (SELECT id FROM users WHERE email = ?)",
    )
    .bind(&c.email)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(device, "test");

    // 新しいセッションで、新しい Master Key で全 Vault の Vault Key を取り出せる（Vault Key は同じ）。
    let sync = sync_all(&app, &new_token).await;
    assert_eq!(sync["master_key_generation"], 2);
    for (id, vk) in &keys {
        let v = sync["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == *id)
            .unwrap();
        let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
        assert_eq!(&unwrap_vault_key(&new_master, id, 1, &wrapped).unwrap(), vk);
    }
    // 古いパスワードではログインできず、新しいパスワードでログインできる。第 1 段のパラメータは同じ。
    assert_eq!(
        login_with(&app, &c, OLD_PASSWORD).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login_with(&app, &c, NEW_PASSWORD).await.status,
        StatusCode::OK
    );
    let kdf = app
        .call(
            Method::POST,
            "/api/v1/auth/kdf-params",
            None,
            Some(json!({ "email": c.email })),
        )
        .await;
    assert_eq!(kdf.body["salt"], URL_SAFE_NO_PAD.encode(&c.kdf.salt));
}

#[tokio::test]
async fn change_password_checks_the_current_key_and_preconditions() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("checks@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let token = login(&app, &c).await;
    let old_master = c.master_v2(OLD_PASSWORD, &first);
    create_vault(&app, &token, &old_master, "a", 1).await;
    let next = params(TARGET);
    let new_master = c.master_v2(NEW_PASSWORD, &next);
    let sync = sync_all(&app, &token).await;
    let body = password_body(&c, 1, &next, rewraps(&sync, &old_master, &new_master));

    // 今のパスワードが違えば、403（401 ではない）で何も変えない。
    let mut wrong = body.clone();
    wrong["current_auth_key"] = json!(c.auth_key(b"not the password"));
    let res = change_password(&app, &token, wrong).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "reauthentication_failed");

    // 世代が違えば 409 `master_key_changed`。
    let mut stale = body.clone();
    stale["expected_generation"] = json!(0);
    let res = change_password(&app, &token, stale).await;
    assert_eq!(res.body["error"], "master_key_changed", "{}", res.raw);

    // 第 2 段のコストが目標と違えば 409 `kdf_target_changed`。
    let mut cost = body.clone();
    cost["master_kdf"]["memory_kib"] = json!(64);
    let res = change_password(&app, &token, cost).await;
    assert_eq!(res.body["error"], "kdf_target_changed", "{}", res.raw);

    // 第 2 段のソルトが今と同じなら 400（必ず新しく作る）。
    let mut same_salt = body.clone();
    same_salt["master_kdf"]["salt"] = json!(URL_SAFE_NO_PAD.encode(first.salt));
    let res = change_password(&app, &token, same_salt).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "invalid_master_kdf");

    // Vault が欠けていれば 409 `version_conflict`。
    let mut missing = body.clone();
    missing["vaults"] = json!([]);
    let res = change_password(&app, &token, missing).await;
    assert_eq!(res.body["error"], "version_conflict", "{}", res.raw);

    // どれも何も変えていない。
    assert_eq!(auth_epoch(&pool, &c.email).await, 0);
    let res = change_password(&app, &token, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

#[tokio::test]
async fn change_password_follows_the_cost_table_without_a_target() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("v1@example.com");
    register(&app, &c, None).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1(OLD_PASSWORD);
    create_vault(&app, &token, &v1, "a", 0).await;
    let sync = sync_all(&app, &token).await;

    // v1 で目標が無ければ、`serk-core` の第 2 段の下限で v2 になる。下限のコストの導出は重いので、
    // ラップには小さなコストで導出した鍵を使う（サーバはラップの中身を確かめられない）。
    let small = params(TARGET);
    let new_master = c.master_v2(NEW_PASSWORD, &small);
    let mut minimum = params(TARGET);
    let min = serk_core::kdf::MASTER_COST_MIN;
    (minimum.memory_kib, minimum.iterations, minimum.parallelism) =
        (min.memory_kib, min.iterations, min.parallelism);

    let res = change_password(
        &app,
        &token,
        password_body(&c, 0, &small, rewraps(&sync, &v1, &new_master)),
    )
    .await;
    assert_eq!(res.body["error"], "kdf_target_changed", "{}", res.raw);

    let res = change_password(
        &app,
        &token,
        password_body(&c, 0, &minimum, rewraps(&sync, &v1, &new_master)),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 1);
    let token = res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // v2 で目標が無ければ、今のコストのまま（ソルトは新しく作る）。
    let sync = sync_all(&app, &token).await;
    let mut again = params(TARGET);
    (again.memory_kib, again.iterations, again.parallelism) =
        (min.memory_kib, min.iterations, min.parallelism);
    let mut body = password_body(&c, 1, &again, rewraps(&sync, &new_master, &new_master));
    body["current_auth_key"] = json!(c.auth_key(NEW_PASSWORD));
    let res = change_password(&app, &token, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 2);
}

#[tokio::test]
async fn change_password_requires_step_up_when_passkeys_exist() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("stepup@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let token = login(&app, &c).await;
    // ログインしたあとにパスキーが登録された（step-up の時刻は無い）。中身はこのテストでは使わない。
    sqlx::query(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, x'01', '{}', 'key', 0 FROM users WHERE email = ?",
    )
    .bind(&c.email)
    .execute(&pool)
    .await
    .unwrap();
    let next = params(TARGET);
    let body = password_body(&c, 1, &next, vec![]);
    let res = change_password(&app, &token, body.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "step_up_required");

    // step-up を通ったセッションなら変えられ、新しいセッションは step-up の時刻を引き継ぐ。
    let at = db::now_ms();
    sqlx::query("UPDATE sessions SET second_factor_at = ?")
        .bind(at)
        .execute(&pool)
        .await
        .unwrap();
    let res = change_password(&app, &token, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let copied: Option<i64> =
        sqlx::query_scalar("SELECT second_factor_at FROM sessions WHERE revoked_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(copied, Some(at));
}

#[tokio::test]
async fn password_staging_is_separate_from_the_kdf_switch() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("staged@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let token = login(&app, &c).await;
    let old_master = c.master_v2(OLD_PASSWORD, &first);
    for id in ["a", "b"] {
        create_vault(&app, &token, &old_master, id, 1).await;
    }
    let next = params(TARGET);
    let new_master = c.master_v2(NEW_PASSWORD, &next);
    let sync = sync_all(&app, &token).await;
    let wraps = rewraps(&sync, &old_master, &new_master);

    // 別の端末が第 2 段の切り替えのために預けた行（古い Master Key で開けるラップとみなす）。
    sqlx::query(
        "INSERT INTO master_kdf_staged_vaults
             (user_id, purpose, vault_id, master_kdf_salt, master_kdf_memory_kib,
              master_kdf_iterations, master_kdf_parallelism, key_epoch, generation, version,
              wrapped_key, created_at)
         SELECT user_id, 'kdf', id, x'00000000000000000000000000000000', 32, 1, 1, key_epoch,
                generation, version, wrapped_key, 0
         FROM vaults WHERE id = 'a'",
    )
    .execute(&pool)
    .await
    .unwrap();

    let stage = app
        .call(
            Method::POST,
            "/api/v1/account/password/staged-vaults",
            Some(&token),
            Some(json!({
                "expected_generation": 1,
                "master_kdf": master_json(&next),
                "vaults": [wraps[0].clone()],
            })),
        )
        .await;
    assert_eq!(stage.status, StatusCode::OK, "{}", stage.raw);
    // 数えるのは同じ用途の行だけ。
    assert_eq!(stage.body["staged"], 1);
    let count = |purpose: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM master_kdf_staged_vaults WHERE purpose = ?",
            )
            .bind(purpose)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(count("kdf").await, 1);

    // 確定は、預けたパスワードの変更の行と本文をあわせて全 Vault にし、一時保存を用途によらず消す。
    let res = change_password(
        &app,
        &token,
        password_body(&c, 1, &next, vec![wraps[1].clone()]),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(count("kdf").await, 0);
    assert_eq!(count("password").await, 0);
}

#[tokio::test]
async fn extension_sessions_cannot_reach_account_routes() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("ext@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let token = login(&app, &c).await;
    create_vault(&app, &token, &c.master_v2(OLD_PASSWORD, &first), "a", 1).await;
    let ext = app
        .call(
            Method::POST,
            "/api/v1/auth/extension-sessions",
            Some(&token),
            Some(json!({ "vault_ids": ["a"] })),
        )
        .await;
    let ext_token = ext.body["access_token"].as_str().unwrap().to_owned();
    let next = params(TARGET);
    for (method, uri, body) in [
        (Method::GET, "/api/v1/account", None),
        (
            Method::POST,
            "/api/v1/account/password",
            Some(password_body(&c, 1, &next, vec![])),
        ),
        (
            Method::DELETE,
            "/api/v1/account/password/staged-vaults",
            None,
        ),
    ] {
        let res = app.call(method, uri, Some(&ext_token), body).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.raw);
    }
}

#[tokio::test]
async fn get_account_returns_a_stable_account_id() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("Account@Example.com");
    register(&app, &c, None).await;
    let token = login(&app, &c).await;
    let res = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["email"], "account@example.com");
    assert_eq!(res.body["master_key_generation"], 0);
    assert_eq!(res.body["passkeys"], 0);
    let id = res.body["account_id"].as_str().unwrap().to_owned();
    assert_eq!(URL_SAFE_NO_PAD.decode(&id).unwrap().len(), 16);
    // 応答に整数の `users.id` は出さない。
    assert!(res.body.get("id").is_none());

    // 0009 より前からある行（`public_id` が無い）は、サーバの秘密と行の値から決まる値で埋める。
    // 起動し直しても同じ値になる。
    sqlx::query("UPDATE users SET public_id = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .await;
    let derived = res.body["account_id"].as_str().unwrap().to_owned();
    assert_ne!(derived, id);
    sqlx::query("UPDATE users SET public_id = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let app = start(&pool, None).await;
    let res = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .await;
    assert_eq!(res.body["account_id"], derived);
}

#[tokio::test]
async fn get_account_does_not_log_an_error_on_success() {
    struct CaptureError(Arc<AtomicBool>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for CaptureError {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _context: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if *event.metadata().level() == tracing::Level::ERROR {
                self.0.store(true, Ordering::Relaxed);
            }
        }
    }

    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let client = Client::new("account@example.com");
    register(&app, &client, None).await;
    let token = login(&app, &client).await;
    let logged_error = Arc::new(AtomicBool::new(false));
    let subscriber = tracing_subscriber::registry().with(CaptureError(logged_error.clone()));
    let response = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .with_subscriber(subscriber)
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(!logged_error.load(Ordering::Relaxed));
}

#[tokio::test]
async fn user_ids_are_not_reused_after_deletion() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let a = Client::new("a@example.com");
    let b = Client::new("b@example.com");
    register(&app, &a, None).await;
    register(&app, &b, None).await;
    let id_of = |email: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE email = ?")
                .bind(email)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let b_id = id_of("b@example.com").await;
    // いちばん大きい `id` の行を消す（SQLite の `INTEGER PRIMARY KEY` なら、次の挿入で使い直す）。
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(b_id)
        .execute(&pool)
        .await
        .unwrap();
    let again = Client::new("b@example.com");
    register(&app, &again, None).await;
    assert!(id_of("b@example.com").await > b_id);
}

// ---------------------------------------------------------------------------
// メールアドレスの変更（ADR 0016 の 3）
// ---------------------------------------------------------------------------

async fn change_email(app: &TestApp, token: &str, current: &str, new_email: &str) -> Res {
    app.call(
        Method::POST,
        "/api/v1/account/email",
        Some(token),
        Some(json!({ "current_auth_key": current, "new_email": new_email })),
    )
    .await
}

async fn kdf_salt(app: &TestApp, email: &str) -> Value {
    app.call(
        Method::POST,
        "/api/v1/auth/kdf-params",
        None,
        Some(json!({ "email": email })),
    )
    .await
    .body["salt"]
        .clone()
}

#[tokio::test]
async fn change_email_keeps_keys_and_sessions() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("before@example.com");
    register(&app, &c, None).await;
    let other = Client::new("taken@example.com");
    register(&app, &other, None).await;
    let token = login(&app, &c).await;
    let other_device = login(&app, &c).await;
    let account = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .await;
    for to in ["before@example.com", "someone@example.com"] {
        serk_server::api::invites::create(&pool, Some(to), std::time::Duration::from_secs(3600))
            .await
            .unwrap();
    }

    // 今のパスワードが違えば 403、ほかのアカウントのアドレスなら 409。
    let res = change_email(
        &app,
        &token,
        &c.auth_key(b"wrong password"),
        "after@example.com",
    )
    .await;
    assert_eq!(res.body["error"], "reauthentication_failed", "{}", res.raw);
    let res = change_email(&app, &token, &c.auth_key(OLD_PASSWORD), "Taken@Example.com").await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "email_taken");
    let res = change_email(&app, &token, &c.auth_key(OLD_PASSWORD), "not an address").await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);

    let res = change_email(
        &app,
        &token,
        &c.auth_key(OLD_PASSWORD),
        " After@Example.com ",
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["email"], "after@example.com");

    // 古いメールアドレスに宛てた未使用の招待は消え、ほかの宛先の招待は残る（ADR 0016 の 3-1）。
    let invites: Vec<Option<String>> = sqlx::query_scalar("SELECT email FROM invites ORDER BY id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(invites, vec![Some("someone@example.com".to_owned())]);

    // セッションは失効させず、アカウントの ID と鍵は変わらない。
    for t in [&token, &other_device] {
        let res = app
            .call(Method::GET, "/api/v1/account", Some(t), None)
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        assert_eq!(res.body["email"], "after@example.com");
        assert_eq!(res.body["account_id"], account.body["account_id"]);
    }
    // 新しいアドレスの `kdf-params` は本物のソルトを返し、同じ Auth Key でログインできる。
    // 古いアドレスはダミーの値に変わる。
    assert_eq!(
        kdf_salt(&app, "after@example.com").await,
        json!(URL_SAFE_NO_PAD.encode(&c.kdf.salt))
    );
    assert_ne!(
        kdf_salt(&app, "before@example.com").await,
        json!(URL_SAFE_NO_PAD.encode(&c.kdf.salt))
    );
    let moved = Client {
        email: "after@example.com".to_owned(),
        ..c
    };
    assert_eq!(
        login_with(&app, &moved, OLD_PASSWORD).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn change_email_and_delete_require_step_up_with_passkeys() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("stepup-email@example.com");
    register(&app, &c, None).await;
    let token = login(&app, &c).await;
    sqlx::query(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, x'02', '{}', 'key', 0 FROM users",
    )
    .execute(&pool)
    .await
    .unwrap();
    let current = c.auth_key(OLD_PASSWORD);
    let res = change_email(&app, &token, &current, "new@example.com").await;
    assert_eq!(res.body["error"], "step_up_required", "{}", res.raw);
    let res = delete_account(&app, &token, &current).await;
    assert_eq!(res.body["error"], "step_up_required", "{}", res.raw);

    sqlx::query("UPDATE sessions SET second_factor_at = ?")
        .bind(db::now_ms())
        .execute(&pool)
        .await
        .unwrap();
    let res = change_email(&app, &token, &current, "new@example.com").await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let res = delete_account(&app, &token, &current).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
}

// ---------------------------------------------------------------------------
// アカウントの削除（ADR 0016 の 4-2・5）
// ---------------------------------------------------------------------------

async fn delete_account(app: &TestApp, token: &str, current: &str) -> Res {
    app.call(
        Method::DELETE,
        "/api/v1/account",
        Some(token),
        Some(json!({ "current_auth_key": current })),
    )
    .await
}

/// テーブルごとに、ユーザー `?` に直接・間接に属する行を選ぶ条件。サーバ共通の行のテーブルは
/// `None`。あとからテーブルを足したら、ここに足さないと [`deletion_cascades_to_every_table`] が
/// 落ちる（連鎖の漏れを見つけるため。ADR 0016 の 5-1）。
fn owned_rows(table: &str) -> Option<&'static str> {
    const BY_SESSION: &str = "session_id IN (SELECT id FROM sessions WHERE user_id = ?)";
    const BY_VAULT: &str = "vault_pk IN (SELECT pk FROM vaults WHERE user_id = ?)";
    Some(match table {
        "users" => "id = ?",
        "sessions"
        | "vaults"
        | "account_encryption_keys"
        | "creator_registries"
        | "creator_signer_meta"
        | "items"
        | "tombstones"
        | "master_kdf_staged_vaults"
        | "webauthn_credentials"
        | "recovery_codes"
        | "second_factor_failures"
        | "webauthn_challenges"
        | "recovery_attempts"
        | "pending_logins"
        | "cli_approval_requests"
        | "extension_approval_requests" => "user_id = ?",
        "used_refresh_tokens" | "sync_continuations" | "session_vault_scopes" => BY_SESSION,
        "item_revisions" => "item_pk IN (SELECT pk FROM items WHERE user_id = ?)",
        // そのメールアドレスに宛てた未使用の招待（`users` を参照しないので、削除で消す。ADR 0016 の 5-1）。
        "invites" => "used_at IS NULL AND email = (SELECT email FROM users WHERE id = ?)",
        "vault_rotations" | "vault_rotation_items" | "vault_rotation_revisions" => BY_VAULT,
        // 解錠のログインの challenge は、認証の前に作るのでアカウントに結び付かない（5 分で切れる）。
        "server_settings"
        | "rate_limits"
        | "sqlite_sequence"
        | "_sqlx_migrations"
        | "passkey_unlock_challenges" => return None,
        other => panic!("テーブル {other} の持ち主を owned_rows に足してください"),
    })
}

/// ユーザーに、すべてのテーブルの行を作る（HTTP で作れない行は SQL で入れる。中身の形は問わない）。
async fn seed_every_table(pool: &SqlitePool, email: &str, base: i64) {
    let uid: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(email)
        .fetch_one(pool)
        .await
        .unwrap();
    let session: String =
        sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = ? ORDER BY created_at LIMIT 1")
            .bind(uid)
            .fetch_one(pool)
            .await
            .unwrap();
    let (vault_pk, item_pk) = (base + 1, base + 2);
    let statements = [
        "INSERT INTO creator_registries (user_id, account_key_id, version, registry_json)
         VALUES (?1, 'a', 1, '{}')",
        "INSERT INTO creator_signer_meta (user_id, signer_id, device_name, registered_at, revoked_at)
         VALUES (?1, '0123456789abcdef0123456789abcdef', 'test', 0, NULL)",
        "INSERT INTO account_encryption_keys
            (user_id, account_key_id, key_id, generation, public_key, wrapped_private_key, public_key_mac)
         VALUES (?1, 'a', '0123456789abcdef0123456789abcdef', 1, 'p', 'w', 'm')",
        "INSERT INTO vaults (pk, user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at, key_epoch)
         VALUES (?2, ?1, 'v', 'm', 'w', 1, 1, 1, 2, 0, 0, 1)",
        "INSERT INTO items (pk, vault_pk, user_id, id, encrypted_payload, payload_bytes, version,
                            created_at, updated_at, revision)
         VALUES (?3, ?2, ?1, 'i', 'p', 1, 2, 0, 0, 2)",
        "INSERT INTO item_revisions (item_pk, revision_number, encrypted_payload, created_at)
         VALUES (?3, 1, 'old', 0)",
        "INSERT INTO tombstones (user_id, vault_id, item_id, change_seq, deleted_at)
         VALUES (?1, 'v', 'gone', 3, 0)",
        "INSERT INTO used_refresh_tokens (token_hash, session_id, expires_at)
         VALUES (randomblob(32), ?4, 9999999999999)",
        "INSERT INTO sync_continuations (token_hash, session_id, cursor, full_sync_started_at,
                                         created_at, vault_filter)
         VALUES (randomblob(32), ?4, 1, 0, 0, '')",
        "INSERT INTO session_vault_scopes (session_id, vault_id, generation) VALUES (?4, 'v', 1)",
        "INSERT INTO vault_rotations (vault_pk, rotation_id, key_epoch, wrapped_key,
                                      encrypted_metadata, base_version, created_at)
         VALUES (?2, 'r', 2, 'w2', 'm2', 1, 0)",
        "INSERT INTO vault_rotation_items (vault_pk, item_pk, item_version, encrypted_payload)
         VALUES (?2, ?3, 2, 'p2')",
        "INSERT INTO vault_rotation_revisions (vault_pk, item_pk, revision_number, item_version,
                                               encrypted_payload)
         VALUES (?2, ?3, 1, 2, 'old2')",
        "INSERT INTO master_kdf_staged_vaults (user_id, purpose, vault_id, master_kdf_salt,
             master_kdf_memory_kib, master_kdf_iterations, master_kdf_parallelism, key_epoch,
             generation, version, wrapped_key, created_at)
         VALUES (?1, 'password', 'v', zeroblob(16), 32, 1, 1, 1, 1, 1, 'w', 0)",
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         VALUES (?1, randomblob(16), '{}', 'k', 0)",
        "INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?1, randomblob(32), 0)",
        "INSERT INTO second_factor_failures (user_id, failures, last_failure_at)
         VALUES (?1, 1, 0)",
        "INSERT INTO webauthn_challenges (id, user_id, session_id, purpose, state, expires_at)
         VALUES (hex(randomblob(8)), ?1, ?4, 'step_up', '{}', 9999999999999)",
        "INSERT INTO pending_logins (id, user_id, poll_secret_hash, user_code_hash, created_at,
                                     expires_at)
         VALUES (hex(randomblob(8)), ?1, randomblob(32), randomblob(32), 0, 9999999999999)",
        "INSERT INTO cli_approval_requests
             (id, user_id, credential_id, auth_epoch, poll_secret_hash, user_code_hash,
              expected_email_hash, device_name, created_at, expires_at)
         SELECT hex(randomblob(8)), user_id, id, 0, randomblob(32), randomblob(32),
                randomblob(32), 'test CLI', 0, 9999999999999
         FROM webauthn_credentials WHERE user_id = ?1",
        "INSERT INTO extension_approval_requests
             (id, kind, poll_secret_hash, user_code_hash, expected_email_hash, device_name,
              extension_id, requested_vault_ids, created_at, expires_at, user_id, credential_id,
              auth_epoch)
         VALUES (hex(randomblob(8)), 'login', randomblob(32), randomblob(32), randomblob(32),
                 'test extension', '0123456789abcdef0123456789abcdef', '[]', 0, 9999999999999,
                 ?1, 0, 0)",
        "INSERT INTO recovery_attempts (id, user_id, secret_hash, recovery_key_id, account_key_id,
                                         auth_epoch, second_factor_required, device_name,
                                         created_at, expires_at)
         VALUES (hex(randomblob(16)), ?1, randomblob(32), 'r', 'a', 0, 1, 'test', 0, 9999999999999)",
        "INSERT INTO rate_limits (key, window_start, count) VALUES ('test-' || ?1, 0, 1)",
        "INSERT INTO invites (code_hash, email, created_at, expires_at)
         SELECT randomblob(32), email, 0, 9999999999999 FROM users WHERE id = ?1",
    ];
    for sql in statements {
        sqlx::query(sql)
            .bind(uid)
            .bind(vault_pk)
            .bind(item_pk)
            .bind(&session)
            .execute(pool)
            .await
            .unwrap();
    }
    // パスキーの行を入れたので、削除の step-up を通しておく。
    sqlx::query("UPDATE sessions SET second_factor_at = ? WHERE user_id = ?")
        .bind(db::now_ms())
        .bind(uid)
        .execute(pool)
        .await
        .unwrap();
}

async fn table_counts(pool: &SqlitePool, uid: i64) -> Vec<(String, i64, Option<i64>)> {
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .fetch_all(pool)
            .await
            .unwrap();
    let mut out = Vec::new();
    for table in tables {
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM \"{table}\""
        )))
        .fetch_one(pool)
        .await
        .unwrap();
        let owned = match owned_rows(&table) {
            Some(cond) => Some(
                sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
                    "SELECT count(*) FROM \"{table}\" WHERE {cond}"
                )))
                .bind(uid)
                .fetch_one(pool)
                .await
                .unwrap(),
            ),
            None => None,
        };
        out.push((table, total, owned));
    }
    out
}

#[tokio::test]
async fn deletion_cascades_to_every_table() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let gone = Client::new("gone@example.com");
    let kept = Client::new("kept@example.com");
    register(&app, &gone, None).await;
    register(&app, &kept, None).await;
    let token = login(&app, &gone).await;
    login(&app, &kept).await;
    seed_every_table(&pool, &gone.email, 100).await;
    seed_every_table(&pool, &kept.email, 200).await;
    let id_of = |email: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT id FROM users WHERE email = ?")
                .bind(email)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let (gone_id, kept_id) = (
        id_of("gone@example.com").await,
        id_of("kept@example.com").await,
    );
    let before_gone = table_counts(&pool, gone_id).await;
    let before_kept = table_counts(&pool, kept_id).await;
    // どのユーザーのテーブルにも、消す側の行がある（テストが何も確かめないまま通らないように）。
    for (table, _, owned) in &before_gone {
        if let Some(n) = owned {
            assert!(*n > 0, "{table} に消す側の行がありません");
        }
    }

    // 今のパスワードが違えば消さない。
    let res = delete_account(&app, &token, &gone.auth_key(b"wrong password")).await;
    assert_eq!(res.body["error"], "reauthentication_failed", "{}", res.raw);

    let res = delete_account(&app, &token, &gone.auth_key(OLD_PASSWORD)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);

    let fk: Vec<(String,)> = sqlx::query_as("SELECT \"table\" FROM pragma_foreign_key_check")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(fk.is_empty(), "{fk:?}");
    let after_gone = table_counts(&pool, gone_id).await;
    let after_kept = table_counts(&pool, kept_id).await;
    for (((table, before, _), (_, after, owned_after)), (_, _, kept_after)) in
        before_gone.iter().zip(&after_gone).zip(&after_kept)
    {
        match owned_after {
            // 消した側の行は 0、残す側の行の数は変わらない。
            Some(n) => {
                assert_eq!(*n, 0, "{table} に消したユーザーの行が残っています");
                let kept_before = before_kept.iter().find(|t| &t.0 == table).unwrap().2;
                assert_eq!(
                    *kept_after, kept_before,
                    "{table} の残す側の行の数が変わりました"
                );
            }
            // サーバ共通の行は、消したあとも残る（使った最大の `id` の記録を含む）。
            None => assert_eq!(after, before, "{table} の行の数が変わりました"),
        }
    }
    // セッションは使えない。同じメールアドレスで登録し直すと、使った `id` より大きい値になる。
    let res = app
        .call(Method::GET, "/api/v1/account", Some(&token), None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    register(&app, &Client::new("gone@example.com"), None).await;
    assert!(id_of("gone@example.com").await > kept_id);
}

#[tokio::test]
async fn admin_deletion_checks_the_confirmed_account() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("admin@example.com");
    register(&app, &c, None).await;
    let account = db::find_account(&pool, "admin@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(account.public_id.is_some());

    // 確認のあいだに対象がメールアドレスを変え、別の人が元のアドレスで登録した。
    sqlx::query("UPDATE users SET email = 'moved@example.com'")
        .execute(&pool)
        .await
        .unwrap();
    register(&app, &Client::new("admin@example.com"), None).await;
    assert!(!db::delete_confirmed_account(&pool, &account).await.unwrap());
    let users: i64 = sqlx::query_scalar("SELECT count(*) FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(users, 2);

    // 確認したときと同じなら消す。
    let account = db::find_account(&pool, "admin@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(db::delete_confirmed_account(&pool, &account).await.unwrap());
    assert!(
        db::find_account(&pool, "admin@example.com")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn deleting_the_highest_id_without_a_record_does_not_reuse_it() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("last@example.com");
    register(&app, &c, None).await;
    let token = login(&app, &c).await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    // 0009 より前から使っていて、そのあと誰も登録していない DB（記録が無い）。
    sqlx::query("DELETE FROM server_settings WHERE key = 'max_user_id'")
        .execute(&pool)
        .await
        .unwrap();
    let res = delete_account(&app, &token, &c.auth_key(OLD_PASSWORD)).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    register(&app, &Client::new("next@example.com"), None).await;
    let next: i64 = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(next > id);
}

#[tokio::test]
async fn admin_connection_neither_creates_nor_migrates() {
    let dir = temp_dir("serk-admin");
    let path = dir.join("serk.db");
    let url = format!("sqlite://{}?mode=rwc", path.display());

    // 接続先にファイルが無ければ、`mode=rwc` でも作らずに止める。インメモリ DB も開かない。
    assert!(db::connect_existing(&url).await.is_err());
    assert!(!path.exists());
    assert!(db::connect_existing("sqlite::memory:").await.is_err());

    // サーバが作って migration を当てた DB は開ける。
    db::connect(&url).await.unwrap().close().await;
    let pool = db::connect_existing(&url).await.unwrap();
    let count = |pool: SqlitePool| async move {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let applied = count(pool.clone()).await;

    // 当たっていない migration がある（古い DB）なら、当てずに止める。
    sqlx::query(
        "DELETE FROM _sqlx_migrations WHERE version = (SELECT max(version) FROM _sqlx_migrations)",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    assert!(db::connect_existing(&url).await.is_err());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    assert_eq!(count(pool.clone()).await, applied - 1);
    pool.close().await;

    // このバイナリが知らない migration が当たっている（サーバのほうが新しい）なら止める。
    let pool = db::connect_in_memory().await.unwrap();
    db::ensure_migrated(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum,
                                       execution_time)
         VALUES (99999, 'newer', CURRENT_TIMESTAMP, 1, x'00', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(db::ensure_migrated(&pool).await.is_err());

    std::fs::remove_dir_all(&dir).unwrap();
}

/// テスト用の、使い捨てのフォルダ。
fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let mut tag = [0u8; 8];
    getrandom::getrandom(&mut tag).unwrap();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}", URL_SAFE_NO_PAD.encode(tag)));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// バックアップから復元すると、失効させたセッションが使えるようになる。全セッションの失効を流すと、
/// 復元の前に失効させたものも、そうでないものも使えなくなり、データとログインは残る（#350）。
#[tokio::test]
async fn revoking_all_sessions_after_a_restore_keeps_lost_devices_out() {
    let dir = temp_dir("serk-restore");
    let url = |name: &str| format!("sqlite://{}?mode=rwc", dir.join(name).display());
    let refresh = async |app: &TestApp, token: &str| {
        let body = json!({ "refresh_token": token });
        app.call(Method::POST, "/api/v1/auth/refresh", None, Some(body))
            .await
            .status
    };
    let get = async |app: &TestApp, uri: &str, token: &str| {
        app.call(Method::GET, uri, Some(token), None).await.status
    };

    let pool = db::connect(&url("serk.db")).await.unwrap();
    let app = start(&pool, None).await;
    let alice = Client::new("alice@example.com");
    let bob = Client::new("bob@example.com");
    register(&app, &alice, None).await;
    register(&app, &bob, None).await;
    let lost = login_with(&app, &alice, OLD_PASSWORD).await.body;
    let (lost_access, lost_refresh) = (
        lost["access_token"].as_str().unwrap(),
        lost["refresh_token"].as_str().unwrap(),
    );
    let other = login(&app, &bob).await;
    create_vault(&app, lost_access, &alice.master_v1(OLD_PASSWORD), "v", 0).await;
    let uid: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = 'alice@example.com'")
        .fetch_one(&pool)
        .await
        .unwrap();
    for sql in [
        "INSERT INTO pending_logins (id, user_id, poll_secret_hash, user_code_hash, status,
                                     created_at, expires_at)
         VALUES ('p', ?1, x'01', x'01', 'approved', 0, 9999999999999)",
        "INSERT INTO cli_approval_requests (id, poll_secret_hash, user_code_hash,
             expected_email_hash, device_name, created_at, expires_at, user_id, credential_id,
             auth_epoch)
         VALUES ('c', x'01', x'01', x'01', 'cli', 0, 9999999999999, ?1, 1, 0)",
        "INSERT INTO extension_approval_requests (id, kind, poll_secret_hash, user_code_hash,
             expected_email_hash, device_name, extension_id, requested_vault_ids, created_at,
             expires_at, user_id, credential_id, auth_epoch)
         VALUES ('e', 'login', x'01', x'01', x'01', 'ext', 'x', '[]', 0, 9999999999999, ?1, 1, 0)",
        "INSERT INTO recovery_attempts (id, user_id, secret_hash, recovery_key_id,
             account_key_id, auth_epoch, second_factor_required, device_name, created_at,
             expires_at)
         VALUES ('r', ?1, x'01', 'r', 'a', 0, 0, 'web', 0, 9999999999999)",
        "INSERT INTO webauthn_challenges (id, user_id, session_id, purpose, state, expires_at)
         SELECT 'w', ?1, id, 'step_up', '{}', 9999999999999 FROM sessions WHERE user_id = ?1",
        "INSERT INTO passkey_unlock_challenges (id, state, created_at, expires_at)
         SELECT 'u', '{}', 0, 9999999999999 WHERE ?1 > 0",
    ] {
        sqlx::query(sql).bind(uid).execute(&pool).await.unwrap();
    }

    // バックアップを取ったあとに、なくした端末のセッションを失効させる。
    sqlx::query("VACUUM INTO ?")
        .bind(dir.join("backup.db").to_str().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let logout = app
        .call(Method::POST, "/api/v1/auth/logout", Some(lost_access), None)
        .await;
    assert_eq!(logout.status, StatusCode::NO_CONTENT, "{}", logout.raw);
    assert_eq!(refresh(&app, lost_refresh).await, StatusCode::UNAUTHORIZED);
    pool.close().await;

    // 復元しただけでは、また使える。
    let pool = db::connect_existing(&url("backup.db")).await.unwrap();
    let app = start(&pool, None).await;
    assert_eq!(
        get(&app, "/api/v1/vaults/v", lost_access).await,
        StatusCode::OK
    );
    assert_eq!(db::count_active_sessions(&pool).await.unwrap(), 2);

    let revoked = db::revoke_all_sessions(&pool).await.unwrap();
    assert_eq!(
        revoked,
        db::RevokedAll {
            sessions: 2,
            pending: 4
        }
    );
    assert_eq!(db::count_active_sessions(&pool).await.unwrap(), 0);
    for token in [lost_access, other.as_str()] {
        assert_eq!(
            get(&app, "/api/v1/account", token).await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(refresh(&app, lost_refresh).await, StatusCode::UNAUTHORIZED);
    let challenges: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM webauthn_challenges)
              + (SELECT count(*) FROM passkey_unlock_challenges)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(challenges, 0);
    // もう一度流しても、何も起きない。
    assert_eq!(
        db::revoke_all_sessions(&pool).await.unwrap(),
        db::RevokedAll {
            sessions: 0,
            pending: 0
        }
    );
    // アカウントとデータは残り、ログインし直せる。
    let again = login(&app, &alice).await;
    assert_eq!(get(&app, "/api/v1/vaults/v", &again).await, StatusCode::OK);

    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 復元した古い版の DB は、開いただけでは変えず、`migrate` で足りない migration を当てる。新しい版の DB
/// には当てない。serk-server のものではないファイルには、何も書かない（#350）。
#[tokio::test]
async fn restored_databases_can_be_migrated_before_the_server_starts() {
    let dir = temp_dir("serk-restore-old");
    let url = |name: &str| format!("sqlite://{}?mode=rwc", dir.join(name).display());

    // 無ければ作らない。空のファイルと、ほかのアプリの DB は、中身も権限も変えない。
    assert!(db::connect_restored(&url("none.db")).await.is_err());
    assert!(!dir.join("none.db").exists());
    std::fs::write(dir.join("empty.db"), b"").unwrap();
    let other = SqlitePool::connect(&url("other.db")).await.unwrap();
    sqlx::query("CREATE TABLE notes (body TEXT)")
        .execute(&other)
        .await
        .unwrap();
    other.close().await;
    for name in ["empty.db", "other.db"] {
        let path = dir.join(name);
        let before = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().permissions(),
        );
        assert!(db::connect_restored(&url(name)).await.is_err(), "{name}");
        assert!(db::connect_existing(&url(name)).await.is_err(), "{name}");
        let after = (
            std::fs::read(&path).unwrap(),
            std::fs::metadata(&path).unwrap().permissions(),
        );
        assert_eq!(before, after, "{name}");
    }

    // 0024 が当たっていない DB。
    let url = url("serk.db");
    db::connect(&url).await.unwrap().close().await;
    let pool = SqlitePool::connect(&url).await.unwrap();
    for sql in [
        "DROP INDEX sessions_previous_refresh_token",
        "ALTER TABLE sessions DROP COLUMN previous_refresh_token_hash",
        "ALTER TABLE sessions DROP COLUMN previous_refresh_expires_at",
        "DELETE FROM _sqlx_migrations WHERE version >= 24",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool.close().await;
    assert!(db::connect_existing(&url).await.is_err());
    let pool = db::connect_restored(&url).await.unwrap();
    assert_eq!(db::count_active_sessions(&pool).await.unwrap(), 0);
    assert!(db::ensure_migrated(&pool).await.is_err());
    db::migrate(&pool).await.unwrap();
    db::ensure_migrated(&pool).await.unwrap();
    db::revoke_all_sessions(&pool).await.unwrap();

    // このバイナリが知らない migration が当たっていれば止める。
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, installed_on, success, checksum,
                                       execution_time)
         VALUES (99999, 'newer', CURRENT_TIMESTAMP, 1, x'00', 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(db::migrate(&pool).await.is_err());

    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn local_transfer_relay_limits_access_to_the_account_and_initiating_session() {
    use serk_core::local_transfer::{PairingKey, Pending, Scope, Subject};

    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let alice = Client::new("alice@example.com");
    let bob = Client::new("bob@example.com");
    register(&app, &alice, None).await;
    register(&app, &bob, None).await;
    let cli = login(&app, &alice).await;
    let web = login(&app, &alice).await;
    let outsider = login(&app, &bob).await;
    let account = app
        .call(Method::GET, "/api/v1/account", Some(&cli), None)
        .await;
    let scope = Scope {
        origin: "https://example.com".into(),
        account_id: account.body["account_id"].as_str().unwrap().to_owned(),
        account_key_id: "34".repeat(16),
        subject: Subject::VaultKey {
            vault_id: "vault".into(),
            generation: 1,
            key_epoch: 1,
        },
    };
    let pairing = PairingKey::generate().unwrap();
    let now = db::now_ms() as u64;
    let pending = Pending::begin(scope.clone(), &pairing, now).unwrap();
    let offer = pending.offer();
    let id = &offer.request.request_id;
    let url = format!("/api/v1/local-transfer/{id}");
    let reply_url = format!("{url}/reply");
    assert_eq!(
        app.call(
            Method::POST,
            "/api/v1/local-transfer",
            Some(&outsider),
            Some(json!(offer))
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        app.call(
            Method::POST,
            "/api/v1/local-transfer",
            Some(&cli),
            Some(json!(offer))
        )
        .await
        .status,
        StatusCode::CREATED
    );
    assert_eq!(
        app.call(Method::GET, &url, Some(&outsider), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.call(Method::GET, &url, Some(&web), None).await.body,
        json!(offer)
    );
    assert_eq!(
        app.call(Method::GET, &reply_url, Some(&cli), None)
            .await
            .status,
        StatusCode::ACCEPTED
    );
    // 公開鍵ラップの Vault の鍵の預託も中継する。確認値の登録と、知らない用途は断る
    let mut created = scope.clone();
    created.subject = Subject::CreatedVaultKey {
        vault_id: "created".into(),
        generation: 1,
        key_epoch: 1,
        recipient_key_id: "12".repeat(16),
        recipient_generation: 1,
        signer_id: "56".repeat(16),
        wrapped_key_sha256: "A".repeat(43),
        extension: true,
    };
    let mut checkpoint = scope.clone();
    checkpoint.subject = Subject::CreatorCheckpoint;
    let mut key_states = scope.clone();
    key_states.subject = Subject::CreatorKeyStates {
        signer_ids: vec!["ab".repeat(16)],
    };
    let mut registration_key_states = scope.clone();
    registration_key_states.subject = Subject::CreatorRegistrationKeyStates {
        account_tag: "001122334455".into(),
        signer_id: "ab".repeat(16),
        service_id: "cd".repeat(16),
        public_key: "A".repeat(43),
        initialize: false,
        signer_ids: vec!["ab".repeat(16)],
    };
    for (scope, status) in [
        (created, StatusCode::CREATED),
        (key_states, StatusCode::CREATED),
        (registration_key_states, StatusCode::CREATED),
        (checkpoint, StatusCode::FORBIDDEN),
    ] {
        let offer = json!(Pending::begin(scope, &pairing, now).unwrap().offer());
        let sent = app
            .call(
                Method::POST,
                "/api/v1/local-transfer",
                Some(&cli),
                Some(offer),
            )
            .await;
        assert_eq!(sent.status, status);
    }
    let mut unknown = json!(offer);
    unknown["request"]["scope"]["subject"] = json!({"purpose": "future_key"});
    let sent = app
        .call(
            Method::POST,
            "/api/v1/local-transfer",
            Some(&cli),
            Some(unknown),
        )
        .await;
    assert_eq!(sent.status, StatusCode::BAD_REQUEST);
    let capabilities = app
        .call(
            Method::GET,
            "/api/v1/account/vault-creation",
            Some(&cli),
            None,
        )
        .await;
    assert_eq!(capabilities.body["creator_key_states"], true);
    let reply = offer.respond(&pairing, &scope, now, &[42; 32]).unwrap();
    assert_eq!(
        app.call(Method::POST, &reply_url, Some(&web), Some(json!(reply)))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.call(Method::GET, &reply_url, Some(&web), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        app.call(Method::GET, &reply_url, Some(&cli), None)
            .await
            .body,
        json!(reply)
    );
    assert_eq!(
        app.call(Method::DELETE, &url, Some(&cli), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        app.call(Method::GET, &url, Some(&web), None).await.status,
        StatusCode::NOT_FOUND
    );
}

/// パスワードを変えたあとは、変更前のリフレッシュトークンを、今のものも「1 つ前」のものも使えない
/// （ADR 0007 の 2-1）。失効の理由の返し方も変わらない。
#[tokio::test]
async fn refresh_tokens_from_before_a_password_change_are_refused() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("change-refresh@example.com");
    let first = params(TARGET);
    register(&app, &c, Some(&first)).await;
    let refresh = async |tokens: &Value| {
        app.call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            Some(json!({ "refresh_token": tokens["refresh_token"] })),
        )
        .await
    };
    // ほかの端末が、取り替えの応答を受け取れなかった（「1 つ前」が残っている）。
    let previous = login_with(&app, &c, OLD_PASSWORD).await.body;
    let current = refresh(&previous).await;
    assert_eq!(current.status, StatusCode::OK, "{}", current.raw);

    let token = login(&app, &c).await;
    let res = change_password(
        &app,
        &token,
        password_body(&c, 1, &params(TARGET), Vec::new()),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    let kept: bool = sqlx::query_scalar(
        "SELECT previous_refresh_token_hash IS NOT NULL FROM sessions WHERE id = ?",
    )
    .bind(previous["session_id"].as_str().unwrap())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(kept);
    for tokens in [&previous, &current.body] {
        let res = refresh(tokens).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
        assert_eq!(res.body["error"], "session_revoked");
        assert_eq!(res.body["reason"], "password_changed");
    }
}
