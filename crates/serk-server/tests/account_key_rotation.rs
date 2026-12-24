//! Account Key の作り直し（ADR 0019）の統合テスト。
//!
//! クライアント側の鍵導出とラップは `serk-core` で実際に行う。サーバは Master Key で包んだ Account Key と、
//! Account Key でラップした Vault Key（暗号文）だけを受け取り、鍵そのものは受け取らない。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::borrow::Cow;
use std::str::FromStr as _;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{
    AccountKey, Envelope, KdfCost, KdfParams, MasterKdfParams, MasterKey, RecoveryKey, SecretKey,
    SymmetricKey, VaultMetadata, derive_first_stage, derive_recovery_keys, encrypt_vault_metadata,
    generate_account_key, generate_key_id, generate_vault_key, unwrap_account_key_with_master,
    unwrap_account_key_with_recovery, unwrap_vault_key, unwrap_vault_key_with_account_key,
    wrap_account_key_with_master, wrap_account_key_with_recovery, wrap_vault_key,
    wrap_vault_key_with_account_key,
};
use serk_server::config::{Argon2Cost, Settings, WebauthnSettings};
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tower::ServiceExt as _;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse};

const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 32,
    iterations: 1,
    parallelism: 1,
};
const HIGHER: Argon2Cost = Argon2Cost {
    memory_kib: 64,
    iterations: 2,
    parallelism: 1,
};

fn core(c: Argon2Cost) -> KdfCost {
    c.to_core()
}

#[derive(Clone)]
struct TestApp {
    router: Router,
}

async fn start(pool: &SqlitePool, target: Option<Argon2Cost>) -> TestApp {
    let state = AppState::new(
        pool.clone(),
        Settings {
            kdf_target: target,
            key_hierarchy_v2: true,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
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
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let raw = String::from_utf8(bytes.to_vec()).unwrap();
        let body = serde_json::from_str(&raw).unwrap_or(Value::Null);
        Res { status, body, raw }
    }

    async fn post(&self, token: &str, uri: &str, body: Value) -> Res {
        self.call(Method::POST, uri, Some(token), None, Some(body))
            .await
    }
}

const PASSWORD: &[u8] = b"correct horse battery staple";

struct Client {
    email: String,
    secret_key: SecretKey,
    kdf: KdfParams,
    auth_key_b64: String,
}

impl Client {
    fn new(email: &str) -> Self {
        let mut salt = vec![0u8; 16];
        getrandom::getrandom(&mut salt).unwrap();
        let kdf = KdfParams {
            salt,
            ..KDF_VECTOR.params()
        };
        let secret_key = SecretKey::generate().unwrap();
        let stage = derive_first_stage(PASSWORD, &secret_key, &kdf).unwrap();
        Self {
            email: email.to_owned(),
            secret_key,
            auth_key_b64: URL_SAFE_NO_PAD.encode(stage.auth_key().unwrap().as_bytes()),
            kdf,
        }
    }

    fn master_v2(&self, params: &MasterKdfParams) -> MasterKey {
        derive_first_stage(PASSWORD, &self.secret_key, &self.kdf)
            .unwrap()
            .master_key_v2(params)
            .unwrap()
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

async fn register(app: &TestApp, c: &Client, master: &MasterKdfParams) {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/register",
            None,
            None,
            Some(json!({
                "email": c.email,
                "kdf": {
                    "memory_kib": c.kdf.memory_kib,
                    "iterations": c.kdf.iterations,
                    "parallelism": c.kdf.parallelism,
                    "salt": URL_SAFE_NO_PAD.encode(&c.kdf.salt),
                },
                "auth_key": c.auth_key_b64,
                "master_kdf": master_json(master),
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

async fn login(app: &TestApp, c: &Client) -> String {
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
    res.body["access_token"].as_str().unwrap().to_owned()
}

fn metadata(vault_id: &str) -> VaultMetadata {
    VaultMetadata {
        name: vault_id.to_owned(),
        description: String::new(),
        sensitive: false,
        extra: Default::default(),
    }
}

/// 版 2 のアカウントに、Account Key でラップした Vault を作る。
async fn create_v2_vault(
    app: &TestApp,
    token: &str,
    account_key: &AccountKey,
    account_key_id: &str,
    vault_id: &str,
) -> (Res, SymmetricKey) {
    let vk = generate_vault_key().unwrap();
    let wrapped = wrap_vault_key_with_account_key(account_key, vault_id, 1, &vk).unwrap();
    let meta = encrypt_vault_metadata(&vk, vault_id, &metadata(vault_id)).unwrap();
    let res = app
        .post(
            token,
            "/api/v1/vaults",
            json!({
                "id": vault_id,
                "encrypted_metadata": meta.to_string(),
                "wrapped_key": wrapped.to_string(),
                "key_hierarchy": 2,
                "account_key_id": account_key_id,
            }),
        )
        .await;
    (res, vk)
}

async fn master_kdf(app: &TestApp, token: &str) -> Value {
    let res = app
        .call(
            Method::GET,
            "/api/v1/account/master-kdf",
            Some(token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
}

async fn sync_all(app: &TestApp, token: &str) -> Value {
    let res = app
        .call(Method::GET, "/api/v1/sync?since=0", Some(token), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body
}

async fn vault_row(app: &TestApp, token: &str, vault_id: &str) -> Value {
    sync_all(app, token).await["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == vault_id)
        .unwrap()
        .clone()
}

fn epoch_of(v: &Value) -> u64 {
    v["key_epoch"].as_u64().unwrap()
}

/// 版 2 のアカウント（Vault を `vaults` の数だけ持つ）。
struct V2 {
    c: Client,
    token: String,
    master: MasterKey,
    account_key: AccountKey,
    account_key_id: String,
    vault_keys: Vec<(String, SymmetricKey)>,
}

/// 版 1 で登録して Vault を作り、版 2 に切り替える（ADR 0017 の 1）。
async fn v2_account(app: &TestApp, email: &str, vaults: &[&str]) -> V2 {
    let c = Client::new(email);
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    register(app, &c, &params).await;
    let token = login(app, &c).await;
    let master = c.master_v2(&params);
    let mut vault_keys = Vec::new();
    for id in vaults {
        let vk = generate_vault_key().unwrap();
        let wrapped = wrap_vault_key(&master, id, 1, &vk).unwrap();
        let meta = encrypt_vault_metadata(&vk, id, &metadata(id)).unwrap();
        let res = app
            .post(
                &token,
                "/api/v1/vaults",
                json!({
                    "id": id,
                    "encrypted_metadata": meta.to_string(),
                    "wrapped_key": wrapped.to_string(),
                    "master_key_generation": 1,
                }),
            )
            .await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
        assert_eq!(res.body["account_key_id"], Value::Null);
        vault_keys.push(((*id).to_owned(), vk));
    }
    let account_key = generate_account_key().unwrap();
    let account_key_id = generate_key_id().unwrap();
    let sync = sync_all(app, &token).await;
    let rewraps: Vec<Value> = sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let id = v["id"].as_str().unwrap();
            let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
            let vk = unwrap_vault_key(&master, id, epoch_of(v), &wrapped).unwrap();
            json!({
                "vault_id": id,
                "generation": v["generation"],
                "version": v["version"],
                "key_epoch": v["key_epoch"],
                "wrapped_key": wrap_vault_key_with_account_key(&account_key, id, epoch_of(v), &vk)
                    .unwrap()
                    .to_string(),
            })
        })
        .collect();
    let res = app
        .post(
            &token,
            "/api/v1/account/key-hierarchy",
            json!({
                "expected_generation": 1,
                "master_kdf": master_json(&params),
                "account_key_id": account_key_id,
                "wrapped_account_key":
                    wrap_account_key_with_master(&master, &account_key_id, &account_key)
                        .unwrap()
                        .to_string(),
                "vaults": rewraps,
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 版 2 への切り替えで、各 Vault にラップに使った Account Key の ID が入る（ADR 0019 の 1）。
    for v in sync_all(app, &token).await["vaults"].as_array().unwrap() {
        assert_eq!(v["account_key_id"], account_key_id.as_str());
    }
    V2 {
        c,
        token,
        master,
        account_key,
        account_key_id,
        vault_keys,
    }
}

/// 作り直しの新しい Account Key。
struct Pending {
    account_key: AccountKey,
    id: String,
}

impl Pending {
    fn new() -> Self {
        Self {
            account_key: generate_account_key().unwrap(),
            id: generate_key_id().unwrap(),
        }
    }
}

fn begin_body(a: &V2, p: &Pending, generation: i64, remove: &[i64]) -> Value {
    json!({
        "current_auth_key": a.c.auth_key_b64,
        "expected_account_key_id": a.account_key_id,
        "expected_generation": generation,
        "remove_passkeys": remove,
        "pending_account_key_id": p.id,
        "pending_wrapped_account_key":
            wrap_account_key_with_master(&a.master, &p.id, &p.account_key).unwrap().to_string(),
    })
}

const ROTATION: &str = "/api/v1/account/account-key/rotation";
const FINALIZE: &str = "/api/v1/account/account-key/rotation/finalize";

/// 作り直しを始め、新しいセッションのアクセストークンを返す。
async fn begin(app: &TestApp, token: &str, body: Value) -> String {
    let res = app.post(token, ROTATION, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// Vault のローテーションを始める（新しい Vault Key を `ak` でラップし、`akid` を付ける）。
async fn begin_vault_rotation(
    app: &TestApp,
    token: &str,
    vault_id: &str,
    ak: &AccountKey,
    akid: &str,
) -> (Res, SymmetricKey, i64) {
    let v = vault_row(app, token, vault_id).await;
    let epoch = epoch_of(&v) + 1;
    let vk = generate_vault_key().unwrap();
    let res = app
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/rotation"),
            Some(token),
            v["version"].as_i64(),
            Some(json!({
                "key_epoch": epoch,
                "wrapped_key": wrap_vault_key_with_account_key(ak, vault_id, epoch, &vk)
                    .unwrap()
                    .to_string(),
                "encrypted_metadata":
                    encrypt_vault_metadata(&vk, vault_id, &metadata(vault_id)).unwrap().to_string(),
                "key_hierarchy": 2,
                "account_key_id": akid,
            })),
        )
        .await;
    (res, vk, v["version"].as_i64().unwrap())
}

/// Vault のローテーションを最後まで行う（中のアイテムは無い）。新しい Vault Key を返す。
async fn rotate_vault(
    app: &TestApp,
    token: &str,
    vault_id: &str,
    ak: &AccountKey,
    akid: &str,
) -> SymmetricKey {
    let (res, vk, version) = begin_vault_rotation(app, token, vault_id, ak, akid).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = app
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/rotation/commit"),
            Some(token),
            Some(version),
            Some(json!({ "rotation_id": res.body["rotation_id"] })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["account_key_id"], akid);
    vk
}

async fn finalize(app: &TestApp, token: &str, p: &Pending, generation: i64) -> Res {
    app.post(
        token,
        FINALIZE,
        json!({ "pending_account_key_id": p.id, "expected_generation": generation }),
    )
    .await
}

async fn abort(app: &TestApp, token: &str, id: &str) -> Res {
    app.call(
        Method::DELETE,
        ROTATION,
        Some(token),
        None,
        Some(json!({ "pending_account_key_id": id })),
    )
    .await
}

async fn count(pool: &SqlitePool, sql: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .fetch_one(pool)
        .await
        .unwrap()
}

/// パスキーの行を入れる（中身はこのテストでは使わない）。行の ID を返す。
async fn insert_passkey(pool: &SqlitePool, email: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, randomblob(16), '{}', 'key', 0 FROM users WHERE email = ?
         RETURNING id",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn pass_step_up(pool: &SqlitePool) {
    sqlx::query("UPDATE sessions SET second_factor_at = ? WHERE revoked_at IS NULL")
        .bind(db::now_ms())
        .execute(pool)
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// 始める → Vault ごとのローテーション → 確定
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rotation_replaces_the_account_key_for_every_vault() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "flow@example.com", &["a", "b"]).await;
    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;

    // 保留の Account Key は、今の Master Key で開ける。世代は進まない
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["master_key_generation"], 2);
    assert_eq!(state["account_key_id"], a.account_key_id.as_str());
    assert_eq!(state["pending_account_key_id"], p.id.as_str());
    let w: Envelope = state["pending_wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_account_key_with_master(&a.master, &p.id, &w).unwrap(),
        p.account_key
    );

    // 1 つ目の Vault を切り替えると、その Vault だけが保留の Account Key になる
    let new_a = rotate_vault(&app, &token, "a", &p.account_key, &p.id).await;
    assert_eq!(
        vault_row(&app, &token, "a").await["account_key_id"],
        p.id.as_str()
    );
    assert_eq!(
        vault_row(&app, &token, "b").await["account_key_id"],
        a.account_key_id.as_str()
    );
    // まだの Vault があれば確定しない
    let res = finalize(&app, &token, &p, 2).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "account_key_rotation_incomplete");
    assert_eq!(res.body["remaining"], json!(["b"]));

    let new_b = rotate_vault(&app, &token, "b", &p.account_key, &p.id).await;
    // 世代の照合
    let res = finalize(&app, &token, &p, 1).await;
    assert_eq!(res.body["error"], "master_key_changed");
    let res = finalize(&app, &token, &p, 2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 3);
    assert_eq!(res.body["account_key_id"], p.id.as_str());

    // 保留が今の Account Key になり、今の Master Key で開ける
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["master_key_generation"], 3);
    assert_eq!(state["account_key_id"], p.id.as_str());
    assert_eq!(state["pending_account_key_id"], Value::Null);
    assert_eq!(state["pending_wrapped_account_key"], Value::Null);
    let w: Envelope = state["wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_account_key_with_master(&a.master, &p.id, &w).unwrap(),
        p.account_key
    );

    // 古い Account Key では、今のどの Vault Key も開けない。新しい Account Key で開ける
    let sync = sync_all(&app, &token).await;
    for (v, expected) in sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .zip([&new_a, &new_b])
    {
        let id = v["id"].as_str().unwrap();
        let w: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
        assert!(unwrap_vault_key_with_account_key(&a.account_key, id, epoch_of(v), &w).is_err());
        assert_eq!(
            &unwrap_vault_key_with_account_key(&p.account_key, id, epoch_of(v), &w).unwrap(),
            expected
        );
        // 古い Vault Key とは別の鍵
        let old = &a.vault_keys.iter().find(|(i, _)| i == id).unwrap().1;
        assert_ne!(old, expected);
    }

    // 確定のあとは、新しい Account Key でだけ Vault を作れる
    let (res, _) = create_v2_vault(&app, &token, &a.account_key, &a.account_key_id, "c").await;
    assert_eq!(res.body["error"], "account_key_changed");
    let (res, _) = create_v2_vault(&app, &token, &p.account_key, &p.id, "c").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.body["account_key_id"], p.id.as_str());
    // もう作り直しの途中ではない
    let res = finalize(&app, &token, &p, 3).await;
    assert_eq!(res.body["error"], "account_key_changed");
}

#[tokio::test]
async fn beginning_revokes_every_session_and_pending_login() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "sessions@example.com", &["a"]).await;
    let other = login(&app, &a.c).await;
    let ext = app
        .post(
            &a.token,
            "/api/v1/auth/extension-sessions",
            json!({ "vault_ids": ["a"] }),
        )
        .await;
    assert_eq!(ext.status, StatusCode::CREATED, "{}", ext.raw);
    let ext = ext.body["access_token"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO pending_logins (id, user_id, poll_secret_hash, user_code_hash, created_at,
                                     expires_at)
         SELECT 'p1', id, randomblob(32), randomblob(32), 0, 9999999999999 FROM users",
    )
    .execute(&pool)
    .await
    .unwrap();
    let device: String =
        sqlx::query_scalar("SELECT device_name FROM sessions ORDER BY created_at LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();

    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;
    for (t, what) in [
        (&a.token, "要求のセッション"),
        (&other, "ほかの端末"),
        (&ext, "拡張"),
    ] {
        let res = app
            .call(
                Method::GET,
                "/api/v1/account/master-kdf",
                Some(t),
                None,
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{what}");
    }
    assert_eq!(
        master_kdf(&app, &token).await["pending_account_key_id"],
        p.id.as_str()
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM sessions WHERE revoked_at IS NULL"
        )
        .await,
        1
    );
    assert_eq!(count(&pool, "SELECT count(*) FROM pending_logins").await, 0);
    let copied: String =
        sqlx::query_scalar("SELECT device_name FROM sessions WHERE revoked_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(copied, device);
}

#[tokio::test]
async fn passkeys_are_removed_and_step_up_counts_them_before_removal() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "passkeys@example.com", &["a"]).await;
    let k1 = insert_passkey(&pool, &a.c.email).await;
    let k2 = insert_passkey(&pool, &a.c.email).await;
    sqlx::query(
        "INSERT INTO recovery_codes (user_id, code_hash, created_at)
         SELECT id, randomblob(32), 0 FROM users",
    )
    .execute(&pool)
    .await
    .unwrap();
    let p = Pending::new();

    // 全部のパスキーを消す要求でも、消す前の数で step-up を求める
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &p, 2, &[k1, k2]))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "step_up_required");
    pass_step_up(&pool).await;

    // ほかのアカウントのパスキー（無い ID）が 1 つでもあれば、何も変えずに 400
    let b = v2_account(&app, "someone@example.com", &[]).await;
    let theirs = insert_passkey(&pool, &b.c.email).await;
    for (remove, code) in [
        (vec![k1, theirs], "unknown_passkey"),
        (vec![k1, 9999], "unknown_passkey"),
        (vec![k1, k1], "duplicate_passkey"),
    ] {
        let res = app
            .post(&a.token, ROTATION, begin_body(&a, &p, 2, &remove))
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
        assert_eq!(res.body["error"], code);
    }
    assert_eq!(
        count(&pool, "SELECT count(*) FROM webauthn_credentials").await,
        3
    );
    assert_eq!(
        master_kdf(&app, &a.token).await["pending_account_key_id"],
        Value::Null
    );

    // どのパスキーにも PRF のラップを置いておく（ADR 0017 の 6）
    sqlx::query(
        "UPDATE webauthn_credentials
         SET prf_wrapped_account_key = 'w', prf_account_key_id = 'x', prf_enabled_at = 1,
             prf_wrap_format = 2",
    )
    .execute(&pool)
    .await
    .unwrap();

    // 1 つだけ消すと、復旧コードは残る
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &p, 2, &[k1]))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["passkeys"], 1);
    // 残ったパスキーの PRF のラップは、古い Account Key を包むので消す（ADR 0019 の 2 の 4）。ほかの
    // アカウントのラップは残る
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM webauthn_credentials w JOIN users u ON u.id = w.user_id
             WHERE w.prf_wrapped_account_key IS NOT NULL AND u.email = 'passkeys@example.com'"
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM webauthn_credentials WHERE prf_wrapped_account_key IS NOT NULL"
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM webauthn_credentials WHERE prf_wrap_format IS NOT NULL"
        )
        .await,
        1
    );
    let token = res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(count(&pool, "SELECT count(*) FROM recovery_codes").await, 1);
    // 新しいセッションは step-up の時刻を引き継ぐ
    let at: Option<i64> = sqlx::query_scalar(
        "SELECT s.second_factor_at FROM sessions s JOIN users u ON u.id = s.user_id
         WHERE s.revoked_at IS NULL AND u.email = 'passkeys@example.com'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(at.is_some());

    // 取りやめて、残りのパスキーも消して始め直すと、復旧コードも消える（パスキーは戻らない）
    assert_eq!(
        abort(&app, &token, &p.id).await.status,
        StatusCode::NO_CONTENT
    );
    let a = V2 { token, ..a };
    let p2 = Pending::new();
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &p2, 2, &[k2]))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["passkeys"], 0);
    assert_eq!(count(&pool, "SELECT count(*) FROM recovery_codes").await, 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM webauthn_credentials w JOIN users u ON u.id = w.user_id
             WHERE u.email = 'passkeys@example.com'"
        )
        .await,
        0
    );
}

#[tokio::test]
async fn beginning_checks_identity_and_preconditions() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "pre@example.com", &["a"]).await;
    let p = Pending::new();

    // 違うパスワードの Auth Key
    let mut body = begin_body(&a, &p, 2, &[]);
    body["current_auth_key"] = json!(URL_SAFE_NO_PAD.encode([7u8; 32]));
    let res = app.post(&a.token, ROTATION, body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.body["error"], "reauthentication_failed");
    // 今の Account Key の ID が違う
    let mut body = begin_body(&a, &p, 2, &[]);
    body["expected_account_key_id"] = json!(generate_key_id().unwrap());
    let res = app.post(&a.token, ROTATION, body).await;
    assert_eq!(res.body["error"], "account_key_changed");
    // 世代が違う
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &p, 1, &[]))
        .await;
    assert_eq!(res.body["error"], "master_key_changed");
    // 新しい ID が今の ID と同じ・形が違う
    let mut body = begin_body(&a, &p, 2, &[]);
    body["pending_account_key_id"] = json!(a.account_key_id);
    let res = app.post(&a.token, ROTATION, body).await;
    assert_eq!(res.body["error"], "invalid_account_key_id");
    let mut body = begin_body(&a, &p, 2, &[]);
    body["pending_wrapped_account_key"] = json!("plain");
    let res = app.post(&a.token, ROTATION, body).await;
    assert_eq!(res.body["error"], "invalid_envelope");

    // 保留中の Vault Key のローテーションがあれば始めない
    let (res, _, _) =
        begin_vault_rotation(&app, &a.token, "a", &a.account_key, &a.account_key_id).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &p, 2, &[]))
        .await;
    assert_eq!(res.body["error"], "rotation_pending");
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/a/rotation",
            Some(&a.token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // 始めたあとは、もう一度は始めない
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;
    let a = V2 { token, ..a };
    let res = app
        .post(&a.token, ROTATION, begin_body(&a, &Pending::new(), 2, &[]))
        .await;
    assert_eq!(res.body["error"], "account_key_rotation_pending");

    // 版 1 のアカウントでは始めない
    let c = Client::new("v1@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    register(&app, &c, &params).await;
    let token = login(&app, &c).await;
    let v1 = V2 {
        c,
        token,
        master: a.master.clone(),
        account_key: generate_account_key().unwrap(),
        account_key_id: generate_key_id().unwrap(),
        vault_keys: Vec::new(),
    };
    let res = app
        .post(
            &v1.token,
            ROTATION,
            begin_body(&v1, &Pending::new(), 1, &[]),
        )
        .await;
    assert_eq!(res.body["error"], "key_hierarchy_changed");
}

#[tokio::test]
async fn two_devices_beginning_at_once_leave_one_pending_key() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "race@example.com", &["a"]).await;
    let other = login(&app, &a.c).await;
    let (p1, p2) = (Pending::new(), Pending::new());
    let (r1, r2) = tokio::join!(
        app.post(&a.token, ROTATION, begin_body(&a, &p1, 2, &[])),
        app.post(&other, ROTATION, begin_body(&a, &p2, 2, &[])),
    );
    // 先に通ったほうが、もう一方のセッションを失効させる（あとのほうは 401）
    let (winner, winner_res) = match (r1.status, r2.status) {
        (StatusCode::OK, StatusCode::UNAUTHORIZED) => (&p1, r1),
        (StatusCode::UNAUTHORIZED, StatusCode::OK) => (&p2, r2),
        other => panic!("{other:?} {} {}", r1.raw, r2.raw),
    };
    let token = winner_res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        master_kdf(&app, &token).await["pending_account_key_id"],
        winner.id.as_str()
    );
    // 負けた端末がログインし直して始めても、作り直しの途中なので断る
    let loser = if std::ptr::eq(winner, &p1) { &p2 } else { &p1 };
    let again = login(&app, &a.c).await;
    let res = app
        .post(&again, ROTATION, begin_body(&a, loser, 2, &[]))
        .await;
    assert_eq!(res.body["error"], "account_key_rotation_pending");
    // 負けた端末の保留の ID では、確定も取りやめもできない
    assert_eq!(
        finalize(&app, &again, loser, 2).await.body["error"],
        "account_key_changed"
    );
    assert_eq!(
        abort(&app, &again, &loser.id).await.body["error"],
        "account_key_changed"
    );
}

// ---------------------------------------------------------------------------
// 作り直しのあいだ
// ---------------------------------------------------------------------------

#[tokio::test]
async fn writes_during_rotation_use_only_the_pending_account_key() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "during@example.com", &["a"]).await;
    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;

    // Vault の作成：今の ID は 409、知らない ID は 409、保留の ID は通る
    let (res, _) = create_v2_vault(&app, &token, &a.account_key, &a.account_key_id, "x").await;
    assert_eq!(res.body["error"], "account_key_rotation_pending");
    let other = Pending::new();
    let (res, _) = create_v2_vault(&app, &token, &other.account_key, &other.id, "x").await;
    assert_eq!(res.body["error"], "account_key_changed");
    let (res, _) = create_v2_vault(&app, &token, &p.account_key, &p.id, "x").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.body["account_key_id"], p.id.as_str());

    // ローテーションの開始：今の ID は 409、保留の ID は通る
    let (res, _, _) =
        begin_vault_rotation(&app, &token, "a", &a.account_key, &a.account_key_id).await;
    assert_eq!(res.body["error"], "account_key_rotation_pending");
    let (res, _, _) = begin_vault_rotation(&app, &token, "a", &other.account_key, &other.id).await;
    assert_eq!(res.body["error"], "account_key_changed");

    // ラップの更新（PATCH）は断る
    let v = vault_row(&app, &token, "a").await;
    let vk = &a.vault_keys[0].1;
    for akid in [&a.account_key_id, &p.id] {
        let res = app
            .call(
                Method::PATCH,
                "/api/v1/vaults/a",
                Some(&token),
                v["version"].as_i64(),
                Some(json!({
                    "wrapped_key": wrap_vault_key_with_account_key(
                        &p.account_key, "a", epoch_of(&v), vk).unwrap().to_string(),
                    "key_epoch": v["key_epoch"],
                    "key_hierarchy": 2,
                    "account_key_id": akid,
                })),
            )
            .await;
        assert_eq!(
            res.body["error"], "account_key_rotation_pending",
            "{}",
            res.raw
        );
    }

    // パスワードの変更は断る
    let new_password: &[u8] = b"another long passphrase";
    let stage = derive_first_stage(new_password, &a.c.secret_key, &a.c.kdf).unwrap();
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let new_master = stage.master_key_v2(&params).unwrap();
    let res = app
        .post(
            &token,
            "/api/v1/account/password",
            json!({
                "current_auth_key": a.c.auth_key_b64,
                "new_auth_key": URL_SAFE_NO_PAD.encode(stage.auth_key().unwrap().as_bytes()),
                "expected_generation": 2,
                "master_kdf": master_json(&params),
                "key_hierarchy": 2,
                "account_key_id": a.account_key_id,
                "wrapped_account_key":
                    wrap_account_key_with_master(&new_master, &a.account_key_id, &a.account_key)
                        .unwrap()
                        .to_string(),
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "account_key_rotation_pending");

    // 第 2 段の切り替えも断る（目標を上げて起動し直す）
    let app = start(&pool, Some(HIGHER)).await;
    let params = MasterKdfParams::generate(core(HIGHER)).unwrap();
    let new_master = a.c.master_v2(&params);
    let res = app
        .post(
            &token,
            "/api/v1/account/master-kdf",
            json!({
                "expected_generation": 2,
                "master_kdf": master_json(&params),
                "key_hierarchy": 2,
                "account_key_id": a.account_key_id,
                "wrapped_account_key":
                    wrap_account_key_with_master(&new_master, &a.account_key_id, &a.account_key)
                        .unwrap()
                        .to_string(),
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "account_key_rotation_pending");
    // どちらも何も変えていない
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["master_key_generation"], 2);
    assert_eq!(state["pending_account_key_id"], p.id.as_str());
}

#[tokio::test]
async fn aborting_is_allowed_only_before_any_vault_switches() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "abort@example.com", &["a", "b"]).await;
    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;

    // 違う ID は 409、取りやめると保留が消え、もう一度始められる
    let res = abort(&app, &token, &generate_key_id().unwrap()).await;
    assert_eq!(res.body["error"], "account_key_changed");
    let res = abort(&app, &token, &p.id).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["pending_account_key_id"], Value::Null);
    assert_eq!(state["pending_wrapped_account_key"], Value::Null);
    assert_eq!(state["account_key_id"], a.account_key_id.as_str());
    let res = abort(&app, &token, &p.id).await;
    assert_eq!(res.body["error"], "account_key_changed");

    // 保留の ID でローテーションを始めただけでも、取りやめない
    let a = V2 { token, ..a };
    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;
    let (res, _, _) = begin_vault_rotation(&app, &token, "a", &p.account_key, &p.id).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = abort(&app, &token, &p.id).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "account_key_rotation_started");
    // そのローテーションを取りやめても、保留の ID で作った Vault があれば取りやめない
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let (res, _) = create_v2_vault(&app, &token, &p.account_key, &p.id, "c").await;
    assert_eq!(res.status, StatusCode::CREATED);
    let res = abort(&app, &token, &p.id).await;
    assert_eq!(res.body["error"], "account_key_rotation_started");
    // 切り替えた Vault があっても同じ。前に進めて確定する
    rotate_vault(&app, &token, "a", &p.account_key, &p.id).await;
    let res = abort(&app, &token, &p.id).await;
    assert_eq!(res.body["error"], "account_key_rotation_started");
    rotate_vault(&app, &token, "b", &p.account_key, &p.id).await;
    let res = finalize(&app, &token, &p, 2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

#[tokio::test]
async fn finalizing_waits_for_pending_rotations_and_skips_deleted_vaults() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "finalize@example.com", &["a", "b", "c"]).await;
    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;
    rotate_vault(&app, &token, "a", &p.account_key, &p.id).await;
    rotate_vault(&app, &token, "b", &p.account_key, &p.id).await;

    // 切り替えたあとに、同じ Vault のローテーションをもう一度始めた（保留中）
    let (res, _, _) = begin_vault_rotation(&app, &token, "a", &p.account_key, &p.id).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let res = finalize(&app, &token, &p, 2).await;
    assert_eq!(res.body["error"], "account_key_rotation_incomplete");
    assert_eq!(res.body["remaining"], json!(["a", "c"]));
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // まだの Vault の削除と確定が並んでも、どちらかの順に通る。削除が先なら確定は通り、
    // 確定が先なら 409 で、削除のあとの確定が通る
    let c = vault_row(&app, &token, "c").await;
    let delete_uri = format!(
        "/api/v1/vaults/c?sync_cursor={}",
        c["sync_cursor"].as_i64().unwrap()
    );
    let (deleted, finalized) = tokio::join!(
        app.call(
            Method::DELETE,
            &delete_uri,
            Some(&token),
            c["version"].as_i64(),
            None
        ),
        finalize(&app, &token, &p, 2),
    );
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.raw);
    match finalized.status {
        StatusCode::OK => {}
        StatusCode::CONFLICT => {
            assert_eq!(finalized.body["remaining"], json!(["c"]));
            let res = finalize(&app, &token, &p, 2).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        }
        other => panic!("{other} {}", finalized.raw),
    }
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["account_key_id"], p.id.as_str());
    assert_eq!(state["master_key_generation"], 3);
}

#[tokio::test]
async fn extension_sessions_cannot_reach_rotation_routes() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "ext@example.com", &["a"]).await;
    let ext = app
        .post(
            &a.token,
            "/api/v1/auth/extension-sessions",
            json!({ "vault_ids": ["a"] }),
        )
        .await;
    let ext = ext.body["access_token"].as_str().unwrap().to_owned();
    let p = Pending::new();
    for (method, uri, body) in [
        (Method::POST, ROTATION, begin_body(&a, &p, 2, &[])),
        (
            Method::POST,
            FINALIZE,
            json!({ "pending_account_key_id": p.id, "expected_generation": 2 }),
        ),
        (
            Method::DELETE,
            ROTATION,
            json!({ "pending_account_key_id": p.id }),
        ),
    ] {
        let res = app.call(method, uri, Some(&ext), None, Some(body)).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{uri}: {}", res.raw);
        assert_eq!(res.body["error"], "out_of_scope");
    }
    assert_eq!(
        master_kdf(&app, &a.token).await["pending_account_key_id"],
        Value::Null
    );
}

// ---------------------------------------------------------------------------
// migration（0012）
// ---------------------------------------------------------------------------

/// migration を当てていない、インメモリの DB。
async fn empty_pool() -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::from_str("sqlite::memory:")
                .unwrap()
                .foreign_keys(true),
        )
        .await
        .unwrap()
}

/// `version` までの migration だけを当てる。
async fn migrate_up_to(pool: &SqlitePool, version: i64) {
    let migrator = Migrator {
        migrations: Cow::Owned(
            db::MIGRATOR
                .migrations
                .iter()
                .filter(|m| m.version <= version)
                .cloned()
                .collect(),
        ),
        ..Migrator::DEFAULT
    };
    migrator.run(pool).await.unwrap();
}

async fn insert_user(pool: &SqlitePool, email: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO users (email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt,
                            verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                            verifier_parallelism, created_at)
         VALUES (?, 64, 1, 1, zeroblob(16), zeroblob(32), zeroblob(16), 64, 1, 1, 0)
         RETURNING id",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn insert_vault(pool: &SqlitePool, user_id: i64, id: &str) -> i64 {
    sqlx::query_scalar(
        "INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at)
         VALUES (?, ?, 'm', 'w', 1, 1, 1, 2, 0, 0)
         RETURNING pk",
    )
    .bind(user_id)
    .bind(id)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn migration_keeps_staged_wraps_and_pending_rotations() {
    let pool = empty_pool().await;
    // 0009 の DB：版 1 のアカウントに、パスワードの変更の一時保存と保留中のローテーション
    migrate_up_to(&pool, 9).await;
    let v1 = insert_user(&pool, "v1@example.com").await;
    let v1_vault = insert_vault(&pool, v1, "a").await;
    sqlx::query(
        "INSERT INTO master_kdf_staged_vaults (user_id, purpose, vault_id, master_kdf_salt,
             master_kdf_memory_kib, master_kdf_iterations, master_kdf_parallelism, key_epoch,
             generation, version, wrapped_key, created_at)
         VALUES (?, 'password', 'a', zeroblob(16), 32, 1, 1, 1, 1, 1, 'w', 0)",
    )
    .bind(v1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vault_rotations (vault_pk, rotation_id, key_epoch, wrapped_key,
                                      encrypted_metadata, base_version, created_at)
         VALUES (?, 'r1', 2, 'w2', 'm2', 1, 0)",
    )
    .bind(v1_vault)
    .execute(&pool)
    .await
    .unwrap();

    // 0010 の DB：版 2 のアカウントに、版 2 への切り替えの一時保存と保留中のローテーション
    migrate_up_to(&pool, 10).await;
    let akid = "0123456789abcdef0123456789abcdef";
    let v2 = insert_user(&pool, "v2@example.com").await;
    sqlx::query(
        "UPDATE users SET key_hierarchy = 2, account_key_id = ?, wrapped_account_key = 'wak'
         WHERE id = ?",
    )
    .bind(akid)
    .bind(v2)
    .execute(&pool)
    .await
    .unwrap();
    let v2_vault = insert_vault(&pool, v2, "b").await;
    insert_vault(&pool, v2, "c").await;
    sqlx::query(
        "INSERT INTO master_kdf_staged_vaults (user_id, purpose, attempt_id, vault_id,
             master_kdf_salt, master_kdf_memory_kib, master_kdf_iterations,
             master_kdf_parallelism, key_epoch, generation, version, wrapped_key, created_at)
         VALUES (?, 'key_hierarchy', 'attempt', 'a', zeroblob(16), 32, 1, 1, 1, 1, 1, 'w', 0)",
    )
    .bind(v1)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO vault_rotations (vault_pk, rotation_id, key_epoch, wrapped_key,
                                      encrypted_metadata, base_version, created_at,
                                      account_key_id)
         VALUES (?, 'r2', 2, 'w2', 'm2', 1, 0, ?)",
    )
    .bind(v2_vault)
    .bind(akid)
    .execute(&pool)
    .await
    .unwrap();

    // 0012 を当てる（main に 0011 の招待の migration があれば、それも当たる）
    db::MIGRATOR.run(&pool).await.unwrap();
    let vaults: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT id, account_key_id FROM vaults ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        vaults,
        vec![
            ("a".to_owned(), None),
            ("b".to_owned(), Some(akid.to_owned())),
            ("c".to_owned(), Some(akid.to_owned())),
        ]
    );
    let staged: Vec<(String, String)> =
        sqlx::query_as("SELECT purpose, attempt_id FROM master_kdf_staged_vaults ORDER BY purpose")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        staged,
        vec![
            ("key_hierarchy".to_owned(), "attempt".to_owned()),
            ("password".to_owned(), String::new()),
        ]
    );
    let rotations: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT rotation_id, account_key_id FROM vault_rotations ORDER BY rotation_id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        rotations,
        vec![
            ("r1".to_owned(), None),
            ("r2".to_owned(), Some(akid.to_owned()))
        ]
    );
    let pending: i64 = count(
        &pool,
        "SELECT count(*) FROM users WHERE pending_account_key_id IS NOT NULL
            OR pending_wrapped_account_key IS NOT NULL OR pending_account_key_generation IS NOT NULL",
    )
    .await;
    assert_eq!(pending, 0);
    // サーバも起動できる
    AppState::new(pool.clone(), Settings::for_tests())
        .await
        .unwrap();
}

#[tokio::test]
async fn migration_checks_existing_rows() {
    // 版 2 なのに Account Key の無い行があれば、0012 は当たらない（`CHECK` を既存の行にも当てる）
    let pool = empty_pool().await;
    migrate_up_to(&pool, 10).await;
    let id = insert_user(&pool, "broken@example.com").await;
    sqlx::query("UPDATE users SET key_hierarchy = 2 WHERE id = ?")
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    assert!(db::MIGRATOR.run(&pool).await.is_err());
}

#[tokio::test]
async fn users_check_refuses_inconsistent_updates() {
    let pool = db::connect_in_memory().await.unwrap();
    let v1 = insert_user(&pool, "v1@example.com").await;
    let v2 = insert_user(&pool, "v2@example.com").await;
    sqlx::query(
        "UPDATE users SET key_hierarchy = 2, account_key_id = 'k', wrapped_account_key = 'w'
         WHERE id = ?",
    )
    .bind(v2)
    .execute(&pool)
    .await
    .unwrap();
    for (sql, id) in [
        // 版 2 なのに Account Key が無い
        ("UPDATE users SET key_hierarchy = 2 WHERE id = ?", v1),
        (
            "UPDATE users SET wrapped_account_key = NULL WHERE id = ?",
            v2,
        ),
        // 保留の列がそろっていない
        (
            "UPDATE users SET pending_account_key_id = 'p' WHERE id = ?",
            v2,
        ),
        (
            "UPDATE users SET pending_account_key_id = 'p', pending_wrapped_account_key = 'pw'
             WHERE id = ?",
            v2,
        ),
        // 保留の列は版 2 でだけ
        (
            "UPDATE users SET pending_account_key_id = 'p', pending_wrapped_account_key = 'pw',
                 pending_account_key_generation = 0
             WHERE id = ?",
            v1,
        ),
    ] {
        let err = sqlx::query(sql).bind(id).execute(&pool).await.unwrap_err();
        assert!(err.to_string().contains("CHECK"), "{sql}: {err}");
    }
    // そろえて書けば通る
    sqlx::query(
        "UPDATE users SET pending_account_key_id = 'p', pending_wrapped_account_key = 'pw',
             pending_account_key_generation = 0
         WHERE id = ?",
    )
    .bind(v2)
    .execute(&pool)
    .await
    .unwrap();
}

const RECOVERY_KEY: &str = "/api/v1/account/recovery-key";
const RECOVERY_START: &str = "/api/v1/auth/recovery/start";
const RECOVERY_COMPLETE: &str = "/api/v1/auth/recovery/complete";
const RECOVERY_SECOND_FACTOR: &str = "/api/v1/auth/recovery/second-factor";

async fn recovery_request(app: &TestApp, path: &str, body: Value) -> Res {
    app.call(Method::POST, path, None, None, Some(body)).await
}

fn recovery_key_body(a: &V2, expected: Option<&Value>) -> (Value, RecoveryKey) {
    let id = generate_key_id().unwrap();
    let key = RecoveryKey::generate().unwrap();
    let keys = derive_recovery_keys(&key, &a.c.secret_key).unwrap();
    let body = json!({
        "current_auth_key": a.c.auth_key_b64,
        "expected_recovery_key_id": expected,
        "recovery_key_id": id,
        "recovery_wrapped_account_key":
            wrap_account_key_with_recovery(&keys.wrap_key, &id, &a.account_key_id, &a.account_key)
                .unwrap()
                .to_string(),
        "wrap_format": 2,
        "account_key_id": a.account_key_id,
        "recovery_auth_key": URL_SAFE_NO_PAD.encode(keys.auth_key.as_bytes()),
    });
    (body, key)
}

async fn setup_recovery_key(app: &TestApp, a: &V2) -> (Value, RecoveryKey) {
    let (body, key) = recovery_key_body(a, None);
    let put = app
        .call(
            Method::PUT,
            RECOVERY_KEY,
            Some(&a.token),
            None,
            Some(body.clone()),
        )
        .await;
    assert_eq!(put.status, StatusCode::NO_CONTENT, "{}", put.raw);
    let confirm = app
        .post(
            &a.token,
            "/api/v1/account/recovery-key/confirm",
            json!({"recovery_key_id": body["recovery_key_id"]}),
        )
        .await;
    assert_eq!(confirm.status, StatusCode::NO_CONTENT, "{}", confirm.raw);
    (body, key)
}

fn recovery_start_body(a: &V2, key: &Value) -> Value {
    json!({
        "email": a.c.email,
        "recovery_auth_key": key["recovery_auth_key"],
        "device_name": "Recovery test",
    })
}

fn recovery_attempt_ref(attempt: &Value) -> Value {
    json!({
        "recovery_id": attempt["recovery_id"],
        "recovery_secret": attempt["recovery_secret"],
    })
}

fn recovery_completion(a: &V2, attempt: &Value) -> (Value, MasterKey) {
    let stage = derive_first_stage(b"new test password", &a.c.secret_key, &a.c.kdf).unwrap();
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let master = stage.master_key_v2(&params).unwrap();
    let mut body = recovery_attempt_ref(attempt);
    body["master_kdf"] = master_json(&params);
    body["expected_generation"] = json!(2);
    body["account_key_id"] = json!(a.account_key_id);
    body["new_auth_key"] = json!(URL_SAFE_NO_PAD.encode(stage.auth_key().unwrap().as_bytes()));
    body["wrapped_account_key"] = json!(
        wrap_account_key_with_master(&master, &a.account_key_id, &a.account_key)
            .unwrap()
            .to_string()
    );
    (body, master)
}

const ENCRYPTION_KEY: &str = "/api/v1/account/encryption-key";
const CREATOR_KEYS: &str = "/api/v1/account/creator-keys";

fn encryption_record(
    account: &str,
    id: &str,
    account_key: &AccountKey,
    generation: u64,
) -> (
    Value,
    serk_core::account_encryption::AccountEncryptionSecret,
) {
    use serk_core::account_encryption::{AccountEncryptionBinding, AccountEncryptionSecret};
    let key_id = generate_key_id().unwrap();
    let binding = AccountEncryptionBinding {
        account_id: account,
        key_id: &key_id,
        generation,
    };
    let key = AccountEncryptionSecret::generate().unwrap();
    (
        json!({
            "account_key_id": id, "key_id": key_id, "generation": generation,
            "public_key": URL_SAFE_NO_PAD.encode(key.public_key()),
            "wrapped_private_key": key.seal(account_key, &binding).unwrap(),
            "public_key_mac": key.authenticate_public_key(account_key, &binding).unwrap(),
        }),
        key,
    )
}

async fn hpke_test_app(pool: &SqlitePool) -> TestApp {
    let state = AppState::new(
        pool.clone(),
        Settings {
            kdf_target: Some(TARGET),
            key_hierarchy_v2: true,
            public_vault_wrap: true,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    TestApp {
        router: router(state),
    }
}

/// 受取先の公開鍵と署名鍵を登録したアカウント。
struct Creator {
    signer: serk_core::creator::CreatorSigningKey,
    registry: serk_core::creator::CreatorRegistry,
    pin: serk_core::creator::CreatorRegistryPin,
    record: Value,
    recipient: serk_core::account_encryption::AccountEncryptionSecret,
}

impl Creator {
    /// 署名鍵で署名した公開鍵ラップの Vault を作る要求と、その Vault Key。
    fn vault_body(&self, a: &V2, vault_id: &str) -> (Value, SymmetricKey) {
        use serk_core::account_encryption::{
            AccountEncryptionBinding, PublicVaultKeyBinding, wrap_vault_key,
        };
        let key_id = self.record["key_id"].as_str().unwrap();
        let binding = PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                account_id: &self.registry.account_id,
                key_id,
                generation: 1,
            },
            vault_id,
            key_epoch: 1,
        };
        let vault_key = generate_vault_key().unwrap();
        let wrap = wrap_vault_key(&self.recipient.public_key(), &vault_key, &binding).unwrap();
        let signed = self
            .signer
            .sign_vault_wrap(&self.signer.signer_id(), &a.account_key_id, &binding, &wrap)
            .unwrap();
        let metadata = encrypt_vault_metadata(&vault_key, vault_id, &metadata(vault_id)).unwrap();
        let body = json!({
            "id": vault_id, "key_hierarchy": 2, "account_key_id": a.account_key_id,
            "key_wrap_kind": "hpke", "recipient_key_id": key_id, "recipient_key_generation": 1,
            "encrypted_metadata": metadata.to_string(), "wrapped_key": signed,
        });
        (body, vault_key)
    }
}

async fn put_registry(
    app: &TestApp,
    a: &V2,
    registry: &serk_core::creator::CreatorRegistry,
    acknowledged: &[&str],
) -> Res {
    let mut body = json!({ "registry": registry, "current_auth_key": a.c.auth_key_b64 });
    if !acknowledged.is_empty() {
        body["acknowledged_vaults"] = json!(acknowledged);
    }
    app.call(Method::PUT, CREATOR_KEYS, Some(&a.token), None, Some(body))
        .await
}

async fn register_creator(app: &TestApp, a: &V2) -> Creator {
    use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey};
    let state = app
        .call(Method::GET, ENCRYPTION_KEY, Some(&a.token), None, None)
        .await;
    let account_id = state.body["account_id"].as_str().unwrap();
    let (record, recipient) = encryption_record(account_id, &a.account_key_id, &a.account_key, 1);
    let registered = app
        .call(
            Method::PUT,
            ENCRYPTION_KEY,
            Some(&a.token),
            None,
            Some(json!({
                "key": record, "current_auth_key": a.c.auth_key_b64,
            })),
        )
        .await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.raw);

    let signer = CreatorSigningKey::generate().unwrap();
    let mut registry = CreatorRegistry {
        account_id: account_id.into(),
        account_key_id: a.account_key_id.clone(),
        version: 1,
        signers: vec![CreatorSigner {
            signer_id: signer.signer_id(),
            public_key: signer.public_key(),
            service_id: generate_key_id().unwrap(),
            revoked: false,
        }],
        mac: String::new(),
    };
    let pin = registry.authenticate(&a.account_key).unwrap();
    let registered = put_registry(app, a, &registry, &[]).await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.raw);
    Creator {
        signer,
        registry,
        pin,
        record,
        recipient,
    }
}

async fn create_signed_vault(
    app: &TestApp,
    a: &V2,
) -> (
    Value,
    Value,
    serk_core::creator::CreatorRegistryPin,
    SymmetricKey,
) {
    let creator = register_creator(app, a).await;
    let (body, vault_key) = creator.vault_body(a, "signed-vault");
    let response = app.post(&a.token, "/api/v1/vaults", body).await;
    assert_eq!(response.status, StatusCode::CREATED, "{}", response.raw);
    (response.body, creator.record, creator.pin, vault_key)
}

/// `registry` の次の版を、`change` で変えて作る。
fn next_registry(
    a: &V2,
    registry: &serk_core::creator::CreatorRegistry,
    change: impl FnOnce(&mut serk_core::creator::CreatorRegistry),
) -> serk_core::creator::CreatorRegistry {
    let mut next = registry.clone();
    next.version += 1;
    change(&mut next);
    next.authenticate(&a.account_key).unwrap();
    next
}

async fn stored_registry(app: &TestApp, a: &V2) -> serk_core::creator::CreatorRegistry {
    let res = app
        .call(Method::GET, CREATOR_KEYS, Some(&a.token), None, None)
        .await;
    serde_json::from_value(res.body).unwrap()
}

/// 一覧の更新は、版を 1 つ進める失効と追加だけを受ける。
#[tokio::test]
async fn creator_registry_accepts_only_forward_revocation() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "registry@example.com", &[]).await;
    let first = register_creator(&app, &a).await.registry;
    let other = serk_core::creator::CreatorSigningKey::generate().unwrap();

    let transition = (
        StatusCode::BAD_REQUEST,
        "invalid_creator_registry_transition",
    );
    let refuse = async |next: &serk_core::creator::CreatorRegistry,
                        expected: (StatusCode, &str),
                        current: &serk_core::creator::CreatorRegistry| {
        let res = put_registry(&app, &a, next, &[]).await;
        assert_eq!(res.status, expected.0, "{}", res.raw);
        assert_eq!(res.body["error"], expected.1);
        assert_eq!(&stored_registry(&app, &a).await, current);
    };
    // 行の削除と、公開鍵・サービスの差し替え。
    refuse(
        &next_registry(&a, &first, |r| r.signers.clear()),
        transition,
        &first,
    )
    .await;
    let replaced = next_registry(&a, &first, |r| {
        r.signers[0].signer_id = other.signer_id();
        r.signers[0].public_key = other.public_key();
    });
    refuse(&replaced, transition, &first).await;
    let service = generate_key_id().unwrap();
    let moved = next_registry(&a, &first, |r| r.signers[0].service_id = service);
    refuse(&moved, transition, &first).await;
    // 版の飛び・据え置き。
    let changed = (StatusCode::CONFLICT, "creator_registry_changed");
    for version in [1, 3] {
        let skipped = next_registry(&a, &first, |r| {
            r.version = version;
            r.signers[0].revoked = true;
        });
        refuse(&skipped, changed, &first).await;
    }

    let revoked = next_registry(&a, &first, |r| r.signers[0].revoked = true);
    let res = put_registry(&app, &a, &revoked, &[]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(stored_registry(&app, &a).await, revoked);

    // 失効の取り消し。
    let restored = next_registry(&a, &revoked, |r| r.signers[0].revoked = false);
    refuse(&restored, transition, &revoked).await;
    // 前の版への巻き戻し。
    refuse(&first, changed, &revoked).await;
}

const CREATOR_SIGNERS: &str = "/api/v1/account/creator-keys/signers";

/// 署名鍵の一覧（表示用）は、自分のアカウントの鍵だけを、端末の名前・日時・Vault の数と一緒に返す。
#[tokio::test]
async fn creator_signers_lists_own_keys_with_metadata() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "signers@example.com", &[]).await;

    let empty = app
        .call(Method::GET, CREATOR_SIGNERS, Some(&a.token), None, None)
        .await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.raw);
    assert_eq!(empty.body, json!({ "signers": [] }));

    let creator = register_creator(&app, &a).await;
    let list = app
        .call(Method::GET, CREATOR_SIGNERS, Some(&a.token), None, None)
        .await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.raw);
    let signers = list.body["signers"].as_array().unwrap();
    assert_eq!(signers.len(), 1);
    assert_eq!(signers[0]["signer_id"], creator.signer.signer_id());
    assert_eq!(
        signers[0]["service_id"],
        creator.registry.signers[0].service_id
    );
    assert_eq!(signers[0]["public_key"], creator.signer.public_key());
    assert_eq!(signers[0]["revoked"], false);
    // 登録したセッションの端末の名前（テストのログインは端末名を送らないので既定の名前）。
    assert_eq!(signers[0]["device_name"], "不明な端末");
    assert!(signers[0]["registered_at"].as_i64().unwrap() > 0);
    assert_eq!(signers[0]["revoked_at"], Value::Null);
    assert_eq!(signers[0]["vault_count"], 0);

    // その鍵で作った Vault を数える。
    let (body, _key) = creator.vault_body(&a, "signed-vault");
    let created = app.post(&a.token, "/api/v1/vaults", body).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.raw);
    let list = app
        .call(Method::GET, CREATOR_SIGNERS, Some(&a.token), None, None)
        .await;
    assert_eq!(list.body["signers"][0]["vault_count"], 1);

    // 失効すると失効日時が入る。Vault はまだその鍵の署名なので、数は残る。
    let revoked = next_registry(&a, &creator.registry, |r| r.signers[0].revoked = true);
    let res = put_registry(&app, &a, &revoked, &["signed-vault"]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let list = app
        .call(Method::GET, CREATOR_SIGNERS, Some(&a.token), None, None)
        .await;
    assert_eq!(list.body["signers"][0]["revoked"], true);
    assert!(list.body["signers"][0]["revoked_at"].as_i64().unwrap() > 0);
    assert_eq!(list.body["signers"][0]["vault_count"], 1);

    // 別のアカウントの署名鍵は返らない。
    let b = v2_account(&app, "other-signers@example.com", &[]).await;
    let other = app
        .call(Method::GET, CREATOR_SIGNERS, Some(&b.token), None, None)
        .await;
    assert_eq!(other.status, StatusCode::OK, "{}", other.raw);
    assert_eq!(other.body, json!({ "signers": [] }));
}

/// 失効する署名鍵に依存する Vault があれば、利用者が確かめた Vault だけのときに限って失効を受ける。
/// CLI の確認のあとに別の端末が作った Vault も、ここで止まる。
#[tokio::test]
async fn revoking_a_creator_key_in_use_needs_every_vault_acknowledged() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "in-use@example.com", &["legacy"]).await;
    let creator = register_creator(&app, &a).await;
    for id in ["one", "two"] {
        let (body, _) = creator.vault_body(&a, id);
        let res = app.post(&a.token, "/api/v1/vaults", body).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    }
    let revoked = next_registry(&a, &creator.registry, |r| r.signers[0].revoked = true);
    for acknowledged in [&[][..], &["one"], &["one", "legacy"]] {
        let res = put_registry(&app, &a, &revoked, acknowledged).await;
        assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
        assert_eq!(res.body["error"], "creator_key_in_use");
        assert_eq!(stored_registry(&app, &a).await, creator.registry);
    }
    let res = put_registry(&app, &a, &revoked, &["two", "one"]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // 失効のあとは、その鍵で Vault を作れない。
    let (body, _) = creator.vault_body(&a, "late");
    let res = app.post(&a.token, "/api/v1/vaults", body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "invalid_creator_signature");
}

/// Account Key の作り直しのあいだは、公開鍵ラップの Vault を作れない。
#[tokio::test]
async fn account_key_rotation_refuses_new_public_wrapped_vaults() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "no-create@example.com", &[]).await;
    let creator = register_creator(&app, &a).await;
    let pending = Pending::new();
    let mut request = begin_body(&a, &pending, 2, &[]);
    request["migrate_public_wraps"] = json!(true);
    let token = begin(&app, &a.token, request).await;

    let (body, _) = creator.vault_body(&a, "during-rotation");
    let res = app.post(&token, "/api/v1/vaults", body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "account_key_rotation_pending");
    assert_eq!(count(&pool, "SELECT count(*) FROM vaults").await, 0);

    // 取りやめれば、同じ要求で作れる。
    let res = abort(&app, &token, &pending.id).await;
    assert!(res.status.is_success(), "{}", res.raw);
    let res = app.post(&token, "/api/v1/vaults", body).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

#[tokio::test]
async fn creator_registration_without_vaults_requires_a_staged_replacement() {
    use serk_core::creator::CreatorRegistry;
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "registration@example.com", &[]).await;
    let response = app
        .call(Method::GET, ENCRYPTION_KEY, Some(&a.token), None, None)
        .await;
    let account_id = response.body["account_id"].as_str().unwrap();
    let mut registry = CreatorRegistry {
        account_id: account_id.into(),
        account_key_id: a.account_key_id.clone(),
        version: 1,
        signers: Vec::new(),
        mac: String::new(),
    };
    registry.authenticate(&a.account_key).unwrap();
    let registered = app
        .call(
            Method::PUT,
            CREATOR_KEYS,
            Some(&a.token),
            None,
            Some(json!({
                "registry": registry, "current_auth_key": a.c.auth_key_b64,
            })),
        )
        .await;
    assert_eq!(registered.status, StatusCode::OK, "{}", registered.raw);
    let status = app
        .call(Method::GET, ROTATION, Some(&a.token), None, None)
        .await;
    assert_eq!(status.body["requires_webui"], true);
    let pending = Pending::new();
    let mut body = begin_body(&a, &pending, 2, &[]);
    let rejected = app.post(&a.token, ROTATION, body.clone()).await;
    assert_eq!(
        rejected.body["error"],
        "account_encryption_rotation_unsupported"
    );
    body["migrate_public_wraps"] = json!(true);
    let token = begin(&app, &a.token, body).await;
    let rejected = finalize(&app, &token, &pending, 2).await;
    assert_eq!(
        rejected.body["error"],
        "account_encryption_rotation_unsupported"
    );
}

#[tokio::test]
async fn signed_vault_rotation_publishes_new_encryption_key_and_registry_atomically() {
    use serk_core::creator::CreatorRegistry;
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "rotation-public@example.com", &[]).await;
    let (_, _, old_pin, _) = create_signed_vault(&app, &a).await;
    let pending = Pending::new();
    let mut request = begin_body(&a, &pending, 2, &[]);
    let legacy = app.post(&a.token, ROTATION, request.clone()).await;
    assert_eq!(
        legacy.body["error"],
        "account_encryption_rotation_unsupported"
    );
    request["migrate_public_wraps"] = json!(true);
    let token = begin(&app, &a.token, request).await;
    let rotated = rotate_vault(
        &app,
        &token,
        "signed-vault",
        &pending.account_key,
        &pending.id,
    )
    .await;
    let vault = vault_row(&app, &token, "signed-vault").await;
    assert!(vault["recipient_key_id"].is_null());
    let envelope = vault["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key_with_account_key(&pending.account_key, "signed-vault", 2, &envelope)
            .unwrap(),
        rotated
    );

    let status = app
        .call(Method::GET, ROTATION, Some(&token), None, None)
        .await;
    assert_eq!(status.body["requires_webui"], true);
    let rejected = finalize(&app, &token, &pending, 2).await;
    assert_eq!(
        rejected.body["error"],
        "account_encryption_rotation_unsupported"
    );
    let (next, _) = encryption_record(&old_pin.account_id, &pending.id, &pending.account_key, 2);
    let mut registry = CreatorRegistry {
        account_id: old_pin.account_id,
        account_key_id: pending.id.clone(),
        version: 1,
        signers: Vec::new(),
        mac: String::new(),
    };
    let pin = registry.authenticate(&pending.account_key).unwrap();
    let good = json!({
        "pending_account_key_id": pending.id, "expected_generation": 2,
        "encryption": { "key": next, "registry": registry }
    });
    let mut stale = good.clone();
    stale["encryption"]["key"]["generation"] = json!(1);
    assert_eq!(
        app.post(&token, FINALIZE, stale).await.body["error"],
        "invalid_account_encryption_transition"
    );
    let old = app
        .call(Method::GET, ENCRYPTION_KEY, Some(&token), None, None)
        .await;
    assert_eq!(old.body["key"]["generation"], 1);
    let finalized = app.post(&token, FINALIZE, good).await;
    assert_eq!(finalized.status, StatusCode::OK, "{}", finalized.raw);
    let state = app
        .call(Method::GET, ENCRYPTION_KEY, Some(&token), None, None)
        .await;
    assert_eq!(state.body["key"], next);
    let state = app
        .call(Method::GET, CREATOR_KEYS, Some(&token), None, None)
        .await;
    let status = app
        .call(Method::GET, ROTATION, Some(&token), None, None)
        .await;
    assert_eq!(status.body["requires_webui"], true);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM users WHERE pending_public_wrap_rotation != 0"
        )
        .await,
        0
    );
    let published: CreatorRegistry = serde_json::from_value(state.body).unwrap();
    assert!(
        published
            .verify(&pending.account_key, &pin.account_id, &pending.id, &pin)
            .is_ok()
    );
}

#[tokio::test]
async fn recovery_keeps_the_vault_and_consumes_the_key_and_old_sessions() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = hpke_test_app(&pool).await;
    let a = v2_account(&app, "recovery@example.com", &["v"]).await;
    let (signed, recipient, pin, expected_vault) = create_signed_vault(&app, &a).await;
    let (key_body, key) = setup_recovery_key(&app, &a).await;
    let status = app
        .call(Method::GET, RECOVERY_KEY, Some(&a.token), None, None)
        .await;
    assert_eq!(status.body["recovery_key_id"], key_body["recovery_key_id"]);
    let (replacement, _) = recovery_key_body(&a, Some(&status.body["recovery_key_id"]));
    let put = app
        .call(
            Method::PUT,
            RECOVERY_KEY,
            Some(&a.token),
            None,
            Some(replacement.clone()),
        )
        .await;
    assert_eq!(put.status, StatusCode::NO_CONTENT);

    let old = recovery_request(
        &app,
        "/api/v1/auth/login",
        json!({"email": a.c.email, "auth_key": a.c.auth_key_b64}),
    )
    .await;
    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key_body)).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.raw);
    let keys = derive_recovery_keys(&key, &a.c.secret_key).unwrap();
    let wrapped: Envelope = started.body["recovery_wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let opened = unwrap_account_key_with_recovery(
        &keys.wrap_key,
        started.body["recovery_key_id"].as_str().unwrap(),
        &a.account_key_id,
        &wrapped,
    )
    .unwrap();
    assert_eq!(opened, a.account_key);
    assert!(started.body.get("session").is_none());
    let (complete, master) = recovery_completion(&a, &started.body);
    let finished = recovery_request(&app, RECOVERY_COMPLETE, complete.clone()).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.raw);
    assert_eq!(finished.body["master_key_generation"], 3);
    let recovered = finished.body["session"]["access_token"].as_str().unwrap();

    let master_state = app
        .call(
            Method::GET,
            "/api/v1/account/master-kdf",
            Some(recovered),
            None,
            None,
        )
        .await;
    let stored: Envelope = master_state.body["wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_account_key_with_master(&master, &a.account_key_id, &stored).unwrap(),
        opened
    );
    let v = vault_row(&app, recovered, "v").await;
    let stored: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key_with_account_key(&opened, "v", epoch_of(&v), &stored).unwrap(),
        a.vault_keys[0].1
    );
    use serk_core::account_encryption::{
        AccountEncryptionBinding, AccountEncryptionSecret, PublicVaultKeyBinding,
    };
    use serk_core::creator::{CreatorRegistry, SignedVaultWrap};
    let public = app
        .call(Method::GET, ENCRYPTION_KEY, Some(recovered), None, None)
        .await;
    assert_eq!(public.body["key"], recipient);
    let registry = app
        .call(Method::GET, CREATOR_KEYS, Some(recovered), None, None)
        .await;
    let registry: CreatorRegistry = serde_json::from_value(registry.body).unwrap();
    let verified = registry
        .verify(&opened, &pin.account_id, &pin.account_key_id, &pin)
        .unwrap();
    let vault = vault_row(&app, recovered, "signed-vault").await;
    assert_eq!(vault["wrapped_key"], signed["wrapped_key"]);
    let wrap = SignedVaultWrap::parse(vault["wrapped_key"].as_str().unwrap()).unwrap();
    let binding = PublicVaultKeyBinding {
        recipient: AccountEncryptionBinding {
            account_id: &pin.account_id,
            key_id: recipient["key_id"].as_str().unwrap(),
            generation: 1,
        },
        vault_id: "signed-vault",
        key_epoch: 1,
    };
    verified
        .verify_vault_wrap(&pin.account_key_id, &binding, &wrap)
        .unwrap();
    let public = URL_SAFE_NO_PAD
        .decode(recipient["public_key"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let recipient = AccountEncryptionSecret::open(
        &opened,
        &binding.recipient,
        recipient["wrapped_private_key"].as_str().unwrap(),
        &public,
    )
    .unwrap();
    assert_eq!(
        recipient.open_vault_key(wrap.wrapped, &binding).unwrap(),
        expected_vault
    );
    let info = app
        .call(Method::GET, "/api/v1/account", Some(recovered), None, None)
        .await;
    assert_eq!(info.body["recovery_used_device"], "Recovery test");
    assert!(info.body["recovery_used_at"].is_number());

    let old_access = app
        .call(Method::GET, "/api/v1/account", Some(&a.token), None, None)
        .await;
    let old_refresh = recovery_request(
        &app,
        "/api/v1/auth/refresh",
        json!({"refresh_token": old.body["refresh_token"]}),
    )
    .await;
    for revoked in [old_access, old_refresh] {
        assert_eq!(revoked.status, StatusCode::UNAUTHORIZED);
        assert_eq!(revoked.body["error"], "session_revoked");
        assert_eq!(revoked.body["reason"], "recovery");
        assert!(revoked.body["at"].is_number());
    }
    assert_eq!(
        recovery_request(&app, RECOVERY_COMPLETE, complete)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    for body in [key_body, replacement] {
        assert_eq!(
            recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &body))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
}

#[tokio::test]
async fn recovery_requires_passkey_or_code_and_consumes_code_only_at_completion() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "second-factor@example.com", &[]).await;
    let (key_body, _) = setup_recovery_key(&app, &a).await;

    let before_registration =
        recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key_body)).await;
    assert_eq!(before_registration.status, StatusCode::OK);
    let origin = WebauthnSettings::for_tests().origin;
    let mut authenticator = SoftPasskey::new(true);
    let options = app
        .post(
            &a.token,
            "/api/v1/account/passkeys/registration/options",
            json!({"auth_key": a.c.auth_key_b64}),
        )
        .await;
    let challenge: CreationChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = authenticator
        .do_registration(origin.clone(), challenge)
        .unwrap();
    let registered = app.post(&a.token, "/api/v1/account/passkeys", json!({
        "challenge_id": options.body["challenge_id"], "credential": credential, "name": "Test authenticator",
    })).await;
    assert_eq!(registered.status, StatusCode::CREATED, "{}", registered.raw);
    let (pre_registration, _) = recovery_completion(&a, &before_registration.body);
    assert_eq!(
        recovery_request(&app, RECOVERY_COMPLETE, pre_registration)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key_body)).await;
    assert_eq!(started.status, StatusCode::ACCEPTED, "{}", started.raw);
    assert_eq!(started.body["second_factor_required"], true);
    assert!(started.body.get("recovery_wrapped_account_key").is_none());
    let (complete, _) = recovery_completion(&a, &started.body);
    assert_eq!(
        recovery_request(&app, RECOVERY_COMPLETE, complete)
            .await
            .body["error"],
        "second_factor_required"
    );

    let mut proof = recovery_attempt_ref(&started.body);
    let options = recovery_request(
        &app,
        "/api/v1/auth/recovery/second-factor/options",
        proof.clone(),
    )
    .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.raw);
    let challenge: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    proof["credential"] = json!(authenticator.do_authentication(origin, challenge).unwrap());
    let verified = recovery_request(&app, RECOVERY_SECOND_FACTOR, proof).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.raw);
    assert_eq!(
        verified.body["recovery_key_id"],
        key_body["recovery_key_id"]
    );
    assert!(verified.body.get("session").is_none());

    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key_body)).await;
    let mut proof = recovery_attempt_ref(&started.body);
    proof["recovery_code"] = registered.body["recovery_codes"][0].clone();
    let verified = recovery_request(&app, RECOVERY_SECOND_FACTOR, proof).await;
    assert_eq!(verified.status, StatusCode::OK, "{}", verified.raw);

    let count_codes =
        || sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM recovery_codes").fetch_one(&pool);
    let before = count_codes().await.unwrap();
    let (mut complete, _) = recovery_completion(&a, &started.body);
    complete["expected_generation"] = json!(1);
    assert_eq!(
        recovery_request(&app, RECOVERY_COMPLETE, complete.clone())
            .await
            .body["error"],
        "master_key_changed"
    );
    assert_eq!(count_codes().await.unwrap(), before);
    complete["expected_generation"] = json!(2);
    let finished = recovery_request(&app, RECOVERY_COMPLETE, complete).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.raw);
    assert_eq!(count_codes().await.unwrap(), before - 1);
    let token = finished.body["session"]["access_token"].as_str().unwrap();
    let sessions = app
        .call(
            Method::GET,
            "/api/v1/auth/sessions",
            Some(token),
            None,
            None,
        )
        .await;
    assert_eq!(sessions.body["sessions"][0]["login_method"], "recovery_key");
}

#[tokio::test]
async fn session_migrations_preserve_existing_sessions_and_their_children() {
    let pool = empty_pool().await;
    migrate_up_to(&pool, 14).await;
    let user_id = insert_user(&pool, "existing@example.com").await;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at)
         VALUES ('s', ?, randomblob(32), 100, randomblob(32), 200, 0, 0)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO webauthn_challenges (id, user_id, session_id, purpose, state, expires_at)
         VALUES ('challenge', ?, 's', 'step_up', '{}', 100)",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    for statement in [
        "INSERT INTO used_refresh_tokens VALUES (randomblob(32), 's', 100)",
        "INSERT INTO sync_continuations VALUES (randomblob(32), 's', 0, 0, 0, NULL)",
        "INSERT INTO session_vault_scopes VALUES ('s', 'v', 1)",
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT user_id, randomblob(32), '{}', 'test', 0 FROM sessions WHERE id = 's'",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&pool)
            .await
            .unwrap();
    }

    migrate_up_to(&pool, 15).await;
    for statement in [
        "SELECT count(*) FROM sessions WHERE id = 's' AND login_method = 'auth_key'",
        "SELECT count(*) FROM used_refresh_tokens WHERE session_id = 's'",
        "SELECT count(*) FROM sync_continuations WHERE session_id = 's'",
        "SELECT count(*) FROM session_vault_scopes WHERE session_id = 's'",
        "SELECT count(*) FROM webauthn_challenges WHERE session_id = 's'",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(statement))
                .fetch_one(&pool)
                .await
                .unwrap(),
            1,
            "{statement}",
        );
    }
    let result = sqlx::query(
        "INSERT INTO sessions (id, user_id, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at,
                               login_method)
         VALUES ('no-second-factor', ?, randomblob(32), 100, randomblob(32), 200, 0, 0, 'recovery_key')",
    )
    .bind(user_id)
    .execute(&pool)
    .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("second_factor_required")
    );

    sqlx::query(
        "UPDATE sessions SET revoked_at = 1, revoked_reason = 'password_changed' WHERE id = 's'",
    )
    .execute(&pool)
    .await
    .unwrap();
    migrate_up_to(&pool, 17).await;
    // セッションの再作成を含む CLI 承認の migration まで適用できたことを確認する。
    let requests: i64 = sqlx::query_scalar("SELECT count(*) FROM cli_approval_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(requests, 0);
    for statement in [
        "SELECT count(*) FROM sessions WHERE id = 's' AND kind = 'full' AND login_method = 'auth_key' AND revoked_reason = 'password_changed' AND revoked_at = 1",
        "SELECT count(*) FROM used_refresh_tokens WHERE session_id = 's'",
        "SELECT count(*) FROM sync_continuations WHERE session_id = 's'",
        "SELECT count(*) FROM session_vault_scopes WHERE session_id = 's'",
        "SELECT count(*) FROM webauthn_challenges WHERE session_id = 's'",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(statement))
                .fetch_one(&pool)
                .await
                .unwrap(),
            1,
            "{statement}",
        );
    }
}

/// 0024 は列と索引を足すだけで、前からあるセッションと子の行を変えない。「1 つ前」は NULL から始まる。
#[tokio::test]
async fn the_previous_refresh_token_migration_keeps_existing_sessions() {
    let pool = empty_pool().await;
    migrate_up_to(&pool, 23).await;
    let user_id = insert_user(&pool, "previous@example.com").await;
    sqlx::query(
        "INSERT INTO sessions (id, user_id, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at,
                               pending_confirm_expires_at, replaces_session_id)
         VALUES ('s', ?, x'01', 100, x'02', 200, 3, 4, 5, 'old')",
    )
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO used_refresh_tokens VALUES (x'03', 's', 100)")
        .execute(&pool)
        .await
        .unwrap();

    migrate_up_to(&pool, 24).await;
    for statement in [
        "SELECT count(*) FROM sessions
         WHERE id = 's' AND access_token_hash = x'01' AND access_expires_at = 100
           AND refresh_token_hash = x'02' AND refresh_expires_at = 200
           AND created_at = 3 AND last_used_at = 4
           AND pending_confirm_expires_at = 5 AND replaces_session_id = 'old'
           AND previous_refresh_token_hash IS NULL AND previous_refresh_expires_at IS NULL",
        "SELECT count(*) FROM used_refresh_tokens WHERE token_hash = x'03' AND session_id = 's'",
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(statement))
                .fetch_one(&pool)
                .await
                .unwrap(),
            1,
            "{statement}",
        );
    }
}

/// 復旧キーのラップの登録と確定は、形式の番号が 2 のときだけ受け付ける。番号の無い既存の復旧キーは、
/// 今までどおり状態に出て、復旧も始められる（ADR 0018 の 3）。
#[tokio::test]
async fn recovery_wraps_need_the_current_format() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "recovery-format@example.com", &[]).await;
    let formats = async || -> (Option<i64>, Option<i64>) {
        sqlx::query_as("SELECT recovery_wrap_format, recovery_pending_wrap_format FROM users")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let put = async |body: &Value| {
        app.call(
            Method::PUT,
            RECOVERY_KEY,
            Some(&a.token),
            None,
            Some(body.clone()),
        )
        .await
    };
    let status = async || {
        app.call(Method::GET, RECOVERY_KEY, Some(&a.token), None, None)
            .await
            .body
    };

    let confirm = async |id: &Value| {
        app.post(
            &a.token,
            "/api/v1/account/recovery-key/confirm",
            json!({ "recovery_key_id": id }),
        )
        .await
    };
    let refuse = async |current: Option<&Value>| {
        for format in [
            None,
            Some(Value::Null),
            Some(json!(0)),
            Some(json!(1)),
            Some(json!(3)),
        ] {
            let (mut body, _) = recovery_key_body(&a, current);
            match format {
                Some(format) => body["wrap_format"] = format,
                None => {
                    body.as_object_mut().unwrap().remove("wrap_format");
                }
            }
            let res = put(&body).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
            assert_eq!(res.body["error"], "invalid_wrap_format");
        }
    };

    // まだ無いときに断られても、保留も復旧キーもできない。
    refuse(None).await;
    assert_eq!(formats().await, (None, None));
    assert_eq!(status().await["recovery_key_id"], Value::Null);
    let (first, _) = setup_recovery_key(&app, &a).await;
    let current = first["recovery_key_id"].clone();
    assert_eq!(formats().await, (Some(2), None));
    refuse(Some(&current)).await;
    assert_eq!(formats().await, (Some(2), None));

    // 前の版が置いた、番号の無い保留は確定できず、今の復旧キーが残る。
    let (old, _) = recovery_key_body(&a, Some(&current));
    assert_eq!(put(&old).await.status, StatusCode::NO_CONTENT);
    sqlx::query("UPDATE users SET recovery_pending_wrap_format = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let res = confirm(&old["recovery_key_id"]).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "invalid_wrap_format");
    assert_eq!(status().await["recovery_key_id"], current);
    assert_eq!(formats().await, (Some(2), None));

    // 前の版が保存した、番号の無い復旧キー。
    sqlx::query("UPDATE users SET recovery_wrap_format = NULL")
        .execute(&pool)
        .await
        .unwrap();
    let state = status().await;
    assert_eq!(state["recovery_key_id"], current);
    assert_eq!(state["recovery_wrap_format"], Value::Null);
    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &first)).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.raw);
    // 作り直すと、番号が入る。
    let (new, _) = recovery_key_body(&a, Some(&current));
    assert_eq!(put(&new).await.status, StatusCode::NO_CONTENT);
    assert_eq!(formats().await, (None, Some(2)));
    let res = confirm(&new["recovery_key_id"]).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(formats().await, (Some(2), None));
    let current = new["recovery_key_id"].clone();

    // 無効にすると、確定と保留の番号も消える。
    let (body, _) = recovery_key_body(&a, Some(&current));
    assert_eq!(put(&body).await.status, StatusCode::NO_CONTENT);
    assert_eq!(formats().await, (Some(2), Some(2)));
    let res = app
        .call(
            Method::DELETE,
            RECOVERY_KEY,
            Some(&a.token),
            None,
            Some(json!({ "current_auth_key": a.c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(formats().await, (None, None));
}

#[tokio::test]
async fn account_key_rotation_clears_recovery_key_pending_key_and_attempt() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "rotation-recovery@example.com", &[]).await;
    let (key_body, _) = setup_recovery_key(&app, &a).await;
    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key_body)).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.raw);
    let (pending, _) = recovery_key_body(&a, Some(&key_body["recovery_key_id"]));
    let put = app
        .call(
            Method::PUT,
            RECOVERY_KEY,
            Some(&a.token),
            None,
            Some(pending.clone()),
        )
        .await;
    assert_eq!(put.status, StatusCode::NO_CONTENT);
    let token = begin(&app, &a.token, begin_body(&a, &Pending::new(), 2, &[])).await;
    let status = app
        .call(Method::GET, RECOVERY_KEY, Some(&token), None, None)
        .await;
    assert_eq!(status.body["recovery_key_id"], Value::Null);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM users WHERE recovery_wrap_format IS NOT NULL
             OR recovery_pending_wrap_format IS NOT NULL"
        )
        .await,
        0
    );
    let rejected = app
        .post(
            &token,
            "/api/v1/account/recovery-key/confirm",
            json!({"recovery_key_id": pending["recovery_key_id"]}),
        )
        .await;
    assert_eq!(rejected.status, StatusCode::CONFLICT);
    assert_eq!(
        recovery_request(
            &app,
            "/api/v1/auth/recovery/params",
            recovery_attempt_ref(&started.body)
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let attempt_count: i64 = sqlx::query_scalar("SELECT count(*) FROM recovery_attempts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(attempt_count, 0);
}

#[tokio::test]
async fn recovery_revocation_notice_outlives_the_original_token_expiry() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            kdf_target: Some(TARGET),
            key_hierarchy_v2: true,
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state.clone()),
    };
    let a = v2_account(&app, "offline-recovery@example.com", &[]).await;
    let old = recovery_request(
        &app,
        "/api/v1/auth/login",
        json!({"email": a.c.email, "auth_key": a.c.auth_key_b64}),
    )
    .await;
    assert_eq!(old.status, StatusCode::OK, "{}", old.raw);
    let access = old.body["access_token"].as_str().unwrap();
    let refresh = json!({"refresh_token": old.body["refresh_token"]});
    let id = old.body["session_id"].as_str().unwrap();

    let (key, _) = setup_recovery_key(&app, &a).await;
    let started = recovery_request(&app, RECOVERY_START, recovery_start_body(&a, &key)).await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.raw);
    let (complete, _) = recovery_completion(&a, &started.body);
    let finished = recovery_request(&app, RECOVERY_COMPLETE, complete).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.raw);

    const DAY_MS: i64 = 24 * 60 * 60 * 1000;
    let revoked_at = db::now_ms() - 29 * DAY_MS;
    sqlx::query(
        "UPDATE sessions SET access_expires_at = ?, refresh_expires_at = ?, revoked_at = ?
         WHERE id = ?",
    )
    .bind(revoked_at)
    .bind(revoked_at)
    .bind(revoked_at)
    .bind(id)
    .execute(&pool)
    .await
    .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();
    let expired_access = app
        .call(Method::GET, "/api/v1/account", Some(access), None, None)
        .await;
    let expired_refresh = recovery_request(&app, "/api/v1/auth/refresh", refresh.clone()).await;
    for notice in [expired_access, expired_refresh] {
        assert_eq!(notice.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            notice.body,
            json!({"error": "session_revoked", "reason": "recovery", "at": revoked_at})
        );
    }

    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ?")
        .bind(revoked_at - 2 * DAY_MS)
        .bind(id)
        .execute(&pool)
        .await
        .unwrap();
    serk_server::run_maintenance(&state).await.unwrap();
    let purged = recovery_request(&app, "/api/v1/auth/refresh", refresh).await;
    assert_eq!(purged.status, StatusCode::UNAUTHORIZED);
    assert_eq!(purged.body, json!({"error": "unauthorized"}));
}

#[tokio::test]
async fn account_key_rotation_discards_the_recipient_key_without_rolling_back_its_generation() {
    use serk_core::account_encryption::{AccountEncryptionBinding, AccountEncryptionSecret};

    const KEY_ROUTE: &str = "/api/v1/account/encryption-key";
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "recipient@example.com", &[]).await;
    let res = app
        .call(Method::GET, KEY_ROUTE, Some(&a.token), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let account_id = res.body["account_id"].as_str().unwrap();
    let record = |key_id: &str, generation: u64, account_key_id: &str, account_key: &AccountKey| {
        let binding = AccountEncryptionBinding {
            account_id,
            key_id,
            generation,
        };
        let key = AccountEncryptionSecret::generate().unwrap();
        json!({
            "account_key_id": account_key_id,
            "generation": generation,
            "key_id": key_id,
            "public_key": URL_SAFE_NO_PAD.encode(key.public_key()),
            "wrapped_private_key": key.seal(account_key, &binding).unwrap(),
            "public_key_mac": key.authenticate_public_key(account_key, &binding).unwrap(),
        })
    };
    let old = record(
        &generate_key_id().unwrap(),
        1,
        &a.account_key_id,
        &a.account_key,
    );
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&a.token),
            None,
            Some(json!({"key": old.clone(), "current_auth_key": a.c.auth_key_b64})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    let p = Pending::new();
    let token = begin(&app, &a.token, begin_body(&a, &p, 2, &[])).await;
    let res = app
        .call(Method::GET, KEY_ROUTE, Some(&token), None, None)
        .await;
    assert_eq!(res.body["key"], old);
    let new_id = generate_key_id().unwrap();
    let next = record(&new_id, 2, &p.id, &p.account_key);
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&token),
            None,
            Some(json!({"key": next.clone(), "current_auth_key": a.c.auth_key_b64})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "account_key_rotation_pending");

    let res = finalize(&app, &token, &p, 2).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let res = app
        .call(Method::GET, KEY_ROUTE, Some(&token), None, None)
        .await;
    assert!(res.body["key"].is_null());
    assert_eq!(res.body["last_generation"], 1);
    assert_eq!(
        count(&pool, "SELECT count(*) FROM account_encryption_keys").await,
        0
    );

    let stale = record(&new_id, 1, &p.id, &p.account_key);
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&token),
            None,
            Some(json!({"key": stale, "current_auth_key": a.c.auth_key_b64})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "recipient_key_changed");

    insert_passkey(&pool, &a.c.email).await;
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&token),
            None,
            Some(json!({"key": next})),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.body["error"], "step_up_required");
    pass_step_up(&pool).await;
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&token),
            None,
            Some(json!({"key": next})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["last_generation"], 2);
    assert_eq!(res.body["key"], next);
}
