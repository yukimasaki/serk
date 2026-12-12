//! 鍵の階層の版 2（ADR 0017 の 1）の統合テスト。
//!
//! クライアント側の鍵導出とラップは `serk-core` で実際に行う。サーバは Account Key を Master Key で
//! 包んだもの・Account Key でラップした Vault Key（暗号文）だけを受け取り、鍵そのものは受け取らない。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{
    AccountKey, Envelope, KdfCost, KdfParams, MasterKdfParams, MasterKey, SecretKey, SymmetricKey,
    VaultMetadata, derive_first_stage, encrypt_vault_metadata, generate_account_key,
    generate_key_id, generate_vault_key, unwrap_account_key_with_master, unwrap_vault_key,
    unwrap_vault_key_with_account_key, wrap_account_key_with_master, wrap_vault_key,
    wrap_vault_key_with_account_key,
};
use serk_server::config::{Argon2Cost, Settings};
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use tower::ServiceExt as _;

/// テストの目標（テスト用の範囲に収まる小さなコスト）。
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

fn settings(target: Option<Argon2Cost>) -> Settings {
    Settings {
        kdf_target: target,
        key_hierarchy_v2: true,
        ..Settings::for_tests()
    }
}

struct TestApp {
    router: Router,
    pool: SqlitePool,
}

/// 同じ DB で、設定を変えてサーバを起動し直す。
async fn start(pool: &SqlitePool, target: Option<Argon2Cost>) -> TestApp {
    start_with_state(pool, target).await.0
}

async fn start_with_state(pool: &SqlitePool, target: Option<Argon2Cost>) -> (TestApp, AppState) {
    let state = AppState::new(pool.clone(), settings(target)).await.unwrap();
    let app = TestApp {
        router: router(state.clone()),
        pool: pool.clone(),
    };
    (app, state)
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
}

const PASSWORD: &[u8] = b"correct horse battery staple";

/// テスト用のクライアント。パスワードから第 1 段だけを計算して持つ（Master Key はクライアントの中だけ）。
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

    fn register_body(&self, master: Option<&MasterKdfParams>) -> Value {
        let mut body = json!({
            "email": self.email,
            "kdf": {
                "memory_kib": self.kdf.memory_kib,
                "iterations": self.kdf.iterations,
                "parallelism": self.kdf.parallelism,
                "salt": URL_SAFE_NO_PAD.encode(&self.kdf.salt),
            },
            "auth_key": self.auth_key_b64,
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

async fn register(app: &TestApp, c: &Client, master: Option<&MasterKdfParams>) -> Res {
    app.call(
        Method::POST,
        "/api/v1/auth/register",
        None,
        None,
        Some(c.register_body(master)),
    )
    .await
}

async fn login_status(app: &TestApp, email: &str, auth_key_b64: &str) -> Res {
    app.call(
        Method::POST,
        "/api/v1/auth/login",
        None,
        None,
        Some(json!({ "email": email, "auth_key": auth_key_b64 })),
    )
    .await
}

async fn login(app: &TestApp, c: &Client) -> String {
    let res = login_status(app, &c.email, &c.auth_key_b64).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["access_token"].as_str().unwrap().to_owned()
}

/// Vault を作る。`generation` は付ける Master Key の世代（`None` なら付けない）。
async fn create_vault(
    app: &TestApp,
    token: &str,
    master: &MasterKey,
    vault_id: &str,
    generation: Option<i64>,
) -> (Res, SymmetricKey) {
    let vk = generate_vault_key().unwrap();
    // 作成した Vault の鍵の世代は 1（ADR 0013）。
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
    let mut body = json!({
        "id": vault_id,
        "encrypted_metadata": meta.to_string(),
        "wrapped_key": wrapped.to_string(),
    });
    if let Some(g) = generation {
        body["master_key_generation"] = json!(g);
    }
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults",
            Some(token),
            None,
            Some(body),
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

/// 差分同期の Vault の鍵の世代。
fn epoch_of(v: &Value) -> u64 {
    v["key_epoch"].as_u64().unwrap()
}

/// 版 2 への切り替えの本文。差分同期の Vault を、v1 の Master Key で開いて Account Key でラップし直す。
fn hierarchy_body(
    sync: &Value,
    old: &MasterKey,
    new: &MasterKey,
    account_key: &AccountKey,
    account_key_id: &str,
    expected_generation: i64,
    params: &MasterKdfParams,
) -> Value {
    let vaults: Vec<Value> = sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            let id = v["id"].as_str().unwrap();
            let epoch = epoch_of(v);
            let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
            let vk = unwrap_vault_key(old, id, epoch, &wrapped).unwrap();
            let rewrapped = wrap_vault_key_with_account_key(account_key, id, epoch, &vk).unwrap();
            json!({
                "vault_id": id,
                "generation": v["generation"],
                "version": v["version"],
                "key_epoch": v["key_epoch"],
                "wrapped_key": rewrapped.to_string(),
            })
        })
        .collect();
    let wrapped_ak = wrap_account_key_with_master(new, account_key_id, account_key).unwrap();
    json!({
        "expected_generation": expected_generation,
        "master_kdf": master_json(params),
        "account_key_id": account_key_id,
        "wrapped_account_key": wrapped_ak.to_string(),
        "vaults": vaults,
    })
}

async fn post(app: &TestApp, token: &str, uri: &str, body: Value) -> Res {
    app.call(Method::POST, uri, Some(token), None, Some(body))
        .await
}

/// 版 2 のアカウント（Vault を 1 つ持つ）を作る。Master Key（v2）・Account Key とその ID・トークンを返す。
struct V2 {
    c: Client,
    token: String,
    params: MasterKdfParams,
    master: MasterKey,
    account_key: AccountKey,
    account_key_id: String,
    vault_key: SymmetricKey,
}

async fn v2_account(app: &TestApp, email: &str) -> V2 {
    // 目標のあるサーバでは、新しいアカウントは第 2 段つき（世代 1）で登録する（ADR 0012 の 7）。
    // 版 2 は第 2 段の上に置くので、同じパラメータのまま切り替える（Master Key は変わらない）。
    let c = Client::new(email);
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(app, &c).await;
    let master = c.master_v2(&params);
    let v1 = master.clone();
    let (res, vault_key) = create_vault(app, &token, &master, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let sync = sync_all(app, &token).await;
    let account_key = generate_account_key().unwrap();
    let account_key_id = generate_key_id().unwrap();
    let res = post(
        app,
        &token,
        "/api/v1/account/key-hierarchy",
        hierarchy_body(
            &sync,
            &v1,
            &master,
            &account_key,
            &account_key_id,
            1,
            &params,
        ),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    V2 {
        c,
        token,
        params,
        master,
        account_key,
        account_key_id,
        vault_key,
    }
}

#[tokio::test]
async fn switch_is_refused_until_enabled() {
    let pool = db::connect_in_memory().await.unwrap();
    let state = AppState::new(
        pool.clone(),
        Settings {
            kdf_target: Some(TARGET),
            ..Settings::for_tests()
        },
    )
    .await
    .unwrap();
    let app = TestApp {
        router: router(state),
        pool: pool.clone(),
    };
    let c = Client::new("off@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(&app, &c).await;
    let sync = sync_all(&app, &token).await;
    let ak = generate_account_key().unwrap();
    let id = generate_key_id().unwrap();
    let master = c.master_v2(&params);
    let body = hierarchy_body(&sync, &master, &master, &ak, &id, 1, &params);
    let res = post(&app, &token, "/api/v1/account/key-hierarchy", body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "key_hierarchy_disabled");
    let res = post(
        &app,
        &token,
        "/api/v1/account/key-hierarchy/staged-vaults",
        body,
    )
    .await;
    assert_eq!(res.body["error"], "key_hierarchy_disabled");
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["key_hierarchy"], 1);
    assert_eq!(state["account_key_id"], Value::Null);
}

#[tokio::test]
async fn switch_from_v1_to_hierarchy_v2() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "v2@example.com").await;

    // 版・Account Key の ID・Master Key で包んだ Account Key が返り、世代は 1 進む
    let state = master_kdf(&app, &a.token).await;
    assert_eq!(state["key_hierarchy"], 2);
    assert_eq!(state["master_key_generation"], 2);
    assert_eq!(state["account_key_id"], a.account_key_id.as_str());
    let wrapped: Envelope = state["wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let ak = unwrap_account_key_with_master(&a.master, &a.account_key_id, &wrapped).unwrap();
    assert_eq!(ak, a.account_key);
    // Vault Key は Account Key で開ける（Master Key では開けない）
    let sync = sync_all(&app, &a.token).await;
    let v = &sync["vaults"][0];
    let w: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key_with_account_key(&ak, "a", epoch_of(v), &w).unwrap(),
        a.vault_key
    );
    assert!(unwrap_vault_key(&a.master, "a", epoch_of(v), &w).is_err());

    // もう版 2 なので、もう一度は切り替えない
    let other_ak = generate_account_key().unwrap();
    let other_id = generate_key_id().unwrap();
    let res = post(
        &app,
        &a.token,
        "/api/v1/account/key-hierarchy",
        json!({
            "expected_generation": 2,
            "master_kdf": master_json(&a.params),
            "account_key_id": other_id,
            "wrapped_account_key":
                wrap_account_key_with_master(&a.master, &other_id, &other_ak).unwrap().to_string(),
            "vaults": [],
        }),
    )
    .await;
    assert_eq!(res.body["error"], "key_hierarchy_changed");
}

#[tokio::test]
async fn vault_writes_check_hierarchy_and_account_key() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "writes@example.com").await;

    // 版 2 を知らない古いクライアント（Master Key でラップし、版を付けない）は断る
    let (res, _) = create_vault(&app, &a.token, &a.master, "old", Some(2)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "key_hierarchy_changed");

    let vk = generate_vault_key().unwrap();
    let meta = encrypt_vault_metadata(
        &vk,
        "new",
        &VaultMetadata {
            name: "new".to_owned(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        },
    )
    .unwrap();
    let wrapped = wrap_vault_key_with_account_key(&a.account_key, "new", 1, &vk).unwrap();
    let body = |akid: &str| {
        json!({
            "id": "new",
            "encrypted_metadata": meta.to_string(),
            "wrapped_key": wrapped.to_string(),
            "key_hierarchy": 2,
            "account_key_id": akid,
        })
    };
    // 違う Account Key の ID は断る
    let res = post(
        &app,
        &a.token,
        "/api/v1/vaults",
        body(&generate_key_id().unwrap()),
    )
    .await;
    assert_eq!(res.body["error"], "account_key_changed");
    // Master Key の世代は照らさない（付けなくても、古い世代でも通る）
    let res = post(&app, &a.token, "/api/v1/vaults", body(&a.account_key_id)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

#[tokio::test]
async fn v1_switch_waits_for_pending_rotation() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("rot1@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(&app, &c).await;
    let master = c.master_v2(&params);
    let (res, _) = create_vault(&app, &token, &master, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED);
    begin_rotation(
        &app,
        &token,
        "a",
        json!({
            "wrapped_key": wrap_vault_key(&master, "a", 2, &generate_vault_key().unwrap())
                .unwrap()
                .to_string(),
            "master_key_generation": 1,
        }),
    )
    .await;
    let sync = sync_all(&app, &token).await;
    let ak = generate_account_key().unwrap();
    let id = generate_key_id().unwrap();
    let res = post(
        &app,
        &token,
        "/api/v1/account/key-hierarchy",
        hierarchy_body(&sync, &master, &master, &ak, &id, 1, &params),
    )
    .await;
    assert_eq!(res.body["error"], "rotation_pending");
}

/// ローテーションを始める。`extra` に `wrapped_key` と、版 2 なら `key_hierarchy`・`account_key_id` を入れる。
async fn begin_rotation(app: &TestApp, token: &str, vault_id: &str, extra: Value) -> Res {
    let sync = sync_all(app, token).await;
    let v = sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == vault_id)
        .unwrap()
        .clone();
    let vk = generate_vault_key().unwrap();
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
    let mut body = json!({
        "key_epoch": epoch_of(&v) + 1,
        "encrypted_metadata": meta.to_string(),
    });
    for (k, val) in extra.as_object().unwrap() {
        body[k] = val.clone();
    }
    let res = app
        .call(
            Method::POST,
            &format!("/api/v1/vaults/{vault_id}/rotation"),
            Some(token),
            v["version"].as_i64(),
            Some(body),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    res
}

#[tokio::test]
async fn v2_master_change_keeps_vault_wraps_and_pending_rotation() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "kdf2@example.com").await;

    // 版 2 で始めたローテーション（新しい鍵は Account Key でラップ）
    let new_vk = generate_vault_key().unwrap();
    let rot = begin_rotation(
        &app,
        &a.token,
        "a",
        json!({
            "wrapped_key": wrap_vault_key_with_account_key(&a.account_key, "a", 2, &new_vk)
                .unwrap()
                .to_string(),
            "key_hierarchy": 2,
            "account_key_id": a.account_key_id,
        }),
    )
    .await;
    let rotation_id = rot.body["rotation_id"].as_str().unwrap().to_owned();
    let before = sync_all(&app, &a.token).await["vaults"][0]["wrapped_key"].clone();

    // 目標を上げて、第 2 段を切り替える。版 2 では Account Key のラップだけを送る
    let app = start(&pool, Some(HIGHER)).await;
    let params = MasterKdfParams::generate(core(HIGHER)).unwrap();
    let new_master = a.c.master_v2(&params);
    let wrapped_ak = wrap_account_key_with_master(&new_master, &a.account_key_id, &a.account_key)
        .unwrap()
        .to_string();
    let base = json!({
        "expected_generation": 2,
        "master_kdf": master_json(&params),
        "key_hierarchy": 2,
        "account_key_id": a.account_key_id,
        "wrapped_account_key": wrapped_ak,
    });
    // 版を付けない（版 1 のつもりの）要求は断る
    let mut v1_body = base.clone();
    v1_body.as_object_mut().unwrap().remove("key_hierarchy");
    v1_body.as_object_mut().unwrap().remove("account_key_id");
    v1_body
        .as_object_mut()
        .unwrap()
        .remove("wrapped_account_key");
    v1_body["vaults"] = json!([]);
    let res = post(&app, &a.token, "/api/v1/account/master-kdf", v1_body).await;
    assert_eq!(res.body["error"], "key_hierarchy_changed");
    // 違う Account Key の ID は断る
    let mut wrong = base.clone();
    wrong["account_key_id"] = json!(generate_key_id().unwrap());
    let res = post(&app, &a.token, "/api/v1/account/master-kdf", wrong).await;
    assert_eq!(res.body["error"], "account_key_changed");
    // Vault のラップは送らない
    let mut with_vaults = base.clone();
    with_vaults["vaults"] = json!([{ "vault_id": "a", "generation": 1, "version": 1, "key_epoch": 1,
        "wrapped_key": before.clone() }]);
    let res = post(&app, &a.token, "/api/v1/account/master-kdf", with_vaults).await;
    assert_eq!(res.body["error"], "unexpected_vaults");
    // 一時保存は要らない
    let mut stage = base.clone();
    stage["vaults"] = json!([]);
    let res = post(
        &app,
        &a.token,
        "/api/v1/account/master-kdf/staged-vaults",
        stage,
    )
    .await;
    assert_eq!(res.body["error"], "staging_not_needed");
    // 保留中のローテーションがあっても切り替えられる（版 2 では照らさない）
    let res = post(&app, &a.token, "/api/v1/account/master-kdf", base).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 3);

    // Vault のラップは変わらず、新しい Master Key で Account Key を開ける
    let after = sync_all(&app, &a.token).await;
    assert_eq!(after["vaults"][0]["wrapped_key"], before);
    let state = master_kdf(&app, &a.token).await;
    let w: Envelope = state["wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_account_key_with_master(&new_master, &a.account_key_id, &w).unwrap(),
        a.account_key
    );

    // 版 2 で始めたローテーションは、Master Key の世代が変わっても確定できる
    let v = &after["vaults"][0];
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/a/rotation/commit",
            Some(&a.token),
            v["version"].as_i64(),
            Some(json!({ "rotation_id": rotation_id })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let after = sync_all(&app, &a.token).await;
    let v = &after["vaults"][0];
    let w: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key_with_account_key(&a.account_key, "a", epoch_of(v), &w).unwrap(),
        new_vk
    );
}

#[tokio::test]
async fn staged_switch_attempts_do_not_mix() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("stage@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(&app, &c).await;
    let master = c.master_v2(&params);
    let v1 = master.clone();
    let (res, vk) = create_vault(&app, &token, &v1, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let sync = sync_all(&app, &token).await;
    // 2 台の端末が、別の Account Key で同時に預ける
    let attempts: Vec<(AccountKey, String, Value)> = (0..2)
        .map(|_| {
            let ak = generate_account_key().unwrap();
            let id = generate_key_id().unwrap();
            let body = hierarchy_body(&sync, &v1, &master, &ak, &id, 1, &params);
            (ak, id, body)
        })
        .collect();
    for (_, _, body) in &attempts {
        let res = post(
            &app,
            &token,
            "/api/v1/account/key-hierarchy/staged-vaults",
            body.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        assert_eq!(res.body["staged"], 1);
    }
    // 1 台目が、預けたラップで確定する（本文の Vault は空）
    let (ak0, id0, body0) = &attempts[0];
    let mut commit = body0.clone();
    commit["vaults"] = json!([]);
    let res = post(&app, &token, "/api/v1/account/key-hierarchy", commit).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    // 1 台目の Account Key で開ける（2 台目のラップは混ざらない）
    let after = sync_all(&app, &token).await;
    let v = &after["vaults"][0];
    let w: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert_eq!(
        unwrap_vault_key_with_account_key(ak0, "a", epoch_of(v), &w).unwrap(),
        vk
    );
    assert_eq!(
        master_kdf(&app, &token).await["account_key_id"],
        id0.as_str()
    );
    // 一時保存は試みによらずすべて消える。2 台目の確定は断る
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM master_kdf_staged_vaults")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let (_, _, body1) = &attempts[1];
    let res = post(&app, &token, "/api/v1/account/key-hierarchy", body1.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "key_hierarchy_changed");
}

#[tokio::test]
async fn v2_password_change_replaces_only_the_account_key_wrap() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "pw2@example.com").await;
    let before = sync_all(&app, &a.token).await["vaults"][0]["wrapped_key"].clone();

    let new_password: &[u8] = b"another long passphrase";
    let stage = derive_first_stage(new_password, &a.c.secret_key, &a.c.kdf).unwrap();
    let new_auth_key = URL_SAFE_NO_PAD.encode(stage.auth_key().unwrap().as_bytes());
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let new_master = stage.master_key_v2(&params).unwrap();
    let res = post(
        &app,
        &a.token,
        "/api/v1/account/password",
        json!({
            "current_auth_key": a.c.auth_key_b64,
            "new_auth_key": new_auth_key,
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
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["session"]["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        sync_all(&app, &token).await["vaults"][0]["wrapped_key"],
        before
    );
    let state = master_kdf(&app, &token).await;
    let w: Envelope = state["wrapped_account_key"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        unwrap_account_key_with_master(&new_master, &a.account_key_id, &w).unwrap(),
        a.account_key
    );
    assert!(unwrap_account_key_with_master(&a.master, &a.account_key_id, &w).is_err());
}

#[tokio::test]
async fn v2_patch_and_rotation_check_hierarchy_and_account_key() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "patch2@example.com").await;
    let sync = sync_all(&app, &a.token).await;
    let v = sync["vaults"][0].clone();
    let rewrapped =
        wrap_vault_key_with_account_key(&a.account_key, "a", epoch_of(&v), &a.vault_key)
            .unwrap()
            .to_string();
    let patch = |body: Value| {
        let app = &app;
        let token = a.token.clone();
        let version = v["version"].as_i64();
        async move {
            app.call(
                Method::PATCH,
                "/api/v1/vaults/a",
                Some(&token),
                version,
                Some(body),
            )
            .await
        }
    };
    // 版を付けない古いクライアントのラップの更新は断る
    let res = patch(
        json!({ "wrapped_key": rewrapped, "key_epoch": v["key_epoch"],
        "master_key_generation": 2 }),
    )
    .await;
    assert_eq!(res.body["error"], "key_hierarchy_changed");
    // 違う Account Key の ID は断る
    let res = patch(
        json!({ "wrapped_key": rewrapped, "key_epoch": v["key_epoch"],
        "key_hierarchy": 2, "account_key_id": generate_key_id().unwrap() }),
    )
    .await;
    assert_eq!(res.body["error"], "account_key_changed");
    // 範囲の外の版は 400
    let res = patch(
        json!({ "wrapped_key": rewrapped, "key_epoch": v["key_epoch"],
        "key_hierarchy": 5 }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    // 正しい版と ID なら通る
    let res = patch(
        json!({ "wrapped_key": rewrapped, "key_epoch": v["key_epoch"],
        "key_hierarchy": 2, "account_key_id": a.account_key_id }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // ローテーションの開始も、版と Account Key の ID を照らす
    let sync = sync_all(&app, &a.token).await;
    let v = sync["vaults"][0].clone();
    let begin = |extra: Value| {
        let app = &app;
        let token = a.token.clone();
        let version = v["version"].as_i64();
        let epoch = epoch_of(&v);
        async move {
            let mut body = json!({ "key_epoch": epoch + 1, "encrypted_metadata": "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA" });
            for (k, val) in extra.as_object().unwrap() {
                body[k] = val.clone();
            }
            app.call(
                Method::POST,
                "/api/v1/vaults/a/rotation",
                Some(&token),
                version,
                Some(body),
            )
            .await
        }
    };
    let new_wrap = wrap_vault_key_with_account_key(
        &a.account_key,
        "a",
        epoch_of(&v) + 1,
        &generate_vault_key().unwrap(),
    )
    .unwrap()
    .to_string();
    let res = begin(json!({ "wrapped_key": new_wrap, "master_key_generation": 2 })).await;
    assert_eq!(res.body["error"], "key_hierarchy_changed");
    let res = begin(json!({ "wrapped_key": new_wrap, "key_hierarchy": 2,
        "account_key_id": generate_key_id().unwrap() }))
    .await;
    assert_eq!(res.body["error"], "account_key_changed");
}

#[tokio::test]
async fn clearing_a_staged_attempt_keeps_other_attempts() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("clear@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(&app, &c).await;
    let master = c.master_v2(&params);
    let (res, _) = create_vault(&app, &token, &master, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED);
    let sync = sync_all(&app, &token).await;
    let mut ids = Vec::new();
    for _ in 0..2 {
        let ak = generate_account_key().unwrap();
        let id = generate_key_id().unwrap();
        let body = hierarchy_body(&sync, &master, &master, &ak, &id, 1, &params);
        let res = post(
            &app,
            &token,
            "/api/v1/account/key-hierarchy/staged-vaults",
            body,
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        ids.push(id);
    }
    let res = app
        .call(
            Method::DELETE,
            &format!(
                "/api/v1/account/key-hierarchy/staged-vaults?account_key_id={}",
                ids[0]
            ),
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let left: Vec<String> = sqlx::query_scalar("SELECT attempt_id FROM master_kdf_staged_vaults")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, vec![ids[1].clone()]);
}

/// 版 1 のアカウント（Vault "a" を持つ）を作り、トークン・Master Key・パラメータを返す。
async fn v1_account(app: &TestApp, email: &str) -> (String, MasterKey, MasterKdfParams) {
    let c = Client::new(email);
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(app, &c).await;
    let master = c.master_v2(&params);
    let (res, _) = create_vault(app, &token, &master, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED);
    (token, master, params)
}

/// 版 2 への切り替えの試みは 3 つまで。4 つ目を預けると、いちばん古い試みを消す（ADR 0019 の 6）。
#[tokio::test]
async fn staged_switch_attempts_are_capped_at_three() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let (token, master, params) = v1_account(&app, "cap@example.com").await;
    let sync = sync_all(&app, &token).await;
    let mut ids = Vec::new();
    for i in 0..4_i64 {
        let ak = generate_account_key().unwrap();
        let id = generate_key_id().unwrap();
        let body = hierarchy_body(&sync, &master, &master, &ak, &id, 1, &params);
        let res = post(
            &app,
            &token,
            "/api/v1/account/key-hierarchy/staged-vaults",
            body.clone(),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        // 預けた順が時刻で分かるようにする（同じミリ秒に収まっても順が決まるように）。
        sqlx::query("UPDATE master_kdf_staged_vaults SET created_at = ? WHERE attempt_id = ?")
            .bind(1000 + i)
            .bind(&id)
            .execute(&pool)
            .await
            .unwrap();
        ids.push((id, body));
    }
    let left: Vec<String> =
        sqlx::query_scalar("SELECT attempt_id FROM master_kdf_staged_vaults ORDER BY created_at")
            .fetch_all(&app.pool)
            .await
            .unwrap();
    assert_eq!(
        left,
        ids[1..]
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>()
    );
    // 残っている試みの続きを預けても、ほかの試みは消さない
    let res = post(
        &app,
        &token,
        "/api/v1/account/key-hierarchy/staged-vaults",
        ids[1].1.clone(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let n: i64 =
        sqlx::query_scalar("SELECT count(DISTINCT attempt_id) FROM master_kdf_staged_vaults")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(n, 3);
}

/// 預けたあと、確定の前に Vault が作られたら、確定は 409 `version_conflict`。
#[tokio::test]
async fn switch_after_staging_refuses_a_new_vault() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let (token, master, params) = v1_account(&app, "newvault@example.com").await;
    let sync = sync_all(&app, &token).await;
    let ak = generate_account_key().unwrap();
    let id = generate_key_id().unwrap();
    let body = hierarchy_body(&sync, &master, &master, &ak, &id, 1, &params);
    let res = post(
        &app,
        &token,
        "/api/v1/account/key-hierarchy/staged-vaults",
        body.clone(),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let (res, _) = create_vault(&app, &token, &master, "b", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let mut commit = body;
    commit["vaults"] = json!([]);
    let res = post(&app, &token, "/api/v1/account/key-hierarchy", commit).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "version_conflict");
    assert_eq!(master_kdf(&app, &token).await["key_hierarchy"], 1);
}

/// 版 2 のアカウントで、Account Key の ID を付けずに第 2 段の切り替えを送ると 409 `account_key_changed`。
#[tokio::test]
async fn v2_master_switch_without_account_key_id_is_refused() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let a = v2_account(&app, "noid@example.com").await;
    let app = start(&pool, Some(HIGHER)).await;
    let params = MasterKdfParams::generate(core(HIGHER)).unwrap();
    let new_master = a.c.master_v2(&params);
    let res = post(
        &app,
        &a.token,
        "/api/v1/account/master-kdf",
        json!({
            "expected_generation": 2,
            "master_kdf": master_json(&params),
            "key_hierarchy": 2,
            "wrapped_account_key":
                wrap_account_key_with_master(&new_master, &a.account_key_id, &a.account_key)
                    .unwrap()
                    .to_string(),
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "account_key_changed");
    assert_eq!(master_kdf(&app, &a.token).await["master_key_generation"], 2);
}

/// 試みの ID が無い・形が違う取りやめは、JSON の 400 `invalid_account_key_id`。
#[tokio::test]
async fn clearing_an_attempt_without_an_id_is_a_json_error() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let (token, _, _) = v1_account(&app, "noquery@example.com").await;
    for uri in [
        "/api/v1/account/key-hierarchy/staged-vaults",
        "/api/v1/account/key-hierarchy/staged-vaults?other=1",
        "/api/v1/account/key-hierarchy/staged-vaults?account_key_id=XYZ",
    ] {
        let res = app
            .call(Method::DELETE, uri, Some(&token), None, None)
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(
            res.body["error"], "invalid_account_key_id",
            "{uri}: {}",
            res.raw
        );
    }
}

#[tokio::test]
async fn public_vault_wrap_requires_the_registered_recipient_and_syncs_with_legacy_vaults() {
    use serk_core::account_encryption::{
        AccountEncryptionBinding, AccountEncryptionSecret, PublicVaultKeyBinding,
        wrap_vault_key as wrap_to_public_key,
    };

    const KEY_ROUTE: &str = "/api/v1/account/encryption-key";
    let pool = db::connect_in_memory().await.unwrap();
    let disabled = start(&pool, Some(TARGET)).await;
    let alice = v2_account(&disabled, "alice@example.com").await;
    let bob = v2_account(&disabled, "bob@example.com").await;
    let before = sync_all(&disabled, &alice.token).await["cursor"]
        .as_i64()
        .unwrap();
    let unregistered = disabled
        .call(Method::GET, KEY_ROUTE, Some(&alice.token), None, None)
        .await;
    assert_eq!(unregistered.status, StatusCode::OK, "{}", unregistered.raw);
    assert!(unregistered.body["key"].is_null());
    assert_eq!(unregistered.body["last_generation"], 0);
    let identity = disabled
        .call(
            Method::GET,
            "/api/v1/account",
            Some(&alice.token),
            None,
            None,
        )
        .await;
    assert_eq!(unregistered.body["account_id"], identity.body["account_id"]);
    let account_id = identity.body["account_id"].as_str().unwrap();

    let key_id = generate_key_id().unwrap();
    let recipient = AccountEncryptionBinding {
        account_id,
        key_id: &key_id,
        generation: 1,
    };
    let secret = AccountEncryptionSecret::generate().unwrap();
    let public = secret.public_key();
    let record = json!({
        "account_key_id": alice.account_key_id,
        "key_id": key_id,
        "generation": 1,
        "public_key": URL_SAFE_NO_PAD.encode(public),
        "wrapped_private_key": secret.seal(&alice.account_key, &recipient).unwrap(),
        "public_key_mac": secret.authenticate_public_key(&alice.account_key, &recipient).unwrap(),
    });
    let vault_key = generate_vault_key().unwrap();
    let vault_binding = PublicVaultKeyBinding {
        recipient,
        vault_id: "new-vault",
        key_epoch: 1,
    };
    let metadata: VaultMetadata = serde_json::from_str(r#"{"name":"new vault"}"#).unwrap();
    let encrypted_metadata = encrypt_vault_metadata(&vault_key, vault_binding.vault_id, &metadata)
        .unwrap()
        .to_string();
    use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey, SignedVaultWrap};
    let creator = CreatorSigningKey::generate().unwrap();
    let raw_wrap = wrap_to_public_key(&public, &vault_key, &vault_binding).unwrap();
    let wrapped = creator
        .sign_vault_wrap(
            &creator.signer_id(),
            &alice.account_key_id,
            &vault_binding,
            &raw_wrap,
        )
        .unwrap();
    let mut registry = CreatorRegistry {
        account_id: account_id.into(),
        account_key_id: alice.account_key_id.clone(),
        version: 1,
        signers: vec![CreatorSigner {
            signer_id: creator.signer_id(),
            service_id: key_id.clone(),
            public_key: creator.public_key(),
            revoked: false,
        }],
        mac: String::new(),
    };
    registry.authenticate(&alice.account_key).unwrap();
    let body = json!({
        "id": vault_binding.vault_id,
        "encrypted_metadata": encrypted_metadata,
        "wrapped_key": wrapped,
        "key_hierarchy": 2,
        "key_wrap_kind": "hpke",
        "recipient_key_id": key_id,
        "recipient_key_generation": 1,
    });

    let capabilities = disabled
        .call(
            Method::GET,
            "/api/v1/account/vault-creation",
            Some(&alice.token),
            None,
            None,
        )
        .await;
    assert_eq!(capabilities.body["public_key_wrap"], false);
    let receipt_path = format!("/api/v1/vaults/{}/creation-receipt", vault_binding.vault_id);
    let before_create = disabled
        .call(Method::GET, &receipt_path, Some(&alice.token), None, None)
        .await;
    assert_eq!(before_create.status, StatusCode::NOT_FOUND);
    let res = post(&disabled, &alice.token, "/api/v1/vaults", body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "public_vault_wrap_disabled");
    let app = TestApp {
        router: router(
            AppState::new(
                pool.clone(),
                Settings {
                    public_vault_wrap: true,
                    ..settings(Some(TARGET))
                },
            )
            .await
            .unwrap(),
        ),
        pool,
    };
    let res = post(&app, &alice.token, "/api/v1/vaults", body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "recipient_key_unregistered");

    for (field, value, error) in [
        (
            "public_key",
            json!(URL_SAFE_NO_PAD.encode([0; 32])),
            "invalid_account_encryption_key",
        ),
        (
            "wrapped_private_key",
            json!(URL_SAFE_NO_PAD.encode([7; 32])),
            "invalid_account_encryption_key",
        ),
        (
            "public_key_mac",
            json!("not-a-mac"),
            "invalid_account_encryption_key",
        ),
        ("private_key", json!("mock-plaintext"), "invalid_json"),
        ("generation", json!(2), "recipient_key_changed"),
        (
            "account_key_id",
            json!(bob.account_key_id),
            "account_key_changed",
        ),
    ] {
        let mut invalid = record.clone();
        invalid[field] = value;
        let res = app
            .call(
                Method::PUT,
                KEY_ROUTE,
                Some(&alice.token),
                None,
                Some(json!({"key": invalid, "current_auth_key": alice.c.auth_key_b64})),
            )
            .await;
        assert_eq!(res.body["error"], error, "{}", res.raw);
    }
    for (request, error) in [
        (json!({"key": record}), "reauthentication_required"),
        (
            json!({"key": record, "current_auth_key": bob.c.auth_key_b64}),
            "reauthentication_failed",
        ),
    ] {
        let res = app
            .call(
                Method::PUT,
                KEY_ROUTE,
                Some(&alice.token),
                None,
                Some(request),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
        assert_eq!(res.body["error"], error, "{}", res.raw);
    }
    let fresh = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&alice.token),
            None,
            Some(json!({
                "key": record, "current_auth_key": alice.c.auth_key_b64,
            })),
        )
        .await;
    assert_eq!(fresh.status, StatusCode::OK, "{}", fresh.raw);
    assert_eq!(fresh.body["key"], record);
    assert_eq!(fresh.body["last_generation"], 1);
    let retry = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&alice.token),
            None,
            Some(json!({"key": record})),
        )
        .await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.raw);
    assert_eq!(fresh.body, retry.body);
    let res = app
        .call(
            Method::PUT,
            "/api/v1/account/creator-keys",
            Some(&alice.token),
            None,
            Some(json!({"registry": registry, "current_auth_key": alice.c.auth_key_b64})),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let mut replacement = record.clone();
    replacement["key_id"] = json!(generate_key_id().unwrap());
    let res = app
        .call(
            Method::PUT,
            KEY_ROUTE,
            Some(&alice.token),
            None,
            Some(json!({"key": replacement})),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "account_encryption_key_exists");

    let res = app
        .call(Method::GET, KEY_ROUTE, Some(&bob.token), None, None)
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert!(res.body["key"].is_null());
    assert_ne!(res.body["account_id"], account_id);
    let res = post(&app, &bob.token, "/api/v1/vaults", body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "recipient_key_unregistered");

    let (header_and_enc, ciphertext) = raw_wrap.rsplit_once(':').unwrap();
    let (header_and_id, _) = header_and_enc.rsplit_once(':').unwrap();
    let low_order_enc = URL_SAFE_NO_PAD.encode([0; 32]);
    let malformed = format!("{header_and_id}:{low_order_enc}:{ciphertext}");
    let invalid_enc = creator
        .sign_vault_wrap(
            &creator.signer_id(),
            &alice.account_key_id,
            &vault_binding,
            &malformed,
        )
        .unwrap();
    for (field, value, expected) in [
        ("wrapped_key", json!(invalid_enc), "invalid_envelope"),
        ("wrapped_key", json!(raw_wrap), "invalid_creator_signature"),
        (
            "recipient_key_id",
            json!(generate_key_id().unwrap()),
            "invalid_envelope",
        ),
        (
            "recipient_key_generation",
            json!(2),
            "recipient_key_changed",
        ),
        (
            "wrapped_key",
            json!(URL_SAFE_NO_PAD.encode([8; 32])),
            "invalid_creator_signature",
        ),
        (
            "wrapped_key",
            json!(
                wrap_vault_key_with_account_key(
                    &alice.account_key,
                    vault_binding.vault_id,
                    1,
                    &vault_key
                )
                .unwrap()
                .to_string()
            ),
            "invalid_creator_signature",
        ),
        (
            "key_wrap_kind",
            json!("symmetric"),
            "invalid_vault_wrap_recipient",
        ),
        ("key_hierarchy", json!(1), "key_hierarchy_changed"),
    ] {
        let mut invalid = body.clone();
        invalid[field] = value;
        let res = post(&app, &alice.token, "/api/v1/vaults", invalid).await;
        assert_eq!(res.body["error"], expected, "{}", res.raw);
    }
    let res = post(&app, &alice.token, "/api/v1/vaults", body.clone()).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.body["key_wrap_kind"], "hpke");
    assert_eq!(res.body["recipient_key_id"], key_id);
    assert_eq!(res.body["recipient_key_generation"], 1);
    assert_eq!(res.body["wrapped_key"], wrapped);
    assert_eq!(res.body["account_key_id"], alice.account_key_id);
    let version = res.body["version"].as_i64().unwrap();
    let enabled_capabilities = app
        .call(
            Method::GET,
            "/api/v1/account/vault-creation",
            Some(&alice.token),
            None,
            None,
        )
        .await;
    assert_eq!(enabled_capabilities.body["public_key_wrap"], true);
    assert_eq!(
        capabilities.body["receipt_public_key"],
        enabled_capabilities.body["receipt_public_key"]
    );
    let receipt = app
        .call(Method::GET, &receipt_path, Some(&alice.token), None, None)
        .await;
    assert_eq!(receipt.status, StatusCode::OK, "{}", receipt.raw);
    let draft = serk_core::vault_creation::CreatedVault {
        id: vault_binding.vault_id.to_owned(),
        account_key_id: alice.account_key_id.clone(),
        key_id: key_id.clone(),
        recipient_generation: 1,
        encrypted_metadata: res.body["encrypted_metadata"].as_str().unwrap().to_owned(),
        wrapped_key: wrapped.clone(),
    };
    let verifier = serk_core::vault_creation::VaultReceiptVerifier::parse(
        capabilities.body["receipt_public_key"].as_str().unwrap(),
    )
    .unwrap();
    verifier
        .verify(
            vault_binding.recipient.account_id,
            version,
            &draft,
            receipt.body["signature"].as_str().unwrap(),
        )
        .unwrap();
    assert!(
        verifier
            .verify(
                vault_binding.recipient.account_id,
                version + 1,
                &draft,
                receipt.body["signature"].as_str().unwrap()
            )
            .is_err()
    );

    let duplicate = post(&app, &alice.token, "/api/v1/vaults", body).await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT);
    assert_eq!(duplicate.body["error"], "vault_exists");

    // 無効な設定で再起動しても、すでに作成したラップを差分同期で読み取れる。
    let res = disabled
        .call(
            Method::GET,
            &format!("/api/v1/sync?since={before}"),
            Some(&alice.token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(
        res.body["vaults"].as_array().unwrap().len(),
        1,
        "{}",
        res.raw
    );
    let downloaded = &res.body["vaults"][0];
    assert_eq!(downloaded["key_wrap_kind"], "hpke");
    assert_eq!(downloaded["recipient_key_id"], key_id);
    assert_eq!(downloaded["recipient_key_generation"], 1);
    assert_eq!(
        secret
            .open_vault_key(
                SignedVaultWrap::parse(downloaded["wrapped_key"].as_str().unwrap())
                    .unwrap()
                    .wrapped,
                &vault_binding
            )
            .unwrap(),
        vault_key,
    );
    let full = sync_all(&app, &alice.token).await;
    let legacy = full["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "a")
        .unwrap();
    assert!(legacy.get("key_wrap_kind").is_none());
    assert!(legacy.get("recipient_key_id").is_none());

    let scoped = post(
        &app,
        &alice.token,
        "/api/v1/auth/extension-sessions",
        json!({
            "vault_ids": [vault_binding.vault_id], "device_name": "test extension",
        }),
    )
    .await;
    let scoped_token = scoped.body["access_token"].as_str().unwrap();
    for method in [Method::GET, Method::PUT] {
        let res = app
            .call(
                method,
                KEY_ROUTE,
                Some(scoped_token),
                None,
                Some(json!({"key": record})),
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
    }
    let res = app
        .call(
            Method::GET,
            "/api/v1/sync?since=0&vault_ids=new-vault",
            Some(scoped_token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["vaults"][0]["wrapped_key"], wrapped);

    let downgraded =
        wrap_vault_key_with_account_key(&alice.account_key, vault_binding.vault_id, 1, &vault_key)
            .unwrap();
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/new-vault",
            Some(&alice.token),
            Some(version),
            Some(json!({
                "wrapped_key": downgraded.to_string(),
                "key_epoch": 1,
                "key_hierarchy": 2,
                "account_key_id": alice.account_key_id,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "vault_key_rotation_required");

    let pending_key = generate_account_key().unwrap();
    let pending_key_id = generate_key_id().unwrap();
    let res = post(&app, &alice.token, "/api/v1/account/account-key/rotation", json!({
        "current_auth_key": alice.c.auth_key_b64,
        "expected_account_key_id": alice.account_key_id,
        "expected_generation": full["master_key_generation"],
        "pending_account_key_id": pending_key_id,
        "pending_wrapped_account_key":
            wrap_account_key_with_master(&alice.master, &pending_key_id, &pending_key).unwrap().to_string(),
    })).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "account_encryption_rotation_unsupported");

    let next_key = generate_vault_key().unwrap();
    let next_wrap =
        wrap_vault_key_with_account_key(&alice.account_key, vault_binding.vault_id, 2, &next_key)
            .unwrap();
    let next_metadata =
        encrypt_vault_metadata(&next_key, vault_binding.vault_id, &metadata).unwrap();
    let res = app.call(Method::POST, "/api/v1/vaults/new-vault/rotation", Some(&alice.token), Some(version), Some(json!({
        "wrapped_key": next_wrap.to_string(), "encrypted_metadata": next_metadata.to_string(),
        "key_epoch": 2, "key_hierarchy": 2, "account_key_id": alice.account_key_id,
    }))).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/new-vault/rotation/commit",
            Some(&alice.token),
            Some(version),
            Some(json!({
                "rotation_id": res.body["rotation_id"],
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["wrapped_key"], next_wrap.to_string());
    assert!(res.body.get("key_wrap_kind").is_none());
    assert!(res.body.get("recipient_key_id").is_none());
}
