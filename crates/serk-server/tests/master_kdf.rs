//! 鍵導出の第 2 段・切り替え・検証子の層（ADR 0012）の統合テスト。
//!
//! クライアント側の鍵導出とラップは `serk-core` で実際に行う。サーバは第 2 段のパラメータと
//! ラップした Vault Key（暗号文）だけを受け取り、Master Key は受け取らない。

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
    Envelope, KdfCost, KdfParams, MasterKdfParams, MasterKey, SecretKey, SymmetricKey,
    VaultMetadata, derive_first_stage, encrypt_vault_metadata, generate_vault_key,
    unwrap_vault_key, wrap_vault_key,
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

    fn master_v1(&self) -> MasterKey {
        derive_first_stage(PASSWORD, &self.secret_key, &self.kdf)
            .unwrap()
            .master_key_v1()
            .unwrap()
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

/// 差分同期の Vault を、新しい Master Key でラップし直した切り替えの本文にする。
fn rewrap_body(
    sync: &Value,
    old: &MasterKey,
    new: &MasterKey,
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
            // 鍵の世代は変えず、同じ世代を AAD に入れてラップし直す（ADR 0013）。
            let rewrapped = wrap_vault_key(new, id, epoch, &vk).unwrap();
            // 送る前に、新しい Master Key で取り出せることを確かめる（ADR 0012 の 4 節の手順 4）。
            assert_eq!(unwrap_vault_key(new, id, epoch, &rewrapped).unwrap(), vk);
            json!({
                "vault_id": id,
                "generation": v["generation"],
                "version": v["version"],
                "key_epoch": v["key_epoch"],
                "wrapped_key": rewrapped.to_string(),
            })
        })
        .collect();
    json!({
        "expected_generation": expected_generation,
        "master_kdf": master_json(params),
        "vaults": vaults,
    })
}

async fn switch(app: &TestApp, token: &str, body: Value) -> Res {
    app.call(
        Method::POST,
        "/api/v1/account/master-kdf",
        Some(token),
        None,
        Some(body),
    )
    .await
}

async fn user_row(pool: &SqlitePool, email: &str) -> (Vec<u8>, i64, i64) {
    sqlx::query_as(
        "SELECT verifier, verifier_layers, master_key_generation FROM users WHERE email = ?",
    )
    .bind(email)
    .fetch_one(pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn registration_params_follow_the_target() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let res = app
        .call(
            Method::GET,
            "/api/v1/auth/registration-params",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::OK);
    assert_eq!(res.body, json!({ "master_kdf_target": null }));

    let app = start(&pool, Some(TARGET)).await;
    let res = app
        .call(
            Method::GET,
            "/api/v1/auth/registration-params",
            None,
            None,
            None,
        )
        .await;
    assert_eq!(
        res.body,
        json!({ "master_kdf_target": { "memory_kib": 32, "iterations": 1, "parallelism": 1 } })
    );
}

/// 目標があれば最初から v2（世代 1）で登録し、目標と違うパラメータは断る。
#[tokio::test]
async fn register_v2_with_target() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("v2@example.com");

    // 目標があるのに第 2 段が無い・コストが違う → 409。ソルトが 16 バイトでない → 400。
    assert_eq!(register(&app, &c, None).await.status, StatusCode::CONFLICT);
    let other = MasterKdfParams::generate(core(HIGHER)).unwrap();
    let res = register(&app, &c, Some(&other)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "kdf_target_changed");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let mut body = c.register_body(Some(&params));
    body["master_kdf"]["salt"] = json!(URL_SAFE_NO_PAD.encode([0u8; 15]));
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

    let res = register(&app, &c, Some(&params)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let token = login(&app, &c).await;
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["master_key_generation"], 1);
    assert_eq!(state["master_kdf"], master_json(&params));
    assert_eq!(state["master_kdf_target"]["memory_kib"], 32);

    // v2 の Master Key で、世代を付けて Vault を作れる。付けなければ断る（旧い版のクライアント）。
    let master = c.master_v2(&params);
    let (res, _) = create_vault(&app, &token, &master, "a", None).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "master_key_changed");
    let (res, _) = create_vault(&app, &token, &master, "a", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 目標が無いサーバでは、第 2 段を付けた登録を断る。
    let app = start(&pool, None).await;
    let d = Client::new("v1@example.com");
    let res = register(&app, &d, Some(&params)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(register(&app, &d, None).await.status, StatusCode::CREATED);
}

/// v1 のアカウントが、目標を上げたサーバで v2 に切り替わる。Auth Key もセッションも変わらない。
#[tokio::test]
async fn switch_from_v1_to_v2_and_follow_on_another_device() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let c = Client::new("switch@example.com");
    assert_eq!(register(&app, &c, None).await.status, StatusCode::CREATED);
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    let mut keys = Vec::new();
    for id in ["a", "b", "c"] {
        let (res, vk) = create_vault(&app, &token, &v1, id, None).await;
        assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
        keys.push((id, vk));
    }
    // 目標が無いあいだは切り替えられない。
    let sync = sync_all(&app, &token).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let res = switch(
        &app,
        &token,
        rewrap_body(&sync, &v1, &c.master_v2(&params), 0, &params),
    )
    .await;
    assert_eq!(res.body["error"], "kdf_target_changed");

    // 目標を上げて起動し直す。ほかの端末のセッションは切れず、同じ Auth Key でログインできる。
    let app = start(&pool, Some(TARGET)).await;
    let other_device = login(&app, &c).await;
    let state = master_kdf(&app, &token).await;
    assert_eq!(state["master_key_generation"], 0);
    assert_eq!(state["master_kdf"], Value::Null);
    assert_eq!(state["master_kdf_target"]["memory_kib"], 32);

    let sync = sync_all(&app, &token).await;
    assert_eq!(sync["master_key_generation"], 0);
    let v2 = c.master_v2(&params);
    assert_ne!(v1, v2);

    // 古いコスト（目標と違う）のパラメータは断る。
    let stale = MasterKdfParams::generate(core(HIGHER)).unwrap();
    let res = switch(
        &app,
        &token,
        rewrap_body(&sync, &v1, &c.master_v2(&stale), 0, &stale),
    )
    .await;
    assert_eq!(res.body["error"], "kdf_target_changed");

    let res = switch(&app, &token, rewrap_body(&sync, &v1, &v2, 0, &params)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 1);
    // 応答は世代だけ（暗号文は返さない。新しいラップは差分同期で取る）。
    assert_eq!(res.body, json!({ "master_key_generation": 1 }));
    // 差分同期のページ分けに使うバイト数は、置き換えたあとの暗号文の長さと合う。
    let mismatched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM vaults
         WHERE data_bytes <> length(CAST(encrypted_metadata AS BLOB)) + length(CAST(wrapped_key AS BLOB))",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(mismatched, 0);

    // ほかの端末は、差分同期で世代が変わったことと、新しいラップを受け取る。Vault Key は変わらない。
    let sync = sync_all(&app, &other_device).await;
    assert_eq!(sync["master_key_generation"], 1);
    // Vault ごとに別の変更番号（同じ番号だと、差分同期のページで分けられない）。
    let mut versions: Vec<i64> = sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_i64().unwrap())
        .collect();
    versions.sort_unstable();
    versions.dedup();
    assert_eq!(versions.len(), 3);
    for (id, vk) in &keys {
        let v = sync["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == *id)
            .unwrap();
        let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
        // 切り替えで鍵の世代は変わらない。
        assert_eq!(epoch_of(v), 1);
        assert_eq!(&unwrap_vault_key(&v2, id, 1, &wrapped).unwrap(), vk);
        assert!(unwrap_vault_key(&v1, id, 1, &wrapped).is_err());
    }
    let state = master_kdf(&app, &other_device).await;
    assert_eq!(state["master_kdf"], master_json(&params));

    // もう目標に届いているので、切り替えない。古い世代を見た端末は負ける。
    let again = MasterKdfParams::generate(core(TARGET)).unwrap();
    let res = switch(
        &app,
        &token,
        rewrap_body(&sync, &v2, &c.master_v2(&again), 1, &again),
    )
    .await;
    assert_eq!(res.body["error"], "kdf_up_to_date");
    let res = switch(
        &app,
        &token,
        rewrap_body(&sync, &v2, &c.master_v2(&again), 0, &again),
    )
    .await;
    assert_eq!(res.body["error"], "master_key_changed");

    // 旧い世代を付けた Vault の作成とラップの更新は断る。世代を付けない要求も断る（世代 1 以上）。
    let (res, _) = create_vault(&app, &token, &v1, "d", Some(0)).await;
    assert_eq!(res.body["error"], "master_key_changed");
    let (res, _) = create_vault(&app, &token, &v2, "d", Some(1)).await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let version = res.body["version"].as_i64().unwrap();
    let wrapped = wrap_vault_key(&v1, "d", 1, &generate_vault_key().unwrap()).unwrap();
    for generation in [json!(0), Value::Null] {
        let mut body = json!({ "wrapped_key": wrapped.to_string(), "key_epoch": 1 });
        if !generation.is_null() {
            body["master_key_generation"] = generation;
        }
        let res = app
            .call(
                Method::PATCH,
                "/api/v1/vaults/d",
                Some(&token),
                Some(version),
                Some(body),
            )
            .await;
        assert_eq!(res.body["error"], "master_key_changed", "{}", res.raw);
    }
    // ラップを変えないメタデータだけの更新は、世代を付けなくてよい。
    let meta = encrypt_vault_metadata(
        &generate_vault_key().unwrap(),
        "d",
        &VaultMetadata {
            name: "x".into(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        },
    )
    .unwrap();
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/d",
            Some(&token),
            Some(version),
            Some(json!({ "encrypted_metadata": meta.to_string(), "key_epoch": 1 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

/// Vault の集合や版が合わなければ 409 で、何も変わらない（旧い Master Key で開けたまま）。
#[tokio::test]
async fn switch_is_all_or_nothing() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("atomic@example.com");
    // 目標のある DB に、v1 のアカウントを直接作れないので、目標の無いサーバで登録してから上げる。
    let plain = start(&pool, None).await;
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    for id in ["a", "b"] {
        assert_eq!(
            create_vault(&app, &token, &v1, id, None).await.0.status,
            StatusCode::CREATED
        );
    }
    let before = sync_all(&app, &token).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let v2 = c.master_v2(&params);
    let body = rewrap_body(&before, &v1, &v2, 0, &params);

    // 1 つ足りない。
    let mut missing = body.clone();
    missing["vaults"].as_array_mut().unwrap().pop();
    // 版が古い。
    let mut stale = body.clone();
    stale["vaults"][0]["version"] = json!(0);
    // 知らない Vault が混ざる。
    let mut extra = body.clone();
    extra["vaults"][1]["vault_id"] = json!("zzz");
    // 全部の Vault に加えて、知らない Vault が 1 つ多い。
    let mut surplus = body.clone();
    let mut unknown = surplus["vaults"][0].clone();
    unknown["vault_id"] = json!("zzz");
    surplus["vaults"].as_array_mut().unwrap().push(unknown);
    for bad in [missing, stale, extra, surplus] {
        let res = switch(&app, &token, bad).await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert_eq!(res.body["error"], "version_conflict");
    }
    // 同じ Vault が 2 回 → 400。ソルトが短い → 400。
    let mut dup = body.clone();
    dup["vaults"][1]["vault_id"] = dup["vaults"][0]["vault_id"].clone();
    assert_eq!(
        switch(&app, &token, dup).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut short = body.clone();
    short["master_kdf"]["salt"] = json!(URL_SAFE_NO_PAD.encode([1u8; 8]));
    assert_eq!(
        switch(&app, &token, short).await.status,
        StatusCode::BAD_REQUEST
    );

    let after = sync_all(&app, &token).await;
    assert_eq!(after, before);
    assert_eq!(master_kdf(&app, &token).await["master_key_generation"], 0);

    // 切り替えの前に別の端末が Vault を作ったら、切り替えは負けて取り直す。
    assert_eq!(
        create_vault(&app, &token, &v1, "late", None).await.0.status,
        StatusCode::CREATED
    );
    let res = switch(&app, &token, body).await;
    assert_eq!(res.body["error"], "version_conflict");
    let fresh = sync_all(&app, &token).await;
    let res = switch(&app, &token, rewrap_body(&fresh, &v1, &v2, 0, &params)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

/// 目標を上げると、起動のときに全アカウントの検証子に層を 1 つ重ねる。Auth Key は変わらず、
/// 層を重ねたあとの登録も同じ数の層を持つ。
#[tokio::test]
async fn startup_layers_every_verifier_once() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, None).await;
    let a = Client::new("a@example.com");
    let b = Client::new("b@example.com");
    for c in [&a, &b] {
        assert_eq!(register(&app, c, None).await.status, StatusCode::CREATED);
    }
    let (before, layers, _) = user_row(&pool, &a.email).await;
    assert_eq!(layers, 0);

    let app = start(&pool, Some(TARGET)).await;
    let (after, layers, generation) = user_row(&pool, &a.email).await;
    assert_eq!((layers, generation), (1, 0));
    assert_ne!(before, after);
    assert_eq!(user_row(&pool, &b.email).await.1, 1);
    login(&app, &a).await;
    login(&app, &b).await;
    // 間違った Auth Key と、存在しないアカウントは 401。
    assert_eq!(
        login_status(&app, &a.email, &b.auth_key_b64).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login_status(&app, "nobody@example.com", &a.auth_key_b64)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // 同じ目標で起動し直しても、層は増えない。
    let app = start(&pool, Some(TARGET)).await;
    assert_eq!(user_row(&pool, &a.email).await.0, after);
    // 層を重ねたあとの登録は、最初から同じ数の層を持ち、ログインできる。
    let c = Client::new("c@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    assert_eq!(user_row(&pool, &c.email).await.1, 1);
    login(&app, &c).await;

    // 目標をさらに上げると、もう 1 層重なる。目標を外しても、層はそのまま使う。
    let app = start(&pool, Some(HIGHER)).await;
    assert_eq!(user_row(&pool, &a.email).await.1, 2);
    login(&app, &a).await;
    let app = start(&pool, None).await;
    login(&app, &c).await;
    assert_eq!(user_row(&pool, &c.email).await.1, 2);
}

/// 目標を下げる・範囲の外の目標・検証子のコストがそろわない DB では、起動しない。
#[tokio::test]
async fn startup_refuses_lower_or_out_of_range_targets() {
    let pool = db::connect_in_memory().await.unwrap();
    start(&pool, Some(HIGHER)).await;
    // どれか 1 つでも低い目標は断る（メモリだけ高くても、反復回数が低ければ断る）。
    for lower in [
        TARGET,
        Argon2Cost {
            memory_kib: 128,
            iterations: 1,
            parallelism: 1,
        },
    ] {
        assert!(
            AppState::new(pool.clone(), settings(Some(lower)))
                .await
                .is_err()
        );
    }
    // 本番の範囲（serk-core の MASTER_COST_RANGE）では、テストの目標は下限より低い。
    let production = Settings {
        kdf_target: Some(HIGHER),
        master_cost_range: serk_core::MASTER_COST_RANGE,
        ..Settings::for_tests()
    };
    assert!(AppState::new(pool.clone(), production).await.is_err());
    let too_high = Argon2Cost {
        memory_kib: serk_core::MASTER_COST_RANGE.max.memory_kib + 1,
        ..HIGHER
    };
    assert!(
        AppState::new(pool.clone(), settings(Some(too_high)))
            .await
            .is_err()
    );
    // 第 1 段の既定が範囲の外。
    let base = Settings {
        base_cost_range: serk_core::BASE_COST_RANGE,
        ..Settings::for_tests()
    };
    assert!(AppState::new(pool.clone(), base).await.is_err());
    // 断ったあとも、記録した目標で起動できる。
    start(&pool, Some(HIGHER)).await;

    // 層を始める前の DB で、アカウントの検証子のコストがそろっていなければ起動しない。
    let pool = db::connect_in_memory().await.unwrap();
    sqlx::query(
        "INSERT INTO users (email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt,
                            verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                            verifier_parallelism, created_at)
         VALUES ('x@example.com', 64, 1, 1, zeroblob(16), zeroblob(32), zeroblob(16), 64, 1, 1, 0),
                ('y@example.com', 64, 1, 1, zeroblob(16), zeroblob(32), zeroblob(16), 128, 1, 1, 0)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert!(AppState::new(pool.clone(), settings(None)).await.is_err());
}

/// 行を消したり置き換えたりしたときに旧い内容をゼロで上書きする（ADR 0012 の 8 節）。
#[tokio::test]
async fn secure_delete_is_on() {
    let pool = db::connect_in_memory().await.unwrap();
    let on: i64 = sqlx::query_scalar("PRAGMA secure_delete")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(on, 1);

    let dir = std::env::temp_dir().join(format!(
        "serk-secure-delete-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let file = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("s.db").display()))
        .await
        .unwrap();
    let on: i64 = sqlx::query_scalar("PRAGMA secure_delete")
        .fetch_one(&file)
        .await
        .unwrap();
    assert_eq!(on, 1);
    assert!(
        db::checkpoint(&file, db::CheckpointMode::Running)
            .await
            .unwrap()
    );
    file.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 切り替えの API はログインが要る。
#[tokio::test]
async fn master_kdf_requires_login() {
    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let res = app
        .call(Method::GET, "/api/v1/account/master-kdf", None, None, None)
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    let res = app
        .call(
            Method::POST,
            "/api/v1/account/master-kdf",
            None,
            None,
            Some(json!({})),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    assert!(app.pool.acquire().await.is_ok());
}

/// 同じ DB を使う別のプロセスが目標を上げたら、古いプロセスは登録とログインを 503 で断る。
/// 存在しないアカウントにも同じ応答を返す。新しいプロセスはそのまま使える。
#[tokio::test]
async fn stale_process_refuses_after_another_raises_target() {
    let pool = db::connect_in_memory().await.unwrap();
    let old = start(&pool, None).await;
    let c = Client::new("stale@example.com");
    assert_eq!(register(&old, &c, None).await.status, StatusCode::CREATED);
    let old_session = login(&old, &c).await;

    let new = start(&pool, Some(TARGET)).await;
    for (email, key) in [
        (c.email.as_str(), c.auth_key_b64.as_str()),
        ("nobody@example.com", c.auth_key_b64.as_str()),
    ] {
        let res = login_status(&old, email, key).await;
        assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.raw);
        assert_eq!(res.body["error"], "server_outdated");
    }
    let d = Client::new("late@example.com");
    let res = register(&old, &d, None).await;
    assert_eq!(res.body["error"], "server_outdated");
    // 新しいプロセスから取った目標で古いプロセスに登録しても、409（取り直し）ではなく 503。
    let fresh = MasterKdfParams::generate(core(TARGET)).unwrap();
    let res = register(&old, &d, Some(&fresh)).await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.raw);
    assert_eq!(res.body["error"], "server_outdated");
    // 古いプロセスは、層の足りない検証子を作らなかった。
    let none: Option<i64> = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&d.email)
        .fetch_optional(&pool)
        .await
        .unwrap();
    assert_eq!(none, None);

    login(&new, &c).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&new, &d, Some(&params)).await.status,
        StatusCode::CREATED
    );
    login(&new, &d).await;

    // 古いプロセスの目標で切り替えさせない（もっと高いコストに切り替えたアカウントを戻さない）。
    let stale_target = start(&pool, Some(TARGET)).await;
    let _newer = start(&pool, Some(HIGHER)).await;
    let sync = sync_all(&stale_target, &old_session).await;
    let res = switch(
        &stale_target,
        &old_session,
        rewrap_body(&sync, &c.master_v1(), &c.master_v2(&params), 0, &params),
    )
    .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.raw);
    assert_eq!(res.body["error"], "server_outdated");
    assert_eq!(user_row(&pool, &c.email).await.2, 0);
}

/// 同じ DB で 2 つのプロセスが同時に層を重ねても、起動は失敗せず、どのアカウントも層が 1 回だけ重なる。
#[tokio::test]
async fn concurrent_layering_skips_rows_already_layered() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let clients: Vec<Client> = (0..6)
        .map(|i| Client::new(&format!("u{i}@example.com")))
        .collect();
    for c in &clients {
        assert_eq!(register(&plain, c, None).await.status, StatusCode::CREATED);
    }
    // 目標と層の並びを記録してから、層を重ねる処理を 2 つ同時に流す。
    let layers =
        db::pinned_verifier_layers(&pool, Settings::for_tests().verifier_cost, Some(TARGET))
            .await
            .unwrap();
    let (a, b) = tokio::join!(
        db::apply_verifier_layers(&pool, &layers, None),
        db::apply_verifier_layers(&pool, &layers, None)
    );
    a.unwrap();
    b.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    for c in &clients {
        assert_eq!(user_row(&pool, &c.email).await.1, 1);
        login(&app, c).await;
    }
}

/// 層を知らない旧い版のプロセスが書いた、層の足りない検証子は、定期処理が層を重ねて直す。
#[tokio::test]
async fn maintenance_layers_rows_written_without_layers() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("legacy@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let (v0, _, _) = user_row(&pool, &c.email).await;

    let (app, state) = start_with_state(&pool, Some(TARGET)).await;
    login(&app, &c).await;
    // 旧い版のプロセスが、層を重ねたあとに 1 層目だけの検証子を書いた状態にする。
    sqlx::query("UPDATE users SET verifier = ?, verifier_layers = 0 WHERE email = ?")
        .bind(&v0)
        .bind(&c.email)
        .execute(&pool)
        .await
        .unwrap();
    let res = login_status(&app, &c.email, &c.auth_key_b64).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);

    serk_server::run_maintenance(&state).await.unwrap();
    assert_eq!(user_row(&pool, &c.email).await.1, 1);
    login(&app, &c).await;
}

/// 読み取り中の接続が WAL を使っていると、チェックポイントは切り詰めを終えられない。そのときは
/// 成功と扱わずに `false` を返し、読み取りが終われば切り詰められる。
#[tokio::test]
async fn checkpoint_reports_when_wal_is_not_truncated() {
    let dir = std::env::temp_dir().join(format!(
        "serk-checkpoint-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("c.db").display()))
        .await
        .unwrap();
    let write = |n: i64| {
        let pool = pool.clone();
        async move {
            sqlx::query("INSERT INTO server_settings (key, value) VALUES (?, x'00')")
                .bind(format!("k{n}"))
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    write(1).await;
    // 読み取りのトランザクションを開いたまま（WAL の今の断面を使ったまま）、さらに書き込む。
    let mut reader = pool.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM server_settings")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    write(2).await;
    assert!(
        !db::checkpoint(&pool, db::CheckpointMode::Running)
            .await
            .unwrap()
    );
    reader.rollback().await.unwrap();
    assert!(
        db::checkpoint(&pool, db::CheckpointMode::Running)
            .await
            .unwrap()
    );
    let wal = std::fs::metadata(dir.join("c.db-wal")).map_or(0, |m| m.len());
    assert_eq!(wal, 0);
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// アカウントの Vault は上限まで。上限の数の Vault のラップは、切り替えの本文の上限に収まる。
#[tokio::test]
async fn vault_limit_keeps_switch_within_body_limit() {
    use serk_server::api::vaults::MAX_VAULTS_PER_ACCOUNT;

    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("many@example.com");
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    assert_eq!(
        register(&app, &c, Some(&params)).await.status,
        StatusCode::CREATED
    );
    let token = login(&app, &c).await;
    let master = c.master_v2(&params);

    // 上限の数の Vault を DB に直接入れる（API で 1 万回作ると遅いため）。
    let user_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&c.email)
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
         INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at)
         SELECT ?, printf('%0128d', i), 'm', 'w', 1, 1, 1, 2, 0, 0 FROM n",
    )
    .bind(i64::try_from(MAX_VAULTS_PER_ACCOUNT).unwrap())
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();
    let (res, _) = create_vault(&app, &token, &master, "one-more", Some(1)).await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    assert_eq!(res.body["error"], "too_many_vaults");

    // 最長の ID と最長のラップを上限の数だけ並べても 413 にならず、中身を見て判断する
    // （ここでは版が合わないので 409）。
    let long_key = "v1:xchacha20poly1305:".to_owned() + &"A".repeat(32) + ":" + &"A".repeat(202);
    assert_eq!(long_key.len(), 256);
    let vaults: Vec<Value> = (0..MAX_VAULTS_PER_ACCOUNT)
        .map(|i| {
            json!({
                "vault_id": format!("{i:0>128}"),
                "generation": i64::MAX,
                "key_epoch": 1,
                "version": i64::MAX,
                "wrapped_key": long_key,
            })
        })
        .collect();
    let body = json!({
        "expected_generation": 1,
        "master_kdf": master_json(&MasterKdfParams::generate(core(TARGET)).unwrap()),
        "vaults": vaults,
    });
    let res = switch(&app, &token, body).await;
    assert_ne!(res.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);

    // ラップが長すぎるものは断る（暗号文としては正しい形でも、上限を超えれば 400）。
    let mut too_long = json!({
        "expected_generation": 1,
        "master_kdf": master_json(&params),
        "vaults": [{ "vault_id": "a", "generation": 1, "version": 1, "key_epoch": 1, "wrapped_key": long_key + "AAAA" }],
    });
    too_long["vaults"][0]["vault_id"] = json!("a");
    let res = switch(&app, &token, too_long).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
}

/// 鍵の検証を同時に計算する数を、メモリの予算に収める。予算を超える目標は記録する前に断る。
#[tokio::test]
async fn kdf_concurrency_fits_memory_budget() {
    let pool = db::connect_in_memory().await.unwrap();
    let budget = |kib: u32, target: Option<Argon2Cost>| Settings {
        kdf_memory_budget_kib: kib,
        max_concurrent_kdf: 4,
        ..settings(target)
    };
    // 層のうち最も大きいのは 1 層目（テスト用の検証子のコスト、64 KiB）。予算 200 KiB → 3 つまで。
    let state = AppState::new(pool.clone(), budget(200, Some(TARGET)))
        .await
        .unwrap();
    assert_eq!(state.kdf_slots.available_permits(), 3);
    // 予算に余裕があれば、設定どおり。
    let state = AppState::new(pool.clone(), budget(1024, Some(TARGET)))
        .await
        .unwrap();
    assert_eq!(state.kdf_slots.available_permits(), 4);
    // 目標のメモリ（64 KiB）が予算を超えれば、記録せずに断る（記録すると下げられない）。
    assert!(
        AppState::new(pool.clone(), budget(48, Some(HIGHER)))
            .await
            .is_err()
    );
    assert_eq!(db::recorded_kdf_target(&pool).await.unwrap(), Some(TARGET));
    // 記録した層のメモリが、下げた予算を超えれば起動しない。
    assert!(AppState::new(pool.clone(), budget(16, None)).await.is_err());
}

/// `secure_delete` を有効にする前の版が DB ファイルの空きページに残した旧い検証子は、この版で
/// 起動したとき（と、層を重ねたとき）に DB を作り直して消す。
#[tokio::test]
async fn startup_vacuums_values_left_before_secure_delete() {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

    let dir = std::env::temp_dir().join(format!(
        "serk-vacuum-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("v.db");
    let marker = [0x5au8; 32];
    let contains = |needle: &[u8]| {
        ["v.db", "v.db-wal"].iter().any(|f| {
            std::fs::read(dir.join(f))
                .map(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
                .unwrap_or(false)
        })
    };

    // 旧い版：secure_delete を有効にしていない接続で、検証子を書いてから行を消す（消した領域に
    // 旧い値が残る）。
    let old = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .pragma("secure_delete", "OFF"),
        )
        .await
        .unwrap();
    db::MIGRATOR.run(&old).await.unwrap();
    sqlx::query(
        "INSERT INTO users (email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt,
                            verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                            verifier_parallelism, created_at)
         VALUES ('x@example.com', 64, 1, 1, zeroblob(16), ?, zeroblob(16), 64, 1, 1, 0)",
    )
    .bind(marker.as_slice())
    .execute(&old)
    .await
    .unwrap();
    sqlx::query("DELETE FROM users")
        .execute(&old)
        .await
        .unwrap();
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(&old)
        .await
        .unwrap();
    old.close().await;
    assert!(contains(&marker), "前提：旧い値が DB ファイルに残っている");

    let pool = db::connect(&format!("sqlite://{}?mode=rw", path.display()))
        .await
        .unwrap();
    AppState::new(pool.clone(), settings(None)).await.unwrap();
    pool.close().await;
    assert!(!contains(&marker));
    std::fs::remove_dir_all(&dir).unwrap();
}

async fn setting(pool: &SqlitePool, key: &str) -> bool {
    sqlx::query_scalar::<_, i64>("SELECT count(*) FROM server_settings WHERE key = ?")
        .bind(key)
        .fetch_one(pool)
        .await
        .unwrap()
        > 0
}

/// 層を重ねたら「VACUUM が要る」印を残し、起動のときの作り直しが済んでから消す。作り直しの前に
/// 止まっても（印が残っていれば）、次の起動でやり直す。
#[tokio::test]
async fn vacuum_after_layering_is_retried_until_done() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    assert!(setting(&pool, "vacuumed_with_secure_delete").await);
    let c = Client::new("vac@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);

    // 目標を上げて起動すると、層を重ね、作り直して印を片付ける。
    start(&pool, Some(TARGET)).await;
    assert!(!setting(&pool, "vacuum_pending").await);

    // 層を重ねたあと、作り直しの前に止まった状態（印が残っている）。
    let layers =
        db::pinned_verifier_layers(&pool, Settings::for_tests().verifier_cost, Some(HIGHER))
            .await
            .unwrap();
    assert_eq!(
        db::apply_verifier_layers(&pool, &layers, None)
            .await
            .unwrap(),
        1
    );
    assert!(setting(&pool, "vacuum_pending").await);
    // 次の起動は、層を重ねるものが無くても作り直す。
    start(&pool, Some(HIGHER)).await;
    assert!(!setting(&pool, "vacuum_pending").await);
}

/// 定期処理で層を重ねるときも、登録・ログインと同じ同時実行の枠を取る（メモリの予算を超えない）。
#[tokio::test]
async fn maintenance_layering_waits_for_kdf_slot() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("slot@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let (v0, _, _) = user_row(&pool, &c.email).await;
    let (_app, state) = start_with_state(&pool, Some(TARGET)).await;
    sqlx::query("UPDATE users SET verifier = ?, verifier_layers = 0 WHERE email = ?")
        .bind(&v0)
        .bind(&c.email)
        .execute(&pool)
        .await
        .unwrap();

    // 枠をすべて取っているあいだ、定期処理は計算を始めない。
    let all = u32::try_from(state.kdf_slots.available_permits()).unwrap();
    let held = state.kdf_slots.acquire_many(all).await.unwrap();
    let waiting = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        serk_server::run_maintenance(&state),
    )
    .await;
    assert!(waiting.is_err(), "枠が空くまで待つはず");
    assert_eq!(user_row(&pool, &c.email).await.1, 0);
    drop(held);
    serk_server::run_maintenance(&state).await.unwrap();
    assert_eq!(user_row(&pool, &c.email).await.1, 1);
}

/// 切り替えは、旧いラップを置き換えたのと同じトランザクションで「WAL を切り詰める」印を書く。
/// 切り詰められないまま（読み取り中の接続がある・プロセスが落ちた）でも印が残り、次の起動で
/// 切り詰めて印を消す。
#[tokio::test]
async fn wal_pending_mark_survives_until_truncated() {
    let dir = std::env::temp_dir().join(format!(
        "serk-wal-pending-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("w.db").display()))
        .await
        .unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("wal@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let app = start(&pool, Some(TARGET)).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    assert_eq!(
        create_vault(&app, &token, &v1, "a", None).await.0.status,
        StatusCode::CREATED
    );
    let sync = sync_all(&app, &token).await;

    // 読み取りのトランザクションを開いたまま切り替える（切り詰めは終わらない）。
    let mut reader = pool.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM vaults")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let res = switch(
        &app,
        &token,
        rewrap_body(&sync, &v1, &c.master_v2(&params), 0, &params),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert!(setting(&pool, "wal_checkpoint_pending").await);
    reader.rollback().await.unwrap();

    // 次の起動で切り詰め、印を消す。
    start(&pool, Some(TARGET)).await;
    assert!(!setting(&pool, "wal_checkpoint_pending").await);
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 印は、切り詰める前に読んだ値のときだけ消す。あいだに別の切り替えが書いた印は残る。
/// 印が残ったまま（切り替えの直後に落ちた）起動すると、切り詰めて印を消す。
#[tokio::test]
async fn wal_pending_mark_is_cleared_only_for_the_value_read() {
    let pool = db::connect_in_memory().await.unwrap();
    start(&pool, None).await;
    let mark = |pool: SqlitePool| async move {
        let mut tx = db::begin_write(&pool).await.unwrap();
        db::mark_wal_pending(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
    };
    mark(pool.clone()).await;
    let first = db::wal_pending(&pool).await.unwrap().unwrap();
    // 切り詰めているあいだに、別の切り替えが印を書いた。
    mark(pool.clone()).await;
    let mut tx = db::begin_write(&pool).await.unwrap();
    assert!(!db::clear_wal_pending(&mut tx, &first).await.unwrap());
    tx.commit().await.unwrap();
    let second = db::wal_pending(&pool).await.unwrap().unwrap();
    assert_ne!(first, second);

    // 印が残ったまま起動すると、切り詰めて消す。
    start(&pool, None).await;
    assert_eq!(db::wal_pending(&pool).await.unwrap(), None);
}

/// 切り詰められなかったとき、すでにある印は書き直さない。書き直すと、遅れて走った切り詰めの失敗が、
/// そのあいだに別の起動が切り詰めて消した印を書き戻す（CI でたまに落ちた原因）。
#[tokio::test]
async fn failed_truncation_keeps_the_existing_mark_unchanged() {
    let dir = std::env::temp_dir().join(format!(
        "serk-wal-keep-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("k.db").display()))
        .await
        .unwrap();
    let mut tx = db::begin_write(&pool).await.unwrap();
    db::mark_wal_pending(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let before = db::wal_pending(&pool).await.unwrap().unwrap();

    // 読み取りを開いたままにして、切り詰めを失敗させる。
    let mut reader = pool.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM server_settings")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    db::checkpoint_if_pending(&pool, "テスト", db::CheckpointMode::Running, false)
        .await
        .unwrap();
    assert_eq!(db::wal_pending(&pool).await.unwrap().unwrap(), before);
    reader.rollback().await.unwrap();
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 預けたラップと本文のラップをあわせて、全 Vault を 1 つのトランザクションで切り替える。
#[tokio::test]
async fn switch_with_staged_vaults() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("staged@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let app = start(&pool, Some(TARGET)).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    for id in ["a", "b", "c"] {
        assert_eq!(
            create_vault(&app, &token, &v1, id, None).await.0.status,
            StatusCode::CREATED
        );
    }
    let sync = sync_all(&app, &token).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let v2 = c.master_v2(&params);
    let body = rewrap_body(&sync, &v1, &v2, 0, &params);
    let all: Vec<Value> = body["vaults"].as_array().unwrap().clone();
    let salt = URL_SAFE_NO_PAD.encode(params.salt);
    let stage = |vaults: Vec<Value>, salt: String| {
        app.call(
            Method::POST,
            "/api/v1/account/master-kdf/staged-vaults",
            Some(&token),
            None,
            Some(json!({
                "expected_generation": 0,
                "master_kdf": {
                    "memory_kib": params.memory_kib,
                    "iterations": params.iterations,
                    "parallelism": params.parallelism,
                    "salt": salt,
                },
                "vaults": vaults,
            })),
        )
    };

    // 知らない Vault は預けられない。
    let mut unknown = all[0].clone();
    unknown["vault_id"] = json!("zzz");
    assert_eq!(
        stage(vec![unknown], salt.clone()).await.body["error"],
        "version_conflict"
    );
    // 違うソルトで預けたものは、確定のソルトと合わないので使わない。
    let other = URL_SAFE_NO_PAD.encode([9u8; 16]);
    assert_eq!(stage(all[..2].to_vec(), other).await.body["staged"], 2);
    let mut rest = body.clone();
    rest["vaults"] = json!([all[2].clone()]);
    assert_eq!(
        switch(&app, &token, rest.clone()).await.body["error"],
        "version_conflict"
    );

    // 同じソルトで預け直すと、違うソルトのものは消える。本文と重なる Vault は 400。
    assert_eq!(
        stage(all[..2].to_vec(), salt.clone()).await.body["staged"],
        2
    );
    let mut overlap = body.clone();
    overlap["vaults"] = json!([all[1].clone(), all[2].clone()]);
    assert_eq!(
        switch(&app, &token, overlap).await.status,
        StatusCode::BAD_REQUEST
    );
    // 預けたもの + 本文の残りで確定する。預けたものは消える。
    let res = switch(&app, &token, rest).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM master_kdf_staged_vaults")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let sync = sync_all(&app, &token).await;
    for v in sync["vaults"].as_array().unwrap() {
        let id = v["id"].as_str().unwrap();
        let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
        assert!(unwrap_vault_key(&v2, id, epoch_of(v), &wrapped).is_ok());
    }

    // 確定のあとに遅れて届いた分は、世代が合わないので預けず、何も残さない。
    let res = stage(all[..1].to_vec(), salt.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "master_key_changed");
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM master_kdf_staged_vaults")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    // 消す API。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/account/master-kdf/staged-vaults",
            Some(&token),
            None,
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
}

/// 上限を入れる前に作られた、上限より多くの Vault を持つアカウントも、預けて分けて送れば切り替えられる。
#[tokio::test]
async fn legacy_account_over_the_limit_switches_in_chunks() {
    use serk_server::api::vaults::MAX_VAULTS_PER_ACCOUNT;

    let pool = db::connect_in_memory().await.unwrap();
    let app = start(&pool, Some(TARGET)).await;
    let c = Client::new("legacy-many@example.com");
    let plain = start(&pool, None).await;
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let token = login(&app, &c).await;
    let user_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&c.email)
        .fetch_one(&pool)
        .await
        .unwrap();
    let count = MAX_VAULTS_PER_ACCOUNT * 2;
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?)
         INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at)
         SELECT ?, printf('%0128d', i), 'm', 'w', 1, 1, 1, 2, 0, 0 FROM n",
    )
    .bind(i64::try_from(count).unwrap())
    .bind(user_id)
    .execute(&pool)
    .await
    .unwrap();

    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let wrapped = wrap_vault_key(
        &c.master_v2(&params),
        "x",
        1,
        &generate_vault_key().unwrap(),
    )
    .unwrap()
    .to_string();
    let rewrap = |i: usize| json!({ "vault_id": format!("{i:0>128}"), "generation": 1, "version": 1, "key_epoch": 1, "wrapped_key": wrapped });
    // 全部を 1 回で送ると本文の上限を超える。
    let all: Vec<Value> = (0..count).map(rewrap).collect();
    let res = switch(
        &app,
        &token,
        json!({ "expected_generation": 0, "master_kdf": master_json(&params), "vaults": all }),
    )
    .await;
    assert_eq!(res.status, StatusCode::PAYLOAD_TOO_LARGE);

    // 上限の数ずつ 2 回に分けて預け、本文を空にして確定する。
    for chunk in [0..MAX_VAULTS_PER_ACCOUNT, MAX_VAULTS_PER_ACCOUNT..count] {
        let res = app
            .call(
                Method::POST,
                "/api/v1/account/master-kdf/staged-vaults",
                Some(&token),
                None,
                Some(json!({
                    "expected_generation": 0,
                    "master_kdf": master_json(&params),
                    "vaults": chunk.map(rewrap).collect::<Vec<_>>(),
                })),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    }
    let res = switch(
        &app,
        &token,
        json!({ "expected_generation": 0, "master_kdf": master_json(&params) }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["master_key_generation"], 1);
}

/// 層を重ねたら、VACUUM の印と一緒に WAL を切り詰める印も書く（起動のときに切り詰められなくても、
/// 定期処理でやり直す）。
#[tokio::test]
async fn layering_marks_wal_pending() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("walmark@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    assert_eq!(db::wal_pending(&pool).await.unwrap(), None);
    let layers =
        db::pinned_verifier_layers(&pool, Settings::for_tests().verifier_cost, Some(TARGET))
            .await
            .unwrap();
    assert_eq!(
        db::apply_verifier_layers(&pool, &layers, None)
            .await
            .unwrap(),
        1
    );
    assert!(db::wal_pending(&pool).await.unwrap().is_some());
    // 起動か定期処理で切り詰め、印を消す。
    let (_app, state) = start_with_state(&pool, Some(TARGET)).await;
    serk_server::run_maintenance(&state).await.unwrap();
    assert_eq!(db::wal_pending(&pool).await.unwrap(), None);
}

/// ラップを預けたあとに別の端末が Vault を消しても、預けたラップは一緒に消え、残りの Vault で切り替えられる。
#[tokio::test]
async fn deleting_a_vault_drops_its_staged_wrap() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("staged-del@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let app = start(&pool, Some(TARGET)).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    for id in ["a", "b"] {
        assert_eq!(
            create_vault(&app, &token, &v1, id, None).await.0.status,
            StatusCode::CREATED
        );
    }
    let sync = sync_all(&app, &token).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let v2 = c.master_v2(&params);
    let body = rewrap_body(&sync, &v1, &v2, 0, &params);
    let res = app
        .call(
            Method::POST,
            "/api/v1/account/master-kdf/staged-vaults",
            Some(&token),
            None,
            Some(json!({
                "expected_generation": 0,
                "master_kdf": master_json(&params),
                "vaults": body["vaults"],
            })),
        )
        .await;
    assert_eq!(res.body["staged"], 2);

    // 別の端末が Vault「b」を消す。
    let b = sync["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == "b")
        .unwrap();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/vaults/b?sync_cursor={}", b["sync_cursor"]),
            Some(&token),
            Some(b["version"].as_i64().unwrap()),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);

    // 預けた「a」だけで確定できる。
    let res = switch(
        &app,
        &token,
        json!({ "expected_generation": 0, "master_kdf": master_json(&params) }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

/// 目標の違う 2 つのプロセスが同時に層を重ねても、高い目標のプロセスは、低い目標のプロセスが
/// 途中まで重ねた検証子を読み直して残りを重ね、全アカウントの層をそろえる。
#[tokio::test]
async fn layering_recomputes_after_a_lower_target_process_wrote() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let clients: Vec<Client> = (0..6)
        .map(|i| Client::new(&format!("race{i}@example.com")))
        .collect();
    for c in &clients {
        assert_eq!(register(&plain, c, None).await.status, StatusCode::CREATED);
    }
    let cost_0 = Settings::for_tests().verifier_cost;
    let lower = db::pinned_verifier_layers(&pool, cost_0, Some(TARGET))
        .await
        .unwrap();
    let higher = db::pinned_verifier_layers(&pool, cost_0, Some(HIGHER))
        .await
        .unwrap();
    assert_eq!((lower.len(), higher.len()), (2, 3));
    let (a, b) = tokio::join!(
        db::apply_verifier_layers(&pool, &lower, None),
        db::apply_verifier_layers(&pool, &higher, None)
    );
    a.unwrap();
    b.unwrap();
    // 起動の前（起動は足りない層を重ねるので、ずれを隠す）に、全アカウントの層がそろっている。
    for c in &clients {
        assert_eq!(user_row(&pool, &c.email).await.1, 2, "{}", c.email);
    }
    let app = start(&pool, Some(HIGHER)).await;
    for c in &clients {
        login(&app, c).await;
    }
}

/// 預けたラップはソルトとコストの両方に結びつく。目標が上がったあと同じソルトで切り替え直しても、
/// 旧いコストで預けたラップは使わない（混ぜると、その Vault が開けなくなる）。
#[tokio::test]
async fn staged_wraps_are_bound_to_the_cost() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("staged-cost@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let app = start(&pool, Some(TARGET)).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    for id in ["a", "b"] {
        assert_eq!(
            create_vault(&app, &token, &v1, id, None).await.0.status,
            StatusCode::CREATED
        );
    }
    let sync = sync_all(&app, &token).await;
    let old = MasterKdfParams::generate(core(TARGET)).unwrap();
    let body = rewrap_body(&sync, &v1, &c.master_v2(&old), 0, &old);
    let res = app
        .call(
            Method::POST,
            "/api/v1/account/master-kdf/staged-vaults",
            Some(&token),
            None,
            Some(json!({
                "expected_generation": 0,
                "master_kdf": master_json(&old),
                "vaults": [body["vaults"][0].clone()],
            })),
        )
        .await;
    assert_eq!(res.body["staged"], 1);

    // 目標が上がった。同じソルトで、新しいコストで切り替え直す。
    let app = start(&pool, Some(HIGHER)).await;
    let new = MasterKdfParams {
        salt: old.salt,
        ..MasterKdfParams::generate(core(HIGHER)).unwrap()
    };
    let mut retry = rewrap_body(&sync, &v1, &c.master_v2(&new), 0, &new);
    retry["vaults"] = json!([retry["vaults"][1].clone()]);
    let res = switch(&app, &token, retry).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "version_conflict");
    assert_eq!(master_kdf(&app, &token).await["master_key_generation"], 0);
}

/// 動いているあいだの切り詰めは、読み取り中の接続があっても待ち続けず、すぐに諦めて印を残す。
#[tokio::test]
async fn running_checkpoint_does_not_wait_for_readers() {
    let dir = std::env::temp_dir().join(format!(
        "serk-running-ckpt-{}-{}",
        std::process::id(),
        db::now_ms()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let pool = db::connect(&format!("sqlite://{}?mode=rwc", dir.join("r.db").display()))
        .await
        .unwrap();
    start(&pool, None).await;
    let mut tx = db::begin_write(&pool).await.unwrap();
    db::mark_wal_pending(&mut tx).await.unwrap();
    tx.commit().await.unwrap();
    let mut reader = pool.begin().await.unwrap();
    let _: i64 = sqlx::query_scalar("SELECT count(*) FROM server_settings")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    db::checkpoint_if_pending(&pool, "テスト", db::CheckpointMode::Running, false)
        .await
        .unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(db::wal_pending(&pool).await.unwrap().is_some());
    // 待ち時間を既定に戻している（プールに戻った接続で、ほかの書き込みが待てる）。
    let timeouts: Vec<i64> = {
        let mut out = Vec::new();
        for _ in 0..3 {
            let mut conn = pool.acquire().await.unwrap();
            out.push(
                sqlx::query_scalar("PRAGMA busy_timeout")
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap(),
            );
        }
        out
    };
    assert!(timeouts.iter().all(|t| *t == 5_000), "{timeouts:?}");
    reader.rollback().await.unwrap();
    db::checkpoint_if_pending(&pool, "テスト", db::CheckpointMode::Running, false)
        .await
        .unwrap();
    assert_eq!(db::wal_pending(&pool).await.unwrap(), None);
    pool.close().await;
    std::fs::remove_dir_all(&dir).unwrap();
}

/// 「VACUUM が要る」印は、VACUUM の前に読んだ値のときだけ消す。VACUUM のあいだに別のプロセスが
/// 層を重ねて書いた印は残り、次の起動でもう一度作り直す。
#[tokio::test]
async fn vacuum_pending_mark_is_cleared_only_for_the_value_read() {
    let pool = db::connect_in_memory().await.unwrap();
    start(&pool, None).await;
    let mark = |pool: SqlitePool| async move {
        let mut tx = db::begin_write(&pool).await.unwrap();
        db::mark_vacuum_pending(&mut tx).await.unwrap();
        tx.commit().await.unwrap();
    };
    mark(pool.clone()).await;
    let first = db::vacuum_pending(&pool).await.unwrap().unwrap();
    // VACUUM のあいだに、別のプロセスが層を重ねて印を書いた。
    mark(pool.clone()).await;
    let mut tx = db::begin_write(&pool).await.unwrap();
    assert!(!db::clear_vacuum_pending(&mut tx, &first).await.unwrap());
    tx.commit().await.unwrap();
    let second = db::vacuum_pending(&pool).await.unwrap().unwrap();
    assert_ne!(first, second);
    // 読んだ値なら消す。
    let mut tx = db::begin_write(&pool).await.unwrap();
    assert!(db::clear_vacuum_pending(&mut tx, &second).await.unwrap());
    tx.commit().await.unwrap();
    assert_eq!(db::vacuum_pending(&pool).await.unwrap(), None);

    // 印が残ったまま起動すると、作り直して消す。
    mark(pool.clone()).await;
    start(&pool, None).await;
    assert_eq!(db::vacuum_pending(&pool).await.unwrap(), None);
}

/// 保留中の Vault Key のローテーション（ADR 0013）と第 2 段の切り替えを重ねない。
/// - ローテーションが保留中のあいだは、切り替えも預けるのも 409 `rotation_pending`（保留中の新しい
///   Vault Key は今の Master Key でラップしてあり、切り替えると開けなくなる）。取りやめれば切り替えられる
/// - ローテーションの開始は Master Key の世代を照らす。始めたあとに世代が変わると、確定は 409
/// - 切り替えで送るラップの鍵の世代が、今の `key_epoch` と違えば 409。切り替えは `key_epoch` を変えない
#[tokio::test]
async fn switch_and_vault_key_rotation_do_not_overlap() {
    let pool = db::connect_in_memory().await.unwrap();
    let plain = start(&pool, None).await;
    let c = Client::new("rotate@example.com");
    assert_eq!(register(&plain, &c, None).await.status, StatusCode::CREATED);
    let app = start(&pool, Some(TARGET)).await;
    let token = login(&app, &c).await;
    let v1 = c.master_v1();
    let (res, _) = create_vault(&app, &token, &v1, "a", None).await;
    let version = res.body["version"].as_i64().unwrap();

    let begin_body = |master: &MasterKey, generation: Option<i64>| {
        let new_key = generate_vault_key().unwrap();
        let mut body = json!({
            "key_epoch": 2,
            "wrapped_key": wrap_vault_key(master, "a", 2, &new_key).unwrap().to_string(),
            "encrypted_metadata": encrypt_vault_metadata(
                &new_key,
                "a",
                &VaultMetadata { name: "a".into(), description: String::new(), sensitive: false, extra: Default::default() },
            )
            .unwrap()
            .to_string(),
        });
        if let Some(g) = generation {
            body["master_key_generation"] = json!(g);
        }
        body
    };
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            Some(version),
            Some(begin_body(&v1, None)),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 保留中のローテーションがあるあいだは、切り替えも預けるのも断る。
    let sync = sync_all(&app, &token).await;
    let params = MasterKdfParams::generate(core(TARGET)).unwrap();
    let v2 = c.master_v2(&params);
    let body = rewrap_body(&sync, &v1, &v2, 0, &params);
    let res = switch(&app, &token, body.clone()).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "rotation_pending");
    let res = app
        .call(
            Method::POST,
            "/api/v1/account/master-kdf/staged-vaults",
            Some(&token),
            None,
            Some(json!({
                "expected_generation": 0,
                "master_kdf": master_json(&params),
                "vaults": body["vaults"],
            })),
        )
        .await;
    assert_eq!(res.body["error"], "rotation_pending");

    // 始めたあとに Master Key の世代が変わると、確定しない（旧い Master Key のラップを入れない）。
    let rotation_id = app
        .call(
            Method::GET,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            None,
            None,
        )
        .await
        .body["rotation_id"]
        .clone();
    sqlx::query("UPDATE users SET master_key_generation = 7 WHERE email = ?")
        .bind(&c.email)
        .execute(&pool)
        .await
        .unwrap();
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/a/rotation/commit",
            Some(&token),
            Some(version),
            Some(json!({ "rotation_id": rotation_id })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "rotation_stale");
    // 旧い世代でローテーションを始めることもできない。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            Some(version),
            Some(begin_body(&v1, Some(0))),
        )
        .await;
    assert_eq!(res.body["error"], "master_key_changed");
    sqlx::query("UPDATE users SET master_key_generation = 0 WHERE email = ?")
        .bind(&c.email)
        .execute(&pool)
        .await
        .unwrap();

    // 取りやめれば切り替えられる。鍵の世代の違うラップは断る。
    let res = app
        .call(
            Method::DELETE,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            None,
            None,
        )
        .await;
    assert!(res.status.is_success(), "{}", res.raw);
    let mut wrong_epoch = body.clone();
    wrong_epoch["vaults"][0]["key_epoch"] = json!(2);
    let res = switch(&app, &token, wrong_epoch).await;
    assert_eq!(res.body["error"], "version_conflict", "{}", res.raw);
    let res = switch(&app, &token, body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let sync = sync_all(&app, &token).await;
    let v = &sync["vaults"][0];
    assert_eq!(epoch_of(v), 1);
    let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
    assert!(unwrap_vault_key(&v2, "a", 1, &wrapped).is_ok());

    // 切り替えのあとは、新しい世代を付けてローテーションを始められる。
    let res = app
        .call(
            Method::POST,
            "/api/v1/vaults/a/rotation",
            Some(&token),
            Some(v["version"].as_i64().unwrap()),
            Some(begin_body(&v2, Some(1))),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}
