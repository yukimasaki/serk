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
    let state = AppState::new(pool.clone(), settings(target)).await.unwrap();
    TestApp {
        router: router(state),
        pool: pool.clone(),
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
    let wrapped = wrap_vault_key(master, vault_id, &vk).unwrap();
    let meta = encrypt_vault_metadata(
        &vk,
        vault_id,
        &VaultMetadata {
            name: vault_id.to_owned(),
            description: String::new(),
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
            let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
            let vk = unwrap_vault_key(old, id, &wrapped).unwrap();
            let rewrapped = wrap_vault_key(new, id, &vk).unwrap();
            // 送る前に、新しい Master Key で取り出せることを確かめる（ADR 0012 の 4 節の手順 4）。
            assert_eq!(unwrap_vault_key(new, id, &rewrapped).unwrap(), vk);
            json!({
                "vault_id": id,
                "generation": v["generation"],
                "version": v["version"],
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
    // Vault ごとに別の変更番号。
    let mut versions: Vec<i64> = res.body["vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["version"].as_i64().unwrap())
        .collect();
    versions.dedup();
    assert_eq!(versions.len(), 3);

    // ほかの端末は、差分同期で世代が変わったことと、新しいラップを受け取る。Vault Key は変わらない。
    let sync = sync_all(&app, &other_device).await;
    assert_eq!(sync["master_key_generation"], 1);
    for (id, vk) in &keys {
        let v = sync["vaults"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == *id)
            .unwrap();
        let wrapped: Envelope = v["wrapped_key"].as_str().unwrap().parse().unwrap();
        assert_eq!(&unwrap_vault_key(&v2, id, &wrapped).unwrap(), vk);
        assert!(unwrap_vault_key(&v1, id, &wrapped).is_err());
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
    let wrapped = wrap_vault_key(&v1, "d", &generate_vault_key().unwrap()).unwrap();
    for generation in [json!(0), Value::Null] {
        let mut body = json!({ "wrapped_key": wrapped.to_string() });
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
        },
    )
    .unwrap();
    let res = app
        .call(
            Method::PATCH,
            "/api/v1/vaults/d",
            Some(&token),
            Some(version),
            Some(json!({ "encrypted_metadata": meta.to_string() })),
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
    db::checkpoint(&file).await.unwrap();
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
