//! パスキー（WebAuthn）の登録・step-up・削除・復旧コードの結合テスト（ADR 0015）。
//!
//! 認証器は webauthn-authenticator-rs のソフトウェアの認証器（`SoftPasskey`）で、実機なしで
//! 登録とアサーションを通す。オリジンはテスト用の設定（`http://localhost:8080`）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{KdfParams, SecretKey, derive_keys};
use serk_server::config::{Settings, WebauthnSettings};
use serk_server::{AppState, db, router};
use sqlx::SqlitePool;
use tower::ServiceExt as _;
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{CreationChallengeResponse, RequestChallengeResponse, Url};

struct TestApp {
    router: Router,
    pool: SqlitePool,
}

struct Res {
    status: StatusCode,
    body: Value,
    raw: String,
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

    async fn get(&self, uri: &str, token: &str) -> Res {
        self.call(Method::GET, uri, Some(token), None).await
    }

    async fn post(&self, uri: &str, token: &str, body: Value) -> Res {
        self.call(Method::POST, uri, Some(token), Some(body)).await
    }
}

struct Client {
    email: String,
    auth_key_b64: String,
}

fn new_client(email: &str) -> (Client, Value) {
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).unwrap();
    let kdf = KdfParams {
        salt,
        ..KDF_VECTOR.params()
    };
    let secret_key = SecretKey::generate().unwrap();
    let keys = derive_keys(b"correct horse battery staple", &secret_key, &kdf).unwrap();
    let auth_key_b64 = URL_SAFE_NO_PAD.encode(keys.auth_key.as_bytes());
    let body = json!({
        "email": email,
        "kdf": {
            "memory_kib": kdf.memory_kib,
            "iterations": kdf.iterations,
            "parallelism": kdf.parallelism,
            "salt": URL_SAFE_NO_PAD.encode(&kdf.salt),
        },
        "auth_key": auth_key_b64,
    });
    (
        Client {
            email: email.to_owned(),
            auth_key_b64,
        },
        body,
    )
}

/// 登録してログインし、クライアントとアクセストークンを返す。
async fn signup(app: &TestApp, email: &str) -> (Client, String) {
    let (c, body) = new_client(email);
    let res = app
        .call(Method::POST, "/api/v1/auth/register", None, Some(body))
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let token = login(app, &c).await;
    (c, token)
}

async fn login(app: &TestApp, c: &Client) -> String {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64, "device_name": "test" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["access_token"].as_str().unwrap().to_owned()
}

fn origin() -> Url {
    WebauthnSettings::for_tests().origin
}

/// 登録の options を取り、認証器で作ったクレデンシャルを登録する。
async fn register_passkey(
    app: &TestApp,
    token: &str,
    auth_key: Option<&str>,
    authenticator: &mut SoftPasskey,
    name: &str,
) -> Res {
    let body = match auth_key {
        Some(k) => json!({ "auth_key": k }),
        None => json!({}),
    };
    let options = app
        .post("/api/v1/account/passkeys/registration/options", token, body)
        .await;
    if options.status != StatusCode::OK {
        return options;
    }
    let ccr: CreationChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = authenticator.do_registration(origin(), ccr).unwrap();
    app.post(
        "/api/v1/account/passkeys",
        token,
        json!({
            "challenge_id": options.body["challenge_id"],
            "credential": credential,
            "name": name,
        }),
    )
    .await
}

/// step-up をする（`authenticator` で確かめる）。
async fn step_up(app: &TestApp, token: &str, authenticator: &mut SoftPasskey) -> Res {
    let options = app
        .post("/api/v1/account/step-up/options", token, json!({}))
        .await;
    if options.status != StatusCode::OK {
        return options;
    }
    let rcr: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    match authenticator.do_authentication(origin(), rcr) {
        Ok(credential) => {
            app.post(
                "/api/v1/account/step-up",
                token,
                json!({ "challenge_id": options.body["challenge_id"], "credential": credential }),
            )
            .await
        }
        // 認証器が持っていないクレデンシャルを求められた（別の認証器）。
        Err(_) => Res {
            status: StatusCode::IM_A_TEAPOT,
            body: Value::Null,
            raw: String::new(),
        },
    }
}

#[tokio::test]
async fn first_passkey_needs_the_auth_key_and_returns_recovery_codes_once() {
    let app = app().await;
    let (c, token) = signup(&app, "alice@example.com").await;
    let other = login(&app, &c).await;
    let mut key = SoftPasskey::new(true);

    // Auth Key が無い・違うと、登録を始められない（401 ではなく 403）。
    let res = register_passkey(&app, &token, None, &mut key, "laptop").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "reauthentication_required");
    let (wrong, _) = new_client("alice@example.com");
    let res = register_passkey(&app, &token, Some(&wrong.auth_key_b64), &mut key, "laptop").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "reauthentication_failed");

    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, " laptop ").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert_eq!(res.body["passkey"]["name"], "laptop");
    assert_eq!(res.body["revoked_sessions"], 1);
    let codes: Vec<String> = res.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), 10);
    for code in &codes {
        assert_eq!(code.len(), 19, "{code}");
        assert_eq!(code.matches('-').count(), 3, "{code}");
    }

    // 最初の登録で、ほかのセッションは失効し、登録したセッションは使える。
    assert_eq!(
        app.get("/api/v1/account/passkeys", &other).await.status,
        StatusCode::UNAUTHORIZED
    );
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(list.status, StatusCode::OK);
    assert_eq!(list.body["passkeys"].as_array().unwrap().len(), 1);
    let remaining = app.get("/api/v1/account/recovery-codes", &token).await;
    assert_eq!(remaining.body["remaining"], 10);

    // サーバには復旧コードの平文を置かない。
    let stored: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(stored.len(), 10);
    for code in &codes {
        let plain = code.replace('-', "");
        assert!(
            stored
                .iter()
                .all(|h| h.len() == 32 && h != plain.as_bytes())
        );
    }
    let dump: Vec<String> = sqlx::query_scalar("SELECT passkey FROM webauthn_credentials")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    for code in &codes {
        assert!(!dump[0].contains(code.as_str()));
    }
}

#[tokio::test]
async fn adding_and_removing_passkeys_requires_a_recent_step_up() {
    let app = app().await;
    let (c, token) = signup(&app, "bob@example.com").await;
    let mut first = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut first, "first").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 最初の登録をしたセッションは、続けて 2 つ目を登録できる。
    let mut second = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, None, &mut second, "second").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    assert!(res.body.get("recovery_codes").is_none());
    assert_eq!(res.body["revoked_sessions"], 0);
    let second_id = res.body["passkey"]["id"].as_i64().unwrap();

    // 新しいセッション（このブランチではログインに 2 つ目の要素をまだ求めない）は step-up が要る。
    let fresh = login(&app, &c).await;
    let mut third = SoftPasskey::new(true);
    let res = register_passkey(&app, &fresh, None, &mut third, "third").await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "step_up_required");
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{second_id}"),
            Some(&fresh),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let res = app
        .post("/api/v1/account/recovery-codes", &fresh, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);

    // 2 つ目のパスキーで step-up すると、通る。
    let res = step_up(&app, &fresh, &mut second).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let res = register_passkey(&app, &fresh, None, &mut third, "third").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 登録済みのパスキーは、除外の一覧に入れて渡す（同じ認証器を 2 回登録させない）。
    let options = app
        .post(
            "/api/v1/account/passkeys/registration/options",
            &fresh,
            json!({}),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.raw);
    let excluded = options.body["options"]["publicKey"]["excludeCredentials"]
        .as_array()
        .map(Vec::len);
    assert_eq!(excluded, Some(3), "{}", options.raw);

    // 名前を変える。
    let res = app
        .call(
            Method::PATCH,
            &format!("/api/v1/account/passkeys/{second_id}"),
            Some(&fresh),
            Some(json!({ "name": "phone" })),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // 復旧コードを作り直すと、古いコードはすべて入れ替わる。
    let before: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    let res = app
        .post("/api/v1/account/recovery-codes", &fresh, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["recovery_codes"].as_array().unwrap().len(), 10);
    let after: Vec<Vec<u8>> = sqlx::query_scalar("SELECT code_hash FROM recovery_codes")
        .fetch_all(&app.pool)
        .await
        .unwrap();
    assert_eq!(after.len(), 10);
    assert!(after.iter().all(|h| !before.contains(h)));

    // 全部消すと、復旧コードも消える。
    let list = app.get("/api/v1/account/passkeys", &fresh).await;
    let ids: Vec<i64> = list.body["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_i64().unwrap())
        .collect();
    assert_eq!(ids.len(), 3);
    for id in ids {
        let res = app
            .call(
                Method::DELETE,
                &format!("/api/v1/account/passkeys/{id}"),
                Some(&fresh),
                None,
            )
            .await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    }
    let remaining = app.get("/api/v1/account/recovery-codes", &fresh).await;
    assert_eq!(remaining.body["remaining"], 0);
    // パスキーが無ければ、step-up も作り直しもできない。
    let res = app
        .post("/api/v1/account/step-up/options", &fresh, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT);
    // 最初の登録に戻るので、また Auth Key が要る。
    let mut again = SoftPasskey::new(true);
    let res = register_passkey(&app, &fresh, None, &mut again, "again").await;
    assert_eq!(res.body["error"], "reauthentication_required");
}

#[tokio::test]
async fn step_up_expires_after_the_window() {
    let app = app_with(Settings {
        step_up_window: Duration::ZERO,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "carol@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    // 時間が 0 なので、確かめた直後でも通らない。
    let res = step_up(&app, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let res = app
        .post("/api/v1/account/recovery-codes", &token, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.body["error"], "step_up_required");
}

/// `token` の step-up の challenge に、別のアカウント（`token2`）のパスキーのアサーションを送る。
async fn forged(app: &TestApp, token: &str, token2: &str, eve: &mut SoftPasskey) -> StatusCode {
    let mine = app
        .post("/api/v1/account/step-up/options", token, json!({}))
        .await;
    if mine.status != StatusCode::OK {
        return mine.status;
    }
    let theirs = app
        .post("/api/v1/account/step-up/options", token2, json!({}))
        .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(theirs.body["options"].clone()).unwrap();
    let credential = eve.do_authentication(origin(), rcr).unwrap();
    app.post(
        "/api/v1/account/step-up",
        token,
        json!({ "challenge_id": mine.body["challenge_id"], "credential": credential }),
    )
    .await
    .status
}

#[tokio::test]
async fn failed_step_ups_are_limited_per_account() {
    let app = app_with(Settings {
        second_factor_max_failures: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "dave@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 別のアカウントのパスキーのアサーションを送る（challenge は合っていても、鍵が違う）。
    let (c2, token2) = signup(&app, "eve@example.com").await;
    let mut eve = SoftPasskey::new(true);
    let res = register_passkey(&app, &token2, Some(&c2.auth_key_b64), &mut eve, "k").await;
    assert_eq!(res.status, StatusCode::CREATED);
    assert_eq!(
        forged(&app, &token, &token2, &mut eve).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        forged(&app, &token, &token2, &mut eve).await,
        StatusCode::FORBIDDEN
    );
    // 上限に達したら、正しいパスキーでも断る。
    assert_eq!(
        forged(&app, &token, &token2, &mut eve).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    let res = step_up(&app, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    // 別のアカウントには響かない。
    let res = step_up(&app, &token2, &mut eve).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
}

#[tokio::test]
async fn challenges_are_single_use_and_bound_to_the_session() {
    let app = app().await;
    let (c, token) = signup(&app, "frank@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED);

    let options = app
        .post("/api/v1/account/step-up/options", &token, json!({}))
        .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let body = json!({ "challenge_id": options.body["challenge_id"], "credential": credential });

    // 別のセッションからは使えない。
    let other = login(&app, &c).await;
    let res = app
        .post("/api/v1/account/step-up", &other, body.clone())
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    assert_eq!(res.body["error"], "invalid_challenge");

    let res = app
        .post("/api/v1/account/step-up", &token, body.clone())
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    // 2 回目は使えない。
    let res = app.post("/api/v1/account/step-up", &token, body).await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_challenges")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn passkeys_are_unavailable_without_rp_settings() {
    let app = app_with(Settings {
        webauthn: None,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "grace@example.com").await;
    let res = app
        .post(
            "/api/v1/account/passkeys/registration/options",
            &token,
            json!({ "auth_key": c.auth_key_b64 }),
        )
        .await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(res.body["error"], "passkey_not_configured");
}

#[tokio::test]
async fn passkeys_of_other_accounts_cannot_be_touched() {
    let app = app().await;
    let (a, token_a) = signup(&app, "heidi@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token_a, Some(&a.auth_key_b64), &mut key, "k").await;
    let id = res.body["passkey"]["id"].as_i64().unwrap();

    let (b, token_b) = signup(&app, "ivan@example.com").await;
    let mut key_b = SoftPasskey::new(true);
    let res = register_passkey(&app, &token_b, Some(&b.auth_key_b64), &mut key_b, "k").await;
    assert_eq!(res.status, StatusCode::CREATED);
    for (method, body) in [
        (Method::PATCH, Some(json!({ "name": "x" }))),
        (Method::DELETE, None),
    ] {
        let res = app
            .call(
                method,
                &format!("/api/v1/account/passkeys/{id}"),
                Some(&token_b),
                body,
            )
            .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
    }
    let list = app.get("/api/v1/account/passkeys", &token_a).await;
    assert_eq!(list.body["passkeys"][0]["name"], "k");
}

#[tokio::test]
async fn registration_restarts_when_the_first_passkey_state_changes() {
    let app = app().await;
    let (c, token) = signup(&app, "judy@example.com").await;
    let mut first = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut first, "first").await;
    let first_id = res.body["passkey"]["id"].as_i64().unwrap();

    // 2 つ目として始めたあと、最後のパスキーが消された。Auth Key を照らし直していない challenge
    // では、最初の登録（復旧コード、ほかのセッションの失効）にしない。
    let options = app
        .post(
            "/api/v1/account/passkeys/registration/options",
            &token,
            json!({}),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.raw);
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{first_id}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let ccr: CreationChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let mut second = SoftPasskey::new(true);
    let credential = second.do_registration(origin(), ccr).unwrap();
    let res = app
        .post(
            "/api/v1/account/passkeys",
            &token,
            json!({ "challenge_id": options.body["challenge_id"], "credential": credential }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "registration_state_changed");
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(list.body["passkeys"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn assertions_with_a_stale_signature_counter_are_rejected() {
    let app = app().await;
    let (c, token) = signup(&app, "mallory@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED);

    // 同じアカウントの 2 つのセッションで challenge を作って続けて答え（回数は 1 つ目が小さい）、
    // 新しい方から送る。
    let other = login(&app, &c).await;
    let sessions = [token.clone(), other];
    let mut answers = Vec::new();
    for t in &sessions {
        let options = app
            .post("/api/v1/account/step-up/options", t, json!({}))
            .await;
        let rcr: RequestChallengeResponse =
            serde_json::from_value(options.body["options"].clone()).unwrap();
        let credential = key.do_authentication(origin(), rcr).unwrap();
        answers.push(
            json!({ "challenge_id": options.body["challenge_id"], "credential": credential }),
        );
    }
    let res = app
        .post("/api/v1/account/step-up", &sessions[1], answers[1].clone())
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let res = app
        .post("/api/v1/account/step-up", &sessions[0], answers[0].clone())
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "second_factor_failed");
}

#[tokio::test]
async fn deleted_passkey_ids_are_not_reused_and_challenges_do_not_pile_up() {
    let app = app().await;
    let (c, token) = signup(&app, "niaj@example.com").await;
    let mut a = SoftPasskey::new(true);
    register_passkey(&app, &token, Some(&c.auth_key_b64), &mut a, "a").await;
    let mut b = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, None, &mut b, "b").await;
    let b_id = res.body["passkey"]["id"].as_i64().unwrap();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{b_id}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let mut c2 = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, None, &mut c2, "c").await;
    assert!(res.body["passkey"]["id"].as_i64().unwrap() > b_id);

    // step-up の options を何度取っても、challenge は 1 件だけ残る（古いものは使えない）。
    let mut ids = Vec::new();
    for _ in 0..5 {
        let res = app
            .post("/api/v1/account/step-up/options", &token, json!({}))
            .await;
        ids.push(res.body["challenge_id"].as_str().unwrap().to_owned());
    }
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_challenges")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 1);
}

#[tokio::test]
async fn second_factor_failures_are_kept_in_the_database() {
    let settings = Settings {
        second_factor_max_failures: 1,
        ..Settings::for_tests()
    };
    let pool = db::connect_in_memory().await.unwrap();
    let first = router(AppState::new(pool.clone(), settings.clone()).await.unwrap());
    let app = TestApp {
        router: first,
        pool: pool.clone(),
    };
    let (c, token) = signup(&app, "olivia@example.com").await;
    let mut key = SoftPasskey::new(true);
    register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    let (c2, token2) = signup(&app, "peggy@example.com").await;
    let mut other = SoftPasskey::new(true);
    register_passkey(&app, &token2, Some(&c2.auth_key_b64), &mut other, "k").await;
    assert_eq!(
        forged(&app, &token, &token2, &mut other).await,
        StatusCode::FORBIDDEN
    );
    // 同じ DB の別のプロセス（起動し直したプロセス）でも、ロックは続く。
    let second = TestApp {
        router: router(AppState::new(pool.clone(), settings).await.unwrap()),
        pool,
    };
    let res = step_up(&second, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
}
