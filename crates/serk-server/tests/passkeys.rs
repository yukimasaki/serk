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

/// Auth Key でログインし、202 の保留中のログインを返す。
async fn start_login(app: &TestApp, c: &Client, device_name: &str) -> Res {
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(
                json!({ "email": c.email, "auth_key": c.auth_key_b64, "device_name": device_name }),
            ),
        )
        .await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.raw);
    res
}

fn pending_ref(pending: &Value) -> Value {
    json!({
        "pending_login_id": pending["pending_login_id"],
        "poll_secret": pending["poll_secret"],
    })
}

/// パスキーを登録したアカウントに、WebUI の形（その場でパスキー）でログインする。
async fn login_with_passkey(app: &TestApp, c: &Client, key: &mut SoftPasskey) -> String {
    let pending = start_login(app, c, "web").await.body;
    let options = app
        .call(
            Method::POST,
            "/api/v1/auth/login/passkey/options",
            None,
            Some(pending_ref(&pending)),
        )
        .await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.raw);
    let rcr: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let mut body = pending_ref(&pending);
    body["credential"] = serde_json::to_value(credential).unwrap();
    let res = app
        .call(Method::POST, "/api/v1/auth/login/passkey", None, Some(body))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    res.body["access_token"].as_str().unwrap().to_owned()
}

/// すべてのセッションの「2 つ目の要素を確かめた時刻」を消す（step-up の時間が過ぎた古いセッション）。
async fn forget_second_factor(app: &TestApp) {
    sqlx::query("UPDATE sessions SET second_factor_at = NULL")
        .execute(&app.pool)
        .await
        .unwrap();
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

    // step-up の時間が過ぎたセッションでは、step-up が要る。
    let fresh = login_with_passkey(&app, &c, &mut first).await;
    forget_second_factor(&app).await;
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

    let other = login_with_passkey(&app, &c, &mut key).await;
    let options = app
        .post("/api/v1/account/step-up/options", &token, json!({}))
        .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let body = json!({ "challenge_id": options.body["challenge_id"], "credential": credential });

    // 別のセッションからは使えない。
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
    let other = login_with_passkey(&app, &c, &mut key).await;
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

// ---------------------------------------------------------------------------
// ログインでの 2 つ目の要素（ADR 0015 の 2・3・5）
// ---------------------------------------------------------------------------

/// 登録してパスキーを 1 つ登録し、クライアント・認証器・復旧コードを返す。
async fn signup_with_passkey(app: &TestApp, email: &str) -> (Client, SoftPasskey, Vec<String>) {
    let (c, token) = signup(app, email).await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let codes = res.body["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect();
    (c, key, codes)
}

async fn anon(app: &TestApp, uri: &str, body: Value) -> Res {
    app.call(Method::POST, uri, None, Some(body)).await
}

/// 次のポーリングをすぐ通せるよう、前のポーリングの時刻を消す。
async fn allow_next_poll(app: &TestApp) {
    sqlx::query("UPDATE pending_logins SET last_poll_at = NULL")
        .execute(&app.pool)
        .await
        .unwrap();
}

#[tokio::test]
async fn login_returns_a_pending_login_once_a_passkey_is_registered() {
    let app = app().await;
    let (c, _key, _) = signup_with_passkey(&app, "a1@example.com").await;
    let res = start_login(&app, &c, "cli").await;
    let body = &res.body;
    assert_eq!(body["status"], "second_factor_required");
    assert!(body.get("access_token").is_none());
    let code = body["user_code"].as_str().unwrap();
    assert_eq!(code.len(), 9);
    assert_eq!(&code[4..5], "-");
    assert_eq!(
        body["verification_uri"],
        "http://localhost:8080/login/approve"
    );
    assert_eq!(
        body["verification_uri_complete"],
        format!("http://localhost:8080/login/approve#code={code}")
    );
    assert_eq!(body["interval"], 3);
    assert!(
        body["poll_secret"]
            .as_str()
            .unwrap()
            .starts_with("serk_pl_")
    );
    // サーバには poll_secret と承認のコードのハッシュだけを置く。
    let (secret_hash, code_hash): (Vec<u8>, Vec<u8>) =
        sqlx::query_as("SELECT poll_secret_hash, user_code_hash FROM pending_logins")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(secret_hash.len(), 32);
    assert_eq!(code_hash.len(), 32);

    // Auth Key が違えば、今までどおり 401（保留中のログインを作らない）。
    let (wrong, _) = new_client("a1@example.com");
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "email": c.email, "auth_key": wrong.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED);
}

/// 保留中のログインには、制御文字と書式文字を取り除いた端末の名前が渡り、承認の画面の照会に
/// そのまま出る（#221）。
#[tokio::test]
async fn approval_lookup_shows_the_normalized_device_name() {
    let app = app().await;
    let (c, _key, _) = signup_with_passkey(&app, "a2n@example.com").await;
    let pending = start_login(&app, &c, "\u{202E}work\u{200D} laptop\u{2066}\t")
        .await
        .body;
    let code = pending["user_code"].as_str().unwrap().to_owned();
    let lookup = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", lookup.raw);
    assert_eq!(lookup.body["device_name"], "work laptop");
}

#[tokio::test]
async fn cli_login_is_approved_on_the_approval_page_and_picked_up_by_polling() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "a2@example.com").await;
    let pending = start_login(&app, &c, "work laptop (cli)").await.body;
    let poll = pending_ref(&pending);

    // 承認されるまでは 202。間隔より早いポーリングは 429 slow_down。
    let res = anon(&app, "/api/v1/auth/login/poll", poll.clone()).await;
    assert_eq!(res.status, StatusCode::ACCEPTED, "{}", res.raw);
    assert_eq!(res.body["status"], "pending");
    let res = anon(&app, "/api/v1/auth/login/poll", poll.clone()).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(res.body["error"], "slow_down");

    // 承認の画面：コード（小文字・区切りなしでもよい）で端末の名前を出し、パスキーで承認する。
    let code = pending["user_code"]
        .as_str()
        .unwrap()
        .replace('-', "")
        .to_lowercase();
    let lookup = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", lookup.raw);
    assert_eq!(lookup.body["device_name"], "work laptop (cli)");
    let rcr: RequestChallengeResponse =
        serde_json::from_value(lookup.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": lookup.body["approval_token"], "credential": credential }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    // 同じ操作用のトークンでは、もう承認も拒否もできない。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": lookup.body["approval_token"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);

    // poll_secret が違えば、承認済みでも受け取れない。
    allow_next_poll(&app).await;
    let mut forged = poll.clone();
    forged["poll_secret"] = json!("serk_pl_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    let res = anon(&app, "/api/v1/auth/login/poll", forged).await;
    assert_eq!(res.status, StatusCode::GONE);

    // 端末はポーリングでトークンを受け取る。1 回だけ。
    let res = anon(&app, "/api/v1/auth/login/poll", poll.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        app.get("/api/v1/account/passkeys", &token).await.status,
        StatusCode::OK
    );
    allow_next_poll(&app).await;
    let res = anon(&app, "/api/v1/auth/login/poll", poll).await;
    assert_eq!(res.status, StatusCode::GONE);
    // 承認したコードは、もう引けない。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn denied_logins_cannot_be_picked_up() {
    let app = app().await;
    let (c, _key, _) = signup_with_passkey(&app, "a3@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    // 承認のコードだけでは拒否できない（照会で出した操作用のトークンが要る）。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "user_code": pending["user_code"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    let lookup = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": pending["user_code"] }),
    )
    .await;
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": lookup.body["approval_token"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::GONE);
    assert_eq!(res.body["error"], "login_expired");
}

#[tokio::test]
async fn recovery_codes_log_in_once_each() {
    let app = app().await;
    let (c, _key, codes) = signup_with_passkey(&app, "a4@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let mut body = pending_ref(&pending);

    body["recovery_code"] = json!("0000-0000-0000-0000");
    let res = anon(&app, "/api/v1/auth/login/recovery", body.clone()).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    assert_eq!(res.body["error"], "second_factor_failed");

    body["recovery_code"] = json!(codes[0].to_lowercase());
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["access_token"].as_str().unwrap().to_owned();
    // 復旧コードで入ったセッションは、続けて新しいパスキーを登録できる。
    let mut replacement = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, None, &mut replacement, "new").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    let remaining = app.get("/api/v1/account/recovery-codes", &token).await;
    assert_eq!(remaining.body["remaining"], 9);

    // 使ったコードは、次のログインでは使えない。
    let pending = start_login(&app, &c, "cli").await.body;
    let mut body = pending_ref(&pending);
    body["recovery_code"] = json!(codes[0]);
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_pending_login_is_dropped_after_too_many_failures() {
    let app = app_with(Settings {
        pending_login_max_failures: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, _key, codes) = signup_with_passkey(&app, "a5@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let mut body = pending_ref(&pending);
    body["recovery_code"] = json!("0000-0000-0000-0000");
    for _ in 0..2 {
        let res = anon(&app, "/api/v1/auth/login/recovery", body.clone()).await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
    }
    // 消えたので、正しいコードでも通らない。
    body["recovery_code"] = json!(codes[0]);
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::GONE);
}

#[tokio::test]
async fn second_factor_lockout_stops_new_pending_logins() {
    let app = app_with(Settings {
        second_factor_max_failures: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, _key, codes) = signup_with_passkey(&app, "a6@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let mut body = pending_ref(&pending);
    body["recovery_code"] = json!("0000-0000-0000-0000");
    assert_eq!(
        anon(&app, "/api/v1/auth/login/recovery", body.clone())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        anon(&app, "/api/v1/auth/login/recovery", body.clone())
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    // 上限に達したので、正しいコードも、新しい保留中のログインも断る。
    body["recovery_code"] = json!(codes[0]);
    assert_eq!(
        anon(&app, "/api/v1/auth/login/recovery", body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn approval_code_lookups_are_limited_across_the_server() {
    let app = app_with(Settings {
        approval_lookup_failures_per_minute: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, _key, _) = signup_with_passkey(&app, "a7@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    for code in ["AAAA-AAAA", "not a code"] {
        let res = anon(
            &app,
            "/api/v1/auth/login/approvals/lookup",
            json!({ "user_code": code }),
        )
        .await;
        assert_eq!(res.status, StatusCode::NOT_FOUND);
    }
    // 上限に達したら、正しいコードでも断る。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": pending["user_code"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn pending_logins_per_account_are_capped() {
    let app = app_with(Settings {
        pending_login_max_per_user: 2,
        ..Settings::for_tests()
    })
    .await;
    let (c, _key, _) = signup_with_passkey(&app, "a8@example.com").await;
    let first = start_login(&app, &c, "1").await.body;
    start_login(&app, &c, "2").await;
    start_login(&app, &c, "3").await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_logins")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(count, 2);
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&first)).await;
    assert_eq!(res.status, StatusCode::GONE);
}

#[tokio::test]
async fn a_session_picked_up_late_keeps_the_approval_time() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "a9@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let code = pending["user_code"].as_str().unwrap();
    let lookup = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(lookup.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": lookup.body["approval_token"], "credential": credential }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    // 承認から 10 分たってから受け取った、とする。
    sqlx::query("UPDATE pending_logins SET approved_at = approved_at - 600000")
        .execute(&app.pool)
        .await
        .unwrap();
    let approved_at: i64 = sqlx::query_scalar("SELECT approved_at FROM pending_logins")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["access_token"].as_str().unwrap();
    let at: Option<i64> = sqlx::query_scalar(
        "SELECT second_factor_at FROM sessions ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(at, Some(approved_at));
    // step-up の時間は過ぎているので、復旧コードの作り直しはできない。
    let res = app
        .post("/api/v1/account/recovery-codes", token, json!({}))
        .await;
    assert_eq!(res.body["error"], "step_up_required");
}

#[tokio::test]
async fn replaced_challenges_do_not_use_up_attempts() {
    let app = app_with(Settings {
        second_factor_max_failures: 1,
        ..Settings::for_tests()
    })
    .await;
    let (c, token) = signup(&app, "b1@example.com").await;
    let mut key = SoftPasskey::new(true);
    register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    // 1 つ目の challenge に答えたあと、2 つ目を始めて 1 つ目を置き換える。
    let first = app
        .post("/api/v1/account/step-up/options", &token, json!({}))
        .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(first.body["options"].clone()).unwrap();
    let stale = key.do_authentication(origin(), rcr).unwrap();
    app.post("/api/v1/account/step-up/options", &token, json!({}))
        .await;
    let res = app
        .post(
            "/api/v1/account/step-up",
            &token,
            json!({ "challenge_id": first.body["challenge_id"], "credential": stale }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST);
    // 上限が 1 でも、ロックされていない。
    let res = step_up(&app, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
}

/// 承認の画面で、照会してからパスキーで承認する。照会で受け取った操作用のトークンも返す。
async fn approve(app: &TestApp, code: &str, key: &mut SoftPasskey) -> (Value, Res) {
    let lookup = anon(
        app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK, "{}", lookup.raw);
    let rcr: RequestChallengeResponse =
        serde_json::from_value(lookup.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let token = lookup.body["approval_token"].clone();
    let res = anon(
        app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": token, "credential": credential }),
    )
    .await;
    (token, res)
}

#[tokio::test]
async fn re_registering_drops_earlier_approved_logins() {
    let app = app().await;
    let (c, mut key, codes) = signup_with_passkey(&app, "b2@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let (_, res) = approve(&app, pending["user_code"].as_str().unwrap(), &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);

    // 別の端末で、パスキーを全部消して登録し直す。
    let mut body = pending_ref(&start_login(&app, &c, "web").await.body);
    body["recovery_code"] = json!(codes[0]);
    let token = anon(&app, "/api/v1/auth/login/recovery", body).await.body["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let list = app.get("/api/v1/account/passkeys", &token).await;
    let id = list.body["passkeys"][0]["id"].as_i64().unwrap();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    let mut fresh = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut fresh, "new").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    // 前に承認したログインは、もう受け取れない。
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::GONE);
}

#[tokio::test]
async fn deny_after_approval_reports_that_it_did_not_deny() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "b3@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let code = pending["user_code"].as_str().unwrap();
    let (token, res) = approve(&app, code, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    // 承認済みは引けないので、拒否は 404（拒否したことにしない）。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": token }),
    )
    .await;
    assert_ne!(res.status, StatusCode::NO_CONTENT);
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::OK);
}

#[tokio::test]
async fn approving_after_a_lookup_is_not_blocked_by_other_failed_lookups() {
    let app = app_with(Settings {
        approval_lookup_failures_per_minute: 1,
        ..Settings::for_tests()
    })
    .await;
    let (c, mut key, _) = signup_with_passkey(&app, "b4@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let code = pending["user_code"].as_str().unwrap();
    let lookup = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": code }),
    )
    .await;
    assert_eq!(lookup.status, StatusCode::OK);
    // 別の誰かが照会に失敗して、上限に達した。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/lookup",
        json!({ "user_code": "ZZZZ-ZZZZ" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // 照会に通った画面からの承認は止めない。
    let rcr: RequestChallengeResponse =
        serde_json::from_value(lookup.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": lookup.body["approval_token"], "credential": credential }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    // 無い操作用のトークンは 404（照会の枠では数えない）。
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": "serk_ap_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_database_refuses_sessions_that_skip_the_second_factor() {
    let app = app().await;
    let (c, _key, _) = signup_with_passkey(&app, "b5@example.com").await;
    let user_id: i64 = sqlx::query_scalar("SELECT id FROM users WHERE email = ?")
        .bind(&c.email)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    // パスキーを知らない古い版のサーバが、Auth Key だけで作ろうとしたセッション。
    let insert = |id: &'static str, second_factor_at: Option<i64>| {
        sqlx::query(
            "INSERT INTO sessions (id, user_id, access_token_hash, access_expires_at,
                                   refresh_token_hash, refresh_expires_at, created_at,
                                   last_used_at, second_factor_at)
             VALUES (?, ?, ?, 0, ?, 0, 0, 0, ?)",
        )
        .bind(id)
        .bind(user_id)
        .bind(format!("a-{id}").into_bytes())
        .bind(format!("r-{id}").into_bytes())
        .bind(second_factor_at)
        .execute(&app.pool)
    };
    let err = insert("old", None).await.unwrap_err();
    assert!(err.to_string().contains("second_factor_required"), "{err}");
    insert("new", Some(1)).await.unwrap();
}

#[tokio::test]
async fn an_older_approval_token_cannot_act_after_a_new_lookup() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "b6@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let body = json!({ "user_code": pending["user_code"] });
    let old = anon(&app, "/api/v1/auth/login/approvals/lookup", body.clone()).await;
    let new = anon(&app, "/api/v1/auth/login/approvals/lookup", body).await;
    // 古いトークンに答えたアサーションでは、新しい challenge を使えない。
    let rcr: RequestChallengeResponse =
        serde_json::from_value(old.body["options"].clone()).unwrap();
    let stale = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": old.body["approval_token"], "credential": stale }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": old.body["approval_token"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND);
    // 新しいトークンでは承認できる。
    let rcr: RequestChallengeResponse =
        serde_json::from_value(new.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": new.body["approval_token"], "credential": credential }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
}

#[tokio::test]
async fn picking_up_an_approved_login_keeps_later_failures() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "b7@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let (_, res) = approve(&app, pending["user_code"].as_str().unwrap(), &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    // 承認のあとに、別のログインで復旧コードを間違えた。
    let mut body = pending_ref(&start_login(&app, &c, "web").await.body);
    body["recovery_code"] = json!("0000-0000-0000-0000");
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    // 端末が承認済みのログインを受け取っても、その失敗は消えない。
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let failures: i64 = sqlx::query_scalar("SELECT failures FROM second_factor_failures")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(failures, 1);
}

#[tokio::test]
async fn the_registering_session_keeps_refreshing_after_the_first_passkey() {
    let app = app().await;
    let (c, body) = new_client("b8@example.com");
    app.call(Method::POST, "/api/v1/auth/register", None, Some(body))
        .await;
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/login",
            None,
            Some(json!({ "email": c.email, "auth_key": c.auth_key_b64 })),
        )
        .await;
    let token = res.body["access_token"].as_str().unwrap().to_owned();
    let refresh = res.body["refresh_token"].clone();
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    // リフレッシュはセッションの行を更新するだけなので、DB のトリガーには当たらない。
    let res = app
        .call(
            Method::POST,
            "/api/v1/auth/refresh",
            None,
            Some(json!({ "refresh_token": refresh })),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let token = res.body["access_token"].as_str().unwrap();
    assert_eq!(
        app.get("/api/v1/account/passkeys", token).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_failed_approval_keeps_the_token_for_retry_and_deny() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "b9@example.com").await;

    /// 照会し、照会の challenge に答えてから challenge を取り直して、古い答えで承認する（403）。
    async fn fail_once(app: &TestApp, c: &Client, key: &mut SoftPasskey) -> Value {
        let pending = start_login(app, c, "cli").await.body;
        let lookup = anon(
            app,
            "/api/v1/auth/login/approvals/lookup",
            json!({ "user_code": pending["user_code"] }),
        )
        .await;
        let token = lookup.body["approval_token"].clone();
        let rcr: RequestChallengeResponse =
            serde_json::from_value(lookup.body["options"].clone()).unwrap();
        let stale = key.do_authentication(origin(), rcr).unwrap();
        let res = anon(
            app,
            "/api/v1/auth/login/approvals/options",
            json!({ "approval_token": token }),
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        let res = anon(
            app,
            "/api/v1/auth/login/approvals/approve",
            json!({ "approval_token": token, "credential": stale }),
        )
        .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
        token
    }

    // 照会し直さずに、同じトークンで challenge を取り直して承認できる。
    let token = fail_once(&app, &c, &mut key).await;
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/options",
        json!({ "approval_token": token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let rcr: RequestChallengeResponse =
        serde_json::from_value(res.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/approve",
        json!({ "approval_token": token, "credential": credential }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);

    // 失敗のあとに拒否もできる。
    let token = fail_once(&app, &c, &mut key).await;
    let res = anon(
        &app,
        "/api/v1/auth/login/approvals/deny",
        json!({ "approval_token": token }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
}

#[tokio::test]
async fn approving_clears_earlier_second_factor_failures() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "c1@example.com").await;
    // 別のログインで復旧コードを間違えた。
    let mut body = pending_ref(&start_login(&app, &c, "web").await.body);
    body["recovery_code"] = json!("0000-0000-0000-0000");
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN);
    let failures = || {
        sqlx::query_scalar::<_, i64>("SELECT failures FROM second_factor_failures")
            .fetch_optional(&app.pool)
    };
    assert_eq!(failures().await.unwrap(), Some(1));
    // 承認の画面で承認すると、失敗の記録は消える。
    let pending = start_login(&app, &c, "cli").await.body;
    let (_, res) = approve(&app, pending["user_code"].as_str().unwrap(), &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT);
    assert_eq!(failures().await.unwrap(), None);
}

/// データを読めなくしうる操作（Vault の完全な削除、全 Vault のラップの置き換え）は、パスキーのある
/// アカウントでは step-up を求める（#193）。
/// `If-Match: "1"` を付けて送り、状態と本文を返す。
async fn send_raw(
    app: &TestApp,
    token: &str,
    method: Method,
    uri: &str,
    body: Option<Value>,
) -> (StatusCode, String) {
    send_raw_at(app, token, method, uri, 1, body).await
}

/// `If-Match` に渡す版を選べる [`send_raw`]。
async fn send_raw_at(
    app: &TestApp,
    token: &str,
    method: Method,
    uri: &str,
    etag: i64,
    body: Option<Value>,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::IF_MATCH, format!("\"{etag}\""));
    let body = match body {
        Some(v) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let res = app
        .router
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// 取り消せない操作：Vault の削除、アイテムの完全な削除、鍵のローテーションの開始と確定（#193、#199）。
/// 存在しない Vault に送るので、step-up を通れば 404 になる。
async fn destructive(app: &TestApp, token: &str) -> Vec<(&'static str, (StatusCode, String))> {
    let envelope = "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA";
    let begin = json!({
        "key_epoch": 2,
        "wrapped_key": envelope,
        "encrypted_metadata": envelope,
        "master_key_generation": 0,
    });
    let commit = json!({ "rotation_id": "r-missing" });
    vec![
        (
            "vault delete",
            send_raw(
                app,
                token,
                Method::DELETE,
                "/api/v1/vaults/v-missing?sync_cursor=0",
                None,
            )
            .await,
        ),
        (
            "item purge",
            send_raw(
                app,
                token,
                Method::DELETE,
                "/api/v1/vaults/v-missing/items/i-missing?purge=true",
                None,
            )
            .await,
        ),
        (
            "rotation begin",
            send_raw(
                app,
                token,
                Method::POST,
                "/api/v1/vaults/v-missing/rotation",
                Some(begin),
            )
            .await,
        ),
        (
            "rotation commit",
            send_raw(
                app,
                token,
                Method::POST,
                "/api/v1/vaults/v-missing/rotation/commit",
                Some(commit),
            )
            .await,
        ),
    ]
}

#[tokio::test]
async fn destructive_operations_need_a_step_up_with_passkeys() {
    let app = app().await;
    let (c, token) = signup(&app, "d1@example.com").await;
    let mut key = SoftPasskey::new(true);
    register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    forget_second_factor(&app).await;

    let switch = json!({
        "expected_generation": 0,
        "master_kdf": { "memory_kib": 8, "iterations": 1, "parallelism": 1, "salt": "AAAAAAAAAAAAAAAAAAAAAA" },
        "vaults": [],
    });
    for (what, (status, raw)) in destructive(&app, &token).await {
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {raw}");
        assert!(raw.contains("step_up_required"), "{what}: {raw}");
    }
    let res = app
        .post("/api/v1/account/master-kdf", &token, switch.clone())
        .await;
    assert_eq!(res.body["error"], "step_up_required", "{}", res.raw);
    // ゴミ箱へ移す削除と、ローテーションの取りやめには求めない（取り消せる・確定できないものを残さない）。
    for (what, (status, raw)) in [
        (
            "item delete",
            send_raw(
                &app,
                &token,
                Method::DELETE,
                "/api/v1/vaults/v-missing/items/i-missing",
                None,
            )
            .await,
        ),
        (
            "rotation abort",
            send_raw(
                &app,
                &token,
                Method::DELETE,
                "/api/v1/vaults/v-missing/rotation",
                None,
            )
            .await,
        ),
    ] {
        assert!(!raw.contains("step_up_required"), "{what}: {status} {raw}");
    }

    // step-up のあとは、確かめを通って次の検査に進む。
    let res = step_up(&app, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    for (what, (status, raw)) in destructive(&app, &token).await {
        assert_eq!(status, StatusCode::NOT_FOUND, "{what}: {raw}");
    }
    let res = app.post("/api/v1/account/master-kdf", &token, switch).await;
    assert_ne!(res.body["error"], "step_up_required", "{}", res.raw);
}

/// Vault の `wrapped_key` を置き換えるのは、CLI の承認セッションに限らず、パスキーを登録した
/// アカウントのどのセッションでも step-up を要る（#317）。メタデータだけの更新は要らない。
#[tokio::test]
async fn rewrapping_a_vault_key_needs_a_step_up_from_any_session() {
    let app = app().await;
    let (c, token) = signup(&app, "rewrap@example.com").await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    forget_second_factor(&app).await;

    let envelope = "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA";
    let res = app
        .post(
            "/api/v1/vaults",
            &token,
            json!({ "id": "v-rewrap", "encrypted_metadata": envelope, "wrapped_key": envelope }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);

    let update = "/api/v1/vaults/v-rewrap";
    let rewrap = json!({ "wrapped_key": envelope, "key_epoch": 1 });
    // 通常のセッション（CLI の承認ではない）からの `wrapped_key` の置き換えは断る。
    let (status, raw) = send_raw(&app, &token, Method::PATCH, update, Some(rewrap.clone())).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{raw}");
    assert!(raw.contains("step_up_required"), "{raw}");

    // メタデータだけの更新は、step-up が無くても通る（版が 2 に進む）。
    let (status, raw) = send_raw(
        &app,
        &token,
        Method::PATCH,
        update,
        Some(json!({ "encrypted_metadata": envelope, "key_epoch": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{raw}");

    // step-up のあとは通る。
    let res = step_up(&app, &token, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let (status, raw) = send_raw_at(&app, &token, Method::PATCH, update, 2, Some(rewrap)).await;
    assert_eq!(status, StatusCode::OK, "{raw}");
}

// ---------------------------------------------------------------------------
// パスキーの PRF で開く（ADR 0017 の 2・4・6、#168 の段取り 6）
//
// ソフトウェアの認証器（`SoftPasskey`）は、PRF（hmac-secret）も discoverable なクレデンシャルも作れない。
// サーバは PRF の値を受け取らず、包んだ Account Key を置くだけなので、ラップはテスト用のエンベロープで足りる。
// discoverable の `get()` は、サーバが返した options に対象のクレデンシャルを足して認証器に渡し、返った
// アサーションに `userHandle` を入れて作る（どちらも署名の外の値で、ブラウザの discoverable の呼び出しと
// 同じ形をサーバに送る）。
// ---------------------------------------------------------------------------

const AK_ID: &str = "0123456789abcdef0123456789abcdef";
const PRF_WRAP: &str =
    "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA";

async fn prf_app() -> TestApp {
    app_with(Settings {
        key_hierarchy_v2: true,
        passkey_unlock: true,
        ..Settings::for_tests()
    })
    .await
}

/// アカウントを鍵の階層の版 2 にする（切り替えの手順は `key_hierarchy.rs` で確かめている）。
async fn make_v2(app: &TestApp) {
    sqlx::query("UPDATE users SET key_hierarchy = 2, account_key_id = ?, wrapped_account_key = ?")
        .bind(AK_ID)
        .bind(PRF_WRAP)
        .execute(&app.pool)
        .await
        .unwrap();
}

/// 版 2 のアカウントを作り、パスキーを 1 つ登録する。クライアント・アクセストークン・認証器・パスキーの ID。
async fn prf_account(app: &TestApp, email: &str) -> (Client, String, SoftPasskey, i64) {
    let (c, token) = signup(app, email).await;
    let mut key = SoftPasskey::new(true);
    let res = register_passkey(app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    make_v2(app).await;
    let id = res.body["passkey"]["id"].as_i64().unwrap();
    (c, token, key, id)
}

/// discoverable な `get()` のアサーションを作る（`passkey_id` のクレデンシャルで）。
async fn assert_discoverable(
    app: &TestApp,
    options: &Value,
    key: &mut SoftPasskey,
    passkey_id: i64,
) -> Value {
    let (cred_id, handle): (Vec<u8>, Vec<u8>) = sqlx::query_as(
        "SELECT c.credential_id, u.webauthn_user_handle
         FROM webauthn_credentials c JOIN users u ON u.id = c.user_id WHERE c.id = ?",
    )
    .bind(passkey_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert!(
        options["publicKey"]["allowCredentials"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "allowCredentials は空で返す: {options}"
    );
    assert!(
        options.get("mediation").is_none_or(Value::is_null),
        "{options}"
    );
    let mut opts = options.clone();
    opts["publicKey"]["allowCredentials"] =
        json!([{ "type": "public-key", "id": URL_SAFE_NO_PAD.encode(&cred_id) }]);
    let rcr: RequestChallengeResponse = serde_json::from_value(opts).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let mut v = serde_json::to_value(credential).unwrap();
    v["response"]["userHandle"] = json!(URL_SAFE_NO_PAD.encode(&handle));
    v
}

/// PRF の解錠を有効にする（options を取り、そのパスキーで確かめてラップを置く）。
async fn enable_prf(app: &TestApp, token: &str, id: i64, key: &mut SoftPasskey) -> Res {
    enable_prf_with(app, token, id, key, json!({})).await
}

/// `extra` の項目を本文に足して有効にする。
async fn enable_prf_with(
    app: &TestApp,
    token: &str,
    id: i64,
    key: &mut SoftPasskey,
    extra: Value,
) -> Res {
    let options = app
        .post(
            &format!("/api/v1/account/passkeys/{id}/prf/options"),
            token,
            json!({}),
        )
        .await;
    if options.status != StatusCode::OK {
        return options;
    }
    let assertion = assert_discoverable(app, &options.body["options"], key, id).await;
    let mut body = json!({
        "challenge_id": options.body["challenge_id"],
        "assertion": assertion,
        "prf_wrapped_account_key": PRF_WRAP,
        "wrap_format": 2,
        "account_key_id": AK_ID,
    });
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    app.call(
        Method::PUT,
        &format!("/api/v1/account/passkeys/{id}/prf"),
        Some(token),
        Some(body),
    )
    .await
}

/// 解錠のログインの本文を作る（options を取り、そのパスキーで確かめる）。
async fn unlock_body(app: &TestApp, key: &mut SoftPasskey, id: i64) -> Value {
    let options = anon(app, "/api/v1/auth/passkey-unlock/options", json!({})).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.raw);
    let credential = assert_discoverable(app, &options.body["options"], key, id).await;
    json!({
        "challenge_id": options.body["challenge_id"],
        "credential": credential,
        "device_name": "browser",
    })
}

async fn unlock(app: &TestApp, key: &mut SoftPasskey, id: i64) -> Res {
    let body = unlock_body(app, key, id).await;
    anon(app, "/api/v1/auth/passkey-unlock", body).await
}

#[tokio::test]
async fn a_prf_passkey_alone_starts_a_session_and_returns_the_prf_wrap() {
    let app = prf_app().await;
    let (_c, token, mut key, id) = prf_account(&app, "p1@example.com").await;

    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(
        list.body["passkeys"][0]["prf_enabled"], true,
        "{}",
        list.raw
    );

    let body = unlock_body(&app, &mut key, id).await;
    let res = anon(&app, "/api/v1/auth/passkey-unlock", body.clone()).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["prf_wrapped_account_key"], PRF_WRAP);
    assert_eq!(res.body["prf_account_key_id"], AK_ID);
    assert_eq!(res.body["passkey_id"], id);
    assert_eq!(res.body["email"], "p1@example.com");
    assert_eq!(res.body["key_hierarchy"], 2);
    assert_eq!(res.body["wrapped_account_key"], PRF_WRAP);
    assert!(
        res.body["account_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(res.body["kdf"]["salt"].is_string(), "{}", res.raw);
    let session_token = res.body["access_token"].as_str().unwrap().to_owned();
    let (method, credential, second_factor): (String, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT login_method, login_credential_id, second_factor_at FROM sessions
         WHERE id = ?",
    )
    .bind(res.body["session_id"].as_str().unwrap())
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(method, "passkey_prf");
    assert_eq!(credential, Some(id));
    assert!(second_factor.is_some());
    assert_eq!(
        app.get("/api/v1/account", &session_token).await.status,
        StatusCode::OK
    );

    // 同じ challenge は 2 回使えない。
    let res = anon(&app, "/api/v1/auth/passkey-unlock", body).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
}

/// PRF のラップの登録は、形式の番号が 2 のときだけ受け付ける。番号の無い既存のラップは、今までどおり
/// 一覧に出て、解錠のログインにも返す（ADR 0017 の 6）。
#[tokio::test]
async fn prf_wraps_need_the_current_format() {
    let app = prf_app().await;
    let (_c, token, mut key, id) = prf_account(&app, "pf@example.com").await;
    let refuse = async |key: &mut SoftPasskey| {
        for extra in [
            json!({ "wrap_format": null }),
            json!({ "wrap_format": 0 }),
            json!({ "wrap_format": 1 }),
            json!({ "wrap_format": 3 }),
        ] {
            let res = enable_prf_with(&app, &token, id, key, extra).await;
            assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
            assert_eq!(res.body["error"], "invalid_wrap_format");
        }
        // 番号を知らない古いクライアントの本文（フィールドごと無い）。
        let options = app
            .post(
                &format!("/api/v1/account/passkeys/{id}/prf/options"),
                &token,
                json!({}),
            )
            .await;
        let assertion = assert_discoverable(&app, &options.body["options"], key, id).await;
        let res = app
            .call(
                Method::PUT,
                &format!("/api/v1/account/passkeys/{id}/prf"),
                Some(&token),
                Some(json!({
                    "challenge_id": options.body["challenge_id"],
                    "assertion": assertion,
                    "prf_wrapped_account_key": PRF_WRAP,
                    "account_key_id": AK_ID,
                })),
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
        assert_eq!(res.body["error"], "invalid_wrap_format");
        app.get("/api/v1/account/passkeys", &token).await
    };

    // まだ無いときに断られても、有効にならない。
    let list = refuse(&mut key).await;
    assert_eq!(list.body["passkeys"][0]["prf_enabled"], false);
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    // あるときに断られても、今のラップと番号を残す。
    let list = refuse(&mut key).await;
    assert_eq!(list.body["passkeys"][0]["prf_enabled"], true);
    assert_eq!(list.body["passkeys"][0]["prf_wrap_format"], 2);

    // 前の版が保存した、番号の無いラップ。
    sqlx::query("UPDATE webauthn_credentials SET prf_wrap_format = NULL")
        .execute(&app.pool)
        .await
        .unwrap();
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(list.body["passkeys"][0]["prf_enabled"], true);
    assert_eq!(list.body["passkeys"][0]["prf_wrap_format"], Value::Null);
    let body = unlock_body(&app, &mut key, id).await;
    let res = anon(&app, "/api/v1/auth/passkey-unlock", body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["prf_wrapped_account_key"], PRF_WRAP);
    // 設定し直すと、番号が入る。
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(list.body["passkeys"][0]["prf_wrap_format"], 2);

    // 無効にすると、番号も消える。
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}/prf"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let list = app.get("/api/v1/account/passkeys", &token).await;
    assert_eq!(list.body["passkeys"][0]["prf_enabled"], false);
    assert_eq!(list.body["passkeys"][0]["prf_wrap_format"], Value::Null);
}

/// パスキーでのログインも、端末の名前から制御文字と書式文字を取り除いて保存する（#221）。
#[tokio::test]
async fn a_prf_passkey_login_stores_the_normalized_device_name() {
    let app = prf_app().await;
    let (_c, token, mut key, id) = prf_account(&app, "p1n@example.com").await;
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);

    let mut body = unlock_body(&app, &mut key, id).await;
    body["device_name"] = json!("\u{202E}Web\u{200B}UI\r\n");
    let res = anon(&app, "/api/v1/auth/passkey-unlock", body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let name: String = sqlx::query_scalar("SELECT device_name FROM sessions WHERE id = ?")
        .bind(res.body["session_id"].as_str().unwrap())
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(name, "WebUI");
}

#[tokio::test]
async fn passkeys_without_a_prf_wrap_do_not_start_sessions() {
    let app = prf_app().await;
    let (_c, _token, mut key, id) = prf_account(&app, "p2@example.com").await;
    let res = unlock(&app, &mut key, id).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "prf_not_enabled");
    let sessions: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE login_method = 'passkey_prf'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(sessions, 0);
}

#[tokio::test]
async fn prf_needs_key_hierarchy_v2_and_the_current_account_key() {
    // サーバで版 2 を有効にしていなければ断る。
    let app = app_with(Settings {
        passkey_unlock: true,
        ..Settings::for_tests()
    })
    .await;
    let (_c, token, mut key, id) = prf_account(&app, "p3@example.com").await;
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "key_hierarchy_disabled");

    // 版 1 のアカウントは断る。
    let app = prf_app().await;
    let (c, token) = signup(&app, "p4@example.com").await;
    let mut key = SoftPasskey::new(true);
    let reg = register_passkey(&app, &token, Some(&c.auth_key_b64), &mut key, "k").await;
    let id = reg.body["passkey"]["id"].as_i64().unwrap();
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "key_hierarchy_changed");

    // 包んだ Account Key が今のものでなければ断る（別の端末が作り直したあと）。
    make_v2(&app).await;
    let options = app
        .post(
            &format!("/api/v1/account/passkeys/{id}/prf/options"),
            &token,
            json!({}),
        )
        .await;
    let assertion = assert_discoverable(&app, &options.body["options"], &mut key, id).await;
    let res = app
        .call(
            Method::PUT,
            &format!("/api/v1/account/passkeys/{id}/prf"),
            Some(&token),
            Some(json!({
                "challenge_id": options.body["challenge_id"],
                "assertion": assertion,
                "prf_wrapped_account_key": PRF_WRAP,
                "wrap_format": 2,
                "account_key_id": "ffffffffffffffffffffffffffffffff",
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "account_key_changed");
    let wrap: Option<String> =
        sqlx::query_scalar("SELECT prf_wrapped_account_key FROM webauthn_credentials")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(wrap, None);
}

#[tokio::test]
async fn prf_is_enabled_only_with_the_passkey_it_names() {
    let app = prf_app().await;
    let (_c, token, mut first, first_id) = prf_account(&app, "p5@example.com").await;
    // 2 つ目を足す（最初の登録で step-up 済み）。
    let mut second = SoftPasskey::new(true);
    let reg = register_passkey(&app, &token, None, &mut second, "second").await;
    assert_eq!(reg.status, StatusCode::CREATED, "{}", reg.raw);
    let second_id = reg.body["passkey"]["id"].as_i64().unwrap();

    // 1 つ目の challenge に、2 つ目のパスキーで答える。
    let options = app
        .post(
            &format!("/api/v1/account/passkeys/{first_id}/prf/options"),
            &token,
            json!({}),
        )
        .await;
    let assertion =
        assert_discoverable(&app, &options.body["options"], &mut second, second_id).await;
    let res = app
        .call(
            Method::PUT,
            &format!("/api/v1/account/passkeys/{first_id}/prf"),
            Some(&token),
            Some(json!({
                "challenge_id": options.body["challenge_id"],
                "assertion": assertion,
                "prf_wrapped_account_key": PRF_WRAP,
                "wrap_format": 2,
                "account_key_id": AK_ID,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "wrong_passkey");

    // 2 つ目の challenge を、1 つ目の route で使うこともできない。
    let options = app
        .post(
            &format!("/api/v1/account/passkeys/{second_id}/prf/options"),
            &token,
            json!({}),
        )
        .await;
    let assertion = assert_discoverable(&app, &options.body["options"], &mut first, first_id).await;
    let res = app
        .call(
            Method::PUT,
            &format!("/api/v1/account/passkeys/{first_id}/prf"),
            Some(&token),
            Some(json!({
                "challenge_id": options.body["challenge_id"],
                "assertion": assertion,
                "prf_wrapped_account_key": PRF_WRAP,
                "wrap_format": 2,
                "account_key_id": AK_ID,
            })),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "invalid_challenge");
}

#[tokio::test]
async fn prf_results_sent_to_the_server_are_refused() {
    let app = prf_app().await;
    let (_c, token, mut key, _id) = prf_account(&app, "p6@example.com").await;
    let options = app
        .post("/api/v1/account/step-up/options", &token, json!({}))
        .await;
    let rcr: RequestChallengeResponse =
        serde_json::from_value(options.body["options"].clone()).unwrap();
    let credential = key.do_authentication(origin(), rcr).unwrap();
    let mut credential = serde_json::to_value(credential).unwrap();
    credential["clientExtensionResults"] =
        json!({ "prf": { "enabled": true, "results": { "first": "c2VjcmV0" } } });
    let res = app
        .post(
            "/api/v1/account/step-up",
            &token,
            json!({ "challenge_id": options.body["challenge_id"], "credential": credential }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert!(!res.raw.contains("c2VjcmV0"), "{}", res.raw);
}

#[tokio::test]
async fn passkey_sessions_need_the_auth_key_to_change_authentication_settings() {
    let app = prf_app().await;
    let (c, token, mut key, id) = prf_account(&app, "p7@example.com").await;
    assert_eq!(
        enable_prf(&app, &token, id, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let res = unlock(&app, &mut key, id).await;
    let prf_token = res.body["access_token"].as_str().unwrap().to_owned();

    // Auth Key が無ければ断る（step-up は解錠のログインで満たしている）。
    let res = app
        .post("/api/v1/account/recovery-codes", &prf_token, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "reauthentication_required");
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}"),
            Some(&prf_token),
            None,
        )
        .await;
    assert_eq!(
        res.body["error"], "reauthentication_required",
        "{}",
        res.raw
    );
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}/prf"),
            Some(&prf_token),
            None,
        )
        .await;
    assert_eq!(
        res.body["error"], "reauthentication_required",
        "{}",
        res.raw
    );
    let res = app
        .post(
            "/api/v1/account/passkeys/registration/options",
            &prf_token,
            json!({}),
        )
        .await;
    assert_eq!(
        res.body["error"], "reauthentication_required",
        "{}",
        res.raw
    );
    let res = app
        .post(
            "/api/v1/account/master-kdf",
            &prf_token,
            json!({
                "expected_generation": 0,
                "master_kdf": { "memory_kib": 8, "iterations": 1, "parallelism": 1, "salt": "AAAAAAAAAAAAAAAAAAAAAA" },
            }),
        )
        .await;
    assert_eq!(
        res.body["error"], "reauthentication_required",
        "{}",
        res.raw
    );
    // パスワードで始めたセッションでは、今までどおり Auth Key は要らない。
    let res = app
        .post("/api/v1/account/recovery-codes", &token, json!({}))
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);

    // Auth Key を付ければ通る。違う Auth Key は断る。
    let res = app
        .post(
            "/api/v1/account/recovery-codes",
            &prf_token,
            json!({ "current_auth_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "reauthentication_failed");
    let res = app
        .post(
            "/api/v1/account/recovery-codes",
            &prf_token,
            json!({ "current_auth_key": c.auth_key_b64 }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
}

#[tokio::test]
async fn removing_a_passkey_or_its_prf_ends_the_sessions_it_started() {
    let app = prf_app().await;
    let (c, token, mut key, id) = prf_account(&app, "p8@example.com").await;
    assert_eq!(
        enable_prf(&app, &token, id, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let res = unlock(&app, &mut key, id).await;
    let prf_token = res.body["access_token"].as_str().unwrap().to_owned();
    // このセッションから拡張用のセッションを出しておく（同じパスキーに結び付く）。範囲の Vault は SQL で入れる
    // （中身の形は問わない）。
    sqlx::query(
        "INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at, key_epoch)
         SELECT id, 'v', 'm', 'w', 1, 1, 1, 2, 0, 0, 1 FROM users",
    )
    .execute(&app.pool)
    .await
    .unwrap();
    let ext = app
        .post(
            "/api/v1/auth/extension-sessions",
            &prf_token,
            json!({ "device_name": "ext", "vault_ids": ["v"] }),
        )
        .await;
    assert_eq!(ext.status, StatusCode::CREATED, "{}", ext.raw);
    let ext_credential: Option<i64> =
        sqlx::query_scalar("SELECT login_credential_id FROM sessions WHERE kind = 'extension'")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(ext_credential, Some(id));

    // パスワードのセッションから PRF を無効にすると、そのパスキーで始めたセッションが失効する。
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}/prf"),
            Some(&token),
            None,
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(
        app.get("/api/v1/account", &prf_token).await.status,
        StatusCode::UNAUTHORIZED
    );
    let alive: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sessions WHERE login_credential_id = ? AND revoked_at IS NULL",
    )
    .bind(id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(alive, 0);
    assert_eq!(
        app.get("/api/v1/account", &token).await.status,
        StatusCode::OK
    );
    let res = unlock(&app, &mut key, id).await;
    assert_eq!(res.body["error"], "prf_not_enabled", "{}", res.raw);

    // 有効にし直して 2 回解錠し、片方のセッションからパスキーを消すと（Auth Key 付き）、もう片方は失効し、
    // 操作をしたセッションは残る。
    assert_eq!(
        enable_prf(&app, &token, id, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let other = unlock(&app, &mut key, id).await.body["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = unlock(&app, &mut key, id).await;
    let prf_token = res.body["access_token"].as_str().unwrap().to_owned();
    let res = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{id}"),
            Some(&prf_token),
            Some(json!({ "current_auth_key": c.auth_key_b64 })),
        )
        .await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    assert_eq!(
        app.get("/api/v1/account", &other).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        app.get("/api/v1/account", &prf_token).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn an_approval_whose_passkey_was_removed_is_not_picked_up() {
    let app = app().await;
    let (c, mut key, _) = signup_with_passkey(&app, "p9@example.com").await;
    let pending = start_login(&app, &c, "cli").await.body;
    let code = pending["user_code"].as_str().unwrap().to_owned();
    let (_, res) = approve(&app, &code, &mut key).await;
    assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
    let approved: Option<i64> =
        sqlx::query_scalar("SELECT approved_credential_id FROM pending_logins")
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert!(approved.is_some());
    // 承認のあとで、別の端末がそのパスキーを消した（消す側は、まだ無いセッションを失効できない）。
    sqlx::query("DELETE FROM webauthn_credentials")
        .execute(&app.pool)
        .await
        .unwrap();
    allow_next_poll(&app).await;
    let res = anon(&app, "/api/v1/auth/login/poll", pending_ref(&pending)).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pending_logins")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn sessions_record_the_passkey_that_started_them() {
    let app = app().await;
    let (c, mut key, codes) = signup_with_passkey(&app, "p10@example.com").await;
    let id: i64 = sqlx::query_scalar("SELECT id FROM webauthn_credentials")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let token = login_with_passkey(&app, &c, &mut key).await;
    let row: (String, Option<i64>) = sqlx::query_as(
        "SELECT login_method, login_credential_id FROM sessions ORDER BY created_at DESC, rowid DESC LIMIT 1",
    )
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(row, ("auth_key".to_owned(), Some(id)));
    assert_eq!(
        app.get("/api/v1/account", &token).await.status,
        StatusCode::OK
    );

    // 復旧コードで始めたセッションは、パスキーに結び付けない。
    let pending = start_login(&app, &c, "web").await.body;
    let mut body = pending_ref(&pending);
    body["recovery_code"] = json!(codes[0]);
    let res = anon(&app, "/api/v1/auth/login/recovery", body).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    let credential: Option<i64> =
        sqlx::query_scalar("SELECT login_credential_id FROM sessions WHERE id = ?")
            .bind(res.body["session_id"].as_str().unwrap())
            .fetch_one(&app.pool)
            .await
            .unwrap();
    assert_eq!(credential, None);
}

#[tokio::test]
async fn unlock_challenges_are_capped_across_the_server() {
    let app = app_with(Settings {
        key_hierarchy_v2: true,
        passkey_unlock: true,
        passkey_unlock_max_challenges: 2,
        ..Settings::for_tests()
    })
    .await;
    for _ in 0..2 {
        let res = anon(&app, "/api/v1/auth/passkey-unlock/options", json!({})).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    }
    let res = anon(&app, "/api/v1/auth/passkey-unlock/options", json!({})).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.raw);
}

#[tokio::test]
async fn failed_unlocks_are_limited_per_credential_without_locking_the_account() {
    let app = app_with(Settings {
        key_hierarchy_v2: true,
        passkey_unlock: true,
        second_factor_max_failures: 2,
        passkey_unlock_failures_per_credential: 3,
        ..Settings::for_tests()
    })
    .await;
    let (c, token, mut key, id) = prf_account(&app, "p11@example.com").await;
    assert_eq!(
        enable_prf(&app, &token, id, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    // 署名を壊したアサーションを 3 回送る。
    for _ in 0..3 {
        let mut body = unlock_body(&app, &mut key, id).await;
        body["credential"]["response"]["signature"] = json!("AAAA");
        let res = anon(&app, "/api/v1/auth/passkey-unlock", body).await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
    }
    // そのクレデンシャルの枠を使い切ったので、正しいアサーションでも断る。
    let res = unlock(&app, &mut key, id).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.raw);
    // アカウントの 2 つ目の要素はロックしない（Auth Key とパスキーのログインは通る）。
    let locked: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM second_factor_failures")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_eq!(locked, 0);
    login_with_passkey(&app, &c, &mut key).await;

    // アカウントがロック中なら、解錠のログインも断る（ADR 0017 の 4）。
    sqlx::query(
        "INSERT INTO second_factor_failures (user_id, failures, last_failure_at, locked_until)
         SELECT id, 9, 0, ? FROM users",
    )
    .bind(i64::MAX)
    .execute(&app.pool)
    .await
    .unwrap();
    sqlx::query("DELETE FROM rate_limits")
        .execute(&app.pool)
        .await
        .unwrap();
    let res = unlock(&app, &mut key, id).await;
    assert_eq!(res.status, StatusCode::TOO_MANY_REQUESTS, "{}", res.raw);
}

#[tokio::test]
async fn passkey_unlock_stays_off_until_every_server_is_upgraded() {
    let app = app_with(Settings {
        key_hierarchy_v2: true,
        ..Settings::for_tests()
    })
    .await;
    let (_c, token, mut key, id) = prf_account(&app, "p12@example.com").await;
    let res = enable_prf(&app, &token, id, &mut key).await;
    assert_eq!(res.status, StatusCode::CONFLICT, "{}", res.raw);
    assert_eq!(res.body["error"], "passkey_unlock_disabled");
    let res = anon(&app, "/api/v1/auth/passkey-unlock/options", json!({})).await;
    assert_eq!(res.status, StatusCode::SERVICE_UNAVAILABLE, "{}", res.raw);
    assert_eq!(res.body["error"], "passkey_unlock_disabled");
}

async fn cli_approval_app() -> TestApp {
    app_with(Settings {
        key_hierarchy_v2: true,
        pending_login_poll_interval: Duration::ZERO,
        passkey_unlock_failures_per_minute: 1,
        ..Settings::for_tests()
    })
    .await
}

async fn start_cli_approval(app: &TestApp, email: &str) -> Value {
    let res = anon(
        app,
        "/api/v1/auth/cli-approval/start",
        json!({"email": email, "device_name": " test CLI "}),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["device_name"], "test CLI");
    let uri = res.body["verification_uri_complete"].as_str().unwrap();
    assert!(uri.contains("/login/approve?flow=cli#code="), "{uri}");
    res.body
}

async fn cli_approval_proof(
    app: &TestApp,
    pending: &Value,
    key: &mut SoftPasskey,
    credential_id: i64,
) -> Value {
    let found = anon(
        app,
        "/api/v1/auth/cli-approval/lookup",
        json!({"user_code": pending["user_code"]}),
    )
    .await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["device_name"], "test CLI");
    assert_eq!(
        found.body["options"]["publicKey"]["userVerification"],
        "required"
    );
    let assertion = assert_discoverable(app, &found.body["options"], key, credential_id).await;
    json!({
        "approval_token": found.body["approval_token"],
        "credential": assertion,
        "user_code": pending["user_code"],
        "confirmed_device_name": found.body["device_name"],
    })
}

#[tokio::test]
async fn cli_approval_issues_one_session_after_endpoint_confirmation_and_passkey() {
    let app = cli_approval_app().await;
    let (owner, web, mut key, credential) = prf_account(&app, "cli@example.com").await;
    let pending = start_cli_approval(&app, &owner.email).await;
    let poll_path = "/api/v1/auth/cli-approval/poll";
    assert_eq!(
        anon(&app, poll_path, pending_ref(&pending)).await.status,
        StatusCode::ACCEPTED,
    );
    let body = cli_approval_proof(&app, &pending, &mut key, credential).await;
    let approve_path = "/api/v1/auth/cli-approval/approve";
    let mut invalid_token = body.clone();
    invalid_token["approval_token"] = json!("unknown");
    assert_eq!(
        anon(&app, approve_path, invalid_token).await.status,
        StatusCode::NOT_FOUND
    );
    for (field, wrong) in [
        ("user_code", json!("1234")),
        ("confirmed_device_name", json!("other CLI")),
    ] {
        let mut mismatched = body.clone();
        mismatched[field] = wrong;
        let res = anon(&app, approve_path, mismatched).await;
        assert_eq!(
            res.body["error"], "cli_approval_confirmation_mismatch",
            "{}",
            res.raw
        );
    }

    assert_eq!(
        anon(&app, approve_path, body.clone()).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        anon(&app, approve_path, body).await.status,
        StatusCode::NOT_FOUND
    );
    let mut wrong_poller = pending_ref(&pending);
    wrong_poller["poll_secret"] = json!("different");
    assert_eq!(
        anon(&app, poll_path, wrong_poller).await.status,
        StatusCode::GONE
    );
    let issued = anon(&app, poll_path, pending_ref(&pending)).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.raw);
    assert_eq!(issued.body["email"], owner.email);
    assert!(issued.body.get("wrapped_account_key").is_none());
    assert!(issued.body.get("prf_wrapped_account_key").is_none());
    assert!(issued.body.get("secret_key").is_none());
    assert_eq!(
        anon(&app, poll_path, pending_ref(&pending)).await.status,
        StatusCode::GONE
    );

    let id = issued.body["session_id"].as_str().unwrap();
    let token = issued.body["access_token"].as_str().unwrap();
    let row: (String, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT login_method, login_credential_id, second_factor_at FROM sessions WHERE id = ?",
    )
    .bind(id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(row, ("cli_approval".to_owned(), Some(credential), None));
    let sessions = app.get("/api/v1/auth/sessions", &web).await;
    let listed = sessions.body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["id"] == id)
        .unwrap();
    assert_eq!(listed["login_method"], "cli_approval");
    assert_eq!(listed["device_name"], "test CLI");

    let browser_id = sessions.body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["current"] == true)
        .unwrap()["id"]
        .as_str()
        .unwrap();
    let denied_revoke = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{browser_id}"),
            Some(token),
            None,
        )
        .await;
    assert_eq!(
        denied_revoke.body["error"], "step_up_required",
        "{}",
        denied_revoke.raw
    );
    assert_eq!(
        app.get("/api/v1/account", &web).await.status,
        StatusCode::OK
    );

    for (what, (status, raw)) in destructive(&app, token).await {
        assert_eq!(status, StatusCode::FORBIDDEN, "{what}: {raw}");
        assert!(raw.contains("step_up_required"), "{what}: {raw}");
    }
    let enrollment = app
        .post(
            "/api/v1/account/passkeys/registration/options",
            token,
            json!({"auth_key": owner.auth_key_b64}),
        )
        .await;
    assert_eq!(
        enrollment.body["error"], "step_up_required",
        "{}",
        enrollment.raw
    );
    let auth_body = json!({"current_auth_key": owner.auth_key_b64});
    for path in [
        "/api/v1/account".to_owned(),
        format!("/api/v1/account/passkeys/{credential}"),
    ] {
        let res = app
            .call(Method::DELETE, &path, Some(token), Some(auth_body.clone()))
            .await;
        assert_eq!(res.body["error"], "step_up_required", "{}", res.raw);
    }
    let password = app.post("/api/v1/account/password", token, json!({
        "current_auth_key": owner.auth_key_b64,
        "new_auth_key": URL_SAFE_NO_PAD.encode([5u8; 32]),
        "expected_generation": 0,
        "key_hierarchy": 2,
        "account_key_id": AK_ID,
        "wrapped_account_key": PRF_WRAP,
        "master_kdf": {"memory_kib": 8, "iterations": 1, "parallelism": 1, "salt":"AAAAAAAAAAAAAAAAAAAAAA"},
    })).await;
    assert_eq!(
        password.body["error"], "step_up_required",
        "{}",
        password.raw
    );
    let written = app
        .post(
            "/api/v1/vaults",
            token,
            json!({
                "id":"cli-written", "encrypted_metadata":PRF_WRAP, "wrapped_key":PRF_WRAP,
                "key_hierarchy":2, "account_key_id":AK_ID,
            }),
        )
        .await;
    assert_eq!(written.status, StatusCode::CREATED, "{}", written.raw);
    let update = "/api/v1/vaults/cli-written";
    let (status, raw) = send_raw(
        &app,
        token,
        Method::PATCH,
        update,
        Some(json!({
            "wrapped_key": PRF_WRAP, "key_epoch": 1, "key_hierarchy": 2, "account_key_id": AK_ID,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{raw}");
    assert!(raw.contains("step_up_required"), "{raw}");
    let (status, raw) = send_raw(
        &app,
        token,
        Method::PATCH,
        update,
        Some(json!({"encrypted_metadata": PRF_WRAP, "key_epoch": 1})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{raw}");

    // ソフトデリートは step-up を求めず、対象の有無を確認する段まで進む。
    let (status, raw) = send_raw(
        &app,
        token,
        Method::DELETE,
        "/api/v1/vaults/v-missing/items/i-missing",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{raw}");

    assert_eq!(
        step_up(&app, token, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    for (what, (status, raw)) in destructive(&app, token).await {
        if what == "rotation begin" {
            // 版 1 のラップを送ったテスト要求は、step-up のあとで鍵階層の検査に進む。
            assert_eq!(status, StatusCode::CONFLICT, "{what}: {raw}");
            assert!(raw.contains("key_hierarchy_changed"), "{what}: {raw}");
        } else {
            assert_eq!(status, StatusCode::NOT_FOUND, "{what}: {raw}");
        }
    }
    // 取り替えの応答が失われても、同じリフレッシュトークンで取り直せる（ADR 0007 の 2-1）。
    let lost = anon(
        &app,
        "/api/v1/auth/refresh",
        json!({
            "refresh_token": issued.body["refresh_token"],
        }),
    )
    .await;
    assert_eq!(lost.status, StatusCode::OK, "{}", lost.raw);
    let refreshed = anon(
        &app,
        "/api/v1/auth/refresh",
        json!({
            "refresh_token": issued.body["refresh_token"],
        }),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.raw);
    let refreshed_access = refreshed.body["access_token"].as_str().unwrap();
    let sessions = app.get("/api/v1/auth/sessions", refreshed_access).await;
    assert!(
        sessions.body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == id && s["login_method"] == "cli_approval" && s["current"] == true)
    );
    let revoke = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{id}"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT, "{}", revoke.raw);
    assert_eq!(
        app.get("/api/v1/account", refreshed_access).await.status,
        StatusCode::UNAUTHORIZED
    );
    let retry = anon(
        &app,
        "/api/v1/auth/refresh",
        json!({
            "refresh_token": refreshed.body["refresh_token"],
        }),
    )
    .await;
    assert_eq!(retry.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn cli_approval_deny_and_passkey_removal_prevent_session_issue() {
    let app = cli_approval_app().await;
    let (owner, web, mut key, credential) = prf_account(&app, "cli-cancel@example.com").await;
    let poll = "/api/v1/auth/cli-approval/poll";

    let pending = start_cli_approval(&app, &owner.email).await;
    let proof = cli_approval_proof(&app, &pending, &mut key, credential).await;
    let denied = anon(
        &app,
        "/api/v1/auth/cli-approval/deny",
        json!({"approval_token": proof["approval_token"]}),
    )
    .await;
    assert_eq!(denied.status, StatusCode::NO_CONTENT);
    assert_eq!(
        anon(&app, poll, pending_ref(&pending)).await.status,
        StatusCode::GONE
    );

    let pending = start_cli_approval(&app, &owner.email).await;
    let proof = cli_approval_proof(&app, &pending, &mut key, credential).await;
    let approved = anon(&app, "/api/v1/auth/cli-approval/approve", proof).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    assert_eq!(
        step_up(&app, &web, &mut key).await.status,
        StatusCode::NO_CONTENT
    );
    let removed = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{credential}"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.raw);
    assert_eq!(
        anon(&app, poll, pending_ref(&pending)).await.status,
        StatusCode::GONE
    );
}

#[tokio::test]
async fn cli_approval_never_issues_a_session_for_a_different_email() {
    let app = cli_approval_app().await;
    let (_owner, _web, mut key, credential) = prf_account(&app, "second@example.com").await;
    let pending = start_cli_approval(&app, "first@example.com").await;
    let proof = cli_approval_proof(&app, &pending, &mut key, credential).await;
    assert_eq!(
        anon(&app, "/api/v1/auth/cli-approval/approve", proof)
            .await
            .status,
        StatusCode::UNAUTHORIZED,
    );
    let poll = anon(
        &app,
        "/api/v1/auth/cli-approval/poll",
        pending_ref(&pending),
    )
    .await;
    assert_eq!(poll.status, StatusCode::ACCEPTED);
    assert!(poll.body.get("access_token").is_none());
}

#[tokio::test]
async fn cli_approval_prf_disable_removes_an_already_approved_request() {
    let app = prf_app().await;
    let (owner, web, mut key, credential) = prf_account(&app, "cli-prf@example.com").await;
    let enabled = enable_prf(&app, &web, credential, &mut key).await;
    assert_eq!(enabled.status, StatusCode::NO_CONTENT, "{}", enabled.raw);
    let request = start_cli_approval(&app, &owner.email).await;
    let proof = cli_approval_proof(&app, &request, &mut key, credential).await;
    let approved = anon(&app, "/api/v1/auth/cli-approval/approve", proof).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    let disabled = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{credential}/prf"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(disabled.status, StatusCode::NO_CONTENT, "{}", disabled.raw);
    let rejected = anon(
        &app,
        "/api/v1/auth/cli-approval/poll",
        pending_ref(&request),
    )
    .await;
    assert_eq!(rejected.status, StatusCode::GONE, "{}", rejected.raw);
}

#[tokio::test]
async fn cli_approval_success_returns_the_shared_failure_budget() {
    let mut app = app_with(Settings {
        key_hierarchy_v2: true,
        pending_login_poll_interval: Duration::ZERO,
        passkey_unlock_failures_per_minute: 1,
        approval_lookup_failures_per_source: 1,
        ..Settings::for_tests()
    })
    .await;
    let addr: std::net::SocketAddr = "192.0.2.4:5000".parse().unwrap();
    app.router = app
        .router
        .layer(axum::Extension(axum::extract::ConnectInfo(addr)));
    let (owner, web, mut key, credential_id) = prf_account(&app, "shared-cli@example.com").await;
    for _ in 0..2 {
        let pending = start_cli_approval(&app, &owner.email).await;
        let proof = cli_approval_proof(&app, &pending, &mut key, credential_id).await;
        let res = anon(&app, "/api/v1/auth/cli-approval/approve", proof).await;
        assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
        let issued = anon(
            &app,
            "/api/v1/auth/cli-approval/poll",
            pending_ref(&pending),
        )
        .await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.raw);
        let token = issued.body["access_token"].as_str().unwrap();
        let logged_out = app.post("/api/v1/auth/logout", token, json!({})).await;
        assert_eq!(
            logged_out.status,
            StatusCode::NO_CONTENT,
            "{}",
            logged_out.raw
        );
        assert_eq!(
            app.get("/api/v1/account", token).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    let counts: Vec<i64> = sqlx::query_scalar(
        "SELECT count FROM rate_limits WHERE key = 'cli_approval:approve' OR key LIKE 'cli_approval:approve:%'",
    )
    .fetch_all(&app.pool)
    .await
    .unwrap();
    assert_eq!(counts, [0, 0]);
    assert_eq!(
        app.get("/api/v1/account", &web).await.status,
        StatusCode::OK
    );
}
