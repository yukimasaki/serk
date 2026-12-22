//! 拡張へのログインと範囲の変更を、WebUI のパスキーの承認で行う API の結合テスト
//! （ADR 0014 の 9-4・9-5）。
//!
//! 認証器は webauthn-authenticator-rs のソフトウェアの認証器（`SoftPasskey`）で、実機なしで
//! 承認のアサーションを通す。オリジンはテスト用の設定（`http://localhost:8080`）。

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

const EXTENSION_ID: &str = Settings::DEFAULT_EXTENSION_ID;
const AK_ID: &str = "0123456789abcdef0123456789abcdef";
const PRF_WRAP: &str =
    "v1:xchacha20poly1305:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:AAAAAAAAAAAAAAAAAAAAAA";

const START: &str = "/api/v1/auth/extension-approvals/start";
const SCOPE_CHANGE: &str = "/api/v1/auth/extension-approvals/scope-change";
const LOOKUP: &str = "/api/v1/auth/extension-approvals/lookup";
const OPTIONS: &str = "/api/v1/auth/extension-approvals/options";
const APPROVE: &str = "/api/v1/auth/extension-approvals/approve";
const POLL: &str = "/api/v1/auth/extension-approvals/poll";
const CANCEL: &str = "/api/v1/auth/extension-approvals/cancel";
const SHRINK: &str = "/api/v1/auth/extension-session/shrink";

const CLI_START: &str = "/api/v1/auth/cli-approval/start";
const CLI_LOOKUP: &str = "/api/v1/auth/cli-approval/lookup";
const CLI_OPTIONS: &str = "/api/v1/auth/cli-approval/options";
const CLI_POLL: &str = "/api/v1/auth/cli-approval/poll";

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

/// 承認のテストのアプリ。ポーリングの間隔を 0 にして、待たずに何度でもポーリングできる。
async fn app() -> TestApp {
    app_with(Settings {
        key_hierarchy_v2: true,
        pending_login_poll_interval: Duration::ZERO,
        ..Settings::for_tests()
    })
    .await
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

/// 認証の要らない POST（端末と承認の画面の route）。
async fn anon(app: &TestApp, uri: &str, body: Value) -> Res {
    app.call(Method::POST, uri, None, Some(body)).await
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
    let credential = authenticator.do_authentication(origin(), rcr).unwrap();
    app.post(
        "/api/v1/account/step-up",
        token,
        json!({ "challenge_id": options.body["challenge_id"], "credential": credential }),
    )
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

/// 版 2 のアカウントを作り、パスキーを 1 つ登録する。クライアント・アクセストークン・認証器・
/// パスキーの ID を返す。
async fn account_with_passkey(app: &TestApp, email: &str) -> (Client, String, SoftPasskey, i64) {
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

/// 版 2 のアカウントに Vault を作る（中身は暗号文の形だけの値で、サーバは復号しない）。
async fn create_vault(app: &TestApp, token: &str, id: &str) {
    let res = app
        .post(
            "/api/v1/vaults",
            token,
            json!({
                "id": id,
                "encrypted_metadata": PRF_WRAP,
                "wrapped_key": PRF_WRAP,
                "key_hierarchy": 2,
                "account_key_id": AK_ID,
            }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
}

fn pending_ref(pending: &Value) -> Value {
    json!({
        "pending_login_id": pending["pending_login_id"],
        "poll_secret": pending["poll_secret"],
    })
}

/// 新しい拡張のログインを始める（端末の側）。
async fn start_login(app: &TestApp, email: &str, vault_ids: &[&str]) -> Value {
    let res = anon(
        app,
        START,
        json!({
            "email": email,
            "device_name": " test extension ",
            "extension_id": EXTENSION_ID,
            "vault_ids": vault_ids,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["device_name"], "test extension");
    let uri = res.body["verification_uri_complete"].as_str().unwrap();
    assert!(uri.contains("/login/approve?flow=extension#code="), "{uri}");
    res.body
}

/// 承認の画面：コードで要求を引く。
async fn lookup(app: &TestApp, user_code: &Value) -> Res {
    anon(app, LOOKUP, json!({ "user_code": user_code })).await
}

/// 承認の画面：セッションを付けてコードで要求を引く。
async fn lookup_as(app: &TestApp, token: &str, user_code: &Value) -> Res {
    app.post(LOOKUP, token, json!({ "user_code": user_code }))
        .await
}

/// 承認の画面：コードで要求を引き、パスキーで承認する。
async fn approve(
    app: &TestApp,
    key: &mut SoftPasskey,
    credential_id: i64,
    user_code: &Value,
) -> Res {
    let found = lookup(app, user_code).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    let assertion = assert_discoverable(app, &found.body["options"], key, credential_id).await;
    anon(
        app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await
}

/// 端末の側：ポーリングする。
async fn poll(app: &TestApp, pending: &Value) -> Res {
    anon(app, POLL, pending_ref(pending)).await
}

/// 普通のセッションから拡張用のセッションを発行する（範囲を決まった Vault にする）。
async fn issue_extension_session(app: &TestApp, token: &str, vault_ids: &[&str]) -> Value {
    let res = app
        .post(
            "/api/v1/auth/extension-sessions",
            token,
            json!({ "vault_ids": vault_ids, "device_name": "extension" }),
        )
        .await;
    assert_eq!(res.status, StatusCode::CREATED, "{}", res.raw);
    res.body
}

/// 範囲の変更を始め、パスキーで承認し、ポーリングで新しいセッションを受け取る。
async fn change_scope(
    app: &TestApp,
    key: &mut SoftPasskey,
    credential_id: i64,
    token: &str,
    vault_ids: &[&str],
) -> Value {
    let change = app
        .post(
            SCOPE_CHANGE,
            token,
            json!({ "extension_id": EXTENSION_ID, "vault_ids": vault_ids }),
        )
        .await;
    assert_eq!(change.status, StatusCode::OK, "{}", change.raw);
    assert_eq!(change.body["status"], "pending");
    let approved = approve(app, key, credential_id, &change.body["user_code"]).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    let issued = poll(app, &change.body).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.raw);
    issued.body
}

/// セッションの（失効の時刻、確認待ちの期限、置き換えるセッション）。
async fn session_confirm_state(
    app: &TestApp,
    session_id: &str,
) -> (Option<i64>, Option<i64>, Option<String>) {
    sqlx::query_as(
        "SELECT revoked_at, pending_confirm_expires_at, replaces_session_id
         FROM sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_one(&app.pool)
    .await
    .unwrap()
}

/// 範囲の変更で発行したセッションの最初の要求で、置き換えた古いセッションを失効させる（#32）。
/// 発行直後は両方使え、最初の要求のあとは古いほうが使えない。
#[tokio::test]
async fn scope_change_first_request_revokes_old_session() {
    let app = app().await;
    let (_owner, web, mut key, credential) = account_with_passkey(&app, "first@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap().to_owned();
    let old_session = ext["session_id"].as_str().unwrap().to_owned();

    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_token = issued["access_token"].as_str().unwrap().to_owned();
    let new_session = issued["session_id"].as_str().unwrap().to_owned();
    // 発行しただけでは、古いセッションはまだ使える（確認待ち）。
    let (_, pending, replaces) = session_confirm_state(&app, &new_session).await;
    assert!(pending.is_some());
    assert_eq!(replaces.as_deref(), Some(old_session.as_str()));

    let old_read = app.get("/api/v1/vaults/vault-a", &old_token).await;
    assert_eq!(old_read.status, StatusCode::OK, "{}", old_read.raw);

    // 新しいトークンでの最初の要求は成功し、同じトランザクションで古いセッションが失効する。
    let new_read = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(new_read.status, StatusCode::OK, "{}", new_read.raw);
    let old_after = app.get("/api/v1/vaults/vault-a", &old_token).await;
    assert_eq!(
        old_after.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        old_after.raw
    );
    let (old_revoked, _, _) = session_confirm_state(&app, &old_session).await;
    assert!(old_revoked.is_some());
    // 新しいセッションは確定している（確認待ちの欄が消える）。
    assert_eq!(
        session_confirm_state(&app, &new_session).await,
        (None, None, None)
    );
    let again = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.raw);
}

/// 最初の要求がリフレッシュでも、古いセッションを失効させる（#36）。
#[tokio::test]
async fn scope_change_first_refresh_also_revokes_old_session() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "first-refresh@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap().to_owned();
    let old_session = ext["session_id"].as_str().unwrap().to_owned();

    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_session = issued["session_id"].as_str().unwrap().to_owned();
    let new_refresh = issued["refresh_token"].as_str().unwrap().to_owned();
    assert!(session_confirm_state(&app, &new_session).await.1.is_some());

    let refreshed = anon(
        &app,
        "/api/v1/auth/refresh",
        json!({ "refresh_token": new_refresh }),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.raw);

    let old_after = app.get("/api/v1/vaults/vault-a", &old_token).await;
    assert_eq!(
        old_after.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        old_after.raw
    );
    let (old_revoked, _, _) = session_confirm_state(&app, &old_session).await;
    assert!(old_revoked.is_some());
    assert_eq!(
        session_confirm_state(&app, &new_session).await,
        (None, None, None)
    );
    // 取り替えたトークンで、新しい範囲の Vault を読める。
    let new_token = refreshed.body["access_token"].as_str().unwrap();
    let read = app.get("/api/v1/vaults/vault-b", new_token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.raw);
}

/// 確認待ちのセッションの最初のリフレッシュの応答が失われても、同じリフレッシュトークンで取り直せる
/// （ADR 0007 の 2-1）。古いセッションは最初のリフレッシュで失効しているので、取り直せないと、使える
/// セッションが残らない。
#[tokio::test]
async fn a_lost_first_refresh_of_a_pending_session_can_be_retried() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "lost-first-refresh@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap();
    let issued = change_scope(
        &app,
        &mut key,
        credential,
        old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let session = issued["session_id"].as_str().unwrap();
    let refresh = async || {
        anon(
            &app,
            "/api/v1/auth/refresh",
            json!({ "refresh_token": issued["refresh_token"] }),
        )
        .await
    };

    let lost = refresh().await;
    assert_eq!(lost.status, StatusCode::OK, "{}", lost.raw);
    assert_eq!(
        session_confirm_state(&app, session).await,
        (None, None, None)
    );
    let retried = refresh().await;
    assert_eq!(retried.status, StatusCode::OK, "{}", retried.raw);
    let token = retried.body["access_token"].as_str().unwrap();
    let read = app.get("/api/v1/vaults/vault-b", token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.raw);
    // 範囲は変わらず、置き換えた古いセッションは失効したまま。
    let denied = app.get("/api/v1/vaults", token).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.raw);
    let old = app.get("/api/v1/vaults/vault-a", old_token).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED, "{}", old.raw);

    assert_eq!(refresh().await.status, StatusCode::UNAUTHORIZED);
    let revoked = app.get("/api/v1/vaults/vault-b", token).await;
    assert_eq!(revoked.status, StatusCode::UNAUTHORIZED, "{}", revoked.raw);
}

/// 最初の要求の前に確認の期限が切れたら、新しいセッションは使えず、古いセッションは使えたまま（#21）。
#[tokio::test]
async fn pending_extension_session_expires_before_first_request_leaving_old_session_alive() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "expired@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap().to_owned();

    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_token = issued["access_token"].as_str().unwrap().to_owned();
    let new_session = issued["session_id"].as_str().unwrap().to_owned();
    // 時計を進める代わりに、確認の期限を過去にする。
    sqlx::query("UPDATE sessions SET pending_confirm_expires_at = 0 WHERE id = ?")
        .bind(&new_session)
        .execute(&app.pool)
        .await
        .unwrap();

    let new_read = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(
        new_read.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        new_read.raw
    );
    // 新しいセッションは失効し、古いセッションはそのまま使える。
    let (new_revoked, _, _) = session_confirm_state(&app, &new_session).await;
    assert!(new_revoked.is_some());
    let old_read = app.get("/api/v1/vaults/vault-a", &old_token).await;
    assert_eq!(old_read.status, StatusCode::OK, "{}", old_read.raw);
}

/// 最初の要求の前に古いセッションが失効していたら、新しいセッションも使えない（9-4）。
#[tokio::test]
async fn scope_change_first_request_fails_if_old_session_was_revoked() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "old-revoked@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap().to_owned();
    let old_session = ext["session_id"].as_str().unwrap().to_owned();

    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_token = issued["access_token"].as_str().unwrap().to_owned();
    let new_session = issued["session_id"].as_str().unwrap().to_owned();
    let revoked = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{old_session}"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.raw);

    let new_read = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(
        new_read.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        new_read.raw
    );
    let (new_revoked, _, _) = session_confirm_state(&app, &new_session).await;
    assert!(new_revoked.is_some());
}

#[tokio::test]
async fn scope_change_first_request_fails_if_old_session_row_was_deleted() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "old-deleted@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = ext["access_token"].as_str().unwrap().to_owned();
    let old_session = ext["session_id"].as_str().unwrap().to_owned();

    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_token = issued["access_token"].as_str().unwrap().to_owned();
    let new_session = issued["session_id"].as_str().unwrap().to_owned();

    // 定期処理で旧セッションの行自体が消えても、replaces_session_id が NULL に化けず 401 で断る。
    sqlx::query("DELETE FROM sessions WHERE id = ?")
        .bind(&old_session)
        .execute(&app.pool)
        .await
        .unwrap();

    let new_read = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(
        new_read.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        new_read.raw
    );
    let (new_revoked, _, _) = session_confirm_state(&app, &new_session).await;
    assert!(new_revoked.is_some());
}

#[tokio::test]
async fn extension_login_and_scope_change_issue_scoped_sessions() {
    let app = app().await;
    let (owner, web, mut key, credential) = account_with_passkey(&app, "ext@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let public_id: Vec<u8> = sqlx::query_scalar("SELECT public_id FROM users WHERE email = ?")
        .bind(&owner.email)
        .fetch_one(&app.pool)
        .await
        .unwrap();
    let expected_account_id = URL_SAFE_NO_PAD.encode(&public_id);

    // 端末が要求を始める。アカウントや Vault の有無は応答で分からない（#24）。
    let pending = start_login(&app, &owner.email, &["vault-a", "vault-missing"]).await;
    assert_eq!(pending["interval"], 1);
    assert!(pending["expires_at"].as_i64().unwrap() > 0);
    let early = poll(&app, &pending).await;
    assert_eq!(early.status, StatusCode::ACCEPTED, "{}", early.raw);
    assert_eq!(early.body["status"], "pending");

    // 承認の画面：要求の内容を出し、パスキーで承認する。
    let found = lookup(&app, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["kind"], "login");
    assert_eq!(found.body["device_name"], "test extension");
    assert_eq!(found.body["extension_id"], EXTENSION_ID);
    assert_eq!(found.body["vault_ids"], json!(["vault-a", "vault-missing"]));
    assert!(found.body.get("missing_vault_ids").is_none());
    assert!(found.body.get("current_vault_ids").is_none());
    assert_eq!(
        found.body["options"]["publicKey"]["userVerification"],
        "required"
    );
    let assertion = assert_discoverable(&app, &found.body["options"], &mut key, credential).await;
    let approved = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);

    // 承認に使ったコードは、もう引けない（#13）。
    assert_eq!(
        lookup(&app, &pending["user_code"]).await.status,
        StatusCode::NOT_FOUND
    );

    // 端末はポーリングでセッションを受け取る。1 回だけ（#13）。
    let issued = poll(&app, &pending).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.raw);
    assert_eq!(issued.body["email"], owner.email);
    assert_eq!(issued.body["account_id"], expected_account_id.as_str());
    assert_eq!(issued.body["vault_ids"], json!(["vault-a"]));
    assert_eq!(issued.body["missing_vault_ids"], json!(["vault-missing"]));
    assert_eq!(issued.body["token_type"], "Bearer");
    for secret in [
        "wrapped_account_key",
        "prf_wrapped_account_key",
        "secret_key",
    ] {
        assert!(issued.body.get(secret).is_none(), "{secret}");
    }
    let token = issued.body["access_token"].as_str().unwrap().to_owned();
    let session_id = issued.body["session_id"].as_str().unwrap();
    let row: (String, String, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT kind, login_method, login_credential_id, second_factor_at FROM sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(
        row,
        (
            "extension".to_owned(),
            "extension_approval".to_owned(),
            Some(credential),
            None
        )
    );
    let again = poll(&app, &pending).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.raw);
    assert_eq!(again.body["error"], "already_issued");

    // 範囲の Vault は読め、範囲の外と master-kdf、書き込み・削除は断られる（#15・#28）。
    let read = app.get("/api/v1/vaults/vault-a", &token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.raw);
    assert_eq!(read.body["id"], "vault-a");
    for (method, uri, body) in [
        (Method::GET, "/api/v1/vaults/vault-b".to_owned(), None),
        (Method::GET, "/api/v1/account/master-kdf".to_owned(), None),
        (
            Method::POST,
            "/api/v1/vaults".to_owned(),
            Some(json!({
                "id": "vault-c",
                "encrypted_metadata": PRF_WRAP,
                "wrapped_key": PRF_WRAP,
                "key_hierarchy": 2,
                "account_key_id": AK_ID,
            })),
        ),
        (
            Method::PATCH,
            "/api/v1/vaults/vault-a".to_owned(),
            Some(json!({ "encrypted_metadata": PRF_WRAP })),
        ),
        (
            Method::DELETE,
            "/api/v1/vaults/vault-a?sync_cursor=0".to_owned(),
            None,
        ),
        (
            Method::POST,
            "/api/v1/auth/extension-sessions".to_owned(),
            Some(json!({ "vault_ids": ["vault-a", "vault-b"] })),
        ),
    ] {
        let res = app.call(method.clone(), &uri, Some(&token), body).await;
        assert_eq!(
            res.status,
            StatusCode::FORBIDDEN,
            "{method} {uri}: {}",
            res.raw
        );
        assert_eq!(
            res.body["error"], "out_of_scope",
            "{method} {uri}: {}",
            res.raw
        );
    }

    // 範囲の変更：今の拡張用のセッションで始め、承認を受けて新しいセッションを発行してもらう。
    let change = app
        .post(
            SCOPE_CHANGE,
            &token,
            json!({ "extension_id": EXTENSION_ID, "vault_ids": ["vault-a", "vault-b"] }),
        )
        .await;
    assert_eq!(change.status, StatusCode::OK, "{}", change.raw);
    assert_eq!(change.body["status"], "pending");
    assert_eq!(change.body["device_name"], "test extension");
    assert_eq!(change.body["vault_ids"], json!(["vault-a", "vault-b"]));
    assert_eq!(change.body["missing_vault_ids"], json!([]));
    let found = lookup(&app, &change.body["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["kind"], "scope_change");
    assert_eq!(found.body["current_vault_ids"], json!(["vault-a"]));
    assert!(found.body["session_created_at"].as_i64().is_some());
    let assertion = assert_discoverable(&app, &found.body["options"], &mut key, credential).await;
    let approved = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    let reissued = poll(&app, &change.body).await;
    assert_eq!(reissued.status, StatusCode::OK, "{}", reissued.raw);
    assert_eq!(reissued.body["vault_ids"], json!(["vault-a", "vault-b"]));
    let new_token = reissued.body["access_token"].as_str().unwrap();
    for vault in ["vault-a", "vault-b"] {
        let res = app.get(&format!("/api/v1/vaults/{vault}"), new_token).await;
        assert_eq!(res.status, StatusCode::OK, "{vault}: {}", res.raw);
    }
}

#[tokio::test]
async fn scope_change_needs_an_extension_session() {
    let app = app().await;
    let (_owner, web, _key, _credential) = account_with_passkey(&app, "scope@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    let body = json!({ "extension_id": EXTENSION_ID, "vault_ids": ["vault-a"] });

    // セッションが無ければ 401。
    let res = anon(&app, SCOPE_CHANGE, body.clone()).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);

    // 範囲を持たない普通のセッションは 403 `out_of_scope`（#13）。
    let res = app.post(SCOPE_CHANGE, &web, body).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "out_of_scope");
}

#[tokio::test]
async fn another_accounts_passkey_cannot_approve() {
    let app = app().await;
    let (owner, web, _key, _credential) = account_with_passkey(&app, "owner@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let (_other, _other_web, mut other_key, other_credential) =
        account_with_passkey(&app, "other@example.com").await;

    // 新しい拡張のログイン：要求のメールアドレスと違うアカウントのパスキーでは承認できない（#26）。
    let pending = start_login(&app, &owner.email, &["vault-a"]).await;
    let found = lookup(&app, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    let assertion = assert_discoverable(
        &app,
        &found.body["options"],
        &mut other_key,
        other_credential,
    )
    .await;
    let res = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
    let pending_poll = poll(&app, &pending).await;
    assert_eq!(
        pending_poll.status,
        StatusCode::ACCEPTED,
        "{}",
        pending_poll.raw
    );

    // 範囲の変更：要求元のセッションと違うアカウントのパスキーでは承認できない（#13）。
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let ext_token = ext["access_token"].as_str().unwrap();
    let change = app
        .post(
            SCOPE_CHANGE,
            ext_token,
            json!({ "extension_id": EXTENSION_ID, "vault_ids": ["vault-b"] }),
        )
        .await;
    assert_eq!(change.status, StatusCode::OK, "{}", change.raw);
    assert_eq!(change.body["status"], "pending");
    let found = lookup(&app, &change.body["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["kind"], "scope_change");
    let assertion = assert_discoverable(
        &app,
        &found.body["options"],
        &mut other_key,
        other_credential,
    )
    .await;
    let res = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);
    let change_poll = poll(&app, &change.body).await;
    assert_eq!(
        change_poll.status,
        StatusCode::ACCEPTED,
        "{}",
        change_poll.raw
    );
}

/// ログインの照会で、アカウントに無い Vault を分けて返すのは、要求したアカウント本人の通常の
/// セッションで引いたときだけ。匿名・別アカウント・拡張用のセッションでは、アカウントや Vault の
/// 有無を漏らさないため分けない（#307）。
#[tokio::test]
async fn login_lookup_splits_missing_vaults_only_for_the_accounts_own_session() {
    let app = app().await;
    let (owner, web, _key, _credential) = account_with_passkey(&app, "owner@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    let (_other, other_web, _other_key, _other_credential) =
        account_with_passkey(&app, "other@example.com").await;
    let pending = start_login(&app, &owner.email, &["vault-a", "vault-missing"]).await;

    // 匿名：要求のまま返し、分けない。
    let found = lookup(&app, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["kind"], "login");
    assert_eq!(found.body["vault_ids"], json!(["vault-a", "vault-missing"]));
    assert!(
        found.body.get("missing_vault_ids").is_none(),
        "{}",
        found.raw
    );

    // 別アカウントの通常のセッション：同じく分けない。
    let found = lookup_as(&app, &other_web, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["vault_ids"], json!(["vault-a", "vault-missing"]));
    assert!(
        found.body.get("missing_vault_ids").is_none(),
        "{}",
        found.raw
    );

    // 拡張用のセッション：同じく分けない。
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let ext_token = ext["access_token"].as_str().unwrap();
    let found = lookup_as(&app, ext_token, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["vault_ids"], json!(["vault-a", "vault-missing"]));
    assert!(
        found.body.get("missing_vault_ids").is_none(),
        "{}",
        found.raw
    );

    // 本人の通常のセッション：アカウントにある Vault と無い Vault に分ける。
    let found = lookup_as(&app, &web, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    assert_eq!(found.body["vault_ids"], json!(["vault-a"]));
    assert_eq!(found.body["missing_vault_ids"], json!(["vault-missing"]));
}

#[tokio::test]
async fn login_request_without_any_vault_cannot_be_approved() {
    let app = app().await;
    let (owner, _web, mut key, credential) =
        account_with_passkey(&app, "no-vault@example.com").await;
    // アカウントに無い Vault だけを要求する（範囲が空になる）。
    let pending = start_login(&app, &owner.email, &["vault-missing"]).await;
    let found = lookup(&app, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);
    let assertion = assert_discoverable(&app, &found.body["options"], &mut key, credential).await;
    let res = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "empty_scope");
    // 承認されていないので、セッションは発行されない（#25）。
    let polled = poll(&app, &pending).await;
    assert_eq!(polled.status, StatusCode::ACCEPTED, "{}", polled.raw);
    assert!(polled.body.get("access_token").is_none());
}

#[tokio::test]
async fn a_cancelled_request_cannot_be_approved() {
    let app = app().await;
    let (owner, _web, mut key, credential) = account_with_passkey(&app, "cancel@example.com").await;
    let pending = start_login(&app, &owner.email, &["vault-a"]).await;
    let found = lookup(&app, &pending["user_code"]).await;
    assert_eq!(found.status, StatusCode::OK, "{}", found.raw);

    let cancelled = anon(&app, CANCEL, pending_ref(&pending)).await;
    assert_eq!(
        cancelled.status,
        StatusCode::NO_CONTENT,
        "{}",
        cancelled.raw
    );

    // 取り消した要求は、承認してもセッションが発行されない（#22）。
    let assertion = assert_discoverable(&app, &found.body["options"], &mut key, credential).await;
    let res = anon(
        &app,
        APPROVE,
        json!({
            "approval_token": found.body["approval_token"],
            "credential": assertion,
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let polled = poll(&app, &pending).await;
    assert_eq!(polled.status, StatusCode::GONE, "{}", polled.raw);
    assert_eq!(polled.body["error"], "login_expired");
}

#[tokio::test]
async fn start_does_not_reveal_whether_the_account_or_vaults_exist() {
    let app = app().await;
    let (owner, _web, _key, _credential) = account_with_passkey(&app, "known@example.com").await;
    let known = start_login(&app, &owner.email, &["vault-a"]).await;
    let unknown = start_login(&app, "nobody@example.com", &["vault-a"]).await;

    // 同じ形（同じ項目、同じ型）で、アカウントや Vault の有無を表す項目は無い（#24）。
    let shape = |v: &Value| {
        let mut entries: Vec<(String, String)> = v
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| {
                let kind = match v {
                    Value::String(_) => "string",
                    Value::Number(_) => "number",
                    _ => "other",
                };
                (k.clone(), kind.to_owned())
            })
            .collect();
        entries.sort();
        entries
    };
    assert_eq!(shape(&known), shape(&unknown));
    let expected: Vec<(String, String)> = [
        ("device_name", "string"),
        ("expires_at", "number"),
        ("interval", "number"),
        ("pending_login_id", "string"),
        ("poll_secret", "string"),
        ("user_code", "string"),
        ("verification_uri", "string"),
        ("verification_uri_complete", "string"),
    ]
    .into_iter()
    .map(|(k, t)| (k.to_owned(), t.to_owned()))
    .collect();
    assert_eq!(shape(&known), expected);
    // アカウントによらず同じ値（期限は時刻で変わりうるので型だけを見る）。
    for field in ["device_name", "verification_uri", "interval"] {
        assert_eq!(known[field], unknown[field], "{field}");
    }
    assert_eq!(
        known["verification_uri"],
        "http://localhost:8080/login/approve?flow=extension"
    );
}

#[tokio::test]
async fn approved_requests_are_not_issued_after_the_source_session_or_passkey_is_revoked() {
    let app = app().await;
    let (owner, web, mut key, credential) = account_with_passkey(&app, "late@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;

    // 範囲の変更：承認のあと、要求元のセッションを失効させると発行されない（#14）。
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let ext_token = ext["access_token"].as_str().unwrap();
    let ext_session = ext["session_id"].as_str().unwrap();
    let change = app
        .post(
            SCOPE_CHANGE,
            ext_token,
            json!({ "extension_id": EXTENSION_ID, "vault_ids": ["vault-b"] }),
        )
        .await;
    assert_eq!(change.status, StatusCode::OK, "{}", change.raw);
    let approved = approve(&app, &mut key, credential, &change.body["user_code"]).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    let revoked = app
        .call(
            Method::DELETE,
            &format!("/api/v1/auth/sessions/{ext_session}"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.raw);
    let polled = poll(&app, &change.body).await;
    assert_eq!(polled.status, StatusCode::GONE, "{}", polled.raw);
    assert_eq!(polled.body["error"], "login_expired");

    // 新しい拡張のログイン：承認のあと、パスキーを消すと発行されない（#14）。
    let pending = start_login(&app, &owner.email, &["vault-a"]).await;
    let approved = approve(&app, &mut key, credential, &pending["user_code"]).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);
    let stepped = step_up(&app, &web, &mut key).await;
    assert_eq!(stepped.status, StatusCode::NO_CONTENT, "{}", stepped.raw);
    let deleted = app
        .call(
            Method::DELETE,
            &format!("/api/v1/account/passkeys/{credential}"),
            Some(&web),
            None,
        )
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{}", deleted.raw);
    let polled = poll(&app, &pending).await;
    assert_eq!(polled.status, StatusCode::GONE, "{}", polled.raw);
    assert_eq!(polled.body["error"], "login_expired");
}

#[tokio::test]
async fn cli_approval_requests_cannot_be_reused_for_extension_approvals() {
    let app = app().await;
    let cli = anon(
        &app,
        CLI_START,
        json!({ "email": "cli@example.com", "device_name": "cli" }),
    )
    .await;
    assert_eq!(cli.status, StatusCode::OK, "{}", cli.raw);
    let ext = start_login(&app, "ext-reuse@example.com", &["vault-a"]).await;

    // コードは互いの照会で引けない（#23）。
    let res = anon(&app, LOOKUP, json!({ "user_code": cli.body["user_code"] })).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let res = anon(&app, CLI_LOOKUP, json!({ "user_code": ext["user_code"] })).await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);

    // 操作用のトークンも互いに通らない（#23）。
    let cli_found = anon(
        &app,
        CLI_LOOKUP,
        json!({ "user_code": cli.body["user_code"] }),
    )
    .await;
    assert_eq!(cli_found.status, StatusCode::OK, "{}", cli_found.raw);
    let res = anon(
        &app,
        OPTIONS,
        json!({ "approval_token": cli_found.body["approval_token"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);
    let ext_found = lookup(&app, &ext["user_code"]).await;
    assert_eq!(ext_found.status, StatusCode::OK, "{}", ext_found.raw);
    let res = anon(
        &app,
        CLI_OPTIONS,
        json!({ "approval_token": ext_found.body["approval_token"] }),
    )
    .await;
    assert_eq!(res.status, StatusCode::NOT_FOUND, "{}", res.raw);

    // ポーリングの秘密も互いに通らない（#23）。
    let res = anon(&app, POLL, pending_ref(&cli.body)).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);
    let res = anon(&app, CLI_POLL, pending_ref(&ext)).await;
    assert_eq!(res.status, StatusCode::GONE, "{}", res.raw);
}

/// 発行は 1 回だけ（発行したセッションを消してもやり直せない）で、応答に復旧キーの使用記録が入る。
#[tokio::test]
async fn an_issued_request_cannot_be_reissued_and_reports_recovery_use() {
    let app = app().await;
    let (owner, web, mut key, credential) = account_with_passkey(&app, "reissue@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    let pending = start_login(&app, &owner.email, &["vault-a"]).await;
    let approved = approve(&app, &mut key, credential, &pending["user_code"]).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.raw);

    // 復旧キーを使った記録（users のカラム）は、ポーリングの応答に入る（P2-4）。
    sqlx::query(
        "UPDATE users SET recovery_used_at = 1234, recovery_used_device = 'laptop' WHERE email = ?",
    )
    .bind(&owner.email)
    .execute(&app.pool)
    .await
    .unwrap();
    let issued = poll(&app, &pending).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.raw);
    assert_eq!(issued.body["recovery_used_at"], 1234);
    assert_eq!(issued.body["recovery_used_device"], "laptop");
    let session_id = issued.body["session_id"].as_str().unwrap().to_owned();

    // 発行したセッションを消すと issued_session_id は ON DELETE SET NULL で NULL に戻る。
    sqlx::query("DELETE FROM sessions WHERE id = ?")
        .bind(&session_id)
        .execute(&app.pool)
        .await
        .unwrap();
    let issued_session: Option<String> = sqlx::query_scalar(
        "SELECT issued_session_id FROM extension_approval_requests WHERE id = ?",
    )
    .bind(pending["pending_login_id"].as_str().unwrap())
    .fetch_one(&app.pool)
    .await
    .unwrap();
    assert_eq!(issued_session, None);

    // それでも 2 回目は発行しない（issued_at で 1 回限りを守る。P2-2）。
    let again = poll(&app, &pending).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.raw);
    assert_eq!(again.body["error"], "already_issued");
}

/// serk の拡張として知らない ID の要求は断る（ADR 0014 の 9-5 の 27）。
#[tokio::test]
async fn unknown_extension_id_is_refused() {
    let app = app().await;
    // 文字としては正しいが、許可の一覧に無い ID。
    let unknown = "ponmlkjihgfedcbaponmlkjihgfedcba";

    // 新しい拡張のログイン。
    let res = anon(
        &app,
        START,
        json!({
            "email": "unknown@example.com",
            "device_name": "extension",
            "extension_id": unknown,
            "vault_ids": ["vault-a"],
        }),
    )
    .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "unknown_extension_id");

    // 範囲の変更（拡張用のセッションが要る）。
    let (_owner, web, _key, _credential) = account_with_passkey(&app, "unknown@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let ext_token = ext["access_token"].as_str().unwrap();
    let res = app
        .post(
            SCOPE_CHANGE,
            ext_token,
            json!({ "extension_id": unknown, "vault_ids": ["vault-a"] }),
        )
        .await;
    assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
    assert_eq!(res.body["error"], "unknown_extension_id");
}

// ---------------------------------------------------------------------------
// 今のセッションの範囲を縮める（ADR 0014 の 9-4）
// ---------------------------------------------------------------------------

/// 範囲の行（`session_vault_scopes` テーブルの Vault の ID と作成世代）。
async fn scope_rows(app: &TestApp, session_id: &str) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT vault_id, generation FROM session_vault_scopes WHERE session_id = ? ORDER BY vault_id",
    )
    .bind(session_id)
    .fetch_all(&app.pool)
    .await
    .unwrap()
}

async fn shrink(app: &TestApp, token: &str, keep: &[&str]) -> Res {
    app.post(SHRINK, token, json!({ "keep_vault_ids": keep }))
        .await
}

async fn start_scope_change(app: &TestApp, token: &str, vault_ids: &[&str]) -> Value {
    let res = app
        .post(
            SCOPE_CHANGE,
            token,
            json!({ "extension_id": EXTENSION_ID, "vault_ids": vault_ids }),
        )
        .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body["status"], "pending");
    res.body
}

fn text(value: &Value, key: &str) -> String {
    value[key].as_str().unwrap().to_owned()
}

/// 外した Vault は次の要求から読めず、リフレッシュしても戻らない。送り直しても同じ結果になる。
#[tokio::test]
async fn shrinking_drops_vaults_from_the_current_session_without_an_approval() {
    let app = app().await;
    let (_owner, web, _key, _credential) = account_with_passkey(&app, "shrink@example.com").await;
    for id in ["vault-a", "vault-b", "vault-c"] {
        create_vault(&app, &web, id).await;
    }
    let ext = issue_extension_session(&app, &web, &["vault-a", "vault-b", "vault-c"]).await;
    let session = text(&ext, "session_id");
    let mut token = text(&ext, "access_token");
    let before = scope_rows(&app, &session).await;

    for _ in 0..2 {
        let res = shrink(&app, &token, &["vault-c", "vault-a", "vault-a"]).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        assert_eq!(res.body, json!({ "vault_ids": ["vault-a", "vault-c"] }));
    }
    assert_eq!(
        scope_rows(&app, &session).await,
        [before[0].clone(), before[2].clone()]
    );

    for round in 0..2 {
        for (uri, status) in [
            ("/api/v1/vaults/vault-a", StatusCode::OK),
            (
                "/api/v1/sync?since=0&vault_ids=vault-a,vault-c",
                StatusCode::OK,
            ),
            ("/api/v1/vaults/vault-b", StatusCode::FORBIDDEN),
            (
                "/api/v1/sync?since=0&vault_ids=vault-a,vault-b",
                StatusCode::FORBIDDEN,
            ),
        ] {
            let res = app.get(uri, &token).await;
            assert_eq!(res.status, status, "{round} {uri}: {}", res.raw);
        }
        if round == 0 {
            let res = anon(
                &app,
                "/api/v1/auth/refresh",
                json!({ "refresh_token": ext["refresh_token"] }),
            )
            .await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
            token = text(&res.body, "access_token");
        }
    }
}

/// 範囲に無い ID・別のアカウントの Vault・同じ ID で作り直した Vault を、範囲に足せない。
#[tokio::test]
async fn shrinking_never_adds_a_vault_or_updates_its_generation() {
    let app = app().await;
    let (_owner, web, _key, _credential) = account_with_passkey(&app, "add@example.com").await;
    let (_other, other_web) = signup(&app, "other@example.com").await;
    make_v2(&app).await;
    for id in ["vault-a", "vault-b", "vault-c", "outside"] {
        create_vault(&app, &web, id).await;
    }
    create_vault(&app, &other_web, "other-account").await;
    let ext = issue_extension_session(&app, &web, &["vault-a", "vault-b", "vault-c"]).await;
    let session = text(&ext, "session_id");
    let token = text(&ext, "access_token");
    let before = scope_rows(&app, &session).await;

    // 同じ ID で作り直した Vault は、作成世代が変わる。
    sqlx::query("DELETE FROM vaults WHERE id = 'vault-a'")
        .execute(&app.pool)
        .await
        .unwrap();
    create_vault(&app, &web, "vault-a").await;
    let generation: i64 = sqlx::query_scalar("SELECT generation FROM vaults WHERE id = 'vault-a'")
        .fetch_one(&app.pool)
        .await
        .unwrap();
    assert_ne!(generation, before[0].1);

    let keep = [
        "vault-a",
        "vault-b",
        "vault-c",
        "outside",
        "other-account",
        "nowhere",
    ];
    // 何も減らないときも、減るときも足さない。
    for (keep, rows) in [
        (&keep[..], before.clone()),
        (
            &["vault-a", "vault-b", "outside", "other-account"][..],
            before[..2].to_vec(),
        ),
    ] {
        let res = shrink(&app, &token, keep).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        let ids: Vec<&str> = rows.iter().map(|(id, _)| id.as_str()).collect();
        assert_eq!(res.body["vault_ids"], json!(ids));
        assert_eq!(scope_rows(&app, &session).await, rows);
    }
    for (id, status) in [
        ("vault-a", StatusCode::NOT_FOUND),
        ("vault-b", StatusCode::OK),
        ("outside", StatusCode::FORBIDDEN),
        ("other-account", StatusCode::FORBIDDEN),
    ] {
        let res = app.get(&format!("/api/v1/vaults/{id}"), &token).await;
        assert_eq!(res.status, status, "{id}: {}", res.raw);
    }
}

/// 1 つも残らない指定と、形の違う指定では、範囲も、待っている要求も変えない。
#[tokio::test]
async fn shrinking_to_nothing_or_with_invalid_ids_changes_nothing() {
    let app = app().await;
    let (_owner, web, _key, _credential) = account_with_passkey(&app, "empty@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    create_vault(&app, &web, "vault-b").await;
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let session = text(&ext, "session_id");
    let token = text(&ext, "access_token");
    let before = scope_rows(&app, &session).await;
    let pending = start_scope_change(&app, &token, &["vault-a", "vault-b"]).await;

    let many: Vec<String> = (0..=100).map(|i| format!("v{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    for (keep, error) in [
        (&["vault-b"][..], "empty_scope"),
        (&[][..], "invalid_vault_ids"),
        (&["vault-a", "a/b"][..], "invalid_vault_ids"),
        (&many[..], "invalid_vault_ids"),
    ] {
        let res = shrink(&app, &token, keep).await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST, "{}", res.raw);
        assert_eq!(res.body["error"], error);
        assert_eq!(scope_rows(&app, &session).await, before);
        assert_eq!(poll(&app, &pending).await.status, StatusCode::ACCEPTED);
    }
    let read = app.get("/api/v1/vaults/vault-a", &token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.raw);
}

/// 縮めたら、始めたときの範囲で固定された要求は、承認の前でもあとでも使えなくなる。1 件も
/// 減らなければ、要求を残す。
#[tokio::test]
async fn shrinking_discards_unissued_requests_only_when_a_vault_is_dropped() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "waiting@example.com").await;
    for id in ["vault-a", "vault-b", "vault-c"] {
        create_vault(&app, &web, id).await;
    }
    for approved in [false, true] {
        let ext = issue_extension_session(&app, &web, &["vault-a", "vault-b"]).await;
        let token = text(&ext, "access_token");
        let pending = start_scope_change(&app, &token, &["vault-a", "vault-b", "vault-c"]).await;
        // 別のセッションの要求には触れない。
        let other = issue_extension_session(&app, &web, &["vault-a", "vault-b"]).await;
        let other_pending =
            start_scope_change(&app, &text(&other, "access_token"), &["vault-a"]).await;

        let same = shrink(&app, &token, &["vault-a", "vault-b"]).await;
        assert_eq!(same.status, StatusCode::OK, "{}", same.raw);
        assert_eq!(poll(&app, &pending).await.status, StatusCode::ACCEPTED);
        if approved {
            let res = approve(&app, &mut key, credential, &pending["user_code"]).await;
            assert_eq!(res.status, StatusCode::NO_CONTENT, "{}", res.raw);
        }

        let res = shrink(&app, &token, &["vault-a"]).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        let res = poll(&app, &pending).await;
        assert_eq!(res.status, StatusCode::GONE, "{approved}: {}", res.raw);
        assert_eq!(res.body["error"], "login_expired");
        let found = lookup(&app, &pending["user_code"]).await;
        assert_eq!(found.status, StatusCode::NOT_FOUND, "{}", found.raw);
        assert_eq!(
            poll(&app, &other_pending).await.status,
            StatusCode::ACCEPTED
        );
    }
}

/// 前のセッションを縮めたら、それを置き換える未確定のセッションは確定できない。1 件も減らなければ残す。
#[tokio::test]
async fn shrinking_revokes_an_unconfirmed_replacement_only_when_a_vault_is_dropped() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "replacement@example.com").await;
    for id in ["vault-a", "vault-b", "vault-c"] {
        create_vault(&app, &web, id).await;
    }
    for dropped in [false, true] {
        let ext = issue_extension_session(&app, &web, &["vault-a", "vault-b"]).await;
        let old_token = text(&ext, "access_token");
        let issued = change_scope(
            &app,
            &mut key,
            credential,
            &old_token,
            &["vault-a", "vault-b", "vault-c"],
        )
        .await;
        let keep: &[&str] = if dropped {
            &["vault-a"]
        } else {
            &["vault-a", "vault-b"]
        };
        let res = shrink(&app, &old_token, keep).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
        let (revoked, _, _) = session_confirm_state(&app, &text(&issued, "session_id")).await;
        assert_eq!(revoked.is_some(), dropped);
        let first = app
            .get("/api/v1/vaults/vault-b", &text(&issued, "access_token"))
            .await;
        let old = app.get("/api/v1/vaults/vault-a", &old_token).await;
        let (first_status, old_status) = if dropped {
            (StatusCode::UNAUTHORIZED, StatusCode::OK)
        } else {
            (StatusCode::OK, StatusCode::UNAUTHORIZED)
        };
        assert_eq!(first.status, first_status, "{}", first.raw);
        assert_eq!(old.status, old_status, "{}", old.raw);
    }
}

/// 未確定のセッションの最初の要求が縮める要求なら、確定してから縮み、前のセッションが失効する。
#[tokio::test]
async fn shrinking_as_the_first_request_confirms_the_new_session() {
    let app = app().await;
    let (_owner, web, mut key, credential) =
        account_with_passkey(&app, "initial@example.com").await;
    for id in ["vault-a", "vault-b"] {
        create_vault(&app, &web, id).await;
    }
    let ext = issue_extension_session(&app, &web, &["vault-a"]).await;
    let old_token = text(&ext, "access_token");
    let issued = change_scope(
        &app,
        &mut key,
        credential,
        &old_token,
        &["vault-a", "vault-b"],
    )
    .await;
    let new_session = text(&issued, "session_id");
    let new_token = text(&issued, "access_token");

    let res = shrink(&app, &new_token, &["vault-b"]).await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.raw);
    assert_eq!(res.body, json!({ "vault_ids": ["vault-b"] }));
    assert_eq!(
        session_confirm_state(&app, &new_session).await,
        (None, None, None)
    );
    let (old_revoked, _, _) = session_confirm_state(&app, &text(&ext, "session_id")).await;
    assert!(old_revoked.is_some());
    let read = app.get("/api/v1/vaults/vault-b", &new_token).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.raw);
}

#[tokio::test]
async fn shrinking_needs_an_extension_session() {
    let app = app().await;
    let (_owner, web, _key, credential) = account_with_passkey(&app, "kinds@example.com").await;
    create_vault(&app, &web, "vault-a").await;
    let res = anon(&app, SHRINK, json!({ "keep_vault_ids": ["vault-a"] })).await;
    assert_eq!(res.status, StatusCode::UNAUTHORIZED, "{}", res.raw);

    let res = shrink(&app, &web, &["vault-a"]).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "out_of_scope");

    // CLI の承認で発行したセッションに変える。
    sqlx::query(
        "UPDATE sessions SET kind = 'cli_approval', login_method = 'cli_approval',
                             login_credential_id = ?",
    )
    .bind(credential)
    .execute(&app.pool)
    .await
    .unwrap();
    let res = shrink(&app, &web, &["vault-a"]).await;
    assert_eq!(res.status, StatusCode::FORBIDDEN, "{}", res.raw);
    assert_eq!(res.body["error"], "out_of_scope");
}
