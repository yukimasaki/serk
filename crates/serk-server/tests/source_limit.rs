//! 送り元ごとの制限（#190）：失敗のログインを流し続けられても、別の送り元の正しい利用者は
//! ログインできる。送り元は、本物のサーバと同じく `ConnectInfo` で要求に付ける。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use serk_core::test_vectors::KDF_VECTOR;
use serk_core::{KdfParams, SecretKey, derive_keys};
use serk_server::config::Settings;
use serk_server::{AppState, db, router};
use tower::ServiceExt as _;

struct Account {
    email: String,
    kdf: KdfParams,
    auth_key_b64: String,
}

fn account(email: &str) -> Account {
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).unwrap();
    let kdf = KdfParams {
        salt,
        ..KDF_VECTOR.params()
    };
    let keys = derive_keys(
        b"correct horse battery staple",
        &SecretKey::generate().unwrap(),
        &kdf,
    )
    .unwrap();
    Account {
        email: email.to_owned(),
        kdf,
        auth_key_b64: URL_SAFE_NO_PAD.encode(keys.auth_key.as_bytes()),
    }
}

async fn app(settings: Settings) -> Router {
    let pool = db::connect_in_memory().await.unwrap();
    router(AppState::new(pool, settings).await.unwrap())
}

async fn post(
    app: &Router,
    from: &str,
    uri: &str,
    body: Value,
    forwarded: Option<&str>,
) -> StatusCode {
    let mut req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(f) = forwarded {
        req = req.header("x-forwarded-for", f);
    }
    let mut req = req.body(Body::from(body.to_string())).unwrap();
    let addr: SocketAddr = format!("{from}:40000").parse().unwrap();
    req.extensions_mut().insert(ConnectInfo(addr));
    app.clone().oneshot(req).await.unwrap().status()
}

async fn register(app: &Router, a: &Account) {
    let body = json!({
        "email": a.email,
        "kdf": {
            "memory_kib": a.kdf.memory_kib,
            "iterations": a.kdf.iterations,
            "parallelism": a.kdf.parallelism,
            "salt": URL_SAFE_NO_PAD.encode(&a.kdf.salt),
        },
        "auth_key": a.auth_key_b64,
    });
    assert_eq!(
        post(app, "192.0.2.10", "/api/v1/auth/register", body, None).await,
        StatusCode::CREATED
    );
}

fn login_body(email: &str, auth_key: &str) -> Value {
    json!({ "email": email, "auth_key": auth_key, "device_name": "test" })
}

/// 存在しないメールアドレス（毎回変える）と間違いの Auth Key のログイン。
fn bogus(i: usize) -> Value {
    login_body(
        &format!("nobody{i}@example.com"),
        &URL_SAFE_NO_PAD.encode([7u8; 32]),
    )
}

// 要求がどの順で進んでも決まる形で確かめる。失敗は鍵の確かめに入る前に数えるので、洪水の送り元が
// 確かめに入れるのは、失敗の上限の数までになる（同時に確かめる数の 1 本は、`source` の単体テストで確かめる）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_concurrent_failed_logins_does_not_block_other_sources() {
    const MAX_FAILURES: usize = 3;
    let app = app(Settings {
        source_max_failures: MAX_FAILURES as u32,
        ..Settings::for_tests()
    })
    .await;
    let alice = account("alice@example.com");
    register(&app, &alice).await;

    // 1 つの送り元から 20 本を同時に送り、そのあいだに別の送り元の利用者がログインする。
    let flood: Vec<_> = (0..20)
        .map(|i| {
            let app = app.clone();
            tokio::spawn(async move {
                post(&app, "203.0.113.7", "/api/v1/auth/login", bogus(i), None).await
            })
        })
        .collect();
    let legit = {
        let app = app.clone();
        let body = login_body(&alice.email, &alice.auth_key_b64);
        tokio::spawn(
            async move { post(&app, "198.51.100.20", "/api/v1/auth/login", body, None).await },
        )
    };
    let mut statuses = Vec::new();
    for f in flood {
        statuses.push(f.await.unwrap());
    }
    let flood = statuses;
    assert_eq!(legit.await.unwrap(), StatusCode::OK);
    // 洪水の送り元は、失敗の上限の数までしか鍵の確かめに入れず、残りは 429（503 にはしない）。
    let checked = flood
        .iter()
        .filter(|s| **s == StatusCode::UNAUTHORIZED)
        .count();
    assert!((1..=MAX_FAILURES).contains(&checked), "{flood:?}");
    assert!(
        flood
            .iter()
            .all(|s| *s == StatusCode::UNAUTHORIZED || *s == StatusCode::TOO_MANY_REQUESTS),
        "{flood:?}"
    );
}

#[tokio::test]
async fn failures_are_counted_per_source() {
    let app = app(Settings {
        source_max_failures: 5,
        ..Settings::for_tests()
    })
    .await;
    let alice = account("alice@example.com");
    register(&app, &alice).await;
    for i in 0..5 {
        assert_eq!(
            post(&app, "203.0.113.7", "/api/v1/auth/login", bogus(i), None).await,
            StatusCode::UNAUTHORIZED
        );
    }
    // 失敗を重ねた送り元は、メールアドレスを変えても断る。
    assert_eq!(
        post(&app, "203.0.113.7", "/api/v1/auth/login", bogus(99), None).await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // 別の送り元の正しい利用者は通る。
    assert_eq!(
        post(
            &app,
            "198.51.100.20",
            "/api/v1/auth/login",
            login_body(&alice.email, &alice.auth_key_b64),
            None
        )
        .await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn behind_a_proxy_the_rightmost_forwarded_address_is_the_source() {
    let app = app(Settings {
        source_max_failures: 3,
        trust_forwarded_for: true,
        ..Settings::for_tests()
    })
    .await;
    let alice = account("alice@example.com");
    register(&app, &alice).await;
    // プロキシ（127.0.0.1）からの要求。左の値は送り手が変えられるので、右の値で数える。
    for i in 0..3 {
        let forwarded = format!("10.9.9.{i}, 203.0.113.7");
        assert_eq!(
            post(
                &app,
                "127.0.0.1",
                "/api/v1/auth/login",
                bogus(i),
                Some(&forwarded)
            )
            .await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        post(
            &app,
            "127.0.0.1",
            "/api/v1/auth/login",
            bogus(9),
            Some("10.9.9.9, 203.0.113.7")
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // 同じプロキシを通る、別の利用者は通る。
    assert_eq!(
        post(
            &app,
            "127.0.0.1",
            "/api/v1/auth/login",
            login_body(&alice.email, &alice.auth_key_b64),
            Some("198.51.100.20")
        )
        .await,
        StatusCode::OK
    );
}

/// 承認のコードの照会の失敗は、送り元ごとに数える。1 つの送り元が無効な照会を続けても、ほかの
/// 送り元の照会は止まらない（#193）。
#[tokio::test]
async fn approval_lookups_are_limited_per_source() {
    let app = app(Settings {
        approval_lookup_failures_per_source: 3,
        ..Settings::for_tests()
    })
    .await;
    let lookup = json!({ "user_code": "AAAA-AAAA" });
    for _ in 0..3 {
        assert_eq!(
            post(
                &app,
                "203.0.113.7",
                "/api/v1/auth/login/approvals/lookup",
                lookup.clone(),
                None
            )
            .await,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        post(
            &app,
            "203.0.113.7",
            "/api/v1/auth/login/approvals/lookup",
            lookup.clone(),
            None
        )
        .await,
        StatusCode::TOO_MANY_REQUESTS
    );
    // 別の送り元は、まだ照会できる（サーバ全体の枠を使い切っていない）。
    assert_eq!(
        post(
            &app,
            "198.51.100.20",
            "/api/v1/auth/login/approvals/lookup",
            lookup,
            None
        )
        .await,
        StatusCode::NOT_FOUND
    );
}

/// 制御文字や書式文字を含むメールアドレスは登録できない（#193）。
#[tokio::test]
async fn emails_with_control_characters_are_refused() {
    let app = app(Settings::for_tests()).await;
    for email in [
        "a\u{1b}[31m@example.com",
        "a\u{202e}b@example.com",
        "a@b@example.com",
    ] {
        let mut a = account("x@example.com");
        a.email = email.to_owned();
        let body = json!({
            "email": a.email,
            "kdf": {
                "memory_kib": a.kdf.memory_kib,
                "iterations": a.kdf.iterations,
                "parallelism": a.kdf.parallelism,
                "salt": URL_SAFE_NO_PAD.encode(&a.kdf.salt),
            },
            "auth_key": a.auth_key_b64,
        });
        assert_eq!(
            post(&app, "192.0.2.10", "/api/v1/auth/register", body, None).await,
            StatusCode::BAD_REQUEST,
            "{email:?}"
        );
    }
}
