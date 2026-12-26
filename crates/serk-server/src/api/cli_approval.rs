//! ADR 0021 の CLI ログイン。承認前の要求はアカウントに結び付けず、パスキーで本人確認してから
//! 受取元の CLI にセッションを発行する。本経路では復号鍵を扱わない。

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PublicKeyCredential, RequestChallengeResponse,
};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::auth::{
    LoginInfo, TokenResponse, insert_session, new_token, normalize_device_name, normalize_email,
    token_hash,
};
use crate::api::login::{
    ApprovalOptionsRequest, DenyRequest, OptionsResponse, PendingRef, release_lookup,
    reserve_window, user_code_hash,
};
use crate::api::passkeys::{
    display_code, encode_crockford, ensure_second_factor_not_locked, normalize_code,
    record_assertion, reset_second_factor_failures, webauthn,
};
use crate::api::{ClientCredential, SecretJson, SecretJsonResponse};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};
use crate::source::ClientSource;

const CODE_LEN: usize = 8;
const START_GLOBAL_LIMIT: u32 = 600;
const START_SOURCE_LIMIT: u32 = 30;
const PENDING_LIMIT: i64 = 4096;

fn ttl_ms(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

struct Reservation {
    global: (String, i64),
    source: Option<(String, i64)>,
}

impl Reservation {
    async fn release(self, tx: &mut sqlx::SqliteConnection) -> ApiResult<()> {
        release_lookup(&mut *tx, &self.global.0, self.global.1).await?;
        if let Some((key, window)) = self.source {
            release_lookup(tx, &key, window).await?;
        }
        Ok(())
    }
}

async fn reserve(
    tx: &mut sqlx::SqliteConnection,
    operation: &str,
    source: &ClientSource,
    global_limit: u32,
    source_limit: u32,
) -> ApiResult<Reservation> {
    let global_key = format!("cli_approval:{operation}");
    let window = reserve_window(tx, &global_key, global_limit).await?;
    let source = if let Some(s) = &source.0 {
        let key = format!("cli_approval:{operation}:{s}");
        let window = reserve_window(tx, &key, source_limit).await?;
        Some((key, window))
    } else {
        None
    };
    Ok(Reservation {
        global: (global_key, window),
        source,
    })
}

#[derive(Deserialize)]
pub struct StartRequest {
    pub email: String,
    pub device_name: String,
}

#[derive(Serialize)]
pub struct Started {
    pub pending_login_id: String,
    pub poll_secret: Zeroizing<String>,
    pub user_code: Zeroizing<String>,
    pub device_name: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_at: i64,
    pub interval: u64,
}

pub async fn start(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<StartRequest>,
) -> ApiResult<SecretJsonResponse<Started>> {
    webauthn(&state)?;
    let mut url = state
        .settings
        .webauthn
        .as_ref()
        .and_then(|w| w.origin.join("login/approve?flow=cli").ok())
        .ok_or_else(|| ApiError::internal("承認画面の URL を作れませんでした"))?;
    let verification_uri = url.to_string();
    let id = new_token("serk_cl_")?.to_string();
    let poll_secret = new_token("serk_cl_poll_")?;
    let device_name = normalize_device_name(&req.device_name);
    let expected_email = token_hash(&normalize_email(&req.email)?);

    let mut tx = db::begin_write(&state.pool).await?;
    reserve(
        &mut tx,
        "start",
        &source,
        START_GLOBAL_LIMIT,
        START_SOURCE_LIMIT,
    )
    .await?;
    let now = now_ms();
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM cli_approval_requests WHERE expires_at > ?")
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
    if live >= PENDING_LIMIT {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 60,
        });
    }
    let expires_at = now.saturating_add(ttl_ms(state.settings.pending_login_ttl));
    let user_code = loop {
        let mut bytes = Zeroizing::new([0u8; 5]);
        getrandom::getrandom(&mut *bytes)
            .map_err(|_| ApiError::internal("乱数を取得できませんでした"))?;
        let code = encode_crockford(bytes.as_slice());
        let inserted = sqlx::query(
            "INSERT INTO cli_approval_requests
             (id, poll_secret_hash, user_code_hash, expected_email_hash, device_name, created_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(user_code_hash) DO NOTHING",
        )
        .bind(&id)
        .bind(token_hash(&poll_secret))
        .bind(user_code_hash(&code))
        .bind(&expected_email)
        .bind(&device_name)
        .bind(now)
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 1 {
            break display_code(&code);
        }
    };
    tx.commit().await?;
    url.set_fragment(Some(&format!("code={}", user_code.as_str())));
    Ok(SecretJsonResponse(Started {
        pending_login_id: id,
        poll_secret,
        user_code,
        device_name,
        verification_uri,
        verification_uri_complete: url.to_string(),
        expires_at,
        interval: state.settings.pending_login_poll_interval.as_secs().max(1),
    }))
}

fn challenge(state: &AppState) -> ApiResult<(RequestChallengeResponse, String)> {
    let (mut options, auth) = webauthn(state)?
        .start_discoverable_authentication()
        .map_err(|_| ApiError::internal("パスキーの確認を開始できませんでした"))?;
    // 承認ボタンを押す操作に使うので、入力欄のパスキー候補は出さない。
    options.mediation = None;
    let auth = serde_json::to_string(&auth)
        .map_err(|_| ApiError::internal("challenge の状態を保存できませんでした"))?;
    Ok((options, auth))
}

#[derive(Serialize)]
pub struct Lookup {
    pub approval_token: Zeroizing<String>,
    pub device_name: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub options: RequestChallengeResponse,
}

#[derive(Deserialize)]
pub struct LookupRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub user_code: Zeroizing<String>,
}

pub async fn lookup(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<LookupRequest>,
) -> ApiResult<SecretJsonResponse<Lookup>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let reservation = reserve(
        &mut tx,
        "lookup",
        &source,
        state.settings.approval_lookup_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    let Some(code) = normalize_code(&req.user_code, CODE_LEN) else {
        tx.commit().await?;
        return Err(ApiError::NotFound);
    };
    let token = new_token("serk_cl_approve_")?;
    let (options, auth) = challenge(&state)?;
    let now = now_ms();
    let found = sqlx::query_as(
        "UPDATE cli_approval_requests
         SET approval_token_hash = ?, challenge_state = ?, challenge_expires_at = ?
         WHERE user_code_hash = ? AND expires_at > ? AND user_id IS NULL
         RETURNING device_name, created_at, expires_at",
    )
    .bind(token_hash(&token))
    .bind(auth)
    .bind(now.saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .bind(user_code_hash(&code))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((device_name, created_at, expires_at)) = found else {
        tx.commit().await?;
        return Err(ApiError::NotFound);
    };
    reservation.release(&mut tx).await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(Lookup {
        approval_token: token,
        device_name,
        created_at,
        expires_at,
        options,
    }))
}

/// 無効な要求が、有効な承認の試行枠を消費しないようにする。
async fn reject_approval<T>(
    mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
    state: &AppState,
    source: &ClientSource,
    error: ApiError,
) -> ApiResult<T> {
    reserve(
        &mut tx,
        "invalid_approval",
        source,
        state.settings.approval_lookup_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    tx.commit().await?;
    Err(error)
}

pub async fn options(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<ApprovalOptionsRequest>,
) -> ApiResult<Json<OptionsResponse>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let token = token_hash(&req.approval_token);
    let now = now_ms();
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM cli_approval_requests
         WHERE approval_token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(&token)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(id) = id else {
        return reject_approval(tx, &state, &source, ApiError::NotFound).await;
    };
    reserve(
        &mut tx,
        "options",
        &source,
        START_GLOBAL_LIMIT,
        START_SOURCE_LIMIT,
    )
    .await?;
    let (options, auth) = challenge(&state)?;
    sqlx::query(
        "UPDATE cli_approval_requests SET challenge_state = ?, challenge_expires_at = ? WHERE id = ?",
    )
    .bind(auth)
    .bind(now.saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(OptionsResponse { options }))
}

#[derive(Deserialize)]
pub struct Approve {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub approval_token: Zeroizing<String>,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub user_code: Zeroizing<String>,
    pub confirmed_device_name: String,
    pub credential: ClientCredential<PublicKeyCredential>,
}

#[derive(sqlx::FromRow)]
struct CredentialRow {
    id: i64,
    user_id: i64,
    passkey: String,
    prf_enabled_at: Option<i64>,
    auth_epoch: i64,
    email: String,
}

#[derive(sqlx::FromRow)]
struct ConfirmationRow {
    id: String,
    user_code_hash: Vec<u8>,
    expected_email_hash: Vec<u8>,
    device_name: String,
    challenge_state: Option<String>,
    challenge_expires_at: Option<i64>,
}

pub async fn approve(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<Approve>,
) -> ApiResult<StatusCode> {
    let webauthn = webauthn(&state)?;
    let token = token_hash(&req.approval_token);
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    let pending: Option<ConfirmationRow> = sqlx::query_as(
        "SELECT id, user_code_hash, expected_email_hash, device_name, challenge_state, challenge_expires_at
         FROM cli_approval_requests WHERE approval_token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(&token)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(pending) = pending else {
        return reject_approval(tx, &state, &source, ApiError::NotFound).await;
    };
    let confirmed = normalize_code(&req.user_code, CODE_LEN)
        .is_some_and(|code| user_code_hash(&code) == pending.user_code_hash);
    if !confirmed || req.confirmed_device_name != pending.device_name {
        return reject_approval(
            tx,
            &state,
            &source,
            ApiError::Forbidden("cli_approval_confirmation_mismatch"),
        )
        .await;
    }
    let Some(auth) = pending.challenge_state.filter(|_| {
        pending
            .challenge_expires_at
            .is_some_and(|expires| expires > now)
    }) else {
        return reject_approval(
            tx,
            &state,
            &source,
            ApiError::BadRequest("invalid_challenge"),
        )
        .await;
    };
    let failures = reserve(
        &mut tx,
        "approve",
        &source,
        state.settings.passkey_unlock_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    let id = pending.id;
    // challenge を使えるのはこの要求だけ。後続の照会が approval token を変えたら承認できない。
    sqlx::query("UPDATE cli_approval_requests SET challenge_state = NULL, challenge_expires_at = NULL WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let (handle, cred_id) = webauthn
        .identify_discoverable_authentication(&req.credential)
        .map_err(|_| ApiError::Unauthorized)?;
    let found: CredentialRow = sqlx::query_as(
        "SELECT c.id, c.user_id, c.passkey, c.prf_enabled_at, u.auth_epoch, u.email
         FROM webauthn_credentials c JOIN users u ON u.id = c.user_id
         WHERE u.webauthn_user_handle = ? AND c.credential_id = ?
           AND u.key_hierarchy = 2 AND u.pending_account_key_id IS NULL",
    )
    .bind(handle.as_bytes().as_slice())
    .bind(cred_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    // 要求したメールアドレスと別のパスキーで、別アカウントにログインさせない。
    if token_hash(&found.email) != pending.expected_email_hash {
        return Err(ApiError::Unauthorized);
    }
    let auth: DiscoverableAuthentication = serde_json::from_str(&auth)
        .map_err(|_| ApiError::internal("challenge の状態を読めませんでした"))?;
    let passkey: Passkey = serde_json::from_str(&found.passkey)
        .map_err(|_| ApiError::internal("パスキーの記録を読めませんでした"))?;
    let result = webauthn
        .finish_discoverable_authentication_v2(&req.credential, auth, &passkey)
        .map_err(|_| ApiError::Unauthorized)?;
    if !result.user_verified()
        || record_assertion(&state, found.user_id, &result).await? != Some(found.id)
    {
        return Err(ApiError::Unauthorized);
    }

    let mut tx = db::begin_write(&state.pool).await?;
    ensure_second_factor_not_locked(&mut tx, found.user_id).await?;
    let res = sqlx::query(
        "UPDATE cli_approval_requests SET user_id = ?, credential_id = ?, auth_epoch = ?
         WHERE id = ? AND approval_token_hash = ? AND expires_at > ? AND user_id IS NULL
           AND EXISTS (SELECT 1 FROM users u JOIN webauthn_credentials c ON c.user_id = u.id
                       WHERE u.id = ? AND c.id = ? AND u.auth_epoch = ? AND u.email = ?
                         AND c.prf_enabled_at IS ?
                         AND u.key_hierarchy = 2 AND u.pending_account_key_id IS NULL)",
    )
    .bind(found.user_id)
    .bind(found.id)
    .bind(found.auth_epoch)
    .bind(id)
    .bind(token)
    .bind(now_ms())
    .bind(found.user_id)
    .bind(found.id)
    .bind(found.auth_epoch)
    .bind(&found.email)
    .bind(found.prf_enabled_at)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() != 1 {
        return Err(ApiError::Gone("login_expired"));
    }
    reset_second_factor_failures(&mut *tx, found.user_id).await?;
    // 正常な承認では、共有の送信元とサーバ全体の失敗枠を消費しない。
    failures.release(&mut tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn deny(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<DenyRequest>,
) -> ApiResult<StatusCode> {
    let result = sqlx::query(
        "DELETE FROM cli_approval_requests
         WHERE approval_token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(token_hash(&req.approval_token))
    .bind(now_ms())
    .execute(&state.pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Gone("login_expired"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct Pending {
    device_name: String,
    expected_email_hash: Vec<u8>,
    last_poll_at: Option<i64>,
    user_id: Option<i64>,
    credential_id: Option<i64>,
    auth_epoch: Option<i64>,
}

#[derive(Serialize)]
struct LoggedIn {
    #[serde(flatten)]
    tokens: TokenResponse,
    account_id: String,
    email: String,
}

pub async fn poll(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PendingRef>,
) -> ApiResult<Response> {
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    let pending: Pending = sqlx::query_as(
        "SELECT device_name, expected_email_hash, last_poll_at, user_id, credential_id, auth_epoch
         FROM cli_approval_requests WHERE id = ? AND poll_secret_hash = ? AND expires_at > ?",
    )
    .bind(&req.pending_login_id)
    .bind(token_hash(&req.poll_secret))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Gone("login_expired"))?;
    let interval = state.settings.pending_login_poll_interval;
    if pending
        .last_poll_at
        .is_some_and(|last| now < last.saturating_add(ttl_ms(interval)))
    {
        return Err(ApiError::SlowDown {
            retry_after_secs: interval.as_secs().max(1),
        });
    }
    let (Some(user), Some(credential), Some(epoch)) =
        (pending.user_id, pending.credential_id, pending.auth_epoch)
    else {
        sqlx::query("UPDATE cli_approval_requests SET last_poll_at = ? WHERE id = ?")
            .bind(now)
            .bind(&req.pending_login_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({"status":"pending"})),
        )
            .into_response());
    };
    let (public_id, email): (Vec<u8>, String) = sqlx::query_as(
        "SELECT u.public_id, u.email FROM users u JOIN webauthn_credentials c ON c.user_id = u.id
         WHERE u.id = ? AND c.id = ? AND u.auth_epoch = ? AND u.key_hierarchy = 2
           AND u.pending_account_key_id IS NULL AND u.public_id IS NOT NULL",
    )
    .bind(user)
    .bind(credential)
    .bind(epoch)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Gone("login_expired"))?;
    if token_hash(&email) != pending.expected_email_hash {
        return Err(ApiError::Gone("login_expired"));
    }
    ensure_second_factor_not_locked(&mut tx, user).await?;
    // ログイン承認を step-up の時刻に流用しない。
    let tokens = insert_session(
        &state,
        &mut *tx,
        user,
        &pending.device_name,
        None,
        LoginInfo::cli_approval(credential),
    )
    .await?;
    sqlx::query("DELETE FROM cli_approval_requests WHERE id = ?")
        .bind(&req.pending_login_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(LoggedIn {
        tokens,
        account_id: URL_SAFE_NO_PAD.encode(public_id),
        email,
    })
    .into_response())
}
