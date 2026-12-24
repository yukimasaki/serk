//! 拡張へのログインと範囲の変更を、WebUI のパスキーの承認で行う（ADR 0014 の 9-4）。
//!
//! 承認前の要求はアカウントに結び付けない。端末（拡張）が要求を作り、解錠済みの WebUI が確認コードで
//! 要求を引き当て、パスキーで承認する。端末はポーリングで拡張用のセッションを受け取る
//! （RFC 8628 のデバイス認可の形。ADR 0021 の CLI のログインと同じ組み立て）。
//!
//! ## route
//!
//! - `POST /auth/extension-approvals/start`：新しい拡張のログインを始める（セッション無し）
//! - `POST /auth/extension-approvals/scope-change`：範囲の変更を始める（拡張用のセッションだけ）
//! - `POST /auth/extension-approvals/lookup`：コードで要求を引く（承認の画面）
//! - `POST /auth/extension-approvals/options`：パスキーの要求のオプションを取り直す
//! - `POST /auth/extension-approvals/approve`：パスキーで承認する
//! - `POST /auth/extension-approvals/deny`：拒否する
//! - `POST /auth/extension-approvals/poll`：端末がセッションを受け取る
//! - `POST /auth/extension-approvals/cancel`：端末が要求を取り消す
//! - `POST /auth/extension-session/shrink`：今のセッションの範囲を、承認なしで縮める（拡張用の
//!   セッションだけ）
//!
//! ## 要求の記録
//!
//! `extension_approval_requests` の 1 行が 1 件の要求で、種類（`kind`）は `login` か
//! `scope_change`。一方の承認を、もう一方や CLI の承認に流用できない（CLI は別のテーブル）。
//!
//! - `requested_vault_ids` は [`ScopeEntry`] の配列の JSON。範囲を固定する前（新しい拡張の
//!   ログインの承認の前）は `generation` を省き、固定したあとは Vault の作成世代を入れる。
//! - `missing_vault_ids` は要求にあったがアカウントに無かった ID の JSON の配列。拡張はこれを
//!   ポリシーの版と一緒に控え、同じ版のあいだは数えない。
//!
//! ## 承認で発行するセッション
//!
//! `kind = 'extension'`、`login_method = 'extension_approval'`、`login_credential_id` は
//! 承認に使ったパスキー。ステップアップの時刻（`second_factor_at`）には流用しない（`NULL`）。
//! 範囲は承認のときの Vault の ID と作成世代で固定し、ポーリングで 1 回だけ発行する。

use std::collections::HashSet;

use axum::Json;
use axum::extract::{FromRef, FromRequestParts, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PublicKeyCredential, RequestChallengeResponse,
};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::auth::{
    AuthUser, KIND_EXTENSION, LOGIN_METHOD_EXTENSION_APPROVAL, TokenResponse, new_token,
    normalize_device_name, normalize_email, token_hash,
};
use crate::api::login::{
    ApprovalOptionsRequest, DenyRequest, OptionsResponse, PendingRef, release_lookup,
    reserve_window, user_code_hash,
};
use crate::api::passkeys::{
    display_code, encode_crockford, ensure_second_factor_not_locked, normalize_code, random_bytes,
    record_assertion, reset_second_factor_failures, webauthn,
};
use crate::api::scope::MAX_SCOPE_VAULTS;
use crate::api::{ClientCredential, SecretJson, SecretJsonResponse, validate_id};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};
use crate::source::ClientSource;

/// 承認のコードの長さ（Crockford の base32、区切りを除く）。
const CODE_LEN: usize = 8;
/// 新しい拡張のログインを始める要求の、サーバ全体の枠。CLI のログインと同じ枠を共有する。
const START_GLOBAL_LIMIT: u32 = 600;
/// 新しい拡張のログインを始める要求の、送り元ごとの枠。
const START_SOURCE_LIMIT: u32 = 30;
/// 承認前の要求を同時に持てる数。
const PENDING_LIMIT: i64 = 4096;

/// 新しい拡張のログイン（最初のログイン、失効のあとのログイン）。
const KIND_LOGIN: &str = "login";
/// 拡張用のセッションの範囲の変更。
const KIND_SCOPE_CHANGE: &str = "scope_change";

/// 承認の画面の route（WebUI の SPA の route）。コードはフラグメントに入れる。
const APPROVAL_PATH: &str = "login/approve?flow=extension";

/// 要求の ID の前置き。
const REQUEST_ID_PREFIX: &str = "serk_ex_";
/// ポーリング用の秘密の前置き。
const POLL_SECRET_PREFIX: &str = "serk_ex_poll_";
/// 承認の画面の操作用のトークンの前置き。
const APPROVAL_TOKEN_PREFIX: &str = "serk_ex_approve_";

// 発行するセッションのトークンの前置き。`api::auth` の `issue_tokens` と同じ値にする（あちらは
// 非公開なので、このファイルからは使えない）。
const ACCESS_TOKEN_PREFIX: &str = "serk_at_";
const REFRESH_TOKEN_PREFIX: &str = "serk_rt_";

fn ttl_ms(duration: std::time::Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

// ---------------------------------------------------------------------------
// 範囲の記録（`requested_vault_ids` の列）
// ---------------------------------------------------------------------------

/// 範囲の Vault 1 件。`generation` は、範囲を固定したときの Vault の作成世代。
///
/// 同じ ID で Vault を作り直したもの（作成世代が違う）を範囲に入れないため、ID だけでなく
/// 作成世代も持つ。固定する前は `generation` を省く。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ScopeEntry {
    vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    generation: Option<i64>,
}

fn encode_entries(entries: &[ScopeEntry]) -> ApiResult<String> {
    serde_json::to_string(entries)
        .map_err(|_| ApiError::internal("範囲の記録を保存できませんでした"))
}

fn decode_entries(raw: &str) -> ApiResult<Vec<ScopeEntry>> {
    serde_json::from_str(raw).map_err(|_| ApiError::internal("範囲の記録を読めませんでした"))
}

fn encode_missing(ids: &[String]) -> ApiResult<String> {
    serde_json::to_string(ids).map_err(|_| ApiError::internal("範囲の記録を保存できませんでした"))
}

fn decode_missing(raw: Option<&str>) -> ApiResult<Vec<String>> {
    match raw {
        Some(raw) => serde_json::from_str(raw)
            .map_err(|_| ApiError::internal("範囲の記録を読めませんでした")),
        None => Ok(Vec::new()),
    }
}

/// 範囲にする Vault の ID の指定を読む。空・書式の誤り・上限超えは 400 `invalid_vault_ids`。
/// 並べ替えて重なりを除く（範囲の記録と比べる順をそろえるため）。
fn normalize_vault_ids(mut ids: Vec<String>) -> ApiResult<Vec<String>> {
    ids.sort();
    ids.dedup();
    if ids.is_empty() || ids.len() > MAX_SCOPE_VAULTS {
        return Err(ApiError::BadRequest("invalid_vault_ids"));
    }
    for id in &ids {
        validate_id(id).map_err(|_| ApiError::BadRequest("invalid_vault_ids"))?;
    }
    Ok(ids)
}

/// 拡張の ID。Chrome の拡張の ID は `[a-p]` の 32 文字だが、要求する側の申告で、守りには
/// 数えない（ADR 0014 の 9-4）ので、ID として使える文字だけを確かめる。あわせて、serk の拡張と
/// して知っている ID（`allowed`）かを確かめる（ADR 0014 の 9-5 の 27。取り違えを早く断るためで、
/// 守りには数えない）。
fn validate_extension_id(id: &str, allowed: &[String]) -> ApiResult<()> {
    validate_id(id).map_err(|_| ApiError::BadRequest("invalid_extension_id"))?;
    if !allowed.iter().any(|a| a == id) {
        return Err(ApiError::BadRequest("unknown_extension_id"));
    }
    Ok(())
}

/// アカウントにある Vault だけで範囲を組む。無い ID は別に返す（アカウントに無い ID を範囲に
/// 入れず、無かった ID として拡張に返す。ADR 0014 の 9-4）。
async fn resolve_scope(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    requested: &[String],
) -> ApiResult<(Vec<ScopeEntry>, Vec<String>)> {
    let mut scope = Vec::with_capacity(requested.len());
    let mut missing = Vec::new();
    for id in requested {
        let generation: Option<i64> =
            sqlx::query_scalar("SELECT generation FROM vaults WHERE user_id = ? AND id = ?")
                .bind(user_id)
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        match generation {
            Some(generation) => scope.push(ScopeEntry {
                vault_id: id.clone(),
                generation: Some(generation),
            }),
            None => missing.push(id.clone()),
        }
    }
    Ok((scope, missing))
}

/// 固定した範囲が、いまも同じ Vault たちを指しているか確かめる。範囲が空・Vault が消えた・
/// 同じ ID で作り直された（作成世代が違う）なら 410 `login_expired`（セッションを発行しない）。
async fn verify_scope(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    scope: &[ScopeEntry],
) -> ApiResult<()> {
    if scope.is_empty() {
        return Err(ApiError::Gone("login_expired"));
    }
    for entry in scope {
        let Some(generation) = entry.generation else {
            return Err(ApiError::Gone("login_expired"));
        };
        let current: Option<i64> =
            sqlx::query_scalar("SELECT generation FROM vaults WHERE user_id = ? AND id = ?")
                .bind(user_id)
                .bind(&entry.vault_id)
                .fetch_optional(&mut *tx)
                .await?;
        if current != Some(generation) {
            return Err(ApiError::Gone("login_expired"));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 試行の枠（`rate_limits`）
// ---------------------------------------------------------------------------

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

/// 枠を取る。`prefix` を鍵の前置きにする。
///
/// 新しい拡張のログインは、CLI のログインと同じ `cli_approval:start` の枠を使う（別々に数えると、
/// 両方を使って倍の回数を試せるため。ADR 0014 の 9-4）。鍵を `cli_approval:` から始めるのは、
/// 期限の切れた枠を `api::login::purge_expired` が消す対象に入れるためでもある。
async fn reserve(
    tx: &mut sqlx::SqliteConnection,
    prefix: &str,
    source: &ClientSource,
    global_limit: u32,
    source_limit: u32,
) -> ApiResult<Reservation> {
    let window = reserve_window(tx, prefix, global_limit).await?;
    let source = if let Some(s) = &source.0 {
        let key = format!("{prefix}:{s}");
        let window = reserve_window(tx, &key, source_limit).await?;
        Some((key, window))
    } else {
        None
    };
    Ok(Reservation {
        global: (prefix.to_owned(), window),
        source,
    })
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
        "cli_approval:extension_invalid_approval",
        source,
        state.settings.approval_lookup_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    tx.commit().await?;
    Err(error)
}

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

/// 承認の画面の URL（コードの無いものと、フラグメントにコードを入れたもの）。コードはクエリでは
/// なくフラグメントに入れる（HTTP の要求に乗らないので、プロキシのアクセスログに残らない）。
fn verification_uris(state: &AppState, user_code: &str) -> ApiResult<(String, String)> {
    let mut url = state
        .settings
        .webauthn
        .as_ref()
        .and_then(|w| w.origin.join(APPROVAL_PATH).ok())
        .ok_or_else(|| ApiError::internal("承認画面の URL を作れませんでした"))?;
    let plain = url.to_string();
    url.set_fragment(Some(&format!("code={user_code}")));
    Ok((plain, url.to_string()))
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

/// 認証してもしなくてもよい route のための、任意の認証ユーザー。
///
/// トークンが無い・無効・その route に使えない（拡張用のセッションなど）ときは `None` にして、
/// 401 にはしない。照会はログインしていなくても開ける画面（ADR 0014 の 9-4）から呼ばれる。
pub struct OptionalAuthUser(Option<AuthUser>);

impl<S> FromRequestParts<S> for OptionalAuthUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(AuthUser::from_request_parts(parts, state).await.ok()))
    }
}

/// 承認前の要求の共通の欄。
struct NewRequest<'a> {
    kind: &'a str,
    expected_email_hash: Option<&'a [u8]>,
    device_name: &'a str,
    extension_id: &'a str,
    requested_vault_ids: &'a str,
    source_session_id: Option<&'a str>,
    source_credential_id: Option<i64>,
    missing_vault_ids: Option<&'a str>,
    now: i64,
    expires_at: i64,
}

/// 承認前の要求を 1 件作る。コードは全体で一意にする（重なったら作り直す）。
/// 返すのは（要求の ID、ポーリング用の秘密、表示するコード）。
async fn insert_request(
    tx: &mut sqlx::SqliteConnection,
    request: NewRequest<'_>,
) -> ApiResult<(String, Zeroizing<String>, Zeroizing<String>)> {
    let id = new_token(REQUEST_ID_PREFIX)?.to_string();
    let poll_secret = new_token(POLL_SECRET_PREFIX)?;
    let poll_secret_hash = token_hash(&poll_secret);
    let code = loop {
        let mut bytes = Zeroizing::new([0u8; 5]);
        getrandom::getrandom(&mut *bytes)
            .map_err(|_| ApiError::internal("乱数を取得できませんでした"))?;
        let code = encode_crockford(bytes.as_slice());
        let inserted = sqlx::query(
            "INSERT INTO extension_approval_requests
             (id, kind, poll_secret_hash, user_code_hash, expected_email_hash, device_name,
              extension_id, requested_vault_ids, source_session_id, source_credential_id,
              created_at, expires_at, missing_vault_ids)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(user_code_hash) DO NOTHING",
        )
        .bind(&id)
        .bind(request.kind)
        .bind(&poll_secret_hash)
        .bind(user_code_hash(&code))
        .bind(request.expected_email_hash)
        .bind(request.device_name)
        .bind(request.extension_id)
        .bind(request.requested_vault_ids)
        .bind(request.source_session_id)
        .bind(request.source_credential_id)
        .bind(request.now)
        .bind(request.expires_at)
        .bind(request.missing_vault_ids)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 1 {
            break code;
        }
    };
    Ok((id, poll_secret, display_code(&code)))
}

/// 期限の切れた要求を消す（要求を作るときにも消す。定期処理の `api::login::purge_expired` も
/// 同じ条件で消す）。
async fn purge_expired(tx: &mut sqlx::SqliteConnection, now: i64) -> ApiResult<()> {
    sqlx::query("DELETE FROM extension_approval_requests WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 新しい拡張のログインを始める（POST /auth/extension-approvals/start）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct StartRequest {
    pub email: String,
    pub device_name: String,
    pub extension_id: String,
    pub vault_ids: Vec<String>,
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
    /// ポーリングの間隔（秒）。
    pub interval: u64,
}

/// 新しい拡張のログインを始める。
///
/// アカウントや Vault があるかどうかは、応答で一切分けさせない（同じ形を返し、アカウントの行は
/// 読まない。ADR 0014 の 9-4）。要求の数は CLI のログインと合算して絞る。
pub async fn start(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<StartRequest>,
) -> ApiResult<SecretJsonResponse<Started>> {
    webauthn(&state)?;
    let expected_email_hash = token_hash(&normalize_email(&req.email)?);
    let device_name = normalize_device_name(&req.device_name);
    validate_extension_id(&req.extension_id, &state.settings.allowed_extension_ids)?;
    let requested = normalize_vault_ids(req.vault_ids)?;
    let entries: Vec<ScopeEntry> = requested
        .into_iter()
        .map(|vault_id| ScopeEntry {
            vault_id,
            generation: None,
        })
        .collect();
    let requested_vault_ids = encode_entries(&entries)?;

    let mut tx = db::begin_write(&state.pool).await?;
    // CLI のログインと同じ鍵にする（`api::cli_approval` の `cli_approval:start`）。
    reserve(
        &mut tx,
        "cli_approval:start",
        &source,
        START_GLOBAL_LIMIT,
        START_SOURCE_LIMIT,
    )
    .await?;
    let now = now_ms();
    purge_expired(&mut tx, now).await?;
    let live: i64 =
        sqlx::query_scalar("SELECT count(*) FROM extension_approval_requests WHERE expires_at > ?")
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
    if live >= PENDING_LIMIT {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 60,
        });
    }
    let expires_at = now.saturating_add(ttl_ms(state.settings.pending_login_ttl));
    let (id, poll_secret, user_code) = insert_request(
        &mut tx,
        NewRequest {
            kind: KIND_LOGIN,
            expected_email_hash: Some(&expected_email_hash),
            device_name: &device_name,
            extension_id: &req.extension_id,
            requested_vault_ids: &requested_vault_ids,
            source_session_id: None,
            source_credential_id: None,
            missing_vault_ids: None,
            now,
            expires_at,
        },
    )
    .await?;
    tx.commit().await?;

    let (verification_uri, verification_uri_complete) = verification_uris(&state, &user_code)?;
    Ok(SecretJsonResponse(Started {
        pending_login_id: id,
        poll_secret,
        user_code,
        device_name,
        verification_uri,
        verification_uri_complete,
        expires_at,
        interval: state.settings.pending_login_poll_interval.as_secs().max(1),
    }))
}

// ---------------------------------------------------------------------------
// 範囲の変更を始める（POST /auth/extension-approvals/scope-change）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ScopeChangeRequest {
    pub extension_id: String,
    pub vault_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct ScopeChangeStarted {
    pub status: &'static str,
    #[serde(flatten)]
    pub started: Started,
    /// 承認の対象になる実際の範囲（アカウントにあり、作成世代を固定した Vault）。
    pub vault_ids: Vec<String>,
    /// 要求のうちアカウントに無かった ID。
    pub missing_vault_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct ScopeUnchanged {
    pub status: &'static str,
    /// いまの範囲（変えない）。
    pub vault_ids: Vec<String>,
    pub missing_vault_ids: Vec<String>,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum ScopeChangeResponse {
    Pending(ScopeChangeStarted),
    Unchanged(ScopeUnchanged),
}

/// 範囲の変更を始める。拡張用のセッションでだけ呼べる（普通のセッションと CLI の承認の
/// セッションは 403。ADR 0014 の 9-4）。
///
/// 範囲は、このアカウントにある Vault の ID と作成世代で固定する。アカウントに無い ID は範囲
/// に入れず、無かった ID として返す。無い ID を除いて範囲が変わらないなら、要求を作らずに
/// そう返す（承認を求めない）。
pub async fn scope_change(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<ScopeChangeRequest>,
) -> ApiResult<SecretJsonResponse<ScopeChangeResponse>> {
    if user.scope.is_none() {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    webauthn(&state)?;
    validate_extension_id(&req.extension_id, &state.settings.allowed_extension_ids)?;
    let requested = normalize_vault_ids(req.vault_ids)?;

    let mut tx = user.begin_write(&state).await?;
    let now = now_ms();
    purge_expired(&mut tx, now).await?;
    // 端末名はセッションの記録から取る（要求する側の申告を使わない）。
    let session: Option<(String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT device_name, login_credential_id, created_at FROM sessions
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(&user.session_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((device_name, source_credential_id, _session_created_at)) = session else {
        return Err(ApiError::Unauthorized);
    };
    let (scope, missing) = resolve_scope(&mut tx, user.user_id, &requested).await?;
    let current: Vec<(String, i64)> = sqlx::query_as(
        "SELECT vault_id, generation FROM session_vault_scopes WHERE session_id = ? ORDER BY vault_id",
    )
    .bind(&user.session_id)
    .fetch_all(&mut *tx)
    .await?;
    let unchanged = scope.len() == current.len()
        && scope.iter().zip(&current).all(|(entry, (id, generation))| {
            &entry.vault_id == id && entry.generation == Some(*generation)
        });
    if unchanged {
        tx.commit().await?;
        return Ok(SecretJsonResponse(ScopeChangeResponse::Unchanged(
            ScopeUnchanged {
                status: "unchanged",
                vault_ids: current.into_iter().map(|(id, _)| id).collect(),
                missing_vault_ids: missing,
            },
        )));
    }
    if scope.is_empty() {
        return Err(ApiError::BadRequest("empty_scope"));
    }
    // 1 つのセッションで同時に待てる要求は 1 件にする（まだトークンを渡していない古い要求を消す）。
    // 発行済みかは issued_at で見る（issued_session_id はセッションを消すと NULL に戻るため）。
    sqlx::query(
        "DELETE FROM extension_approval_requests
         WHERE source_session_id = ? AND issued_at IS NULL",
    )
    .bind(&user.session_id)
    .execute(&mut *tx)
    .await?;
    let requested_vault_ids = encode_entries(&scope)?;
    let missing_vault_ids = encode_missing(&missing)?;
    let expires_at = now.saturating_add(ttl_ms(state.settings.pending_login_ttl));
    let (id, poll_secret, user_code) = insert_request(
        &mut tx,
        NewRequest {
            kind: KIND_SCOPE_CHANGE,
            expected_email_hash: None,
            device_name: &device_name,
            extension_id: &req.extension_id,
            requested_vault_ids: &requested_vault_ids,
            source_session_id: Some(&user.session_id),
            source_credential_id,
            missing_vault_ids: Some(&missing_vault_ids),
            now,
            expires_at,
        },
    )
    .await?;
    tx.commit().await?;

    let (verification_uri, verification_uri_complete) = verification_uris(&state, &user_code)?;
    Ok(SecretJsonResponse(ScopeChangeResponse::Pending(
        ScopeChangeStarted {
            status: "pending",
            started: Started {
                pending_login_id: id,
                poll_secret,
                user_code,
                device_name,
                verification_uri,
                verification_uri_complete,
                expires_at,
                interval: state.settings.pending_login_poll_interval.as_secs().max(1),
            },
            vault_ids: scope.into_iter().map(|entry| entry.vault_id).collect(),
            missing_vault_ids: missing,
        },
    )))
}

// ---------------------------------------------------------------------------
// 今のセッションの範囲を縮める（POST /auth/extension-session/shrink）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ShrinkRequest {
    /// 範囲に残す Vault の ID。
    pub keep_vault_ids: Vec<String>,
}

#[derive(Serialize)]
pub struct Shrunk {
    /// 縮めたあとの範囲。
    pub vault_ids: Vec<String>,
}

/// 今の拡張用のセッションの範囲（`session_vault_scopes` テーブル）から、`keep_vault_ids` に無い
/// Vault を外す。承認は求めない。拡張用のセッションでだけ呼べる（ほかのセッションは 403）。
///
/// 範囲の行には DELETE だけを書く。INSERT と UPDATE を書かないので、Vault を足すことも、作成世代を
/// 新しくすることもできない（ADR 0014 の 9-4「範囲をあとから広げる操作は作らない」）。範囲に無い ID は
/// 無視する。1 つも残らないなら、何も変えずに 400 `empty_scope`。何度送っても同じ結果になる。
///
/// 1 件以上を外したときは、外した Vault を含む範囲があとから使われないよう、同じトランザクションで
/// 次もする。1 件も外さなければ、どちらも変えない（承認を待っている要求を残す）。
///
/// - このセッションから始めた、まだセッションを発行していない要求を消す
/// - このセッションを置き換える、最初の要求の前のセッションを失効させる
pub async fn shrink(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<ShrinkRequest>,
) -> ApiResult<Json<Shrunk>> {
    if user.scope.is_none() {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    let keep = normalize_vault_ids(req.keep_vault_ids)?;

    let mut tx = user.begin_write(&state).await?;
    let current: Vec<String> = sqlx::query_scalar(
        "SELECT vault_id FROM session_vault_scopes WHERE session_id = ? ORDER BY vault_id",
    )
    .bind(&user.session_id)
    .fetch_all(&mut *tx)
    .await?;
    let (kept, dropped): (Vec<String>, Vec<String>) =
        current.into_iter().partition(|id| keep.contains(id));
    if kept.is_empty() {
        return Err(ApiError::BadRequest("empty_scope"));
    }
    if dropped.is_empty() {
        return Ok(Json(Shrunk { vault_ids: kept }));
    }
    for vault_id in &dropped {
        sqlx::query("DELETE FROM session_vault_scopes WHERE session_id = ? AND vault_id = ?")
            .bind(&user.session_id)
            .bind(vault_id)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query(
        "DELETE FROM extension_approval_requests
         WHERE source_session_id = ? AND issued_at IS NULL",
    )
    .bind(&user.session_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sessions SET revoked_at = ?
         WHERE replaces_session_id = ? AND user_id = ? AND pending_confirm_expires_at IS NOT NULL
           AND revoked_at IS NULL",
    )
    .bind(now_ms())
    .bind(&user.session_id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(Shrunk { vault_ids: kept }))
}

// ---------------------------------------------------------------------------
// 承認の画面：照会（POST /auth/extension-approvals/lookup）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LookupRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub user_code: Zeroizing<String>,
}

#[derive(Serialize)]
pub struct Lookup {
    /// 承認と拒否に使う操作用のトークン（照会ごとに作り直す）。
    pub approval_token: Zeroizing<String>,
    /// `login`（新しい拡張のログイン）か `scope_change`（範囲の変更）。
    pub kind: String,
    pub device_name: String,
    /// 拡張の ID。要求する側の申告で、確認はしていない。
    pub extension_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// 要求にあった Vault の ID。
    pub vault_ids: Vec<String>,
    /// アカウントに無かった ID（範囲の変更では要求のときに、ログインでは要求したアカウント本人の
    /// 通常のセッションで照会したときに分かる）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub missing_vault_ids: Option<Vec<String>>,
    /// いまの範囲（範囲の変更のとき。増える・外れる・変わらないを画面で分けるため）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_vault_ids: Option<Vec<String>>,
    /// 要求元のセッションを作った時刻（範囲の変更のとき）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_created_at: Option<i64>,
    pub options: RequestChallengeResponse,
}

#[derive(sqlx::FromRow)]
struct LookupRow {
    kind: String,
    expected_email_hash: Option<Vec<u8>>,
    device_name: String,
    extension_id: String,
    requested_vault_ids: String,
    source_session_id: Option<String>,
    created_at: i64,
    expires_at: i64,
    missing_vault_ids: Option<String>,
}

/// 確認コードで要求を引く。見つかれば、パスキーの要求のオプションと操作用のトークンを返す。
/// 見つからなければ 404（失敗として枠を消費する）。
///
/// ログインの要求では、要求したメールアドレスのアカウント本人の通常のセッションで引いたときだけ、
/// アカウントにある Vault と無い Vault を分けて返す（承認の画面で、無い Vault を確かめられるように）。
/// 匿名・別アカウント・拡張用のセッションでは分けない（アカウントや Vault の有無を漏らさない。
/// ADR 0014 の 9-4）。
pub async fn lookup(
    State(state): State<AppState>,
    source: ClientSource,
    auth_user: OptionalAuthUser,
    SecretJson(req): SecretJson<LookupRequest>,
) -> ApiResult<SecretJsonResponse<Lookup>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let reservation = reserve(
        &mut tx,
        "cli_approval:extension_lookup",
        &source,
        state.settings.approval_lookup_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    let Some(code) = normalize_code(&req.user_code, CODE_LEN) else {
        tx.commit().await?;
        return Err(ApiError::NotFound);
    };
    let token = new_token(APPROVAL_TOKEN_PREFIX)?;
    let (options, auth) = challenge(&state)?;
    let now = now_ms();
    let found: Option<LookupRow> = sqlx::query_as(
        "UPDATE extension_approval_requests
         SET approval_token_hash = ?, challenge_state = ?, challenge_expires_at = ?
         WHERE user_code_hash = ? AND expires_at > ? AND user_id IS NULL
         RETURNING kind, expected_email_hash, device_name, extension_id, requested_vault_ids,
                   source_session_id, created_at, expires_at, missing_vault_ids",
    )
    .bind(token_hash(&token))
    .bind(auth)
    .bind(now.saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .bind(user_code_hash(&code))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(found) = found else {
        tx.commit().await?;
        return Err(ApiError::NotFound);
    };
    let (current_vault_ids, session_created_at) = match &found.source_session_id {
        Some(session_id) => {
            let ids: Vec<String> = sqlx::query_scalar(
                "SELECT vault_id FROM session_vault_scopes WHERE session_id = ? ORDER BY vault_id",
            )
            .bind(session_id)
            .fetch_all(&mut *tx)
            .await?;
            let created: Option<i64> =
                sqlx::query_scalar("SELECT created_at FROM sessions WHERE id = ?")
                    .bind(session_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            (Some(ids), created)
        }
        None => (None, None),
    };
    let mut vault_ids: Vec<String> = decode_entries(&found.requested_vault_ids)?
        .into_iter()
        .map(|entry| entry.vault_id)
        .collect();
    let mut missing_vault_ids = match &found.missing_vault_ids {
        Some(raw) => Some(decode_missing(Some(raw))?),
        None => None,
    };
    // ログインの要求は、要求したアカウント本人の通常のセッションで引いたときだけ分ける。
    if found.kind == KIND_LOGIN
        && let Some(user) = &auth_user.0
        && user.scope.is_none()
        && !user.cli_approval
    {
        let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
            .bind(user.user_id)
            .fetch_optional(&mut *tx)
            .await?;
        // 付加情報を作るだけの比較なので、正規化の失敗は「一致しない」に倒す（照会を 400 にしない）。
        // ハッシュは総当たりできるので、比べるときは差異の位置で時間が変わらない方法にする。
        let same_account = match &email {
            Some(email) => normalize_email(email).ok().is_some_and(|email| {
                found
                    .expected_email_hash
                    .as_deref()
                    .is_some_and(|expected| bool::from(token_hash(&email).ct_eq(expected)))
            }),
            None => false,
        };
        if same_account {
            let present: HashSet<String> =
                sqlx::query_scalar("SELECT id FROM vaults WHERE user_id = ?")
                    .bind(user.user_id)
                    .fetch_all(&mut *tx)
                    .await?
                    .into_iter()
                    .collect();
            let (kept, gone): (Vec<String>, Vec<String>) =
                vault_ids.into_iter().partition(|id| present.contains(id));
            vault_ids = kept;
            // 空のときは匿名の応答と同じくキーを出さない（`skip_serializing_if` は中身を見ない）。
            missing_vault_ids = (!gone.is_empty()).then_some(gone);
        }
    }
    reservation.release(&mut tx).await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(Lookup {
        approval_token: token,
        kind: found.kind,
        device_name: found.device_name,
        extension_id: found.extension_id,
        created_at: found.created_at,
        expires_at: found.expires_at,
        vault_ids,
        missing_vault_ids,
        current_vault_ids,
        session_created_at,
        options,
    }))
}

// ---------------------------------------------------------------------------
// 承認の画面：オプションの取り直し（POST /auth/extension-approvals/options）
// ---------------------------------------------------------------------------

/// 照会で出した操作用のトークンで、パスキーの要求のオプションを作り直す（確かめに失敗した
/// あとの再試行。照会の枠では数えない）。
pub async fn options(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<ApprovalOptionsRequest>,
) -> ApiResult<Json<OptionsResponse>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let token = token_hash(&req.approval_token);
    let now = now_ms();
    let id: Option<String> = sqlx::query_scalar(
        "SELECT id FROM extension_approval_requests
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
        "cli_approval:extension_options",
        &source,
        START_GLOBAL_LIMIT,
        START_SOURCE_LIMIT,
    )
    .await?;
    let (options, auth) = challenge(&state)?;
    sqlx::query(
        "UPDATE extension_approval_requests SET challenge_state = ?, challenge_expires_at = ?
         WHERE id = ?",
    )
    .bind(auth)
    .bind(now.saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(OptionsResponse { options }))
}

// ---------------------------------------------------------------------------
// 承認の画面：承認（POST /auth/extension-approvals/approve）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct Approve {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub approval_token: Zeroizing<String>,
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
struct PendingApproval {
    id: String,
    kind: String,
    expected_email_hash: Option<Vec<u8>>,
    requested_vault_ids: String,
    source_session_id: Option<String>,
    challenge_state: Option<String>,
    challenge_expires_at: Option<i64>,
}

/// パスキーで承認する。新しい拡張のログインでは、要求したメールアドレスのアカウントの
/// パスキーでだけ承認でき、範囲（アカウントにある Vault だけ）が空なら承認しない（400
/// `empty_scope`）。範囲の変更では、要求元のセッションと同じアカウントのパスキーでだけ承認できる。
/// 合わなければ 401。
pub async fn approve(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<Approve>,
) -> ApiResult<StatusCode> {
    let webauthn = webauthn(&state)?;
    let token = token_hash(&req.approval_token);
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    let pending: Option<PendingApproval> = sqlx::query_as(
        "SELECT id, kind, expected_email_hash, requested_vault_ids, source_session_id,
                challenge_state, challenge_expires_at
         FROM extension_approval_requests
         WHERE approval_token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(&token)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(pending) = pending else {
        return reject_approval(tx, &state, &source, ApiError::NotFound).await;
    };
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
        "cli_approval:extension_approve",
        &source,
        state.settings.passkey_unlock_failures_per_minute,
        state.settings.approval_lookup_failures_per_source,
    )
    .await?;
    let id = pending.id.clone();
    // challenge を使えるのはこの要求だけ。後続の照会が approval token を変えたら承認できない。
    sqlx::query(
        "UPDATE extension_approval_requests SET challenge_state = NULL, challenge_expires_at = NULL
         WHERE id = ?",
    )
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
    if pending.kind == KIND_LOGIN {
        // 要求したメールアドレスと別のパスキーで、別アカウントにログインさせない。
        if pending.expected_email_hash.as_deref() != Some(token_hash(&found.email).as_slice()) {
            return Err(ApiError::Unauthorized);
        }
    } else {
        // 範囲の変更は、要求元のセッションと同じアカウントのパスキーでだけ承認できる。
        let source_user: Option<i64> =
            sqlx::query_scalar("SELECT user_id FROM sessions WHERE id = ? AND revoked_at IS NULL")
                .bind(pending.source_session_id.as_deref())
                .fetch_optional(&state.pool)
                .await?;
        if source_user != Some(found.user_id) {
            return Err(ApiError::Unauthorized);
        }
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
    let updated = if pending.kind == KIND_LOGIN {
        let requested: Vec<String> = decode_entries(&pending.requested_vault_ids)?
            .into_iter()
            .map(|entry| entry.vault_id)
            .collect();
        let (scope, missing) = resolve_scope(&mut tx, found.user_id, &requested).await?;
        // 範囲が空なら承認できない（拡張に渡す Vault が無い）。
        if scope.is_empty() {
            return Err(ApiError::BadRequest("empty_scope"));
        }
        let scope_json = encode_entries(&scope)?;
        let missing_json = encode_missing(&missing)?;
        sqlx::query(
            "UPDATE extension_approval_requests
             SET user_id = ?, credential_id = ?, auth_epoch = ?, requested_vault_ids = ?,
                 missing_vault_ids = ?
             WHERE id = ? AND approval_token_hash = ? AND expires_at > ? AND user_id IS NULL
               AND kind = 'login'
               AND EXISTS (SELECT 1 FROM users u JOIN webauthn_credentials c ON c.user_id = u.id
                           WHERE u.id = ? AND c.id = ? AND u.auth_epoch = ? AND u.email = ?
                             AND c.prf_enabled_at IS ? AND u.key_hierarchy = 2
                             AND u.pending_account_key_id IS NULL)",
        )
        .bind(found.user_id)
        .bind(found.id)
        .bind(found.auth_epoch)
        .bind(&scope_json)
        .bind(&missing_json)
        .bind(&id)
        .bind(&token)
        .bind(now_ms())
        .bind(found.user_id)
        .bind(found.id)
        .bind(found.auth_epoch)
        .bind(&found.email)
        .bind(found.prf_enabled_at)
        .execute(&mut *tx)
        .await?
    } else {
        let scope = decode_entries(&pending.requested_vault_ids)?;
        // 範囲を固定したあとに Vault が消えた・作り直されたら承認しない。
        verify_scope(&mut tx, found.user_id, &scope).await?;
        sqlx::query(
            "UPDATE extension_approval_requests
             SET user_id = ?, credential_id = ?, auth_epoch = ?
             WHERE id = ? AND approval_token_hash = ? AND expires_at > ? AND user_id IS NULL
               AND kind = 'scope_change'
               AND EXISTS (SELECT 1 FROM sessions s
                           WHERE s.id = ? AND s.user_id = ? AND s.revoked_at IS NULL)
               AND EXISTS (SELECT 1 FROM users u JOIN webauthn_credentials c ON c.user_id = u.id
                           WHERE u.id = ? AND c.id = ? AND u.auth_epoch = ?
                             AND u.key_hierarchy = 2 AND u.pending_account_key_id IS NULL)",
        )
        .bind(found.user_id)
        .bind(found.id)
        .bind(found.auth_epoch)
        .bind(&id)
        .bind(&token)
        .bind(now_ms())
        .bind(pending.source_session_id.as_deref())
        .bind(found.user_id)
        .bind(found.user_id)
        .bind(found.id)
        .bind(found.auth_epoch)
        .execute(&mut *tx)
        .await?
    };
    if updated.rows_affected() != 1 {
        return Err(ApiError::Gone("login_expired"));
    }
    reset_second_factor_failures(&mut *tx, found.user_id).await?;
    // 正常な承認では、共有の送信元とサーバ全体の失敗枠を消費しない。
    failures.release(&mut tx).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 承認の画面：拒否（POST /auth/extension-approvals/deny）
// ---------------------------------------------------------------------------

/// 承認前の要求を消す（204）。引いたあとで承認された・切れたなら 409 `login_not_pending`。
pub async fn deny(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<DenyRequest>,
) -> ApiResult<StatusCode> {
    let result = sqlx::query(
        "DELETE FROM extension_approval_requests
         WHERE approval_token_hash = ? AND expires_at > ? AND user_id IS NULL",
    )
    .bind(token_hash(&req.approval_token))
    .bind(now_ms())
    .execute(&state.pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Conflict("login_not_pending"));
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 端末：ポーリング（POST /auth/extension-approvals/poll）
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
struct PendingPoll {
    id: String,
    kind: String,
    device_name: String,
    requested_vault_ids: String,
    missing_vault_ids: Option<String>,
    source_session_id: Option<String>,
    last_poll_at: Option<i64>,
    user_id: Option<i64>,
    credential_id: Option<i64>,
    auth_epoch: Option<i64>,
    issued_session_id: Option<String>,
    issued_at: Option<i64>,
}

#[derive(Serialize)]
struct Issued {
    #[serde(flatten)]
    tokens: TokenResponse,
    account_id: String,
    email: String,
    /// 発行したセッションの範囲。
    vault_ids: Vec<String>,
    missing_vault_ids: Vec<String>,
    /// 復旧キーを使った記録（`users.recovery_used_at`・`users.recovery_used_device`。ADR 0018 の 6）。
    /// `GET /account` の `AccountInfo` と同じカラム。
    recovery_used_at: Option<i64>,
    recovery_used_device: Option<String>,
}

/// 発行するセッションのトークンを作る（`api::auth` の `issue_tokens` と同じ形。あちらは非公開）。
fn issue_tokens(state: &AppState, session_id: String) -> ApiResult<TokenResponse> {
    let now = now_ms();
    Ok(TokenResponse {
        session_id,
        token_type: "Bearer",
        access_token: new_token(ACCESS_TOKEN_PREFIX)?,
        access_expires_at: now.saturating_add(ttl_ms(state.settings.access_token_ttl)),
        refresh_token: new_token(REFRESH_TOKEN_PREFIX)?,
        refresh_expires_at: now.saturating_add(ttl_ms(state.settings.refresh_token_ttl)),
    })
}

/// 承認されていれば拡張用のセッションを発行して 200、まだなら 202 `{"status":"pending"}`。
/// 切れた・拒否された・取り消された・`poll_secret` が違うなら 410 `login_expired`。
/// 発行したあとの 2 回目は 409 `already_issued`（トークンは 1 回しか渡さない）。
///
/// 承認のあとでも、承認に使ったパスキー・要求元のセッション（範囲の変更）・アカウントの認証の
/// 鍵の世代・範囲の Vault の作成世代が変わっていれば発行しない（ADR 0014 の 9-4・9-5 の 14）。
pub async fn poll(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PendingRef>,
) -> ApiResult<Response> {
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    let pending: PendingPoll = sqlx::query_as(
        "SELECT id, kind, device_name, requested_vault_ids, missing_vault_ids, source_session_id,
                last_poll_at, user_id, credential_id, auth_epoch, issued_session_id, issued_at
         FROM extension_approval_requests
         WHERE id = ? AND poll_secret_hash = ? AND expires_at > ?",
    )
    .bind(&req.pending_login_id)
    .bind(token_hash(&req.poll_secret))
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Gone("login_expired"))?;
    // 発行済みかは issued_at で決める（issued_session_id はセッションを消すと NULL に戻るため）。
    if pending.issued_at.is_some() || pending.issued_session_id.is_some() {
        return Err(ApiError::Conflict("already_issued"));
    }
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
        sqlx::query("UPDATE extension_approval_requests SET last_poll_at = ? WHERE id = ?")
            .bind(now)
            .bind(&pending.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "status": "pending" })),
        )
            .into_response());
    };
    // 承認に使ったパスキーが、承認のあとに消されていれば発行しない（ADR 0017 の 4）。
    let credential_alive: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?")
            .bind(credential)
            .bind(user)
            .fetch_optional(&mut *tx)
            .await?;
    if credential_alive.is_none() {
        return Err(ApiError::Gone("login_expired"));
    }
    // パスワードが変わっていれば、承認のときの世代と違う。
    let current_epoch: Option<i64> = sqlx::query_scalar(
        "SELECT auth_epoch FROM users
         WHERE id = ? AND key_hierarchy = 2 AND pending_account_key_id IS NULL",
    )
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?;
    if current_epoch != Some(epoch) {
        return Err(ApiError::Gone("login_expired"));
    }
    // 範囲の変更では、要求元のセッションが失効していたら発行しない。
    if pending.kind == KIND_SCOPE_CHANGE {
        let source_alive: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
        )
        .bind(pending.source_session_id.as_deref())
        .bind(user)
        .fetch_optional(&mut *tx)
        .await?;
        if source_alive.is_none() {
            return Err(ApiError::Gone("login_expired"));
        }
    }
    ensure_second_factor_not_locked(&mut tx, user).await?;
    let scope = decode_entries(&pending.requested_vault_ids)?;
    verify_scope(&mut tx, user, &scope).await?;
    let (public_id, email, recovery_used_at, recovery_used_device): (
        Vec<u8>,
        String,
        Option<i64>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT public_id, email, recovery_used_at, recovery_used_device
         FROM users WHERE id = ? AND public_id IS NOT NULL",
    )
    .bind(user)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(ApiError::Gone("login_expired"))?;

    let session_id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let tokens = issue_tokens(&state, session_id.clone())?;
    // 新しいセッションは、最初の要求を受け取るまで確定しない（ADR 0014 の 9-4）。最初の要求の
    // トランザクションで、範囲の変更なら置き換える古いセッションを失効させる（`api::auth` の
    // `confirm_pending_extension_session`）。期限は承認前の要求と同じ短い期限。
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_name, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at,
                               kind, second_factor_at, login_method, login_credential_id,
                               pending_confirm_expires_at, replaces_session_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(user)
    .bind(&pending.device_name)
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(now)
    .bind(KIND_EXTENSION)
    .bind(LOGIN_METHOD_EXTENSION_APPROVAL)
    .bind(credential)
    .bind(now.saturating_add(ttl_ms(state.settings.pending_login_ttl)))
    .bind(pending.source_session_id.as_deref())
    .execute(&mut *tx)
    .await?;
    for entry in &scope {
        let generation = entry.generation.ok_or(ApiError::Gone("login_expired"))?;
        sqlx::query(
            "INSERT INTO session_vault_scopes (session_id, vault_id, generation) VALUES (?, ?, ?)",
        )
        .bind(&session_id)
        .bind(&entry.vault_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
    }
    let issued = sqlx::query(
        "UPDATE extension_approval_requests SET issued_session_id = ?, issued_at = ?
         WHERE id = ? AND issued_at IS NULL",
    )
    .bind(&session_id)
    .bind(now)
    .bind(&pending.id)
    .execute(&mut *tx)
    .await?;
    if issued.rows_affected() != 1 {
        return Err(ApiError::Conflict("already_issued"));
    }
    tx.commit().await?;
    Ok(SecretJsonResponse(Issued {
        tokens,
        account_id: URL_SAFE_NO_PAD.encode(public_id),
        email,
        vault_ids: scope.into_iter().map(|entry| entry.vault_id).collect(),
        missing_vault_ids: decode_missing(pending.missing_vault_ids.as_deref())?,
        recovery_used_at,
        recovery_used_device,
    })
    .into_response())
}

// ---------------------------------------------------------------------------
// 端末：取り消し（POST /auth/extension-approvals/cancel）
// ---------------------------------------------------------------------------

/// 端末が待っている要求を取り消す（204）。まだトークンを渡していない要求だけを消す
/// （発行済みかは issued_at で見る。issued_session_id はセッションを消すと NULL に戻るため）。
/// 見つからなければ 410 `login_expired`。
pub async fn cancel(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PendingRef>,
) -> ApiResult<StatusCode> {
    let result = sqlx::query(
        "DELETE FROM extension_approval_requests
         WHERE id = ? AND poll_secret_hash = ? AND issued_at IS NULL",
    )
    .bind(&req.pending_login_id)
    .bind(token_hash(&req.poll_secret))
    .execute(&state.pool)
    .await?;
    if result.rows_affected() != 1 {
        return Err(ApiError::Gone("login_expired"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTENSION_ID: &str = crate::config::Settings::DEFAULT_EXTENSION_ID;

    fn source() -> ClientSource {
        ClientSource(Some("192.0.2.1".to_owned()))
    }

    #[test]
    fn vault_ids_are_sorted_deduplicated_and_checked() {
        assert_eq!(
            normalize_vault_ids(vec!["b".into(), "a".into(), "b".into()]).unwrap(),
            vec!["a".to_owned(), "b".to_owned()]
        );
        for bad in [
            Vec::new(),
            vec![String::new()],
            vec!["a/b".into()],
            (0..=MAX_SCOPE_VAULTS).map(|i| format!("v{i}")).collect(),
        ] {
            assert!(normalize_vault_ids(bad).is_err());
        }
    }

    #[test]
    fn scope_entries_round_trip_with_and_without_a_generation() {
        let entries = vec![
            ScopeEntry {
                vault_id: "a".into(),
                generation: Some(3),
            },
            ScopeEntry {
                vault_id: "b".into(),
                generation: None,
            },
        ];
        let raw = encode_entries(&entries).unwrap();
        assert_eq!(decode_entries(&raw).unwrap(), entries);
        assert!(decode_entries("not json").is_err());
    }

    /// アカウントが無くても要求を作り、CLI のログインと同じ枠を使う（片方だけ数えて倍の
    /// 回数を試せないようにする）。
    #[tokio::test]
    async fn start_creates_a_request_without_an_account_and_shares_the_cli_rate_limit() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        let state = AppState::new(pool.clone(), crate::config::Settings::for_tests())
            .await
            .unwrap();
        let started = start(
            State(state),
            source(),
            SecretJson(StartRequest {
                email: "nobody@example.com".into(),
                device_name: "test".into(),
                extension_id: EXTENSION_ID.into(),
                vault_ids: vec!["v1".into()],
            }),
        )
        .await
        .unwrap();
        assert!(!started.0.user_code.is_empty());
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM extension_approval_requests")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, 1);
        let keys: Vec<String> = sqlx::query_scalar("SELECT key FROM rate_limits ORDER BY key")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(
            keys.iter().any(|key| key == "cli_approval:start"),
            "{keys:?}"
        );
        assert!(
            keys.iter()
                .any(|key| key.starts_with("cli_approval:start:")),
            "{keys:?}"
        );
    }

    /// 範囲の変更は、範囲を持つ拡張用のセッションだけで始められる。
    #[tokio::test]
    async fn scope_change_is_refused_for_sessions_without_a_scope() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        let state = AppState::new(pool, crate::config::Settings::for_tests())
            .await
            .unwrap();
        let user = AuthUser {
            user_id: 1,
            session_id: "s".into(),
            scope: None,
            cli_approval: false,
            extension_approval: false,
        };
        let res = scope_change(
            State(state),
            user,
            SecretJson(ScopeChangeRequest {
                extension_id: EXTENSION_ID.into(),
                vault_ids: vec!["v".into()],
            }),
        )
        .await;
        assert!(matches!(res, Err(ApiError::Forbidden("out_of_scope"))));
    }
}
