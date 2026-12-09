//! 派生 Auth Key 方式の認証（ADR 0007）。
//!
//! - 登録：クライアントの KDF パラメータ・ソルトと Auth Key を受け、Auth Key にサーバ側
//!   Argon2id（アカウント固有のソルト）を適用した検証子だけを保存する
//! - ログイン：Auth Key を検証し、短命のアクセストークンとローテーションするリフレッシュトークンを
//!   発行する。DB にはトークンの SHA-256 だけを保存する
//! - 端末（セッション）単位で失効できる
//!
//! Auth Key の生値・Master Key・トークンの生値は、保存もログ出力もしない。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{FromRef, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::{ApiJson, SecretJson, SecretJsonResponse};
use crate::config::Argon2Cost;
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

/// Auth Key の長さ（バイト）。
const AUTH_KEY_LEN: usize = 32;
/// 検証子の長さ（バイト）。
const VERIFIER_LEN: usize = 32;
/// サーバ側ソルトの長さ（バイト）。
const VERIFIER_SALT_LEN: usize = 16;
/// クライアントの KDF ソルトの長さ（バイト）。登録はこの長さだけを受け付け、存在しない
/// アカウントに返すダミーのソルトも同じ長さにする（長さでアカウントの有無が分からないように）。
const CLIENT_SALT_LEN: usize = 16;
const _: () = assert!(CLIENT_SALT_LEN >= serk_core::kdf::MIN_SALT_LEN);

const ACCESS_TOKEN_PREFIX: &str = "serk_at_";
const REFRESH_TOKEN_PREFIX: &str = "serk_rt_";

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

/// クライアントの Argon2id パラメータ（JSON 表現）。ソルトは base64url。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParamsDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

fn normalize_email(email: &str) -> ApiResult<String> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
        && !email.chars().any(char::is_whitespace);
    if valid {
        Ok(email)
    } else {
        Err(ApiError::BadRequest("invalid_email"))
    }
}

fn decode_b64(value: &str, what: &'static str) -> ApiResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ApiError::BadRequest(what))
}

fn random_bytes<const N: usize>() -> ApiResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| ApiError::internal("乱数の取得に失敗しました"))?;
    Ok(out)
}

pub(crate) fn new_token(prefix: &str) -> ApiResult<Zeroizing<String>> {
    let bytes = Zeroizing::new(random_bytes::<32>()?);
    let mut token = Zeroizing::new(String::with_capacity(prefix.len() + 43));
    token.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut token);
    Ok(token)
}

pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn argon2_params(cost: Argon2Cost, out_len: usize) -> Option<argon2::Params> {
    argon2::Params::new(
        cost.memory_kib,
        cost.iterations,
        cost.parallelism,
        Some(out_len),
    )
    .ok()
}

/// Auth Key から検証子を作る（重いので blocking スレッドで動かす）。
///
/// 同時に計算する数を `Settings::max_concurrent_kdf` で抑える。空きが無ければ、計算の前に
/// 503 で断る（未認証のリクエストが集中してもメモリを使い切らないようにする）。
/// Argon2id の作業領域は自前で確保し、終わったらゼロ化する。
async fn compute_verifier(
    state: &AppState,
    auth_key: Zeroizing<Vec<u8>>,
    salt: Vec<u8>,
    cost: Argon2Cost,
) -> ApiResult<Zeroizing<[u8; VERIFIER_LEN]>> {
    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Busy)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let params = argon2_params(cost, VERIFIER_LEN)
            .ok_or_else(|| ApiError::internal("検証子の Argon2id パラメータが不正です"))?;
        let block_count = params.block_count();
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut memory = Zeroizing::new(vec![argon2::Block::default(); block_count]);
        let mut out = Zeroizing::new([0u8; VERIFIER_LEN]);
        argon2
            .hash_password_into_with_memory(&auth_key, &salt, out.as_mut(), memory.as_mut_slice())
            .map_err(|_| ApiError::internal("検証子の計算に失敗しました"))?;
        Ok(out)
    })
    .await
    .map_err(ApiError::internal)?
}

/// base64url の Auth Key を、先に確保したゼロ化されるバッファへ直接デコードする。
///
/// 途中まで正しい表記でデコードに失敗しても、書きかけのバイト列はこのバッファごと消える。
/// バッファは余裕を持たせて確保し（デコーダは出力の長さを多めに見積もる）、32 バイトでなければ断る。
fn decode_auth_key(value: &str) -> ApiResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0u8; AUTH_KEY_LEN + 3]);
    let written = URL_SAFE_NO_PAD
        .decode_slice(value, bytes.as_mut_slice())
        .map_err(|_| ApiError::BadRequest("invalid_auth_key"))?;
    if written != AUTH_KEY_LEN {
        return Err(ApiError::BadRequest("invalid_auth_key"));
    }
    // `truncate` は容量を手放さない。残りの領域もドロップ時にゼロ化される。
    bytes.truncate(AUTH_KEY_LEN);
    Ok(bytes)
}

// ---------------------------------------------------------------------------
// ログイン試行の制限
// ---------------------------------------------------------------------------

/// メールアドレスごとの連続失敗を数え、上限を超えたらしばらく 429 を返す。
///
/// 存在しないアカウントにも同じように働かせ、応答の差でアカウントの有無が分からないようにする。
/// プロセス内のメモリだけで持つ（複数台構成にするときは共有ストアへ移す）。
///
/// 覚えておくメールアドレスは [`LIMITER_MAX_ENTRIES`] 件まで。上限に達したら期限切れの記録
/// （ロックが切れたもの、最後の失敗からロック時間を過ぎたもの）だけを捨てる。それでも空きが
/// 無ければ、記録の無いメールアドレスのログインをロック時間のあいだまとめて 429 にする。
/// 数えている途中の記録は消さないので、別のアカウントへの試行で回数が戻ることはない。
#[derive(Debug, Default)]
pub struct LoginLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    entries: HashMap<String, Attempts>,
    /// 記録が満杯のあいだ、記録の無いメールアドレスを断る期限。
    saturated_until: Option<Instant>,
}

#[derive(Debug, Clone, Copy)]
struct Attempts {
    failures: u32,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

impl Attempts {
    /// ロックが切れたか、ロックされずに最後の失敗からロック時間が過ぎた。
    fn expired(&self, now: Instant, lockout: Duration) -> bool {
        match self.locked_until {
            Some(until) => until <= now,
            None => self.last_failure + lockout <= now,
        }
    }
}

/// 覚えておくメールアドレスの上限。
const LIMITER_MAX_ENTRIES: usize = 10_000;

impl LoginLimiter {
    /// ロック中なら残り時間を返す。
    fn check(&self, email: &str) -> Option<Duration> {
        let state = self.state.lock().ok()?;
        let now = Instant::now();
        if let Some(attempts) = state.entries.get(email) {
            return attempts
                .locked_until
                .and_then(|until| until.checked_duration_since(now));
        }
        state
            .saturated_until
            .and_then(|until| until.checked_duration_since(now))
    }

    fn record_failure(&self, email: &str, max_failures: u32, lockout: Duration) {
        self.record_failure_with_capacity(email, max_failures, lockout, LIMITER_MAX_ENTRIES);
    }

    fn record_failure_with_capacity(
        &self,
        email: &str,
        max_failures: u32,
        lockout: Duration,
        capacity: usize,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        if !state.entries.contains_key(email) && state.entries.len() >= capacity {
            state.entries.retain(|_, a| !a.expired(now, lockout));
            if state.entries.len() >= capacity {
                // 数えている記録は消さず、記録の無いメールアドレスをまとめて止める。
                state.saturated_until = Some(now + lockout);
                tracing::warn!(
                    "ログイン失敗の記録が上限に達したため、新しい試行を一時的に断ります"
                );
                return;
            }
        }
        if state.saturated_until.is_some_and(|t| t <= now) {
            state.saturated_until = None;
        }
        let entry = state.entries.entry(email.to_owned()).or_insert(Attempts {
            failures: 0,
            last_failure: now,
            locked_until: None,
        });
        if entry.expired(now, lockout) {
            // ロックが切れた・しばらく失敗が無かったら数え直す。
            *entry = Attempts {
                failures: 0,
                last_failure: now,
                locked_until: None,
            };
        }
        entry.failures += 1;
        entry.last_failure = now;
        if entry.failures >= max_failures {
            entry.locked_until = Some(now + lockout);
        }
    }

    fn reset(&self, email: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.entries.remove(email);
        }
    }
}

// ---------------------------------------------------------------------------
// 認証済みユーザーの取り出し
// ---------------------------------------------------------------------------

/// `Authorization: Bearer <アクセストークン>` で認証したユーザー。
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: i64,
    pub session_id: String,
}

impl<S> FromRequestParts<S> for AuthUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| t.starts_with(ACCESS_TOKEN_PREFIX))
            .ok_or(ApiError::Unauthorized)?;
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT id, user_id FROM sessions
             WHERE access_token_hash = ? AND revoked_at IS NULL AND access_expires_at > ?",
        )
        .bind(token_hash(token))
        .bind(now_ms())
        .fetch_optional(&state.pool)
        .await?;
        let (session_id, user_id) = row.ok_or(ApiError::Unauthorized)?;
        Ok(Self {
            user_id,
            session_id,
        })
    }
}

// ---------------------------------------------------------------------------
// POST /auth/register
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub kdf: KdfParamsDto,
    /// base64url の Auth Key（32 バイト）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub auth_key: Zeroizing<String>,
}

pub async fn register(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<RegisterRequest>,
) -> ApiResult<Response> {
    let email = normalize_email(&req.email)?;
    let salt = decode_b64(&req.kdf.salt, "invalid_kdf_params")?;
    let client_cost = Argon2Cost {
        memory_kib: req.kdf.memory_kib,
        iterations: req.kdf.iterations,
        parallelism: req.kdf.parallelism,
    };
    // KDF のコストとソルトの長さは、サーバの既定（`Settings::default_client_kdf`）と同じものだけを
    // 受け付ける。`kdf-params` が存在しないアカウントに返す値と同じになり、応答の値から
    // アカウントの有無が分からない。
    if salt.len() != CLIENT_SALT_LEN || client_cost != state.settings.default_client_kdf {
        return Err(ApiError::BadRequest("invalid_kdf_params"));
    }
    let auth_key = decode_auth_key(&req.auth_key)?;

    let verifier_salt = random_bytes::<VERIFIER_SALT_LEN>()?.to_vec();
    let cost = state.settings.verifier_cost;
    let verifier = compute_verifier(&state, auth_key, verifier_salt.clone(), cost).await?;

    let result = sqlx::query(
        "INSERT INTO users (email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt,
                            verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                            verifier_parallelism, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&email)
    .bind(client_cost.memory_kib)
    .bind(client_cost.iterations)
    .bind(client_cost.parallelism)
    .bind(&salt)
    .bind(verifier.as_slice())
    .bind(&verifier_salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .bind(now_ms())
    .execute(&state.pool)
    .await;
    match result {
        Ok(_) => Ok((
            StatusCode::CREATED,
            Json(serde_json::json!({ "status": "registered" })),
        )
            .into_response()),
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            Err(ApiError::Conflict("email_taken"))
        }
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------------
// POST /auth/kdf-params
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct KdfParamsRequest {
    pub email: String,
}

/// ログイン前に KDF パラメータとソルトを返す。
///
/// 存在しないアカウントにも、サーバの秘密とメールアドレスから決まるダミーのソルトと既定の
/// パラメータを返す。同じメールアドレスには毎回同じ値を返すので、応答の違いでアカウントの
/// 有無を調べにくい（どちらの経路も DB を 1 回引くだけで、処理時間もほぼ同じ）。
pub async fn kdf_params(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<KdfParamsRequest>,
) -> ApiResult<Json<KdfParamsDto>> {
    let email = normalize_email(&req.email)?;
    let row: Option<(u32, u32, u32, Vec<u8>)> = sqlx::query_as(
        "SELECT kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt
         FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let dto = match row {
        Some((memory_kib, iterations, parallelism, salt)) => KdfParamsDto {
            memory_kib,
            iterations,
            parallelism,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        None => {
            let cost = state.settings.default_client_kdf;
            KdfParamsDto {
                memory_kib: cost.memory_kib,
                iterations: cost.iterations,
                parallelism: cost.parallelism,
                salt: URL_SAFE_NO_PAD.encode(dummy_salt(&state, &email)),
            }
        }
    };
    Ok(Json(dto))
}

fn dummy_salt(state: &AppState, email: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"serk/v1/dummy-kdf-salt");
    hasher.update(state.server_secret.as_slice());
    hasher.update(email.as_bytes());
    hasher.finalize()[..CLIENT_SALT_LEN].to_vec()
}

// ---------------------------------------------------------------------------
// POST /auth/login
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub auth_key: Zeroizing<String>,
    #[serde(default)]
    pub device_name: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub session_id: String,
    pub token_type: &'static str,
    pub access_token: Zeroizing<String>,
    pub access_expires_at: i64,
    pub refresh_token: Zeroizing<String>,
    pub refresh_expires_at: i64,
}

#[derive(sqlx::FromRow)]
struct VerifierRow {
    id: i64,
    verifier: Vec<u8>,
    verifier_salt: Vec<u8>,
    verifier_memory_kib: u32,
    verifier_iterations: u32,
    verifier_parallelism: u32,
}

pub async fn login(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<LoginRequest>,
) -> ApiResult<SecretJsonResponse<TokenResponse>> {
    let email = normalize_email(&req.email)?;
    if let Some(left) = state.login_limiter.check(&email) {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: left.as_secs() + 1,
        });
    }
    let auth_key = decode_auth_key(&req.auth_key)?;

    let row: Option<VerifierRow> = sqlx::query_as(
        "SELECT id, verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                verifier_parallelism
         FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;

    // アカウントが無くても同じコストの Argon2id を回し、処理時間で有無が分からないようにする。
    let (user_id, expected, salt, cost) = match row {
        Some(r) => (
            Some(r.id),
            r.verifier,
            r.verifier_salt,
            Argon2Cost {
                memory_kib: r.verifier_memory_kib,
                iterations: r.verifier_iterations,
                parallelism: r.verifier_parallelism,
            },
        ),
        None => (
            None,
            vec![0u8; VERIFIER_LEN],
            dummy_salt(&state, &email),
            state.settings.verifier_cost,
        ),
    };
    let actual = compute_verifier(&state, auth_key, salt, cost).await?;
    let matches: bool = actual.as_slice().ct_eq(&expected).into();

    let Some(user_id) = user_id.filter(|_| matches) else {
        state.login_limiter.record_failure(
            &email,
            state.settings.login_max_failures,
            state.settings.login_lockout,
        );
        return Err(ApiError::Unauthorized);
    };
    state.login_limiter.reset(&email);

    let session_id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let tokens = issue_tokens(&state, session_id.clone())?;
    let now = now_ms();
    let device_name: String = req.device_name.chars().take(100).collect();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_name, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(device_name)
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(now)
    .execute(&state.pool)
    .await?;
    Ok(SecretJsonResponse(tokens))
}

fn ttl_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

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

// ---------------------------------------------------------------------------
// POST /auth/refresh
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RefreshRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub refresh_token: Zeroizing<String>,
}

/// リフレッシュトークンを使って、アクセストークンとリフレッシュトークンを取り替える。
///
/// 取り替え済みの古いリフレッシュトークンが再び使われたら、盗用とみなしてセッションごと失効させる。
pub async fn refresh(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<RefreshRequest>,
) -> ApiResult<SecretJsonResponse<TokenResponse>> {
    let presented = token_hash(&req.refresh_token);
    let mut tx = db::begin_write(&state.pool).await?;
    // 書き込みロックを待つあいだに期限が切れることがあるので、時刻はロックを取ってから読む。
    let now = now_ms();

    let current: Option<(String, i64)> = sqlx::query_as(
        "SELECT id, refresh_expires_at FROM sessions
         WHERE refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?",
    )
    .bind(&presented)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((session_id, presented_expires_at)) = current else {
        // ローテーション済みのトークン（何世代前でも、有効期限内なら記録がある）。
        let reused = sqlx::query(
            "UPDATE sessions SET revoked_at = ?
             WHERE revoked_at IS NULL AND id = (
                 SELECT session_id FROM used_refresh_tokens
                 WHERE token_hash = ? AND expires_at > ?)",
        )
        .bind(now)
        .bind(&presented)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if reused.rows_affected() > 0 {
            tracing::warn!(
                "使用済みのリフレッシュトークンが提示されたため、セッションを失効させました"
            );
        }
        return Err(ApiError::Unauthorized);
    };

    let tokens = issue_tokens(&state, session_id.clone())?;
    sqlx::query(
        "INSERT INTO used_refresh_tokens (token_hash, session_id, expires_at) VALUES (?, ?, ?)",
    )
    .bind(&presented)
    .bind(&session_id)
    .bind(presented_expires_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sessions
         SET access_token_hash = ?, access_expires_at = ?, refresh_token_hash = ?,
             refresh_expires_at = ?, last_used_at = ?
         WHERE id = ?",
    )
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(&session_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(tokens))
}

// ---------------------------------------------------------------------------
// ログアウトと端末の失効
// ---------------------------------------------------------------------------

/// いま使っている端末のセッションを失効させる。
pub async fn logout(State(state): State<AppState>, user: AuthUser) -> ApiResult<StatusCode> {
    revoke(&state, user.user_id, &user.session_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
pub struct SessionInfo {
    pub id: String,
    pub device_name: String,
    pub created_at: i64,
    pub last_used_at: i64,
    #[sqlx(skip)]
    pub current: bool,
}

/// 有効なセッション（端末）の一覧。
pub async fn list_sessions(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    let mut sessions: Vec<SessionInfo> = sqlx::query_as(
        "SELECT id, device_name, created_at, last_used_at FROM sessions
         WHERE user_id = ? AND revoked_at IS NULL AND refresh_expires_at > ?
         ORDER BY created_at",
    )
    .bind(user.user_id)
    .bind(now_ms())
    .fetch_all(&state.pool)
    .await?;
    for s in &mut sessions {
        s.current = s.id == user.session_id;
    }
    Ok(Json(serde_json::json!({ "sessions": sessions })))
}

/// 指定した端末のセッションを失効させる。他人のセッションは 404。
pub async fn revoke_session(
    State(state): State<AppState>,
    user: AuthUser,
    Path(session_id): Path<String>,
) -> ApiResult<StatusCode> {
    if revoke(&state, user.user_id, &session_id).await? {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::NotFound)
    }
}

async fn revoke(state: &AppState, user_id: i64, session_id: &str) -> ApiResult<bool> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(now_ms())
    .bind(session_id)
    .bind(user_id)
    .execute(&state.pool)
    .await?;
    Ok(res.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_email_lowercases_and_validates() {
        assert_eq!(
            normalize_email("  Alice@Example.COM ").ok().as_deref(),
            Some("alice@example.com")
        );
        for bad in ["", "alice", "@example.com", "alice@", "a b@example.com"] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn limiter_locks_after_max_failures_and_resets() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_secs(60);
        for _ in 0..2 {
            limiter.record_failure("a@example.com", 3, lockout);
        }
        assert!(limiter.check("a@example.com").is_none());
        limiter.record_failure("a@example.com", 3, lockout);
        assert!(limiter.check("a@example.com").is_some());
        assert!(limiter.check("b@example.com").is_none());
        limiter.reset("a@example.com");
        assert!(limiter.check("a@example.com").is_none());
    }

    #[test]
    fn limiter_keeps_counts_when_full_and_stays_bounded() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_secs(60);
        let cap = 3;
        // ロック直前の記録。
        limiter.record_failure_with_capacity("victim@example.com", 3, lockout, cap);
        limiter.record_failure_with_capacity("victim@example.com", 3, lockout, cap);
        // 別のメールアドレスで記録を満杯にし、さらに新しいメールアドレスで試す。
        for i in 0..10 {
            limiter.record_failure_with_capacity(&format!("x{i}@example.com"), 3, lockout, cap);
        }
        let entries = limiter.state.lock().unwrap().entries.len();
        assert!(entries <= cap, "{entries}");
        // 記録の無いメールアドレスは、満杯のあいだ止まる。
        assert!(limiter.check("new@example.com").is_some());
        // 数えている途中の記録は消えておらず、次の失敗でロックされる。
        assert!(limiter.check("victim@example.com").is_none());
        limiter.record_failure_with_capacity("victim@example.com", 3, lockout, cap);
        assert!(limiter.check("victim@example.com").is_some());
    }

    #[test]
    fn limiter_drops_expired_records_first() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_millis(1);
        limiter.record_failure_with_capacity("old@example.com", 3, lockout, 1);
        std::thread::sleep(Duration::from_millis(5));
        limiter.record_failure_with_capacity("new@example.com", 3, lockout, 1);
        let state = limiter.state.lock().unwrap();
        assert!(state.entries.contains_key("new@example.com"));
        assert!(!state.entries.contains_key("old@example.com"));
        assert!(state.saturated_until.is_none());
    }
}
