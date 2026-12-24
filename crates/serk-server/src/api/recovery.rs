//! Account Key を復旧キーで包んで保管し、マスターパスワードを再設定する（ADR 0018）。
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sqlx::SqliteConnection;
use subtle::ConstantTimeEq as _;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse};
use zeroize::Zeroizing;

use super::account::{
    Hierarchy, PasswordChanged, Purpose, begin_reauthenticated, commit_and_checkpoint,
    replace_master_key, replace_password_verifier, require_full_session, validate_account_key_id,
};
use super::auth::{
    AuthUser, CostDto, KdfParamsDto, LoginInfo, MasterKdfDto, decode_auth_key, insert_session,
    new_token, new_verifier, normalize_device_name, normalize_email, reserve_registration_slot,
    token_hash,
};
use super::passkeys::{
    RECOVERY_CODE_LEN, ensure_second_factor_not_locked, load_passkeys, normalize_code,
    passkey_count, recovery_code_hash, reserve_second_factor_attempt, reset_second_factor_failures,
    start_authentication, verify_assertion,
};
use super::prf::validate_wrap_format;
use super::{ApiJson, ClientCredential, SecretJson, SecretJsonResponse};
use crate::AppState;
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};
use crate::source::ClientSource;

const PENDING_TTL_MS: i64 = 30 * 60 * 1000;
const ATTEMPT_TTL_MS: i64 = 10 * 60 * 1000;
const PENDING_COLUMNS_CLEAR: &str = "recovery_pending_wrapped_account_key = NULL,
    recovery_pending_key_id = NULL, recovery_pending_account_key_id = NULL,
    recovery_pending_verifier = NULL, recovery_pending_expires_at = NULL,
    recovery_pending_wrap_format = NULL";
const ACTIVE_COLUMNS_CLEAR: &str = "recovery_wrapped_account_key = NULL,
    recovery_key_id = NULL, recovery_account_key_id = NULL, recovery_verifier = NULL,
    recovery_created_at = NULL, recovery_wrap_format = NULL";
const SECOND_FACTOR_FAILED: ApiError = ApiError::Forbidden("second_factor_failed");

fn verifier(public_id: &[u8], auth_key: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"serk/v1/recovery-verifier");
    hash.update(public_id);
    hash.update(auth_key);
    hash.finalize().into()
}

/// 復旧キーを無効にする操作では、保留のラップと以前の復旧の試みも破棄する。
pub(crate) async fn clear_key(conn: &mut SqliteConnection, user_id: i64) -> ApiResult<()> {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE users SET {ACTIVE_COLUMNS_CLEAR}, {PENDING_COLUMNS_CLEAR} WHERE id = ?"
    )))
    .bind(user_id)
    .execute(&mut *conn)
    .await?;
    clear_attempt(conn, user_id).await
}

async fn clear_attempt(conn: &mut SqliteConnection, user_id: i64) -> ApiResult<()> {
    sqlx::query("DELETE FROM recovery_attempts WHERE user_id = ?")
        .bind(user_id)
        .execute(conn)
        .await?;
    Ok(())
}

#[derive(Serialize, sqlx::FromRow)]
pub struct KeyStatus {
    recovery_key_id: Option<String>,
    recovery_created_at: Option<i64>,
    recovery_used_at: Option<i64>,
    /// ラップの形式の番号。復旧キーがあって `None` なら v1 で、作り直しが要る（3）。
    recovery_wrap_format: Option<i64>,
}

pub async fn status(State(state): State<AppState>, user: AuthUser) -> ApiResult<Json<KeyStatus>> {
    require_full_session(&user)?;
    let row = sqlx::query_as(
        "SELECT recovery_key_id, recovery_created_at, recovery_used_at, recovery_wrap_format
         FROM users WHERE id = ?",
    )
    .bind(user.user_id)
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    Ok(Json(row))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingKey {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    current_auth_key: Zeroizing<String>,
    expected_recovery_key_id: Option<String>,
    recovery_key_id: String,
    recovery_wrapped_account_key: String,
    /// ラップの形式の番号（[`validate_wrap_format`]）。省略も `invalid_wrap_format` で断るため `Option` で受ける。
    wrap_format: Option<i64>,
    account_key_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    recovery_auth_key: Zeroizing<String>,
}

#[derive(sqlx::FromRow)]
struct KeyOwner {
    public_id: Option<Vec<u8>>,
    key_hierarchy: i64,
    account_key_id: Option<String>,
    pending_account_key_id: Option<String>,
    recovery_key_id: Option<String>,
    recovery_verifier: Option<Vec<u8>>,
    recovery_pending_key_id: Option<String>,
}

pub async fn put(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<PendingKey>,
) -> ApiResult<StatusCode> {
    validate_account_key_id(&req.recovery_key_id)
        .map_err(|_| ApiError::BadRequest("invalid_recovery_key_id"))?;
    Hierarchy {
        key_hierarchy: Some(2),
        account_key_id: Some(&req.account_key_id),
        wrapped_account_key: Some(&req.recovery_wrapped_account_key),
    }
    .validate()?;
    validate_wrap_format(req.wrap_format)?;
    let auth_key = decode_auth_key(&req.recovery_auth_key)
        .map_err(|_| ApiError::BadRequest("invalid_recovery_auth_key"))?;
    let mut tx = begin_reauthenticated(&state, &user, &req.current_auth_key).await?;
    let owner: KeyOwner = sqlx::query_as(
        "SELECT public_id, key_hierarchy, account_key_id, pending_account_key_id,
                recovery_key_id, recovery_verifier, recovery_pending_key_id
         FROM users WHERE id = ?",
    )
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if owner.pending_account_key_id.is_some() {
        return Err(ApiError::Conflict("account_key_rotation_pending"));
    }
    if owner.key_hierarchy != 2 || owner.account_key_id.as_deref() != Some(&req.account_key_id) {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    if owner.recovery_key_id != req.expected_recovery_key_id {
        return Err(ApiError::Conflict("recovery_key_changed"));
    }
    if owner.recovery_key_id.as_deref() == Some(&req.recovery_key_id)
        || owner.recovery_pending_key_id.as_deref() == Some(&req.recovery_key_id)
    {
        return Err(ApiError::BadRequest("invalid_recovery_key_id"));
    }
    let public_id = owner.public_id.ok_or(ApiError::Internal)?;
    let hash = verifier(&public_id, &auth_key);
    if owner.recovery_verifier.as_deref() == Some(hash.as_slice()) {
        return Err(ApiError::BadRequest("recovery_key_reused"));
    }
    sqlx::query(
        "UPDATE users SET recovery_pending_key_id = ?, recovery_pending_wrapped_account_key = ?,
                          recovery_pending_account_key_id = ?, recovery_pending_verifier = ?,
                          recovery_pending_expires_at = ?, recovery_pending_wrap_format = ?
         WHERE id = ?",
    )
    .bind(&req.recovery_key_id)
    .bind(&req.recovery_wrapped_account_key)
    .bind(&req.account_key_id)
    .bind(hash.as_slice())
    .bind(now_ms() + PENDING_TTL_MS)
    .bind(req.wrap_format)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    if owner.recovery_pending_key_id.is_some() {
        commit_and_checkpoint(&state, tx, "保留中の復旧キーの置き換え").await?;
    } else {
        tx.commit().await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ConfirmKey {
    recovery_key_id: String,
}

pub async fn confirm(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<ConfirmKey>,
) -> ApiResult<StatusCode> {
    require_full_session(&user)?;
    let mut tx = user.begin_write(&state).await?;
    let now = now_ms();
    // 番号の無いラップを受け付けていた前の版が置いた保留は、確定させない。今の復旧キーは残る。
    let pending: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT recovery_pending_wrap_format FROM users
         WHERE id = ? AND recovery_pending_key_id = ? AND recovery_pending_expires_at > ?",
    )
    .bind(user.user_id)
    .bind(&req.recovery_key_id)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(format) = pending {
        validate_wrap_format(format)?;
    }
    let updated = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE users SET recovery_key_id = recovery_pending_key_id,
             recovery_wrapped_account_key = recovery_pending_wrapped_account_key,
             recovery_account_key_id = recovery_pending_account_key_id,
             recovery_verifier = recovery_pending_verifier, recovery_created_at = ?,
             recovery_wrap_format = recovery_pending_wrap_format,
             {PENDING_COLUMNS_CLEAR}
         WHERE id = ? AND recovery_pending_key_id = ? AND recovery_pending_expires_at > ?
           AND account_key_id = recovery_pending_account_key_id AND key_hierarchy = 2
           AND pending_account_key_id IS NULL"
    )))
    .bind(now)
    .bind(user.user_id)
    .bind(&req.recovery_key_id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(ApiError::Conflict("recovery_key_changed"));
    }
    clear_attempt(&mut tx, user.user_id).await?;
    commit_and_checkpoint(&state, tx, "復旧キーの確定").await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reauthenticate {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    current_auth_key: Zeroizing<String>,
}

pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<Reauthenticate>,
) -> ApiResult<StatusCode> {
    let mut tx = begin_reauthenticated(&state, &user, &req.current_auth_key).await?;
    clear_key(&mut tx, user.user_id).await?;
    commit_and_checkpoint(&state, tx, "復旧キーの無効化").await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    email: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    recovery_auth_key: Zeroizing<String>,
    #[serde(default)]
    device_name: String,
}

#[derive(sqlx::FromRow)]
struct StartRow {
    id: i64,
    public_id: Option<Vec<u8>>,
    recovery_verifier: Option<Vec<u8>>,
    recovery_key_id: Option<String>,
    account_key_id: Option<String>,
    auth_epoch: i64,
}

#[derive(Serialize)]
struct StartResponse {
    recovery_id: String,
    recovery_secret: Zeroizing<String>,
    second_factor_required: bool,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    material: Option<RecoveryMaterial>,
}

pub async fn start(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<Start>,
) -> ApiResult<Response> {
    let email = normalize_email(&req.email).map_err(|_| ApiError::Unauthorized)?;
    if let Some(left) = state.login_limiter.check(&email) {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: left.as_secs() + 1,
        });
    }
    let guard = state
        .source_limiter
        .begin(&source, state.settings.source_limits())?;
    let auth_key = decode_auth_key(&req.recovery_auth_key).ok();
    let row: Option<StartRow> = sqlx::query_as(
        "SELECT id, public_id, recovery_verifier, recovery_key_id, account_key_id, auth_epoch
         FROM users WHERE email = ? AND key_hierarchy = 2 AND pending_account_key_id IS NULL
           AND recovery_account_key_id = account_key_id",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let actual = verifier(
        row.as_ref()
            .and_then(|r| r.public_id.as_deref())
            .unwrap_or(&[0; db::PUBLIC_ID_LEN]),
        auth_key.as_deref().map(Vec::as_slice).unwrap_or(&[0; 32]),
    );
    let expected = row
        .as_ref()
        .and_then(|r| r.recovery_verifier.as_deref())
        .unwrap_or(&[0; 32]);
    let matches = bool::from(actual.as_slice().ct_eq(expected));
    let Some(row) = row.filter(|r| matches && auth_key.is_some() && r.recovery_verifier.is_some())
    else {
        state.login_limiter.record_failure(
            &email,
            state.settings.login_max_failures,
            state.settings.login_lockout,
        );
        return Err(ApiError::Unauthorized);
    };

    guard.succeeded();
    let recovery_id = serk_core::generate_key_id().map_err(ApiError::internal)?;
    let recovery_secret = new_token("")?;
    let mut tx = db::begin_write(&state.pool).await?;
    ensure_second_factor_not_locked(&mut tx, row.id).await?;
    let second_factor_required = passkey_count(&mut *tx, row.id).await? > 0;
    let now = now_ms();
    let inserted = sqlx::query(
        "INSERT INTO recovery_attempts
             (id, user_id, secret_hash, recovery_key_id, account_key_id, auth_epoch,
              second_factor_required, device_name, created_at, expires_at)
         SELECT ?, id, ?, recovery_key_id, account_key_id, auth_epoch, ?, ?, ?, ?
         FROM users WHERE id = ? AND email = ? AND recovery_key_id = ? AND account_key_id = ?
           AND auth_epoch = ? AND recovery_verifier = ?
         ON CONFLICT (user_id) DO UPDATE SET
           id = excluded.id, secret_hash = excluded.secret_hash, recovery_key_id = excluded.recovery_key_id,
           account_key_id = excluded.account_key_id, auth_epoch = excluded.auth_epoch,
           second_factor_required = excluded.second_factor_required,
           device_name = excluded.device_name, created_at = excluded.created_at,
           expires_at = excluded.expires_at, second_factor_passed_at = NULL,
           used_recovery_code_hash = NULL, credential_id = NULL, inline_state = NULL",
    )
    .bind(&recovery_id)
    .bind(token_hash(&recovery_secret))
    .bind(second_factor_required)
    .bind(normalize_device_name(&req.device_name))
    .bind(now)
    .bind(now + ATTEMPT_TTL_MS)
    .bind(row.id)
    .bind(&email)
    .bind(row.recovery_key_id)
    .bind(row.account_key_id)
    .bind(row.auth_epoch)
    .bind(actual.as_slice())
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(ApiError::Unauthorized);
    }
    let material = if second_factor_required {
        None
    } else {
        Some(material(&state, &mut tx, row.id).await?)
    };
    tx.commit().await?;
    let status = if second_factor_required {
        StatusCode::ACCEPTED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        SecretJsonResponse(StartResponse {
            recovery_id,
            recovery_secret,
            second_factor_required,
            material,
        }),
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptRef {
    recovery_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    recovery_secret: Zeroizing<String>,
}

#[derive(sqlx::FromRow)]
struct Attempt {
    user_id: i64,
    secret_hash: Vec<u8>,
    second_factor_required: bool,
    second_factor_passed_at: Option<i64>,
    used_recovery_code_hash: Option<Vec<u8>>,
    credential_id: Option<i64>,
    device_name: String,
    email: String,
    account_key_id: String,
}

impl Attempt {
    fn require_pending_second_factor(&self) -> ApiResult<()> {
        if self.second_factor_required && self.second_factor_passed_at.is_none() {
            Ok(())
        } else {
            Err(ApiError::Conflict("second_factor_not_pending"))
        }
    }

    fn require_verified(&self) -> ApiResult<()> {
        if !self.second_factor_required || self.second_factor_passed_at.is_some() {
            Ok(())
        } else {
            Err(ApiError::Forbidden("second_factor_required"))
        }
    }
}

async fn authenticated_attempt(
    conn: &mut SqliteConnection,
    recovery_id: &str,
    recovery_secret: &str,
) -> ApiResult<Attempt> {
    let attempt: Option<Attempt> = sqlx::query_as(
        "SELECT a.user_id, a.secret_hash, a.second_factor_required, a.second_factor_passed_at,
                a.used_recovery_code_hash, a.credential_id, a.device_name, u.email, a.account_key_id
         FROM recovery_attempts a JOIN users u ON u.id = a.user_id
         WHERE a.id = ? AND a.expires_at > ?
           AND a.recovery_key_id = u.recovery_key_id AND a.auth_epoch = u.auth_epoch
           AND a.account_key_id = u.account_key_id AND a.account_key_id = u.recovery_account_key_id
           AND u.key_hierarchy = 2",
    )
    .bind(recovery_id)
    .bind(now_ms())
    .fetch_optional(conn)
    .await?;
    let candidate = token_hash(recovery_secret);
    attempt
        .filter(|a| bool::from(a.secret_hash.ct_eq(&candidate)))
        .ok_or(ApiError::Unauthorized)
}

#[derive(Serialize)]
pub struct RecoveryParams {
    master_key_generation: i64,
    master_kdf_target: Option<CostDto>,
    master_kdf_cost: Option<CostDto>,
}

#[derive(Serialize)]
pub struct RecoveryMaterial {
    recovery_wrapped_account_key: String,
    recovery_key_id: String,
    account_key_id: String,
    kdf: KdfParamsDto,
    #[serde(flatten)]
    params: RecoveryParams,
}

#[derive(sqlx::FromRow)]
struct MaterialRow {
    recovery_wrapped_account_key: String,
    recovery_key_id: String,
    account_key_id: String,
    kdf_memory_kib: u32,
    kdf_iterations: u32,
    kdf_parallelism: u32,
    kdf_salt: Vec<u8>,
    master_key_generation: i64,
    master_kdf_memory_kib: Option<u32>,
    master_kdf_iterations: Option<u32>,
    master_kdf_parallelism: Option<u32>,
}

async fn material(
    state: &AppState,
    conn: &mut SqliteConnection,
    user_id: i64,
) -> ApiResult<RecoveryMaterial> {
    let row: MaterialRow = sqlx::query_as(
        "SELECT recovery_wrapped_account_key, recovery_key_id, account_key_id, kdf_memory_kib,
                kdf_iterations, kdf_parallelism, kdf_salt, master_key_generation,
                master_kdf_memory_kib, master_kdf_iterations, master_kdf_parallelism
         FROM users WHERE id = ?",
    )
    .bind(user_id)
    .fetch_one(conn)
    .await?;
    Ok(RecoveryMaterial {
        recovery_wrapped_account_key: row.recovery_wrapped_account_key,
        recovery_key_id: row.recovery_key_id,
        account_key_id: row.account_key_id,
        kdf: KdfParamsDto {
            memory_kib: row.kdf_memory_kib,
            iterations: row.kdf_iterations,
            parallelism: row.kdf_parallelism,
            salt: URL_SAFE_NO_PAD.encode(row.kdf_salt),
        },
        params: RecoveryParams {
            master_key_generation: row.master_key_generation,
            master_kdf_target: state.settings.kdf_target.map(CostDto::from),
            master_kdf_cost: match (
                row.master_kdf_memory_kib,
                row.master_kdf_iterations,
                row.master_kdf_parallelism,
            ) {
                (Some(memory_kib), Some(iterations), Some(parallelism)) => Some(CostDto {
                    memory_kib,
                    iterations,
                    parallelism,
                }),
                _ => None,
            },
        },
    })
}

#[derive(Serialize)]
pub struct SecondFactorOptions {
    options: RequestChallengeResponse,
}

pub async fn options(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<AttemptRef>,
) -> ApiResult<Json<SecondFactorOptions>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let attempt = authenticated_attempt(&mut tx, &req.recovery_id, &req.recovery_secret).await?;
    attempt.require_pending_second_factor()?;
    ensure_second_factor_not_locked(&mut tx, attempt.user_id).await?;
    let passkeys = load_passkeys(&mut *tx, attempt.user_id).await?;
    let (options, auth_state) = start_authentication(&state, &passkeys)?;
    sqlx::query("UPDATE recovery_attempts SET inline_state = ? WHERE id = ?")
        .bind(serde_json::to_string(&auth_state).map_err(ApiError::internal)?)
        .bind(&req.recovery_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Json(SecondFactorOptions { options }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecondFactor {
    recovery_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    recovery_secret: Zeroizing<String>,
    credential: Option<ClientCredential<PublicKeyCredential>>,
    recovery_code: Option<RecoveryCode>,
}

#[derive(Deserialize)]
#[serde(transparent)]
struct RecoveryCode(
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")] Zeroizing<String>,
);

pub async fn second_factor(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<SecondFactor>,
) -> ApiResult<SecretJsonResponse<RecoveryMaterial>> {
    if req.credential.is_some() == req.recovery_code.is_some() {
        return Err(ApiError::BadRequest("invalid_second_factor"));
    }
    let mut tx = db::begin_write(&state.pool).await?;
    let attempt = authenticated_attempt(&mut tx, &req.recovery_id, &req.recovery_secret).await?;
    attempt.require_pending_second_factor()?;
    reserve_second_factor_attempt(&state, &mut tx, attempt.user_id).await?;
    let inline_state: Option<String> =
        sqlx::query_scalar("SELECT inline_state FROM recovery_attempts WHERE id = ?")
            .bind(&req.recovery_id)
            .fetch_one(&mut *tx)
            .await?;
    // 試行の枠と challenge の消費を確定してから、署名の確認を行う。
    sqlx::query("UPDATE recovery_attempts SET inline_state = NULL WHERE id = ?")
        .bind(&req.recovery_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;

    let credential_id = if let Some(credential) = &req.credential {
        let challenge = inline_state.ok_or(SECOND_FACTOR_FAILED)?;
        let auth_state: PasskeyAuthentication =
            serde_json::from_str(&challenge).map_err(|_| ApiError::Internal)?;
        Some(
            verify_assertion(&state, attempt.user_id, &auth_state, credential)
                .await?
                .ok_or(SECOND_FACTOR_FAILED)?,
        )
    } else {
        None
    };

    let mut tx = db::begin_write(&state.pool).await?;
    let current = authenticated_attempt(&mut tx, &req.recovery_id, &req.recovery_secret).await?;
    current.require_pending_second_factor()?;
    let code_hash = if let Some(code) = &req.recovery_code {
        let normalized = normalize_code(&code.0, RECOVERY_CODE_LEN).ok_or(SECOND_FACTOR_FAILED)?;
        let hash = recovery_code_hash(current.user_id, &normalized);
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM recovery_codes WHERE user_id = ? AND code_hash = ?)",
        )
        .bind(current.user_id)
        .bind(&hash)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(SECOND_FACTOR_FAILED);
        }
        Some(hash)
    } else {
        // 署名を確かめたあと、トランザクションを取り直すまでにパスキーが削除されていないこと。
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM webauthn_credentials WHERE user_id = ? AND id = ?)",
        )
        .bind(current.user_id)
        .bind(credential_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            return Err(SECOND_FACTOR_FAILED);
        }
        None
    };
    sqlx::query(
        "UPDATE recovery_attempts
         SET second_factor_passed_at = ?, used_recovery_code_hash = ?, credential_id = ?
         WHERE id = ?",
    )
    .bind(now_ms())
    .bind(code_hash)
    .bind(credential_id)
    .bind(&req.recovery_id)
    .execute(&mut *tx)
    .await?;
    reset_second_factor_failures(&mut *tx, current.user_id).await?;
    let result = material(&state, &mut tx, current.user_id).await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(result))
}

pub async fn params(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<AttemptRef>,
) -> ApiResult<Json<RecoveryParams>> {
    let mut tx = state.pool.begin().await?;
    let attempt = authenticated_attempt(&mut tx, &req.recovery_id, &req.recovery_secret).await?;
    attempt.require_verified()?;
    let params = material(&state, &mut tx, attempt.user_id).await?.params;
    tx.commit().await?;
    Ok(Json(params))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Complete {
    recovery_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    recovery_secret: Zeroizing<String>,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    new_auth_key: Zeroizing<String>,
    master_kdf: MasterKdfDto,
    expected_generation: i64,
    wrapped_account_key: String,
    account_key_id: String,
}

pub async fn complete(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<Complete>,
) -> ApiResult<SecretJsonResponse<PasswordChanged>> {
    let attempt = {
        let mut conn = state.pool.acquire().await?;
        authenticated_attempt(&mut conn, &req.recovery_id, &req.recovery_secret).await?
    };
    attempt.require_verified()?;
    if attempt.account_key_id != req.account_key_id {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    let hierarchy = Hierarchy {
        key_hierarchy: Some(2),
        account_key_id: Some(&req.account_key_id),
        wrapped_account_key: Some(&req.wrapped_account_key),
    };
    hierarchy.validate()?;
    req.master_kdf.salt_bytes()?;
    let auth_key = decode_auth_key(&req.new_auth_key)?;
    let permit = reserve_registration_slot(&state)?;
    let verifier = new_verifier(&state, auth_key, None, permit).await?;

    let mut tx = db::begin_write(&state.pool).await?;
    let attempt = authenticated_attempt(&mut tx, &req.recovery_id, &req.recovery_secret).await?;
    attempt.require_verified()?;
    if passkey_count(&mut *tx, attempt.user_id).await? > 0
        && attempt.second_factor_passed_at.is_none()
    {
        return Err(ApiError::Forbidden("second_factor_required"));
    }
    let generation = replace_master_key(
        &state,
        &mut tx,
        attempt.user_id,
        Purpose::Password,
        req.expected_generation,
        &req.master_kdf,
        &[],
        &hierarchy,
    )
    .await?;
    if let Some(code_hash) = &attempt.used_recovery_code_hash {
        let consumed =
            sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
                .bind(attempt.user_id)
                .bind(code_hash)
                .execute(&mut *tx)
                .await?;
        if consumed.rows_affected() != 1 {
            return Err(SECOND_FACTOR_FAILED);
        }
    }
    replace_password_verifier(&mut tx, attempt.user_id, verifier, "recovery").await?;
    clear_key(&mut tx, attempt.user_id).await?;
    sqlx::query("UPDATE users SET recovery_used_at = ?, recovery_used_device = ? WHERE id = ?")
        .bind(now_ms())
        .bind(&attempt.device_name)
        .bind(attempt.user_id)
        .execute(&mut *tx)
        .await?;
    let session = insert_session(
        &state,
        &mut *tx,
        attempt.user_id,
        &attempt.device_name,
        attempt.second_factor_passed_at,
        LoginInfo::recovery_key(attempt.credential_id),
    )
    .await?;
    commit_and_checkpoint(&state, tx, "復旧キーによるマスターパスワードの再設定").await?;
    state.login_limiter.reset(&attempt.email);
    Ok(SecretJsonResponse(PasswordChanged {
        master_key_generation: generation,
        session,
    }))
}

pub(crate) async fn purge_expired(state: &AppState) -> ApiResult<()> {
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    sqlx::query("DELETE FROM recovery_attempts WHERE expires_at <= ?")
        .bind(now)
        .execute(&mut *tx)
        .await?;
    let expired = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE users SET {PENDING_COLUMNS_CLEAR} WHERE recovery_pending_expires_at <= ?"
    )))
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if expired.rows_affected() > 0 {
        commit_and_checkpoint(state, tx, "期限切れの復旧キーの削除").await
    } else {
        tx.commit().await?;
        Ok(())
    }
}
