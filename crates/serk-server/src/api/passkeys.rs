//! パスキー（WebAuthn）の登録・一覧・削除、step-up、復旧コード（ADR 0015）。
//!
//! パスキーは認証だけに使い、鍵の導出には関わらない。サーバに置くのは公開鍵・クレデンシャル ID・
//! 署名の回数などの認証のメタデータだけで、平文も鍵も受け取らない（ADR 0015 の 1）。
//!
//! - 最初のパスキーの登録は、Auth Key を照らし直してから通す（盗んだアクセストークンだけで攻撃者が
//!   自分のパスキーを登録し、本来の利用者を締め出すのを防ぐ。ADR 0015 の 6）。登録したら復旧コードを
//!   一度だけ返し、ほかのセッションを失効させる（ADR 0015 の 4・5）
//! - 2 つ目からの登録、削除、復旧コードの作り直しは、最近 2 つ目の要素を確かめたセッション（step-up）に
//!   限る
//! - どの route も普通のセッションだけで使える（拡張用のセッションの一覧 `api::scope` に入れない）

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webauthn_rs::Webauthn;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Uuid,
};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::account::commit_and_checkpoint;
use crate::api::auth::{AuthUser, verify_auth_key};
use crate::api::prf::{ensure_reauthenticated, reauthenticate_passkey_session};
use crate::api::{ApiJson, ClientCredential, OptionalSecretJson, SecretJson, SecretJsonResponse};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

/// 一度に作る復旧コードの数（ADR 0015 の 5）。
pub const RECOVERY_CODE_COUNT: usize = 10;
/// 復旧コードの乱数の長さ（バイト）。80 ビット。
const RECOVERY_CODE_BYTES: usize = 10;
/// 復旧コードの文字数（Crockford の base32、区切りを除く）。
pub(crate) const RECOVERY_CODE_LEN: usize = 16;
/// Crockford の base32 の文字。
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// パスキーの名前の上限（文字数）。
const NAME_MAX_CHARS: usize = 100;
/// 1 つのアカウントに登録できるパスキーの数の上限。
pub(crate) const MAX_PASSKEYS: i64 = 20;

const PURPOSE_REGISTER: &str = "register";
const PURPOSE_STEP_UP: &str = "step_up";

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

/// 設定した RP。無ければ 503 `passkey_not_configured`（ADR 0015 の 2-1）。
pub(crate) fn webauthn(state: &AppState) -> ApiResult<&Webauthn> {
    state
        .webauthn
        .as_deref()
        .ok_or(ApiError::Unavailable("passkey_not_configured"))
}

/// 普通のセッションだけを通す（拡張用のセッションは `api::scope` でも断るが、念のため）。
pub(crate) fn require_full_session(user: &AuthUser) -> ApiResult<()> {
    if user.scope.is_some() {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    Ok(())
}

/// 登録したパスキーの記録（行の ID と、webauthn-rs の記録）。
pub(crate) struct StoredPasskey {
    pub id: i64,
    pub passkey: Passkey,
}

/// アカウントのパスキーを読む。
pub(crate) async fn load_passkeys<'e, E>(executor: E, user_id: i64) -> ApiResult<Vec<StoredPasskey>>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let rows: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, passkey FROM webauthn_credentials WHERE user_id = ? ORDER BY id",
    )
    .bind(user_id)
    .fetch_all(executor)
    .await?;
    rows.into_iter()
        .map(|(id, json)| {
            serde_json::from_str(&json)
                .map(|passkey| StoredPasskey { id, passkey })
                .map_err(|_| ApiError::internal("パスキーの記録を読めませんでした"))
        })
        .collect()
}

/// アカウントにパスキーがいくつあるか。
pub(crate) async fn passkey_count<'e, E>(executor: E, user_id: i64) -> ApiResult<i64>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    Ok(
        sqlx::query_scalar("SELECT COUNT(*) FROM webauthn_credentials WHERE user_id = ?")
            .bind(user_id)
            .fetch_one(executor)
            .await?,
    )
}

pub(crate) fn random_bytes<const N: usize>() -> ApiResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| ApiError::internal("乱数の取得に失敗しました"))?;
    Ok(out)
}

pub(crate) fn ttl_ms(d: std::time::Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// challenge の状態を保存し、ID を返す。
pub(crate) async fn store_challenge(
    state: &AppState,
    user: &AuthUser,
    purpose: &str,
    challenge_state: &impl Serialize,
) -> ApiResult<String> {
    let id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let json = serde_json::to_string(challenge_state)
        .map_err(|_| ApiError::internal("challenge の状態を保存できませんでした"))?;
    // セッションと用途ごとに 1 件だけ持つ（使われずに捨てられた challenge をためない）。
    // 新しく始めたら、同じセッションの同じ用途の古い challenge は使えなくなる。
    let mut tx = user.begin_write(state).await?;
    sqlx::query("DELETE FROM webauthn_challenges WHERE session_id = ? AND purpose = ?")
        .bind(&user.session_id)
        .bind(purpose)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO webauthn_challenges (id, user_id, session_id, purpose, state, expires_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(user.user_id)
    .bind(&user.session_id)
    .bind(purpose)
    .bind(json)
    .bind(now_ms().saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(id)
}

/// challenge の状態を取り出して消す（1 回だけ使える）。無い・切れた・別のセッションのものなら
/// 400 `invalid_challenge`。
pub(crate) async fn take_challenge<T: for<'de> Deserialize<'de>>(
    state: &AppState,
    user: &AuthUser,
    purpose: &str,
    challenge_id: &str,
) -> ApiResult<T> {
    let json: Option<String> = sqlx::query_scalar(
        "DELETE FROM webauthn_challenges
         WHERE id = ? AND user_id = ? AND session_id = ? AND purpose = ? AND expires_at > ?
         RETURNING state",
    )
    .bind(challenge_id)
    .bind(user.user_id)
    .bind(&user.session_id)
    .bind(purpose)
    .bind(now_ms())
    .fetch_optional(&state.pool)
    .await?;
    let json = json.ok_or(ApiError::BadRequest("invalid_challenge"))?;
    serde_json::from_str(&json)
        .map_err(|_| ApiError::internal("challenge の状態を読めませんでした"))
}

/// このセッションがまだ有効で、`step_up` なら step-up の時間のうちに 2 つ目の要素を確かめたかを
/// 確かめる。書き込みのトランザクションの中で呼び、認証のあとに失効したセッションや、step-up の
/// 時間が過ぎたセッションで書き込まない。失効していれば 401、step-up が足りなければ 403
/// `step_up_required`。
pub(crate) async fn ensure_session<'e, E>(
    state: &AppState,
    executor: E,
    user: &AuthUser,
    step_up: bool,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let row: Option<Option<i64>> = sqlx::query_scalar(
        "SELECT second_factor_at FROM sessions
         WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires_at > ?",
    )
    .bind(&user.session_id)
    .bind(user.user_id)
    .bind(now_ms())
    .fetch_optional(executor)
    .await?;
    let at = row.ok_or(ApiError::Unauthorized)?;
    if !step_up {
        return Ok(());
    }
    let since = now_ms().saturating_sub(ttl_ms(state.settings.step_up_window));
    match at {
        Some(at) if at > since => Ok(()),
        _ => Err(ApiError::Forbidden("step_up_required")),
    }
}

/// 2 つ目の要素（パスキー・復旧コード）を確かめる前に、試行の枠を 1 つ取る。上限に達して
/// いれば 429。
///
/// 試行の回数は DB（`second_factor_failures`）で持ち、確かめる前に数える。ロックの判定と枠の確保を
/// 1 つの書き込みのトランザクションで行うので、同じアカウントの確かめが並んでも、上限を超えて
/// 確かめない（ADR 0015 の 4）。通ったら [`reset_second_factor_failures`] で消すので、残るのは
/// 失敗した試行だけになる。複数のプロセスで同じ DB を使っても、起動し直しても上限を保つ。
///
/// ロックが切れたもの、ロックされずに最後の試行からロックの時間が過ぎたものは、数え直す。
pub(crate) async fn begin_second_factor_attempt(state: &AppState, user_id: i64) -> ApiResult<()> {
    let mut tx = db::begin_write(&state.pool).await?;
    reserve_second_factor_attempt(state, &mut tx, user_id).await?;
    tx.commit().await?;
    Ok(())
}

/// [`begin_second_factor_attempt`] の中身。呼ぶ側の書き込みのトランザクションで枠を取る（ほかの
/// 枠と一緒に取るため）。
pub(crate) async fn reserve_second_factor_attempt(
    state: &AppState,
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
) -> ApiResult<()> {
    let lockout = ttl_ms(state.settings.second_factor_lockout);
    let max = i64::from(state.settings.second_factor_max_failures.max(1));
    let now = now_ms();
    let row: Option<(i64, i64, Option<i64>)> = sqlx::query_as(
        "SELECT failures, last_failure_at, locked_until FROM second_factor_failures WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_optional(&mut *tx)
    .await?;
    let previous = match row {
        Some((_, _, Some(until))) if until > now => {
            return Err(ApiError::TooManyRequests {
                retry_after_secs: u64::try_from((until - now) / 1000).unwrap_or(0) + 1,
            });
        }
        Some((failures, last, None)) if last.saturating_add(lockout) > now => failures,
        _ => 0,
    };
    let attempts = previous + 1;
    let locked_until = (attempts >= max).then(|| now.saturating_add(lockout));
    sqlx::query(
        "INSERT INTO second_factor_failures (user_id, failures, last_failure_at, locked_until)
         VALUES (?, ?, ?, ?)
         ON CONFLICT (user_id) DO UPDATE SET
             failures = excluded.failures,
             last_failure_at = excluded.last_failure_at,
             locked_until = excluded.locked_until",
    )
    .bind(user_id)
    .bind(attempts)
    .bind(now)
    .bind(locked_until)
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// アカウントの 2 つ目の要素がロック中なら 429（数えない。PRF の解錠のログインで使う）。
pub(crate) async fn ensure_second_factor_not_locked(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
) -> ApiResult<()> {
    let now = now_ms();
    let until: Option<Option<i64>> =
        sqlx::query_scalar("SELECT locked_until FROM second_factor_failures WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    match until.flatten() {
        Some(until) if until > now => Err(ApiError::TooManyRequests {
            retry_after_secs: u64::try_from((until - now) / 1000).unwrap_or(0) + 1,
        }),
        _ => Ok(()),
    }
}

/// 2 つ目の要素が通ったら、失敗の記録を消す。
pub(crate) async fn reset_second_factor_failures<'e, E>(executor: E, user_id: i64) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query("DELETE FROM second_factor_failures WHERE user_id = ?")
        .bind(user_id)
        .execute(executor)
        .await?;
    Ok(())
}

/// パスキーのアサーションを確かめ、合えば署名の回数と最後に使った時刻を記録する。
///
/// 合えば確かめたパスキーの行の ID（`webauthn_credentials.id`）、合わなければ `None`（呼ぶ側が失敗を
/// 数える）。署名の回数が巻き戻っていれば webauthn-rs が断る。
pub(crate) async fn verify_assertion(
    state: &AppState,
    user_id: i64,
    auth_state: &PasskeyAuthentication,
    credential: &PublicKeyCredential,
) -> ApiResult<Option<i64>> {
    let webauthn = webauthn(state)?;
    let Ok(result) = webauthn.finish_passkey_authentication(credential, auth_state) else {
        return Ok(None);
    };
    record_assertion(state, user_id, &result).await
}

/// 確かめたアサーションの署名の回数と最後に使った時刻を、DB の最新の記録と比べてから記録する。
/// 記録したパスキーの行の ID を返す。確かめているあいだに消された・回数が巻き戻ったなら `None`。
pub(crate) async fn record_assertion(
    state: &AppState,
    user_id: i64,
    result: &webauthn_rs::prelude::AuthenticationResult,
) -> ApiResult<Option<i64>> {
    let mut tx = db::begin_write(&state.pool).await?;
    let mut stored = load_passkeys(&mut *tx, user_id).await?;
    let Some(entry) = stored
        .iter_mut()
        .find(|s| s.passkey.cred_id() == result.cred_id())
    else {
        // 確かめているあいだに消されたパスキー。
        return Ok(None);
    };
    // challenge を始めたときの記録ではなく、DB の最新の記録と署名の回数を比べる（同じパスキーの
    // 確かめが並んでも、巻き戻った回数を通さない）。どちらも 0 なら比べない（同期するパスキー）。
    let stored_counter = webauthn_rs::prelude::Credential::from(entry.passkey.clone()).counter;
    if (result.counter() > 0 || stored_counter > 0) && result.counter() <= stored_counter {
        tracing::warn!("署名の回数が巻き戻ったパスキーのアサーションを断りました");
        return Ok(None);
    }
    entry.passkey.update_credential(result);
    let json = serde_json::to_string(&entry.passkey)
        .map_err(|_| ApiError::internal("パスキーの記録を保存できませんでした"))?;
    sqlx::query("UPDATE webauthn_credentials SET passkey = ?, last_used_at = ? WHERE id = ?")
        .bind(json)
        .bind(now_ms())
        .bind(entry.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(entry.id))
}

/// パスキーの確かめを始める（アカウントのパスキーを `allowCredentials` にする）。
pub(crate) fn start_authentication(
    state: &AppState,
    passkeys: &[StoredPasskey],
) -> ApiResult<(RequestChallengeResponse, PasskeyAuthentication)> {
    let creds: Vec<Passkey> = passkeys.iter().map(|s| s.passkey.clone()).collect();
    webauthn(state)?
        .start_passkey_authentication(&creds)
        .map_err(|_| ApiError::internal("パスキーの確かめを始められませんでした"))
}

// ---------------------------------------------------------------------------
// 復旧コード（ADR 0015 の 5）
// ---------------------------------------------------------------------------

/// 入力されたコード（復旧コード、承認のコード）を、比べる形（大文字、区切りなし、Crockford の
/// 読み替え）にそろえる。`len` 文字の Crockford の base32 にならなければ `None`。
pub(crate) fn normalize_code(input: &str, len: usize) -> Option<Zeroizing<String>> {
    let mut out = Zeroizing::new(String::with_capacity(len));
    for c in input.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' | ' ' => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        if !c.is_ascii() || !CROCKFORD.contains(&(c as u8)) || out.len() >= len {
            return None;
        }
        out.push(c);
    }
    (out.len() == len).then_some(out)
}

/// 乱数を Crockford の base32 にする（5 ビットずつ。`bytes` のビット数は 5 の倍数にする）。
pub(crate) fn encode_crockford(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 8 / 5));
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(CROCKFORD[((acc >> bits) & 0x1f) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// 4 文字ごとに `-` で区切った表示の形。
pub(crate) fn display_code(code: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(code.len() + code.len() / 4));
    for (i, c) in code.chars().enumerate() {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

/// 復旧コードを使う。合えば消して `true`（呼ぶ側が、同じトランザクションでトークンを出す）。
pub(crate) async fn consume_recovery_code(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    input: &str,
) -> ApiResult<bool> {
    let Some(normalized) = normalize_code(input, RECOVERY_CODE_LEN) else {
        return Ok(false);
    };
    let res = sqlx::query("DELETE FROM recovery_codes WHERE user_id = ? AND code_hash = ?")
        .bind(user_id)
        .bind(recovery_code_hash(user_id, &normalized))
        .execute(&mut *tx)
        .await?;
    Ok(res.rows_affected() == 1)
}

/// 保存する形（アカウントの ID を前に付けた SHA-256）。
pub(crate) fn recovery_code_hash(user_id: i64, normalized: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"serk-recovery-code-v1\0");
    hasher.update(user_id.to_be_bytes());
    hasher.update(normalized.as_bytes());
    hasher.finalize().to_vec()
}

/// 古い復旧コードを消し、新しく作って保存する。返すのは表示の形。
async fn replace_recovery_codes(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
) -> ApiResult<Vec<Zeroizing<String>>> {
    sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    let now = now_ms();
    let mut codes = Vec::with_capacity(RECOVERY_CODE_COUNT);
    while codes.len() < RECOVERY_CODE_COUNT {
        let bytes = Zeroizing::new(random_bytes::<RECOVERY_CODE_BYTES>()?);
        let code = encode_crockford(bytes.as_slice());
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)",
        )
        .bind(user_id)
        .bind(recovery_code_hash(user_id, &code))
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 1 {
            codes.push(display_code(&code));
        }
    }
    Ok(codes)
}

// ---------------------------------------------------------------------------
// GET /account/passkeys
// ---------------------------------------------------------------------------

#[derive(Serialize, sqlx::FromRow)]
pub struct PasskeyInfo {
    pub id: i64,
    pub name: String,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
    /// このパスキーでの PRF の解錠が有効か（ADR 0017 の 2）。
    pub prf_enabled: bool,
    /// PRF のラップの形式の番号。`prf_enabled` で `None` なら v1 で、設定し直しが要る（ADR 0017 の 1）。
    pub prf_wrap_format: Option<i64>,
}

/// パスキーの一覧。
pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    require_full_session(&user)?;
    let passkeys: Vec<PasskeyInfo> = sqlx::query_as(
        "SELECT id, name, created_at, last_used_at, prf_enabled_at IS NOT NULL AS prf_enabled,
                prf_wrap_format
         FROM webauthn_credentials WHERE user_id = ? ORDER BY id",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(serde_json::json!({ "passkeys": passkeys })))
}

// ---------------------------------------------------------------------------
// POST /account/passkeys/registration/options、POST /account/passkeys
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegistrationOptionsRequest {
    /// 最初のパスキーの登録で、照らし直す Auth Key。2 つ目からは要らない（step-up を求める）。
    #[serde(default, deserialize_with = "optional_secret")]
    pub auth_key: Option<Zeroizing<String>>,
}

pub(crate) fn optional_secret<'de, D>(d: D) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    serk_core::json::secret_zeroizing_string(d).map(Some)
}

/// 登録の challenge に保存するもの。`first` は、始めたときに最初の登録として Auth Key を
/// 照らし直したか（確定のときの状態と違えば、やり直させる）。`auth_epoch` は、最初の登録で
/// Auth Key を照らし直したときの認証の鍵の世代（確定のときに今の値と照らす。ADR 0016 の 2-3）。
#[derive(Serialize, Deserialize)]
struct RegistrationChallenge {
    first: bool,
    #[serde(default)]
    auth_epoch: Option<i64>,
    state: PasskeyRegistration,
}

#[derive(Serialize)]
pub struct RegistrationOptions {
    pub challenge_id: String,
    pub options: CreationChallengeResponse,
}

/// パスキーの登録を始める。
///
/// 最初の 1 つは本文の `auth_key` を照らし直す（合わなければ 403 `reauthentication_failed`、
/// 失敗はログインと同じメールアドレスごとの制限で数える）。2 つ目からは step-up を求める。
pub async fn registration_options(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<RegistrationOptionsRequest>,
) -> ApiResult<Json<RegistrationOptions>> {
    require_full_session(&user)?;
    let webauthn = webauthn(&state)?;
    let existing = load_passkeys(&state.pool, user.user_id).await?;
    let first = existing.is_empty();
    let auth_epoch = if first {
        let auth_key = req
            .auth_key
            .ok_or(ApiError::Forbidden("reauthentication_required"))?;
        Some(verify_auth_key(&state, user.user_id, &auth_key).await?)
    } else {
        ensure_session(&state, &state.pool, &user, true).await?;
        if i64::try_from(existing.len()).unwrap_or(i64::MAX) >= MAX_PASSKEYS {
            return Err(ApiError::Conflict("too_many_passkeys"));
        }
        // パスキーだけで始めたセッションでは、Auth Key も照らし直す（ADR 0017 の 4）。
        reauthenticate_passkey_session(&state, &user, req.auth_key.as_ref()).await?
    };

    let (email, handle) = user_handle(&state, user.user_id).await?;
    let exclude: Vec<_> = existing
        .iter()
        .map(|s| s.passkey.cred_id().clone())
        .collect();
    let (mut options, reg_state) = webauthn
        .start_passkey_registration(handle, &email, &email, Some(exclude))
        .map_err(|_| ApiError::internal("パスキーの登録を始められませんでした"))?;
    // discoverable なクレデンシャルを作れる認証器には作らせる（PRF の解錠は、メールアドレスを聞かずに
    // 認証器にクレデンシャルを選ばせるため。ADR 0017 の 4）。作れない認証器でも登録できるよう、
    // `required` にはしない。
    if let Some(sel) = options.public_key.authenticator_selection.as_mut() {
        // webauthn-rs は `ResidentKeyRequirement` を公開していないので、JSON の表記から読む。
        sel.resident_key = serde_json::from_value(serde_json::json!("preferred")).ok();
        sel.require_resident_key = false;
    }
    let challenge_id = store_challenge(
        &state,
        &user,
        PURPOSE_REGISTER,
        &RegistrationChallenge {
            first,
            auth_epoch,
            state: reg_state,
        },
    )
    .await?;
    Ok(Json(RegistrationOptions {
        challenge_id,
        options,
    }))
}

/// アカウントのメールアドレスと、WebAuthn のユーザーハンドル（無ければ作る）。
async fn user_handle(state: &AppState, user_id: i64) -> ApiResult<(String, Uuid)> {
    let candidate = random_bytes::<16>()?;
    // 無ければ入れる（同時に呼ばれても、先に入れた値を使う）。
    sqlx::query(
        "UPDATE users SET webauthn_user_handle = ? WHERE id = ? AND webauthn_user_handle IS NULL",
    )
    .bind(candidate.as_slice())
    .bind(user_id)
    .execute(&state.pool)
    .await?;
    let (email, handle): (String, Vec<u8>) =
        sqlx::query_as("SELECT email, webauthn_user_handle FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_one(&state.pool)
            .await?;
    let handle: [u8; 16] = handle
        .try_into()
        .map_err(|_| ApiError::internal("ユーザーハンドルの長さが不正です"))?;
    Ok((email, Uuid::from_bytes(handle)))
}

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub challenge_id: String,
    pub credential: ClientCredential<RegisterPublicKeyCredential>,
    #[serde(default)]
    pub name: String,
}

#[derive(Serialize)]
pub struct RegisterResponse {
    pub passkey: PasskeyInfo,
    /// 最初のパスキーのときだけ、復旧コードを一度だけ返す（表示の形）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_codes: Option<Vec<Zeroizing<String>>>,
    /// 最初のパスキーのときに失効させた、ほかのセッションの数。
    pub revoked_sessions: u64,
}

fn passkey_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.chars().count() > NAME_MAX_CHARS || name.chars().any(char::is_control) {
        return Err(ApiError::BadRequest("invalid_name"));
    }
    Ok(if name.is_empty() {
        "Passkey".to_owned()
    } else {
        name.to_owned()
    })
}

/// パスキーを登録する（201）。
///
/// 最初の 1 つなら、同じトランザクションで復旧コードを作り、ほかのセッション（拡張用も）を失効させ、
/// このセッションに 2 つ目の要素を確かめた時刻を入れる（続けてほかの操作をできるように）。
pub async fn register(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<RegisterRequest>,
) -> ApiResult<(StatusCode, SecretJsonResponse<RegisterResponse>)> {
    require_full_session(&user)?;
    let name = passkey_name(&req.name)?;
    let webauthn = webauthn(&state)?;
    let challenge: RegistrationChallenge =
        take_challenge(&state, &user, PURPOSE_REGISTER, &req.challenge_id).await?;
    let passkey = webauthn
        .finish_passkey_registration(&req.credential, &challenge.state)
        .map_err(|_| ApiError::BadRequest("invalid_credential"))?;
    let json = serde_json::to_string(&passkey)
        .map_err(|_| ApiError::internal("パスキーの記録を保存できませんでした"))?;

    let mut tx = user.begin_write(&state).await?;
    let now = now_ms();
    let count = passkey_count(&mut *tx, user.user_id).await?;
    let first = count == 0;
    // 始めたときと、最初の登録かどうかが変わった（そのあいだに最後のパスキーが消された、別の端末が
    // 最初のパスキーを登録した）なら、やり直させる。最初の登録は Auth Key を照らし直した challenge
    // だけで通し、2 つ目からは step-up を書き込みの直前に確かめ直す。
    if first != challenge.first {
        return Err(ApiError::Conflict("registration_state_changed"));
    }
    ensure_session(&state, &mut *tx, &user, !first || user.cli_approval).await?;
    // 照らし直したあとにパスワードが変わっていれば、古いパスワードで照らした結果のまま確定しない
    // （ADR 0016 の 2-3）。最初の登録で、この版より前に始めた challenge（世代を持たない）も、やり直させる。
    // パスキーだけで始めたセッションの 2 つ目からの登録も、始めたときに照らした世代と照らす（ADR 0017 の 4）。
    if first && challenge.auth_epoch.is_none() {
        return Err(ApiError::Conflict("credentials_changed"));
    }
    ensure_reauthenticated(&mut *tx, &user, challenge.auth_epoch).await?;
    if count >= MAX_PASSKEYS {
        return Err(ApiError::Conflict("too_many_passkeys"));
    }
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(user.user_id)
    .bind(passkey.cred_id().as_slice())
    .bind(json)
    .bind(&name)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() == 0 {
        return Err(ApiError::Conflict("credential_exists"));
    }
    let id = inserted.last_insert_rowid();

    let (recovery_codes, revoked_sessions) = if first {
        let codes = replace_recovery_codes(&mut tx, user.user_id).await?;
        let revoked = sqlx::query(
            "UPDATE sessions SET revoked_at = ?
             WHERE user_id = ? AND id != ? AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(user.user_id)
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        sqlx::query("UPDATE sessions SET second_factor_at = ? WHERE id = ?")
            .bind(now)
            .bind(&user.session_id)
            .execute(&mut *tx)
            .await?;
        // 前のパスキーで承認して、まだ受け取られていないログインも使えなくする（パスキーを全部消して
        // 登録し直したときに、古い承認からセッションを作らせない）。
        sqlx::query("DELETE FROM pending_logins WHERE user_id = ?")
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
        (Some(codes), revoked)
    } else {
        (None, 0)
    };
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        SecretJsonResponse(RegisterResponse {
            passkey: PasskeyInfo {
                id,
                name,
                created_at: now,
                last_used_at: None,
                prf_enabled: false,
                prf_wrap_format: None,
            },
            recovery_codes,
            revoked_sessions,
        }),
    ))
}

// ---------------------------------------------------------------------------
// PATCH・DELETE /account/passkeys/{id}
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RenameRequest {
    pub name: String,
}

/// パスキーの名前を変える。
pub async fn rename(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    ApiJson(req): ApiJson<RenameRequest>,
) -> ApiResult<StatusCode> {
    require_full_session(&user)?;
    let name = passkey_name(&req.name)?;
    let mut tx = user.begin_write(&state).await?;
    let res = sqlx::query("UPDATE webauthn_credentials SET name = ? WHERE id = ? AND user_id = ?")
        .bind(name)
        .bind(id)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// 本文の省ける要求（パスキーだけで始めたセッションでだけ、Auth Key を付ける。ADR 0017 の 4）。
#[derive(Deserialize, Default)]
pub struct ReauthBody {
    #[serde(default, deserialize_with = "optional_secret")]
    pub current_auth_key: Option<Zeroizing<String>>,
}

/// パスキーを消す（step-up が要る。パスキーだけで始めたセッションでは Auth Key も）。最後の 1 つなら、
/// 復旧コードも消す（2 つ目の要素を求めないアカウントに戻る）。
///
/// そのパスキーで始めたセッション（拡張用も）を同じトランザクションで失効させ、PRF のラップを WAL に
/// 残さないよう、コミットのあとに WAL を切り詰める（ADR 0017 の 6）。
pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    OptionalSecretJson(body): OptionalSecretJson<ReauthBody>,
) -> ApiResult<StatusCode> {
    require_full_session(&user)?;
    let body = body.unwrap_or_default();
    let epoch =
        reauthenticate_passkey_session(&state, &user, body.current_auth_key.as_ref()).await?;
    let mut tx = user.begin_write(&state).await?;
    ensure_session(&state, &mut *tx, &user, true).await?;
    ensure_reauthenticated(&mut *tx, &user, epoch).await?;
    let res = sqlx::query("DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    revoke_sessions_of_credential(&mut tx, user.user_id, id, &user.session_id).await?;
    if passkey_count(&mut *tx, user.user_id).await? == 0 {
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM pending_logins WHERE user_id = ?")
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
    }
    commit_and_checkpoint(&state, tx, "パスキーの削除").await?;
    Ok(StatusCode::NO_CONTENT)
}

/// そのパスキーで始めたセッション（`sessions.login_credential_id`。拡張用も）を失効させ、そのパスキーで
/// 承認してまだ受け取られていないログインを消す（ADR 0017 の 6。パスキーの削除と PRF の無効）。
///
/// 操作をしたセッション（`keep_session_id`）は残す。そのセッションは、この操作のために step-up（パスキーだけで
/// 始めたセッションなら Auth Key も）を通っている。
pub(crate) async fn revoke_sessions_of_credential(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    credential_row_id: i64,
    keep_session_id: &str,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE sessions SET revoked_at = ?
         WHERE user_id = ? AND login_credential_id = ? AND id != ? AND revoked_at IS NULL",
    )
    .bind(now_ms())
    .bind(user_id)
    .bind(credential_row_id)
    .bind(keep_session_id)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM pending_logins WHERE user_id = ? AND approved_credential_id = ?")
        .bind(user_id)
        .bind(credential_row_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM cli_approval_requests WHERE user_id = ? AND credential_id = ?")
        .bind(user_id)
        .bind(credential_row_id)
        .execute(&mut *tx)
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// step-up
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct AuthenticationOptions {
    pub challenge_id: String,
    pub options: RequestChallengeResponse,
}

/// step-up のパスキーの確かめを始める。パスキーが無ければ 409 `no_passkeys`。
pub async fn step_up_options(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<AuthenticationOptions>> {
    require_full_session(&user)?;
    let passkeys = load_passkeys(&state.pool, user.user_id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::Conflict("no_passkeys"));
    }
    let (options, auth_state) = start_authentication(&state, &passkeys)?;
    let challenge_id = store_challenge(&state, &user, PURPOSE_STEP_UP, &auth_state).await?;
    Ok(Json(AuthenticationOptions {
        challenge_id,
        options,
    }))
}

#[derive(Deserialize)]
pub struct StepUpRequest {
    pub challenge_id: String,
    pub credential: ClientCredential<PublicKeyCredential>,
}

/// パスキーで確かめ、このセッションに 2 つ目の要素を確かめた時刻を入れる。合わなければ 403
/// `second_factor_failed`（アカウントごとの失敗の制限で数える）。
pub async fn step_up(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<StepUpRequest>,
) -> ApiResult<StatusCode> {
    require_full_session(&user)?;
    // 有効な challenge を取り出してから、確かめる直前に試行の枠を取る（切れた・置き換わった
    // challenge で枠を使わない）。
    let auth_state: PasskeyAuthentication =
        take_challenge(&state, &user, PURPOSE_STEP_UP, &req.challenge_id).await?;
    begin_second_factor_attempt(&state, user.user_id).await?;
    if verify_assertion(&state, user.user_id, &auth_state, &req.credential)
        .await?
        .is_none()
    {
        return Err(ApiError::Forbidden("second_factor_failed"));
    }
    reset_second_factor_failures(&state.pool, user.user_id).await?;
    let updated =
        sqlx::query("UPDATE sessions SET second_factor_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now_ms())
            .bind(&user.session_id)
            .execute(&state.pool)
            .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::Unauthorized);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 復旧コードの作り直しと残り
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct RecoveryCodes {
    pub recovery_codes: Vec<Zeroizing<String>>,
}

/// 復旧コードを作り直す（step-up が要る）。古いコードはすべて使えなくなる。
pub async fn regenerate_recovery_codes(
    State(state): State<AppState>,
    user: AuthUser,
    OptionalSecretJson(body): OptionalSecretJson<ReauthBody>,
) -> ApiResult<SecretJsonResponse<RecoveryCodes>> {
    require_full_session(&user)?;
    let body = body.unwrap_or_default();
    let epoch =
        reauthenticate_passkey_session(&state, &user, body.current_auth_key.as_ref()).await?;
    let mut tx = user.begin_write(&state).await?;
    ensure_session(&state, &mut *tx, &user, true).await?;
    ensure_reauthenticated(&mut *tx, &user, epoch).await?;
    if passkey_count(&mut *tx, user.user_id).await? == 0 {
        return Err(ApiError::Conflict("no_passkeys"));
    }
    let recovery_codes = replace_recovery_codes(&mut tx, user.user_id).await?;
    tx.commit().await?;
    Ok(SecretJsonResponse(RecoveryCodes { recovery_codes }))
}

/// 残っている復旧コードの数。
pub async fn recovery_codes_status(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    require_full_session(&user)?;
    let remaining: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?")
            .bind(user.user_id)
            .fetch_one(&state.pool)
            .await?;
    Ok(Json(serde_json::json!({ "remaining": remaining })))
}

/// 切れた challenge を消す（定期処理）。
pub async fn purge_expired_challenges(pool: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    let now = now_ms();
    let session = sqlx::query("DELETE FROM webauthn_challenges WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?
        .rows_affected();
    let unlock = sqlx::query("DELETE FROM passkey_unlock_challenges WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?
        .rows_affected();
    Ok(session + unlock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_are_crockford_base32_in_groups_of_four() {
        let code = encode_crockford(&[0xff; RECOVERY_CODE_BYTES]);
        assert_eq!(code.as_str(), "ZZZZZZZZZZZZZZZZ");
        let code = encode_crockford(&[0; RECOVERY_CODE_BYTES]);
        assert_eq!(code.as_str(), "0000000000000000");
        // 0x01 0x02 ... を 5 ビットずつ読む。
        let code = encode_crockford(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        assert_eq!(code.as_str(), "041061050R3GG28A");
        assert_eq!(display_code(&code).as_str(), "0410-6105-0R3G-G28A");
    }

    #[test]
    fn codes_are_normalized_for_comparison() {
        let code = encode_crockford(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let shown = display_code(&code).to_lowercase();
        assert_eq!(
            normalize_code(&shown, RECOVERY_CODE_LEN)
                .as_deref()
                .map(String::as_str),
            Some(code.as_str())
        );
        // 紛らわしい文字は読み替える。
        assert_eq!(
            normalize_code("oooo-iiii-llll-0000", 16)
                .as_deref()
                .map(String::as_str),
            Some("0000111111110000")
        );
        for bad in [
            "",
            "0000-0000-0000-000",
            "0000-0000-0000-00000",
            "UUUU-0000-0000-0000",
            "\u{ff10}000-0000-0000-000",
        ] {
            assert!(normalize_code(bad, 16).is_none(), "{bad}");
        }
        assert_eq!(
            normalize_code("abcd-efgh", 8)
                .as_deref()
                .map(String::as_str),
            Some("ABCDEFGH")
        );
    }

    #[test]
    fn recovery_code_hash_depends_on_the_account() {
        assert_ne!(
            recovery_code_hash(1, "0000000000000000"),
            recovery_code_hash(2, "0000000000000000")
        );
    }
}
