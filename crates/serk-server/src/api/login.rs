//! 2 段のログイン：保留中のログインと、2 つ目の要素の確かめ（ADR 0015 の 2・3・5）。
//!
//! パスキーを登録したアカウントは、Auth Key が合っても `POST /auth/login` がトークンを出さず、
//! 202 で保留中のログインを返す。保留中のログインは、次のどれかで 2 つ目の要素を通るとセッションに
//! なる。
//!
//! - WebUI：その場でパスキーを確かめる（`/auth/login/passkey/options`、`/auth/login/passkey`）
//! - CLI と拡張：WebUI の承認の画面（`/auth/login/approvals/*`）でパスキーを確かめてもらい、端末は
//!   ポーリング（`/auth/login/poll`）でトークンを受け取る（RFC 8628 のデバイス認可の形）
//! - どこからでも：復旧コード（`/auth/login/recovery`）
//!
//! トークンを受け取れるのは、ログインした端末が持つ `poll_secret` を出した要求だけ。`poll_secret` と
//! 承認のコードは SHA-256 だけを保存し、ログにも出さない。

use crate::source::ClientSource;
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::auth::{LoginInfo, insert_session, new_token, token_hash};
use crate::api::passkeys::{
    consume_recovery_code, display_code, encode_crockford, load_passkeys, normalize_code,
    reserve_second_factor_attempt, reset_second_factor_failures, start_authentication,
    verify_assertion,
};
use crate::api::{ApiJson, ClientCredential, SecretJson, SecretJsonResponse};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

const POLL_SECRET_PREFIX: &str = "serk_pl_";
const APPROVAL_TOKEN_PREFIX: &str = "serk_ap_";
/// 承認のコードの乱数の長さ（バイト）。40 ビット。
const USER_CODE_BYTES: usize = 5;
/// 承認のコードの文字数（Crockford の base32、区切りを除く）。
const USER_CODE_LEN: usize = 8;
/// 承認の画面の route（WebUI の SPA の route）。
const APPROVAL_PATH: &str = "login/approve";

fn ttl_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

pub(crate) fn user_code_hash(normalized: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"serk-user-code-v1\0");
    hasher.update(normalized.as_bytes());
    hasher.finalize().to_vec()
}

// ---------------------------------------------------------------------------
// 保留中のログインを作る（POST /auth/login の 202）
// ---------------------------------------------------------------------------

/// `POST /auth/login` の 202 の本文。
#[derive(Serialize)]
pub struct PendingLoginResponse {
    pub status: &'static str,
    pub pending_login_id: String,
    pub poll_secret: Zeroizing<String>,
    /// 承認の画面で確かめるコード（`ABCD-EFGH` の形）。
    pub user_code: Zeroizing<String>,
    /// 承認の画面の URL。パスキーの RP の設定が無ければ `null`（復旧コードだけで通れる）。
    pub verification_uri: Option<String>,
    /// コードを入れた承認の画面の URL。
    pub verification_uri_complete: Option<String>,
    pub expires_at: i64,
    /// ポーリングの間隔（秒）。
    pub interval: u64,
}

/// 保留中のログインを作る。アカウントの 2 つ目の要素がロック中なら 429（作らない）。
///
/// `auth_epoch` は Auth Key を照らしたときの認証の鍵の世代。照らしたあとにパスワードが変わって
/// いれば 401 で作らない。作った行に残し、トークンを出すときにも今の値と照らす（ADR 0016 の 2-3）。
pub(crate) async fn start_pending_login(
    state: &AppState,
    user_id: i64,
    auth_epoch: i64,
    device_name: &str,
) -> ApiResult<PendingLoginResponse> {
    let id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let poll_secret = new_token(POLL_SECRET_PREFIX)?;
    let keep = i64::from(state.settings.pending_login_max_per_user.max(1)) - 1;

    // ロックの確認と保留中のログインの作成を 1 つの書き込みのトランザクションにする（確かめた直後に
    // 別の要求がロックしても、ロック中に作らない・古いものを消さない）。
    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    let expires_at = now.saturating_add(ttl_ms(state.settings.pending_login_ttl));
    crate::api::auth::ensure_auth_epoch(&mut *tx, user_id, auth_epoch, ApiError::Unauthorized)
        .await?;
    let locked_until: Option<Option<i64>> =
        sqlx::query_scalar("SELECT locked_until FROM second_factor_failures WHERE user_id = ?")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(until) = locked_until.flatten().filter(|until| *until > now) {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: u64::try_from((until - now) / 1000).unwrap_or(0) + 1,
        });
    }
    // アカウントごとの上限を超えないよう、古いものから消す。
    sqlx::query(
        "DELETE FROM pending_logins WHERE user_id = ? AND id NOT IN (
             SELECT id FROM pending_logins WHERE user_id = ?
             ORDER BY created_at DESC, id LIMIT ?)",
    )
    .bind(user_id)
    .bind(user_id)
    .bind(keep)
    .execute(&mut *tx)
    .await?;
    // 承認のコードは全体で一意にする（重なったら作り直す）。
    let user_code = loop {
        let bytes = Zeroizing::new(random_bytes::<USER_CODE_BYTES>()?);
        let code = encode_crockford(bytes.as_slice());
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO pending_logins
                 (id, user_id, poll_secret_hash, user_code_hash, device_name, created_at, expires_at,
                  auth_epoch)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(user_id)
        .bind(token_hash(&poll_secret))
        .bind(user_code_hash(&code))
        .bind(device_name)
        .bind(now)
        .bind(expires_at)
        .bind(auth_epoch)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 1 {
            break display_code(&code);
        }
    };
    tx.commit().await?;

    let verification_uri = state
        .settings
        .webauthn
        .as_ref()
        .and_then(|w| w.origin.join(APPROVAL_PATH).ok());
    // コードはクエリではなくフラグメントに入れる（HTTP の要求に乗らないので、プロキシのアクセス
    // ログに残らない）。
    let verification_uri_complete = verification_uri.as_ref().map(|u| {
        let mut u = u.clone();
        u.set_fragment(Some(&format!("code={}", user_code.as_str())));
        u.to_string()
    });
    Ok(PendingLoginResponse {
        status: "second_factor_required",
        pending_login_id: id,
        poll_secret,
        user_code,
        verification_uri: verification_uri.map(|u| u.to_string()),
        verification_uri_complete,
        expires_at,
        interval: state.settings.pending_login_poll_interval.as_secs().max(1),
    })
}

fn random_bytes<const N: usize>() -> ApiResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| ApiError::internal("乱数の取得に失敗しました"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

/// 保留中のログインを指す要求（`pending_login_id` と `poll_secret`）。
#[derive(Deserialize)]
pub struct PendingRef {
    pub pending_login_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub poll_secret: Zeroizing<String>,
}

#[derive(sqlx::FromRow)]
struct PendingRow {
    id: String,
    user_id: i64,
    device_name: String,
    status: String,
    created_at: i64,
    expires_at: i64,
    last_poll_at: Option<i64>,
    approved_at: Option<i64>,
    /// 作ったときの認証の鍵の世代（ADR 0016 の 2-3）。
    auth_epoch: i64,
    /// 承認の画面で確かめたパスキー（ADR 0017 の 6）。
    approved_credential_id: Option<i64>,
}

const PENDING_COLUMNS: &str = "id, user_id, device_name, status, created_at, expires_at, \
     last_poll_at, approved_at, auth_epoch, approved_credential_id";

/// `pending_login_id` と `poll_secret` で、切れていない保留中のログインを引く。無ければ 410
/// `login_expired`（切れた・消された・`poll_secret` が違う、を区別しない）。
async fn pending_by_secret<'e, E>(
    executor: E,
    pending_login_id: &str,
    poll_secret: &str,
) -> ApiResult<PendingRow>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PENDING_COLUMNS} FROM pending_logins
         WHERE id = ? AND poll_secret_hash = ? AND expires_at > ?"
    )))
    .bind(pending_login_id)
    .bind(token_hash(poll_secret))
    .bind(now_ms())
    .fetch_optional(executor)
    .await?
    .ok_or(ApiError::Gone("login_expired"))
}

/// 承認のコードで、切れていない未承認の保留中のログインを引く。
async fn pending_by_code<'e, E>(executor: E, code: &str) -> ApiResult<Option<PendingRow>>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let Some(normalized) = normalize_code(code, USER_CODE_LEN) else {
        return Ok(None);
    };
    Ok(sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PENDING_COLUMNS} FROM pending_logins
         WHERE user_code_hash = ? AND expires_at > ? AND status = 'pending'"
    )))
    .bind(user_code_hash(&normalized))
    .bind(now_ms())
    .fetch_optional(executor)
    .await?)
}

/// 2 つ目の要素を確かめる前に、アカウントの枠と保留中のログインの枠を、1 つの書き込みの
/// トランザクションで取る。保留中のログインが切れていれば 410、アカウントがロック中なら 429。
///
/// 試行は確かめる前に数える（`attempts`）。確かめている途中の数（`in_flight`）も数え、上限に
/// 達していても途中の試行が残るあいだは消さずに 429 を返す（最後の枠で正しいパスキーや復旧コードを
/// 出した試行を、並んだ別の試行の失敗で消さない）。途中の試行が無くなれば消して 410。
/// 通ったら保留中のログインごと消すので、アカウントの記録に残るのは失敗だけになる（ADR 0015 の 4）。
async fn begin_pending_attempt(state: &AppState, pending: &PendingRow) -> ApiResult<()> {
    let max = i64::from(state.settings.pending_login_max_failures.max(1));
    let mut tx = db::begin_write(&state.pool).await?;
    let row: Option<(i64, i64, String)> = sqlx::query_as(
        "SELECT attempts, in_flight, status FROM pending_logins WHERE id = ? AND expires_at > ?",
    )
    .bind(&pending.id)
    .bind(now_ms())
    .fetch_optional(&mut *tx)
    .await?;
    let (attempts, in_flight, status) = row.ok_or(ApiError::Gone("login_expired"))?;
    // 承認済みの行は、端末のポーリングで受け取るのを待つだけにする（試行で消さない）。
    if status != "pending" {
        return Err(ApiError::Conflict("login_not_pending"));
    }
    if attempts >= max {
        if in_flight > 0 {
            return Err(ApiError::TooManyRequests {
                retry_after_secs: 1,
            });
        }
        sqlx::query("DELETE FROM pending_logins WHERE id = ? AND status = 'pending'")
            .bind(&pending.id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        return Err(ApiError::Gone("login_expired"));
    }
    reserve_second_factor_attempt(state, &mut tx, pending.user_id).await?;
    sqlx::query(
        "UPDATE pending_logins SET attempts = attempts + 1, in_flight = in_flight + 1 WHERE id = ?",
    )
    .bind(&pending.id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// 確かめに失敗した試行を終える。上限に達していて、途中の試行が残っていなければ消す。
/// 並んだ別の試行で承認済みになった行は消さない。
async fn finish_failed_attempt(state: &AppState, id: &str) -> ApiResult<()> {
    let mut tx = db::begin_write(&state.pool).await?;
    sqlx::query("UPDATE pending_logins SET in_flight = MAX(in_flight - 1, 0) WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "DELETE FROM pending_logins
         WHERE id = ? AND attempts >= ? AND in_flight = 0 AND status = 'pending'",
    )
    .bind(id)
    .bind(i64::from(state.settings.pending_login_max_failures.max(1)))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

/// 保留中のログインを消してセッションを作り、トークンを返す。保留中のログインがもう無い・切れた
/// （同時に別の要求が使った、確かめているあいだに期限が来た）なら 410 で、呼ぶ側はコミットしない。
///
/// `second_factor_at` は 2 つ目の要素を確かめた時刻（承認の画面なら承認した時刻）。
/// `verified_now` が真（この要求で 2 つ目の要素を確かめた）なら、失敗の記録も同じトランザクションで
/// 消し、トークンを出したあとに失敗しうる DB の処理を残さない。ポーリングで承認済みのログインを
/// 受け取るときは偽にし、承認のあとに別のログインで記録された失敗やロックを消さない（承認のときに
/// 消してある）。戻り値のメールアドレスで、コミットのあとにメモリのログインの失敗の記録を消す。
async fn complete(
    state: &AppState,
    tx: &mut sqlx::SqliteConnection,
    pending: &PendingRow,
    second_factor_at: i64,
    verified_now: bool,
    login: LoginInfo,
) -> ApiResult<(crate::api::auth::TokenResponse, Option<String>)> {
    let deleted = sqlx::query("DELETE FROM pending_logins WHERE id = ? AND expires_at > ?")
        .bind(&pending.id)
        .bind(now_ms())
        .execute(&mut *tx)
        .await?;
    if deleted.rows_affected() == 0 {
        return Err(ApiError::Gone("login_expired"));
    }
    // 確かめたパスキーが、確かめたあとに消されていれば、セッションを出さない（ADR 0017 の 6。消す側は、
    // まだ無いセッションを失効できない）。
    if let Some(id) = login.credential_id {
        let alive: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?")
                .bind(id)
                .bind(pending.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        if alive.is_none() {
            return Err(ApiError::Gone("login_expired"));
        }
    }
    // 作ったあとにパスワードが変わっていれば、古いパスワードで始めたログインからセッションを
    // 作らない（ADR 0016 の 2-3）。パスワードの変更は同じトランザクションで保留中のログインを
    // 消すので、ここで違うのは、その順序の守りが崩れたときだけ。
    crate::api::auth::ensure_auth_epoch(
        &mut *tx,
        pending.user_id,
        pending.auth_epoch,
        ApiError::Gone("login_expired"),
    )
    .await?;
    let tokens = insert_session(
        state,
        &mut *tx,
        pending.user_id,
        &pending.device_name,
        Some(second_factor_at),
        login,
    )
    .await?;
    if verified_now {
        reset_second_factor_failures(&mut *tx, pending.user_id).await?;
    }
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
        .bind(pending.user_id)
        .fetch_optional(&mut *tx)
        .await?;
    Ok((tokens, email))
}

/// コミットのあとに、メールアドレスごとのログインの失敗の記録（メモリ）を消す。
fn after_commit(state: &AppState, email: Option<String>) {
    if let Some(email) = email {
        state.login_limiter.reset(&email);
    }
}

fn challenge_json(state: &PasskeyAuthentication) -> ApiResult<String> {
    serde_json::to_string(state)
        .map_err(|_| ApiError::internal("challenge の状態を保存できませんでした"))
}

/// 保留中のログインの challenge の置き場所。
#[derive(Clone, Copy)]
enum Challenge<'a> {
    /// WebUI のその場の確かめ（`inline_state`）。
    Inline,
    /// 承認の画面（`approval_state`）。照会で出した操作用のトークン（のハッシュ）が今のものと
    /// 同じときだけ取り出す（照会し直したあとに、古いトークンの要求が新しい challenge を使わない）。
    Approval(&'a [u8]),
}

/// challenge の状態を取り出して消す（1 回だけ使える）。無ければ 400 `invalid_challenge`。
/// 承認の画面の challenge は、今の操作用のトークン・未承認・切れていないことを条件に取り出す。
async fn take_challenge(
    state: &AppState,
    id: &str,
    which: Challenge<'_>,
) -> ApiResult<PasskeyAuthentication> {
    let mut tx = db::begin_write(&state.pool).await?;
    let json: Option<Option<String>> = match which {
        Challenge::Inline => {
            let json = sqlx::query_scalar("SELECT inline_state FROM pending_logins WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
            sqlx::query("UPDATE pending_logins SET inline_state = NULL WHERE id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
            json
        }
        Challenge::Approval(token_hash) => {
            let now = now_ms();
            let json = sqlx::query_scalar(
                "SELECT approval_state FROM pending_logins
                 WHERE id = ? AND approval_token_hash = ? AND status = 'pending' AND expires_at > ?",
            )
            .bind(id)
            .bind(token_hash)
            .bind(now)
            .fetch_optional(&mut *tx)
            .await?;
            // 操作用のトークンは残す（確かめに失敗しても、同じ画面で challenge を取り直して再試行や
            // 拒否ができるように。照会の枠を使い切られていても止めない、ADR 0015 の 3-2）。
            sqlx::query(
                "UPDATE pending_logins SET approval_state = NULL
                 WHERE id = ? AND approval_token_hash = ? AND status = 'pending' AND expires_at > ?",
            )
            .bind(id)
            .bind(token_hash)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            json
        }
    };
    tx.commit().await?;
    let json = json
        .flatten()
        .ok_or(ApiError::BadRequest("invalid_challenge"))?;
    serde_json::from_str(&json)
        .map_err(|_| ApiError::internal("challenge の状態を読めませんでした"))
}

#[derive(Serialize)]
pub struct OptionsResponse {
    pub options: RequestChallengeResponse,
}

// ---------------------------------------------------------------------------
// WebUI：その場で確かめる（ADR 0015 の 3-1）
// ---------------------------------------------------------------------------

/// `POST /auth/login/passkey/options`：パスキーの要求のオプションを返す。
pub async fn passkey_options(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PendingRef>,
) -> ApiResult<Json<OptionsResponse>> {
    let pending = pending_by_secret(&state.pool, &req.pending_login_id, &req.poll_secret).await?;
    let passkeys = load_passkeys(&state.pool, pending.user_id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::Conflict("no_passkeys"));
    }
    let (options, auth_state) = start_authentication(&state, &passkeys)?;
    sqlx::query("UPDATE pending_logins SET inline_state = ? WHERE id = ?")
        .bind(challenge_json(&auth_state)?)
        .bind(&pending.id)
        .execute(&state.pool)
        .await?;
    Ok(Json(OptionsResponse { options }))
}

// 秘密のフィールドを `#[serde(flatten)]` で読むと、serde が値を途中のバッファに写す（ゼロ化されない）
// ので、`PendingRef` のフィールドを並べて書く。
#[derive(Deserialize)]
pub struct PasskeyLoginRequest {
    pub pending_login_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub poll_secret: Zeroizing<String>,
    pub credential: ClientCredential<PublicKeyCredential>,
}

/// `POST /auth/login/passkey`：パスキーで確かめ、セッションを作る。合わなければ 403
/// `second_factor_failed`。
pub async fn passkey_login(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PasskeyLoginRequest>,
) -> ApiResult<SecretJsonResponse<crate::api::auth::TokenResponse>> {
    let pending = pending_by_secret(&state.pool, &req.pending_login_id, &req.poll_secret).await?;
    // challenge は 1 回だけ使える。有効な challenge を取り出してから、確かめる直前に試行の枠を取る。
    let auth_state = take_challenge(&state, &pending.id, Challenge::Inline).await?;
    begin_pending_attempt(&state, &pending).await?;
    let Some(credential_id) =
        verify_assertion(&state, pending.user_id, &auth_state, &req.credential).await?
    else {
        finish_failed_attempt(&state, &pending.id).await?;
        return Err(ApiError::Forbidden("second_factor_failed"));
    };
    let mut tx = db::begin_write(&state.pool).await?;
    let (tokens, email) = complete(
        &state,
        &mut tx,
        &pending,
        now_ms(),
        true,
        LoginInfo::with_passkey(credential_id),
    )
    .await?;
    tx.commit().await?;
    after_commit(&state, email);
    Ok(SecretJsonResponse(tokens))
}

// ---------------------------------------------------------------------------
// どこからでも：復旧コード（ADR 0015 の 5）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RecoveryLoginRequest {
    pub pending_login_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub poll_secret: Zeroizing<String>,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub recovery_code: Zeroizing<String>,
}

/// `POST /auth/login/recovery`：復旧コードで通る。使ったコードは、セッションを作るのと同じ
/// トランザクションで消す。合わなければ 403 `second_factor_failed`。
pub async fn recovery_login(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<RecoveryLoginRequest>,
) -> ApiResult<SecretJsonResponse<crate::api::auth::TokenResponse>> {
    let pending = pending_by_secret(&state.pool, &req.pending_login_id, &req.poll_secret).await?;
    begin_pending_attempt(&state, &pending).await?;
    let mut tx = db::begin_write(&state.pool).await?;
    if !consume_recovery_code(&mut tx, pending.user_id, &req.recovery_code).await? {
        drop(tx);
        finish_failed_attempt(&state, &pending.id).await?;
        return Err(ApiError::Forbidden("second_factor_failed"));
    }
    // 復旧コードで始めたセッションは、パスキーに結び付けない（ADR 0017 の 4）。
    let (tokens, email) = complete(
        &state,
        &mut tx,
        &pending,
        now_ms(),
        true,
        LoginInfo::AUTH_KEY,
    )
    .await?;
    tx.commit().await?;
    after_commit(&state, email);
    Ok(SecretJsonResponse(tokens))
}

// ---------------------------------------------------------------------------
// CLI と拡張：ポーリング（ADR 0015 の 3-2）
// ---------------------------------------------------------------------------

/// `POST /auth/login/poll`：承認されていればセッションを作って 200、まだなら 202
/// `{"status":"pending"}`、切れた・拒否された・`poll_secret` が違うなら 410 `login_expired`。
/// 前のポーリングから `interval` 秒たっていなければ 429 `slow_down`。
pub async fn poll(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<PendingRef>,
) -> ApiResult<Response> {
    let mut tx = db::begin_write(&state.pool).await?;
    let pending = pending_by_secret(&mut *tx, &req.pending_login_id, &req.poll_secret).await?;
    let now = now_ms();
    let interval = ttl_ms(state.settings.pending_login_poll_interval);
    if let Some(last) = pending.last_poll_at {
        let next = last.saturating_add(interval);
        if next > now {
            return Err(ApiError::SlowDown {
                retry_after_secs: u64::try_from((next - now) / 1000).unwrap_or(0) + 1,
            });
        }
    }
    if pending.status != "approved" {
        sqlx::query("UPDATE pending_logins SET last_poll_at = ? WHERE id = ?")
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
    }
    let approved_at = pending.approved_at.unwrap_or_else(now_ms);
    // 承認に使ったパスキーが、承認のあとに消されていれば、トークンを出さない（ADR 0017 の 6。消す側は、
    // まだ無いセッションを失効できない）。
    let login = match pending.approved_credential_id {
        Some(id) => {
            let alive: Option<i64> = sqlx::query_scalar(
                "SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?",
            )
            .bind(id)
            .bind(pending.user_id)
            .fetch_optional(&mut *tx)
            .await?;
            if alive.is_none() {
                sqlx::query("DELETE FROM pending_logins WHERE id = ?")
                    .bind(&pending.id)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                return Err(ApiError::Gone("login_expired"));
            }
            LoginInfo::with_passkey(id)
        }
        None => LoginInfo::AUTH_KEY,
    };
    let (tokens, email) = complete(&state, &mut tx, &pending, approved_at, false, login).await?;
    tx.commit().await?;
    after_commit(&state, email);
    Ok(SecretJsonResponse(tokens).into_response())
}

// ---------------------------------------------------------------------------
// 承認の画面（ADR 0015 の 3-2）
// ---------------------------------------------------------------------------

/// 承認のコードの照会の枠の鍵（`rate_limits` テーブル）。
const LOOKUP_RATE_KEY: &str = "approval_lookup";
/// 照会の枠の窓の長さ。
const LOOKUP_WINDOW_MS: i64 = 60_000;

/// 1 つの送り元の、照会の失敗の枠の鍵の前置き（`rate_limits` テーブル。#193）。
const LOOKUP_SOURCE_PREFIX: &str = "approval_lookup:";

/// 照会の枠を 1 つ取る。窓の上限に達していれば 429。取った窓の始まりを返す。
///
/// 照会で分かるのは端末の名前と時刻だけで、承認にはそのアカウントのパスキーが要る。コードの
/// 総当たりを遅くするために数える。枠は DB（`rate_limits`）で持ち、照会の前に取るので、同じ DB の
/// 複数のプロセスでも、並んだ要求でも上限を超えない。コードが見つかったら [`release_lookup`] で
/// 返すので、数えるのは失敗した照会だけになる。
pub(crate) async fn reserve_lookup(state: &AppState, key: &str, limit: u32) -> ApiResult<i64> {
    let mut tx = db::begin_write(&state.pool).await?;
    let window_start = reserve_window(&mut tx, key, limit).await?;
    tx.commit().await?;
    Ok(window_start)
}

/// [`reserve_lookup`] の中身。呼ぶ側の書き込みのトランザクションで枠を取る（ほかの枠と一緒に取り、
/// どれかで断ったら、まとめて戻すため）。
pub(crate) async fn reserve_window(
    tx: &mut sqlx::SqliteConnection,
    key: &str,
    limit: u32,
) -> ApiResult<i64> {
    let limit = i64::from(limit);
    let now = now_ms();
    let row: Option<(i64, i64)> =
        sqlx::query_as("SELECT window_start, count FROM rate_limits WHERE key = ?")
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
    let (window_start, count) = match row {
        Some((start, count)) if start.saturating_add(LOOKUP_WINDOW_MS) > now => (start, count),
        _ => (now, 0),
    };
    if count >= limit {
        let left = window_start.saturating_add(LOOKUP_WINDOW_MS) - now;
        return Err(ApiError::TooManyRequests {
            retry_after_secs: u64::try_from(left / 1000).unwrap_or(0) + 1,
        });
    }
    sqlx::query(
        "INSERT INTO rate_limits (key, window_start, count) VALUES (?, ?, ?)
         ON CONFLICT (key) DO UPDATE SET window_start = excluded.window_start, count = excluded.count",
    )
    .bind(key)
    .bind(window_start)
    .bind(count + 1)
    .execute(&mut *tx)
    .await?;
    Ok(window_start)
}

/// 見つかった照会の枠を返す。枠を取った窓がまだ続いているときだけ減らす（次の窓の失敗を減らさない）。
pub(crate) async fn release_lookup<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Sqlite>,
    key: &str,
    window_start: i64,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE rate_limits SET count = MAX(count - 1, 0) WHERE key = ? AND window_start = ?",
    )
    .bind(key)
    .bind(window_start)
    .execute(executor)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
pub struct CodeRequest {
    pub user_code: String,
}

/// 承認のコードで保留中のログインを引く（照会）。照会の前に、送り元ごとの枠と、サーバ全体の枠を
/// 取り、見つかれば返す。無ければ 404（枠を返さないので、失敗として数える）。
///
/// 送り元ごとの枠（`approval_lookup_failures_per_source`）を先に取るので、1 つの送り元が無効な照会を
/// 続けても、サーバ全体の枠（`approval_lookup_failures_per_minute`）を使い切れず、ほかの利用者の承認を
/// 止められない（#193）。サーバ全体の枠は、多くの送り元に分けた総当たりを遅くするために残す。
async fn pending_for_lookup(
    state: &AppState,
    source: &ClientSource,
    code: &str,
) -> ApiResult<PendingRow> {
    let per_source = source
        .0
        .as_ref()
        .map(|s| format!("{LOOKUP_SOURCE_PREFIX}{s}"));
    let source_window = match &per_source {
        Some(key) => Some(
            reserve_lookup(
                state,
                key,
                state.settings.approval_lookup_failures_per_source,
            )
            .await?,
        ),
        None => None,
    };
    let window = match reserve_lookup(
        state,
        LOOKUP_RATE_KEY,
        state.settings.approval_lookup_failures_per_minute,
    )
    .await
    {
        Ok(window) => window,
        Err(err) => {
            // サーバ全体の枠で断った。照会していないので、送り元の枠は返す。
            if let (Some(key), Some(w)) = (&per_source, source_window) {
                release_lookup(&state.pool, key, w).await?;
            }
            return Err(err);
        }
    };
    let pending = pending_by_code(&state.pool, code)
        .await?
        .ok_or(ApiError::NotFound)?;
    release_lookup(&state.pool, LOOKUP_RATE_KEY, window).await?;
    if let (Some(key), Some(w)) = (&per_source, source_window) {
        release_lookup(&state.pool, key, w).await?;
    }
    Ok(pending)
}

/// 承認の画面の照会で出した操作用のトークンで、切れていない未承認の保留中のログインを引く。
/// 無ければ 404。トークンは 256 ビットの乱数なので、照会の枠では数えない（照会の失敗が上限に
/// 達していても、照会に通って画面を開いている利用者の承認と拒否を止めない）。
async fn pending_for_action(state: &AppState, approval_token: &str) -> ApiResult<PendingRow> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {PENDING_COLUMNS} FROM pending_logins
         WHERE approval_token_hash = ? AND expires_at > ? AND status = 'pending'"
    )))
    .bind(token_hash(approval_token))
    .bind(now_ms())
    .fetch_optional(&state.pool)
    .await?
    .ok_or(ApiError::NotFound)
}

#[derive(Serialize)]
pub struct LookupResponse {
    /// 承認と拒否に使う操作用のトークン（照会ごとに作り直す）。
    pub approval_token: Zeroizing<String>,
    pub device_name: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub options: RequestChallengeResponse,
}

/// `POST /auth/login/approvals/lookup`：承認のコードで、端末の名前・始めた時刻と、パスキーの
/// 要求のオプションを返す（ログインしていなくても呼べる）。
pub async fn approval_lookup(
    State(state): State<AppState>,
    source: ClientSource,
    ApiJson(req): ApiJson<CodeRequest>,
) -> ApiResult<SecretJsonResponse<LookupResponse>> {
    let pending = pending_for_lookup(&state, &source, &req.user_code).await?;
    let passkeys = load_passkeys(&state.pool, pending.user_id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::Conflict("no_passkeys"));
    }
    let (options, auth_state) = start_authentication(&state, &passkeys)?;
    let approval_token = new_token(APPROVAL_TOKEN_PREFIX)?;
    sqlx::query(
        "UPDATE pending_logins SET approval_state = ?, approval_token_hash = ? WHERE id = ?",
    )
    .bind(challenge_json(&auth_state)?)
    .bind(token_hash(&approval_token))
    .bind(&pending.id)
    .execute(&state.pool)
    .await?;
    Ok(SecretJsonResponse(LookupResponse {
        approval_token,
        device_name: pending.device_name,
        created_at: pending.created_at,
        expires_at: pending.expires_at,
        options,
    }))
}

#[derive(Deserialize)]
pub struct ApproveRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub approval_token: Zeroizing<String>,
    pub credential: ClientCredential<PublicKeyCredential>,
}

#[derive(Deserialize)]
pub struct DenyRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub approval_token: Zeroizing<String>,
}

#[derive(Deserialize)]
pub struct ApprovalOptionsRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub approval_token: Zeroizing<String>,
}

/// `POST /auth/login/approvals/options`：照会で出した操作用のトークンで、パスキーの要求の
/// オプションを作り直す（確かめに失敗したあとの再試行。照会の枠では数えない）。
pub async fn approval_options(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<ApprovalOptionsRequest>,
) -> ApiResult<Json<OptionsResponse>> {
    let pending = pending_for_action(&state, &req.approval_token).await?;
    let passkeys = load_passkeys(&state.pool, pending.user_id).await?;
    if passkeys.is_empty() {
        return Err(ApiError::Conflict("no_passkeys"));
    }
    let (options, auth_state) = start_authentication(&state, &passkeys)?;
    let res = sqlx::query(
        "UPDATE pending_logins SET approval_state = ?
         WHERE id = ? AND approval_token_hash = ? AND status = 'pending' AND expires_at > ?",
    )
    .bind(challenge_json(&auth_state)?)
    .bind(&pending.id)
    .bind(token_hash(&req.approval_token))
    .bind(now_ms())
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    Ok(Json(OptionsResponse { options }))
}

/// `POST /auth/login/approvals/approve`：パスキーで確かめ、保留中のログインを承認済みにする（204）。
/// 端末は次のポーリングでトークンを受け取る。合わなければ 403 `second_factor_failed`。操作用の
/// トークンは残るので、`approvals/options` で challenge を取り直して再試行するか、拒否できる。
pub async fn approval_approve(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<ApproveRequest>,
) -> ApiResult<StatusCode> {
    let pending = pending_for_action(&state, &req.approval_token).await?;
    let token_hash = token_hash(&req.approval_token);
    let auth_state = take_challenge(
        &state,
        &pending.id,
        Challenge::Approval(token_hash.as_slice()),
    )
    .await?;
    begin_pending_attempt(&state, &pending).await?;
    let Some(credential_id) =
        verify_assertion(&state, pending.user_id, &auth_state, &req.credential).await?
    else {
        finish_failed_attempt(&state, &pending.id).await?;
        return Err(ApiError::Forbidden("second_factor_failed"));
    };
    // 承認した時刻を記録し、ポーリングで作るセッションの second_factor_at に使う（端末が遅れて
    // 受け取っても、step-up の時間を延ばさない）。
    let now = now_ms();
    let mut tx = db::begin_write(&state.pool).await?;
    let res = sqlx::query(
        "UPDATE pending_logins SET status = 'approved', approved_at = ?,
                                   approved_credential_id = ?,
                                   in_flight = MAX(in_flight - 1, 0)
         WHERE id = ? AND status = 'pending' AND expires_at > ?",
    )
    .bind(now)
    .bind(credential_id)
    .bind(&pending.id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    if res.rows_affected() == 0 {
        return Err(ApiError::Gone("login_expired"));
    }
    reset_second_factor_failures(&mut *tx, pending.user_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /auth/login/approvals/deny`：保留中のログインを消す（204）。端末のポーリングは 410 になる。
/// 引いたあとで承認された・切れたなら 409 `login_not_pending`。
pub async fn approval_deny(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<DenyRequest>,
) -> ApiResult<StatusCode> {
    let pending = pending_for_action(&state, &req.approval_token).await?;
    // 照会し直して操作用のトークンが変わっていれば、古いトークンでは消さない。
    let res = sqlx::query(
        "DELETE FROM pending_logins
         WHERE id = ? AND approval_token_hash = ? AND status = 'pending' AND expires_at > ?",
    )
    .bind(&pending.id)
    .bind(token_hash(&req.approval_token))
    .bind(now_ms())
    .execute(&state.pool)
    .await?;
    if res.rows_affected() == 0 {
        // 引いたあとで承認された・切れた。拒否できていないことを返す。
        return Err(ApiError::Conflict("login_not_pending"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// 切れた保留中のログインを消す（定期処理）。
pub async fn purge_expired(pool: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    let now = now_ms();
    // 窓の終わった照会の枠と、PRF の解錠のログインの枠（送り元・クレデンシャルごとの行が増え続けないように。
    // どれも 1 分の窓）。
    sqlx::query(
        "DELETE FROM rate_limits
         WHERE (key = ? OR key LIKE ? ESCAPE '\\' OR key LIKE ? ESCAPE '\\'
                OR key LIKE ? ESCAPE '\\') AND window_start <= ?",
    )
    .bind(LOOKUP_RATE_KEY)
    .bind("approval\\_lookup:%")
    .bind("passkey\\_unlock%")
    .bind("cli\\_approval:%")
    .bind(now.saturating_sub(LOOKUP_WINDOW_MS))
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM cli_approval_requests WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM extension_approval_requests WHERE expires_at <= ?")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(
        sqlx::query("DELETE FROM pending_logins WHERE expires_at <= ?")
            .bind(now)
            .execute(pool)
            .await?
            .rows_affected(),
    )
}
