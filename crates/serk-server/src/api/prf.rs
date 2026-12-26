//! パスキーの PRF で開く（ADR 0017 の 2・4・6、#168 の段取り 6）。
//!
//! - **有効にする**：`POST /account/passkeys/{id}/prf/options` で challenge を作り、
//!   `PUT /account/passkeys/{id}/prf` で、そのパスキーのアサーションと、PRF Wrap Key で包んだ Account Key を
//!   受け取る。アサーションで step-up も満たす。サーバは包んだものを置くだけで、PRF の値・PRF Wrap Key・
//!   Account Key は受け取らない（ゼロ知識の境界は変えない）
//! - **無効にする**：`DELETE /account/passkeys/{id}/prf`（step-up）。そのパスキーで始めたセッションを失効させる
//! - **解錠のログイン**：`POST /auth/passkey-unlock/options` と `POST /auth/passkey-unlock`。メールアドレスを
//!   聞かず、認証器にクレデンシャルを選ばせる（discoverable）。PRF のラップのあるパスキーだけが、それだけで
//!   セッションを始められる（`sessions.login_method = passkey_prf`）
//! - パスキーだけで始めたセッションでは、認証の設定を変える操作に Auth Key も求める
//!   （[`reauthenticate_passkey_session`]、ADR 0017 の 4）

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, Passkey, PublicKeyCredential, RequestChallengeResponse,
};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::account::{
    MAX_REWRAPPED_KEY_LEN, account_identity, commit_and_checkpoint, master_row,
    validate_account_key_id,
};
use crate::api::auth::{
    AuthUser, KdfParamsDto, LoginInfo, MasterKdfDto, TokenResponse, ensure_auth_epoch,
    insert_session, verify_auth_key,
};
use crate::api::login::{release_lookup, reserve_lookup, reserve_window};
use crate::api::passkeys::{
    AuthenticationOptions, ReauthBody, begin_second_factor_attempt,
    ensure_second_factor_not_locked, ensure_session, optional_secret, random_bytes,
    record_assertion, require_full_session, reset_second_factor_failures,
    revoke_sessions_of_credential, store_challenge, take_challenge, ttl_ms, webauthn,
};
use crate::api::{
    ClientCredential, OptionalSecretJson, SecretJson, SecretJsonResponse, validate_envelope,
};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};
use crate::source::ClientSource;

/// PRF の解錠を有効にする challenge の用途（`webauthn_challenges.purpose`）。
const PURPOSE_PRF_ENABLE: &str = "prf_enable";

/// `rate_limits` の鍵：解錠のログインの challenge の、送り元ごとの発行の数。
const UNLOCK_OPTIONS_SOURCE_PREFIX: &str = "passkey_unlock_options:";
/// `rate_limits` の鍵：解錠のログインの失敗の、サーバ全体の数。
const UNLOCK_FAILURES_KEY: &str = "passkey_unlock_failures";
/// `rate_limits` の鍵：解錠のログインの失敗の、クレデンシャルごとの数。
const UNLOCK_FAILURES_CREDENTIAL_PREFIX: &str = "passkey_unlock_failures:";

// ---------------------------------------------------------------------------
// パスキーだけで始めたセッションの Auth Key（ADR 0017 の 4）
// ---------------------------------------------------------------------------

/// このセッションを PRF のパスキーだけで始めたか（`sessions.login_method = passkey_prf`）。
async fn is_passkey_session(state: &AppState, user: &AuthUser) -> ApiResult<bool> {
    let method: Option<String> =
        sqlx::query_scalar("SELECT login_method FROM sessions WHERE id = ? AND user_id = ?")
            .bind(&user.session_id)
            .bind(user.user_id)
            .fetch_optional(&state.pool)
            .await?;
    Ok(method.as_deref() == Some("passkey_prf"))
}

/// パスキーだけで始めたセッションなら、本文の Auth Key を照らし直し、照らした認証の世代を返す。
/// そうでなければ `None`（Auth Key は要らない）。
///
/// 認証の設定を変える操作（パスキーの追加と削除・PRF の有効と無効・復旧コードの作り直し）と、Master Key の
/// ラップを置き換える操作（第 2 段と鍵の階層の切り替え）で呼ぶ。同期するパスキーだけが漏れた人が、パスキー
/// だけで始めたセッションから、マスターパスワードと Secret Key を持つ本人を締め出すのを防ぐ。Auth Key が
/// 無ければ 403 `reauthentication_required`、合わなければ 403 `reauthentication_failed`。
///
/// Argon2id を回すので、書き込みのトランザクションの外で呼び、トランザクションの中で
/// [`ensure_reauthenticated`] を呼ぶ。
pub(crate) async fn reauthenticate_passkey_session(
    state: &AppState,
    user: &AuthUser,
    current_auth_key: Option<&Zeroizing<String>>,
) -> ApiResult<Option<i64>> {
    if !user.cli_approval && !is_passkey_session(state, user).await? {
        return Ok(None);
    }
    let key = current_auth_key.ok_or(ApiError::Forbidden("reauthentication_required"))?;
    Ok(Some(
        verify_auth_key(state, user.user_id, key.as_str()).await?,
    ))
}

/// [`reauthenticate_passkey_session`] で照らした世代が、書き込みのトランザクションの中でも今の値かを
/// 確かめる（違えば 409 `credentials_changed`。ADR 0016 の 2-3）。
pub(crate) async fn ensure_reauthenticated<'e, E>(
    executor: E,
    user: &AuthUser,
    epoch: Option<i64>,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    match epoch {
        Some(expected) => {
            ensure_auth_epoch(
                executor,
                user.user_id,
                expected,
                ApiError::Conflict("credentials_changed"),
            )
            .await
        }
        None => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// 有効にする・無効にする（ADR 0017 の 2-1）
// ---------------------------------------------------------------------------

/// 有効にする challenge に保存するもの。
#[derive(Serialize, Deserialize)]
struct PrfEnableChallenge {
    /// 有効にしようとしたパスキー（`webauthn_credentials.id`）。
    passkey_id: i64,
    state: DiscoverableAuthentication,
}

/// PRF の解錠を有効にできるアカウントか（サーバで版 2 を有効にしていて、アカウントが版 2 で、Account Key の
/// 作り直しの途中でない）。
fn ensure_prf_allowed(state: &AppState, row: &crate::api::account::MasterRow) -> ApiResult<()> {
    if !state.settings.passkey_unlock {
        return Err(ApiError::Conflict("passkey_unlock_disabled"));
    }
    if !state.settings.key_hierarchy_v2 {
        return Err(ApiError::Conflict("key_hierarchy_disabled"));
    }
    if row.key_hierarchy != 2 {
        return Err(ApiError::Conflict("key_hierarchy_changed"));
    }
    if row.pending_account_key_id.is_some() {
        return Err(ApiError::Conflict("account_key_rotation_pending"));
    }
    Ok(())
}

/// アカウントのパスキーを 1 つ読む。無ければ 404。
async fn load_passkey<'e, E>(executor: E, user_id: i64, id: i64) -> ApiResult<Passkey>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let json: String =
        sqlx::query_scalar("SELECT passkey FROM webauthn_credentials WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .fetch_optional(executor)
            .await?
            .ok_or(ApiError::NotFound)?;
    serde_json::from_str(&json).map_err(|_| ApiError::internal("パスキーの記録を読めませんでした"))
}

/// `POST /account/passkeys/{id}/prf/options`：PRF の解錠を有効にする `get()` の challenge を作る。
///
/// `allowCredentials` は空で返す（解錠のログインと同じ呼び方で、そのクレデンシャルを選べ、PRF の値が
/// 返ることを確かめるため）。普通のセッションで呼べる（このアサーションが step-up になる）。
pub async fn enable_options(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
) -> ApiResult<Json<AuthenticationOptions>> {
    require_full_session(&user)?;
    let webauthn = webauthn(&state)?;
    ensure_prf_allowed(&state, &master_row(&state.pool, user.user_id).await?)?;
    load_passkey(&state.pool, user.user_id, id).await?;
    let (options, auth_state) = webauthn
        .start_discoverable_authentication()
        .map_err(|_| ApiError::internal("パスキーの確かめを始められませんでした"))?;
    let challenge_id = store_challenge(
        &state,
        &user,
        PURPOSE_PRF_ENABLE,
        &PrfEnableChallenge {
            passkey_id: id,
            state: auth_state,
        },
    )
    .await?;
    Ok(Json(AuthenticationOptions {
        challenge_id,
        options: modal(options),
    }))
}

/// webauthn-rs は discoverable の challenge を、入力欄の候補に出す形（`mediation: conditional`）で返す。
/// ここでは利用者がボタンを押して呼ぶので、その指定を外す（クライアントが既定の形で呼べるように）。
fn modal(mut options: RequestChallengeResponse) -> RequestChallengeResponse {
    options.mediation = None;
    options
}

/// PRF と復旧キーのラップの形式の番号を確かめる。受け付けるのは 2 だけ。番号を送らない古いクライアントの
/// ラップはどのクライアントも開けないので、保存する前に断る（ADR 0017 の 6）。クライアントの申告なので、
/// 2 と書いてあっても v2 のラップとは限らない。
pub(crate) fn validate_wrap_format(format: Option<i64>) -> ApiResult<()> {
    match format {
        Some(2) => Ok(()),
        _ => Err(ApiError::BadRequest("invalid_wrap_format")),
    }
}

/// `PUT /account/passkeys/{id}/prf` の本文。
#[derive(Deserialize)]
pub struct EnablePrf {
    pub challenge_id: String,
    /// `options` の challenge への、そのパスキーのアサーション（PRF の値は入れない）。
    pub assertion: ClientCredential<PublicKeyCredential>,
    /// PRF Wrap Key で包んだ Account Key（エンベロープ。AAD の `record_kind` は `account_key_prf_v2`）。
    pub prf_wrapped_account_key: String,
    /// ラップの形式の番号（[`validate_wrap_format`]）。省略も `invalid_wrap_format` で断るため `Option` で受ける。
    pub wrap_format: Option<i64>,
    /// 包んだ Account Key の ID。今の `users.account_key_id` と照らす。
    pub account_key_id: String,
    /// パスキーだけで始めたセッションでだけ要る、今のパスワードの Auth Key（ADR 0017 の 4）。
    #[serde(default, deserialize_with = "optional_secret")]
    pub current_auth_key: Option<Zeroizing<String>>,
}

/// `PUT /account/passkeys/{id}/prf`：そのパスキーで確かめ、PRF のラップを置く（204）。
///
/// アサーションを、route の `{id}` のパスキーで、このセッションと `{id}` の challenge に対して確かめ、
/// step-up を満たしたものとする（`second_factor_at` を入れる）。書き込みのトランザクションで、本文の
/// `account_key_id` が今の Account Key かを照らす（違えば 409 `account_key_changed`）。ほかのパスキーで
/// step-up しただけのセッションで、対象のパスキーを確かめずにラップを書き換えさせないため。
pub async fn enable(
    State(state): State<AppState>,
    user: AuthUser,
    Path(id): Path<i64>,
    SecretJson(req): SecretJson<EnablePrf>,
) -> ApiResult<StatusCode> {
    require_full_session(&user)?;
    let webauthn = webauthn(&state)?;
    validate_account_key_id(&req.account_key_id)?;
    validate_wrap_format(req.wrap_format)?;
    if req.prf_wrapped_account_key.len() > MAX_REWRAPPED_KEY_LEN {
        return Err(ApiError::BadRequest("invalid_envelope"));
    }
    validate_envelope(&req.prf_wrapped_account_key)?;
    let epoch =
        reauthenticate_passkey_session(&state, &user, req.current_auth_key.as_ref()).await?;

    let challenge: PrfEnableChallenge =
        take_challenge(&state, &user, PURPOSE_PRF_ENABLE, &req.challenge_id).await?;
    if challenge.passkey_id != id {
        return Err(ApiError::BadRequest("invalid_challenge"));
    }
    let passkey = load_passkey(&state.pool, user.user_id, id).await?;
    // 選んだパスキーが違う。クライアントは「選んだパスキーが違います」と出してやり直させる。
    if req.assertion.raw_id.as_slice() != passkey.cred_id().as_slice() {
        return Err(ApiError::BadRequest("wrong_passkey"));
    }
    begin_second_factor_attempt(&state, user.user_id).await?;
    let Ok(result) =
        webauthn.finish_discoverable_authentication_v2(&req.assertion, challenge.state, &passkey)
    else {
        return Err(ApiError::Forbidden("second_factor_failed"));
    };
    if record_assertion(&state, user.user_id, &result)
        .await?
        .is_none()
    {
        return Err(ApiError::Forbidden("second_factor_failed"));
    }

    let mut tx = user.begin_write(&state).await?;
    ensure_session(&state, &mut *tx, &user, false).await?;
    ensure_reauthenticated(&mut *tx, &user, epoch).await?;
    let row = master_row(&mut *tx, user.user_id).await?;
    ensure_prf_allowed(&state, &row)?;
    if row.account_key_id.as_deref() != Some(req.account_key_id.as_str()) {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    let now = now_ms();
    let updated = sqlx::query(
        "UPDATE webauthn_credentials
         SET prf_wrapped_account_key = ?, prf_account_key_id = ?, prf_enabled_at = ?,
             prf_wrap_format = ?
         WHERE id = ? AND user_id = ?",
    )
    .bind(&req.prf_wrapped_account_key)
    .bind(&req.account_key_id)
    .bind(now)
    .bind(req.wrap_format)
    .bind(id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() == 0 {
        return Err(ApiError::NotFound);
    }
    sqlx::query("UPDATE sessions SET second_factor_at = ? WHERE id = ?")
        .bind(now)
        .bind(&user.session_id)
        .execute(&mut *tx)
        .await?;
    reset_second_factor_failures(&mut *tx, user.user_id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /account/passkeys/{id}/prf`：PRF の解錠を無効にする（step-up。パスキーだけで始めたセッションでは
/// Auth Key も）。
///
/// PRF のラップを消し、同じトランザクションで、そのパスキーで始めたセッション（拡張用も）を失効させる。
/// コミットのあとに WAL を切り詰める（古いラップを WAL に残さない。ADR 0012 の 8）。
pub async fn disable(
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
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT prf_wrapped_account_key IS NOT NULL FROM webauthn_credentials
         WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    match enabled {
        None => return Err(ApiError::NotFound),
        Some(false) => return Ok(StatusCode::NO_CONTENT),
        Some(true) => {}
    }
    sqlx::query(
        "UPDATE webauthn_credentials
         SET prf_wrapped_account_key = NULL, prf_account_key_id = NULL, prf_enabled_at = NULL,
             prf_wrap_format = NULL
         WHERE id = ? AND user_id = ?",
    )
    .bind(id)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    revoke_sessions_of_credential(&mut tx, user.user_id, id, &user.session_id).await?;
    commit_and_checkpoint(&state, tx, "PRF の解錠の無効").await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// 解錠のログイン（ADR 0017 の 4）
// ---------------------------------------------------------------------------

/// 解錠のログインを受け付けるか（`SERK_PASSKEY_UNLOCK`）。無効なら 503 `passkey_unlock_disabled`。
fn ensure_unlock_enabled(state: &AppState) -> ApiResult<()> {
    if state.settings.passkey_unlock {
        Ok(())
    } else {
        Err(ApiError::Unavailable("passkey_unlock_disabled"))
    }
}

/// `POST /auth/passkey-unlock/options`：解錠のログインの challenge を作る（認証なし）。
///
/// `allowCredentials` は空（メールアドレスを聞かない）。DB に書く前に、送り元ごとの発行の数と、サーバ全体の
/// 未使用の challenge の数で絞り、超えたら 429。
pub async fn unlock_options(
    State(state): State<AppState>,
    source: ClientSource,
) -> ApiResult<Json<AuthenticationOptions>> {
    let webauthn = webauthn(&state)?;
    ensure_unlock_enabled(&state)?;
    if let Some(s) = &source.0 {
        reserve_lookup(
            &state,
            &format!("{UNLOCK_OPTIONS_SOURCE_PREFIX}{s}"),
            state.settings.passkey_unlock_options_per_source,
        )
        .await?;
    }
    let (options, auth_state) = webauthn
        .start_discoverable_authentication()
        .map_err(|_| ApiError::internal("パスキーの確かめを始められませんでした"))?;
    let json = serde_json::to_string(&auth_state)
        .map_err(|_| ApiError::internal("challenge の状態を保存できませんでした"))?;
    let id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let now = now_ms();
    let mut tx = db::begin_write(&state.pool).await?;
    let unused: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM passkey_unlock_challenges WHERE expires_at > ?")
            .bind(now)
            .fetch_one(&mut *tx)
            .await?;
    if unused >= state.settings.passkey_unlock_max_challenges {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: 60,
        });
    }
    sqlx::query(
        "INSERT INTO passkey_unlock_challenges (id, state, created_at, expires_at)
         VALUES (?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(json)
    .bind(now)
    .bind(now.saturating_add(ttl_ms(state.settings.webauthn_challenge_ttl)))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(AuthenticationOptions {
        challenge_id: id,
        options: modal(options),
    }))
}

/// `POST /auth/passkey-unlock` の本文。
#[derive(Deserialize)]
pub struct UnlockRequest {
    pub challenge_id: String,
    /// アサーション（`userHandle` 付き、PRF の値は入れない）。
    pub credential: ClientCredential<PublicKeyCredential>,
    /// 作るセッションの端末の名前（`sessions.device_name`）。
    #[serde(default)]
    pub device_name: String,
}

/// `POST /auth/passkey-unlock` の応答。トークンに加えて、PRF のラップと、ロック解除・同期に要るものを返す。
#[derive(Serialize)]
pub struct UnlockResponse {
    #[serde(flatten)]
    pub tokens: TokenResponse,
    /// アカウントを外に示す ID（`users.public_id`）。クライアントは、この端末に保存した Secret Key を引く。
    pub account_id: String,
    pub email: String,
    /// 確かめたパスキー（`webauthn_credentials.id`。ロック解除の `allowCredentials` に使う）。
    pub passkey_id: i64,
    /// PRF Wrap Key で包んだ Account Key。
    pub prf_wrapped_account_key: String,
    /// 包んだ Account Key の ID。
    pub prf_account_key_id: String,
    /// 第 1 段のパラメータ（マスターパスワードでのロック解除に使う。ADR 0017 の 5）。
    pub kdf: KdfParamsDto,
    pub key_hierarchy: i64,
    pub master_key_generation: i64,
    pub master_kdf: Option<MasterKdfDto>,
    /// 今の世代の Master Key で包んだ Account Key（マスターパスワードでのロック解除に使う）。
    pub wrapped_account_key: Option<String>,
}

#[derive(sqlx::FromRow)]
struct UnlockCredential {
    id: i64,
    user_id: i64,
    passkey: String,
    prf_wrapped_account_key: Option<String>,
    prf_account_key_id: Option<String>,
    prf_enabled_at: Option<i64>,
}

/// `POST /auth/passkey-unlock`：PRF のラップのあるパスキーのアサーションだけで、セッションを始める。
///
/// 1. `userHandle` でアカウントとクレデンシャルを引く
/// 2. 1 つの書き込みのトランザクションで、challenge を取り出して消し（無い・切れた・使ったなら 401）、
///    アカウントの 2 つ目の要素の枠（ロック中なら 429）、クレデンシャルごとと、サーバ全体の失敗の枠
///    （上限なら 429）を取る。どれかで断ったら、challenge も枠もまとめて戻す。challenge を取り出せた
///    1 つの要求だけが確かめに進むので、同じ challenge への並んだ要求で失敗を重ねて数えない
/// 3. 署名・user verification・署名の回数を確かめる（合わなければ 401。枠は失敗として残す）
/// 4. PRF のラップが無ければ 403 `prf_not_enabled`
/// 5. 書き込みのトランザクションで、クレデンシャルと PRF のラップが確かめたときのままで、アカウントの今の
///    Account Key のものかを照らし直し（違えば 401）、`login_method = passkey_prf` のセッションを作る。
///    応答に要るものを読み終えてからコミットする
///
/// challenge は、トークンを出すトランザクションより前（2）で消す。取り出せた要求が 1 つだけなので、1 回
/// だけ使える性質（ADR 0017 の 4）は変わらない。
pub async fn unlock(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<UnlockRequest>,
) -> ApiResult<SecretJsonResponse<UnlockResponse>> {
    let webauthn = webauthn(&state)?;
    ensure_unlock_enabled(&state)?;
    let identified = webauthn.identify_discoverable_authentication(&req.credential);
    let found: Option<UnlockCredential> = match &identified {
        Ok((handle, cred_id)) => sqlx::query_as(
            "SELECT c.id, c.user_id, c.passkey, c.prf_wrapped_account_key, c.prf_account_key_id,
                        c.prf_enabled_at
                 FROM webauthn_credentials c JOIN users u ON u.id = c.user_id
                 WHERE u.webauthn_user_handle = ? AND c.credential_id = ?",
        )
        .bind(handle.as_bytes().as_slice())
        .bind(*cred_id)
        .fetch_optional(&state.pool)
        .await?,
        Err(_) => None,
    };

    let mut tx = db::begin_write(&state.pool).await?;
    let auth_state: Option<String> = sqlx::query_scalar(
        "DELETE FROM passkey_unlock_challenges WHERE id = ? AND expires_at > ? RETURNING state",
    )
    .bind(&req.challenge_id)
    .bind(now_ms())
    .fetch_optional(&mut *tx)
    .await?;
    let Some(auth_state) = auth_state else {
        return Err(ApiError::Unauthorized);
    };
    let Some(found) = found else {
        // 引けないクレデンシャル。challenge は使ったものとして消す。
        tx.commit().await?;
        return Err(ApiError::Unauthorized);
    };
    let cred_id = identified.as_ref().map(|(_, c)| *c).unwrap_or_default();
    let credential_key = format!(
        "{UNLOCK_FAILURES_CREDENTIAL_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(cred_id)
    );
    // アカウントの 2 つ目の要素のロックのあいだは断る（ADR 0017 の 4）。ただし、確かめていない解錠の
    // ログインの失敗は、アカウントの失敗としては数えない。数えると、パスキーの ID と userHandle を知る人が、
    // Auth Key のログインと復旧コードのログインまで止められる。解錠のログインの失敗は、クレデンシャルごとと
    // サーバ全体の枠で絞る。
    ensure_second_factor_not_locked(&mut tx, found.user_id).await?;
    let credential_window = reserve_window(
        &mut tx,
        &credential_key,
        state.settings.passkey_unlock_failures_per_credential,
    )
    .await?;
    let global_window = reserve_window(
        &mut tx,
        UNLOCK_FAILURES_KEY,
        state.settings.passkey_unlock_failures_per_minute,
    )
    .await?;
    tx.commit().await?;

    let auth_state: DiscoverableAuthentication = serde_json::from_str(&auth_state)
        .map_err(|_| ApiError::internal("challenge の状態を読めませんでした"))?;
    let passkey: Passkey = serde_json::from_str(&found.passkey)
        .map_err(|_| ApiError::internal("パスキーの記録を読めませんでした"))?;
    let Ok(result) =
        webauthn.finish_discoverable_authentication_v2(&req.credential, auth_state, &passkey)
    else {
        return Err(ApiError::Unauthorized);
    };
    if record_assertion(&state, found.user_id, &result)
        .await?
        .is_none()
    {
        return Err(ApiError::Unauthorized);
    }
    // パスキーは確かめられた（失敗ではない）。
    release_lookup(&state.pool, &credential_key, credential_window).await?;
    release_lookup(&state.pool, UNLOCK_FAILURES_KEY, global_window).await?;
    let (Some(prf_wrapped), Some(prf_key_id), Some(prf_enabled_at)) = (
        found.prf_wrapped_account_key,
        found.prf_account_key_id,
        found.prf_enabled_at,
    ) else {
        return Err(ApiError::Forbidden("prf_not_enabled"));
    };
    // 古い版のプロセスが登録した行には `public_id` が無いことがある。トランザクションの前に入れておく。
    account_identity(&state, found.user_id).await?;

    let mut tx = db::begin_write(&state.pool).await?;
    // 確かめているあいだに、パスキーが消された・PRF が無効にされた・有効にし直された・Account Key が
    // 作り直されたなら、セッションを出さない（消す側は、まだ無いセッションを失効できない）。
    let still: Option<(String, i64)> = sqlx::query_as(
        "SELECT c.prf_account_key_id, c.prf_enabled_at
         FROM webauthn_credentials c JOIN users u ON u.id = c.user_id
         WHERE c.id = ? AND c.user_id = ? AND c.prf_wrapped_account_key IS NOT NULL
           AND u.key_hierarchy = 2 AND u.account_key_id = c.prf_account_key_id
           AND u.pending_account_key_id IS NULL",
    )
    .bind(found.id)
    .bind(found.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if still != Some((prf_key_id.clone(), prf_enabled_at)) {
        return Err(ApiError::Unauthorized);
    }
    let device_name = crate::api::auth::normalize_device_name(&req.device_name);
    let now = now_ms();
    let tokens = insert_session(
        &state,
        &mut *tx,
        found.user_id,
        &device_name,
        Some(now),
        LoginInfo::passkey_prf(found.id),
    )
    .await?;
    let row = master_row(&mut *tx, found.user_id).await?;
    #[allow(clippy::type_complexity)]
    let (public_id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt): (
        Option<Vec<u8>>,
        String,
        u32,
        u32,
        u32,
        Vec<u8>,
    ) = sqlx::query_as(
        "SELECT public_id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt
         FROM users WHERE id = ?",
    )
    .bind(found.user_id)
    .fetch_one(&mut *tx)
    .await?;
    let public_id = public_id.ok_or_else(|| ApiError::internal("public_id がありません"))?;
    tx.commit().await?;
    Ok(SecretJsonResponse(UnlockResponse {
        tokens,
        account_id: URL_SAFE_NO_PAD.encode(public_id),
        email,
        passkey_id: found.id,
        prf_wrapped_account_key: prf_wrapped,
        prf_account_key_id: prf_key_id,
        kdf: KdfParamsDto {
            memory_kib: kdf_memory_kib,
            iterations: kdf_iterations,
            parallelism: kdf_parallelism,
            salt: URL_SAFE_NO_PAD.encode(kdf_salt),
        },
        key_hierarchy: row.key_hierarchy,
        master_key_generation: row.master_key_generation,
        master_kdf: row.dto(),
        wrapped_account_key: row.wrapped_account_key,
    }))
}
