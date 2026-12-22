//! Account Key の作り直し（ADR 0019）。
//!
//! 鍵の階層の版 2（ADR 0017 の 1）のアカウントで、漏れを疑った Account Key を新しいものに替える。
//! 全 Vault の Vault Key をローテーション（ADR 0013）し、新しい Vault Key を新しい Account Key で
//! ラップし直してから切り替える。段階式で、途中で止まっても続きから行える。
//!
//! 1. 始める（`POST /account/account-key/rotation`）：新しい Account Key（保留）を今の Master Key で
//!    包んだものを置き、パスキー・復旧キーで古い Account Key を開く道を閉じ、ほかのセッションを
//!    失効させる
//! 2. Vault ごとのローテーション（`api::rotation`）：新しい Vault Key を保留の Account Key でラップする。
//!    ラップの照合は [`crate::api::account::check_wrapping_key`] と、ローテーションの確定で行う
//! 3. 確定（`POST /account/account-key/rotation/finalize`）：全 Vault が保留の Account Key のラップに
//!    なったら、保留を今の Account Key にする
//!
//! 1 つも Vault を切り替えていなければ、`DELETE /account/account-key/rotation` で取りやめられる。
//!
//! サーバは Account Key も Vault Key も受け取らない（Master Key で包んだ Account Key と、Account Key で
//! ラップした Vault Key の暗号文だけを置く）。どの route も普通のセッションだけで呼べる（拡張用の
//! セッションの範囲 `api::scope` には入れない）。

use std::collections::HashSet;

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::account::{
    MAX_REWRAPPED_KEY_LEN, commit_and_checkpoint, ensure_step_up_if_passkeys, master_row,
    require_full_session, validate_account_key_id,
};
use crate::api::auth::{
    AuthUser, TokenResponse, ensure_auth_epoch, insert_session, verify_auth_key,
};
use crate::api::passkeys::{MAX_PASSKEYS, passkey_count};
use crate::api::{ApiJson, SecretJson, SecretJsonResponse, validate_envelope};
use crate::db::now_ms;
use crate::error::{ApiError, ApiResult};

// ---------------------------------------------------------------------------
// POST /account/account-key/rotation（ADR 0019 の 2）
// ---------------------------------------------------------------------------

/// 公開鍵ラップがある場合と、その移行途中は WebUI の検証経路で扱う。
pub async fn status(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    require_full_session(&user)?;
    let requires_webui: bool = sqlx::query_scalar(
        "SELECT u.pending_public_wrap_rotation OR EXISTS (
            SELECT 1 FROM vaults WHERE user_id = u.id AND key_wrap_kind = 'hpke'
         ) OR EXISTS (SELECT 1 FROM creator_registries WHERE user_id = u.id)
         FROM users u WHERE u.id = ?",
    )
    .bind(user.user_id)
    .fetch_one(&state.pool)
    .await?;
    Ok(Json(
        serde_json::json!({ "requires_webui": requires_webui }),
    ))
}

#[derive(Deserialize)]
pub struct BeginAccountKeyRotation {
    /// 今のパスワードから作った Auth Key（base64url）。照らし直す（ADR 0016 の 2-5）。PRF でログインした
    /// セッションでも求める（ADR 0017 の 4）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub current_auth_key: Zeroizing<String>,
    /// クライアントが見ている今の Account Key の ID。違えば 409 `account_key_changed`。
    pub expected_account_key_id: String,
    /// 保留の Account Key を包んだ Master Key の世代。違えば 409 `master_key_changed`。
    pub expected_generation: i64,
    /// 削除するパスキーの ID（盗まれた・無くした疑いのあるもの。ADR 0019 の 2 の 4）。
    #[serde(default)]
    pub remove_passkeys: Vec<i64>,
    /// 新しい Account Key の ID（クライアントが作る 16 バイトの乱数の小文字の 16 進）。
    pub pending_account_key_id: String,
    /// 今の Master Key で包んだ新しい Account Key。
    pub pending_wrapped_account_key: String,
    /// 公開鍵ラップを検証してから保留側の対称ラップに移せるクライアント。
    #[serde(default)]
    pub migrate_public_wraps: bool,
}

/// 作り直しを始めたときの応答。この要求のセッションは失効させたので、`session` のトークンに入れ替える。
#[derive(Serialize)]
pub struct AccountKeyRotationStarted {
    pub pending_account_key_id: String,
    /// Master Key の世代（始めても進めない）。
    pub master_key_generation: i64,
    /// 消したあとに残ったパスキーの数。0 なら、Vault のローテーションに入る前に新しいパスキーの登録を
    /// 促す（ADR 0019 の 2 の 4）。
    pub passkeys: i64,
    pub session: TokenResponse,
}

/// `POST /account/account-key/rotation`：Account Key の作り直しを始める（ADR 0019 の 2）。
///
/// 1. 今の Auth Key を照らし直す（トランザクションの外。合わなければ 403 `reauthentication_failed`）
/// 2. 書き込みのトランザクションで、照らしたあとにパスワードが変わっていないか（409
///    `credentials_changed`）と、パスキーがあれば step-up を確かめる（403 `step_up_required`）。step-up が
///    要るかは、パスキーを消す**前**の数で決める（全部のパスキーを `remove_passkeys` に入れて、2 つ目の
///    要素なしで外させない）
/// 3. 版 2 でなければ 409 `key_hierarchy_changed`、作り直しの途中なら 409 `account_key_rotation_pending`、
///    今の Account Key の ID が違えば 409 `account_key_changed`、世代が違えば 409 `master_key_changed`、
///    保留中の Vault Key のローテーションがあれば 409 `rotation_pending`
/// 4. 保留の列と、照らした世代を書く
/// 5. 古い Account Key を包むラップ（PRF・復旧キー）を消し、`remove_passkeys` のパスキーを消す（無い ID が
///    1 つでもあれば全体を 400 `unknown_passkey`）。残りが 0 個なら復旧コードも消す
/// 6. そのユーザーのセッションをすべて失効させ（拡張用も）、保留中のログインを消し、この端末のために
///    新しいセッションを作る（`device_name` と `second_factor_at` は元のセッションから写す）
/// 7. WAL の切り詰め待ちを記録してコミットし、裏で切り詰める
pub async fn begin(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<BeginAccountKeyRotation>,
) -> ApiResult<SecretJsonResponse<AccountKeyRotationStarted>> {
    require_full_session(&user)?;
    validate_account_key_id(&req.expected_account_key_id)?;
    validate_account_key_id(&req.pending_account_key_id)?;
    // 新しい Account Key には新しい ID を付ける（ラップの AAD に入るので、同じ ID だと古いラップと
    // 取り違えうる）。
    if req.pending_account_key_id == req.expected_account_key_id {
        return Err(ApiError::BadRequest("invalid_account_key_id"));
    }
    if req.pending_wrapped_account_key.len() > MAX_REWRAPPED_KEY_LEN {
        return Err(ApiError::BadRequest("invalid_envelope"));
    }
    validate_envelope(&req.pending_wrapped_account_key)?;
    if i64::try_from(req.remove_passkeys.len()).unwrap_or(i64::MAX) > MAX_PASSKEYS {
        return Err(ApiError::BadRequest("unknown_passkey"));
    }
    let mut seen = HashSet::new();
    if !req.remove_passkeys.iter().all(|id| seen.insert(*id)) {
        return Err(ApiError::BadRequest("duplicate_passkey"));
    }

    // 本人の確かめは、トランザクションの外で行う（Argon2id のあいだ書き込みのロックを持たない）。
    let auth_epoch = verify_auth_key(&state, user.user_id, &req.current_auth_key).await?;
    let mut tx = user.begin_write(&state).await?;
    ensure_auth_epoch(
        &mut *tx,
        user.user_id,
        auth_epoch,
        ApiError::Conflict("credentials_changed"),
    )
    .await?;
    // パスキーを消す前の数で決める（ADR 0019 の 2 の 0）。
    ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;

    let current = master_row(&mut *tx, user.user_id).await?;
    if current.key_hierarchy != 2 {
        return Err(ApiError::Conflict("key_hierarchy_changed"));
    }
    if current.pending_account_key_id.is_some() {
        return Err(ApiError::Conflict("account_key_rotation_pending"));
    }
    if current.account_key_id.as_deref() != Some(req.expected_account_key_id.as_str()) {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    if current.master_key_generation != req.expected_generation {
        return Err(ApiError::Conflict("master_key_changed"));
    }
    let requires_encryption: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vaults WHERE user_id = ? AND key_wrap_kind = 'hpke')
             OR EXISTS (SELECT 1 FROM creator_registries WHERE user_id = ?)",
    )
    .bind(user.user_id)
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if requires_encryption && !req.migrate_public_wraps {
        return Err(ApiError::Conflict(
            "account_encryption_rotation_unsupported",
        ));
    }
    // 保留中の Vault Key のローテーションは、新しい Vault Key を今の Account Key でラップして持っている。
    // 確定するか取りやめてから始める（ADR 0019 の 2 の 2）。こうしておくと、作り直しのあいだの保留中の
    // ローテーションは、どれも保留の Account Key のものになる。
    let rotating: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vault_rotations r JOIN vaults v ON v.pk = r.vault_pk
                        WHERE v.user_id = ?)",
    )
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if rotating {
        return Err(ApiError::Conflict("rotation_pending"));
    }

    sqlx::query(
        "UPDATE users
         SET pending_account_key_id = ?, pending_wrapped_account_key = ?,
             pending_account_key_generation = master_key_generation, pending_public_wrap_rotation = ?
         WHERE id = ?",
    )
    .bind(&req.pending_account_key_id)
    .bind(&req.pending_wrapped_account_key)
    .bind(requires_encryption)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;

    // 古い Account Key を包むラップを、確定を待たずに消す（ADR 0019 の 2 の 4）。
    // - PRF のラップ（ADR 0017 の 6）。PRF の解錠は、作り直したあとに有効にし直す。そのパスキーで始めた
    //   セッションは、下でほかのセッションとまとめて失効させる
    sqlx::query(
        "UPDATE webauthn_credentials
         SET prf_wrapped_account_key = NULL, prf_account_key_id = NULL, prf_enabled_at = NULL,
             prf_wrap_format = NULL
         WHERE user_id = ?",
    )
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    super::recovery::clear_key(&mut tx, user.user_id).await?;
    for id in &req.remove_passkeys {
        let removed = sqlx::query("DELETE FROM webauthn_credentials WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
        if removed.rows_affected() == 0 {
            // トランザクションを捨てるので、ほかの変更も残らない。
            return Err(ApiError::BadRequest("unknown_passkey"));
        }
    }
    let passkeys = passkey_count(&mut *tx, user.user_id).await?;
    if passkeys == 0 {
        // 2 つ目の要素を求めないアカウントに戻る（ADR 0015 の 6 のパスキーの削除と同じ）。
        sqlx::query("DELETE FROM recovery_codes WHERE user_id = ?")
            .bind(user.user_id)
            .execute(&mut *tx)
            .await?;
    }

    // ほかのセッションを使い続けさせない（ADR 0019 の 2 の 5）。新しいセッションは Auth Key で始めたものとし、
    // ログインに使ったパスキー（`sessions.login_credential_id`）を結び付けない（`LoginInfo::AUTH_KEY`）。
    let (device_name, second_factor_at): (String, Option<i64>) =
        sqlx::query_as("SELECT device_name, second_factor_at FROM sessions WHERE id = ?")
            .bind(&user.session_id)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now_ms())
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM pending_logins WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    // 認証の世代を進める（ADR 0016 の 2-3）。作り直しを始める前に Auth Key を照らしたログインが、この
    // あとで保留中のログインやセッションを作れないようにする（消したパスキーで 2 つ目の要素を求める
    // 保留中のログインが、消したあとに作られるのを防ぐ）。
    sqlx::query("UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    let session = insert_session(
        &state,
        &mut *tx,
        user.user_id,
        &device_name,
        second_factor_at,
        crate::api::auth::LoginInfo::AUTH_KEY,
    )
    .await?;
    commit_and_checkpoint(&state, tx, "Account Key の作り直しの開始").await?;
    Ok(SecretJsonResponse(AccountKeyRotationStarted {
        pending_account_key_id: req.pending_account_key_id,
        master_key_generation: current.master_key_generation,
        passkeys,
        session,
    }))
}

// ---------------------------------------------------------------------------
// POST /account/account-key/rotation/finalize（ADR 0019 の 1・5）
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct FinalizeAccountKeyRotation {
    /// 確定する保留の Account Key の ID。
    pub pending_account_key_id: String,
    /// クライアントが見ている Master Key の世代。
    pub expected_generation: i64,
    pub encryption: Option<RotationEncryption>,
}

#[derive(Debug, Deserialize)]
pub struct RotationEncryption {
    key: super::account_encryption::AccountEncryptionKey,
    registry: serk_core::creator::CreatorRegistry,
}

#[derive(Debug, Serialize)]
pub struct AccountKeyRotationFinalized {
    /// 新しい世代（確定で 1 進め、ほかの端末に知らせる。Master Key は変わらない）。
    pub master_key_generation: i64,
    /// 新しい今の Account Key の ID。
    pub account_key_id: String,
}

/// `POST /account/account-key/rotation/finalize`：作り直しを確定する。
///
/// - 作り直しの途中でない・保留の ID が違えば 409 `account_key_changed`（取りやめて別の端末が始め
///   直したあとに、古い試みのまま確定させない）
/// - 世代が `expected_generation` と違う・保留のラップを包んだ世代と違えば 409 `master_key_changed`
/// - 保留の Account Key でラップしていない Vault か、保留中の Vault Key のローテーションがあれば 409
///   `account_key_rotation_incomplete` で、その Vault の ID を `remaining` に返す
///
/// 確定では、保留を今に移し（保留の列を空にする）、世代を 1 進め、そのユーザーの一時保存を消す。WAL の
/// 切り詰め待ちを記録してコミットし、裏で切り詰める（古い Account Key のラップを WAL に残さない）。
pub async fn finalize(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<FinalizeAccountKeyRotation>,
) -> ApiResult<Json<AccountKeyRotationFinalized>> {
    require_full_session(&user)?;
    validate_account_key_id(&req.pending_account_key_id)?;
    let account_id = if req.encryption.is_some() {
        Some(
            super::account::account_identity(&state, user.user_id)
                .await?
                .0,
        )
    } else {
        None
    };
    let mut tx = user.begin_write(&state).await?;
    let current = master_row(&mut *tx, user.user_id).await?;
    if current.pending_account_key_id.as_deref() != Some(req.pending_account_key_id.as_str()) {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    if current.master_key_generation != req.expected_generation
        || current.pending_account_key_generation != Some(current.master_key_generation)
    {
        return Err(ApiError::Conflict("master_key_changed"));
    }
    let remaining: Vec<String> = sqlx::query_scalar(
        "SELECT v.id FROM vaults v
         WHERE v.user_id = ?
           AND (v.account_key_id IS NOT ?
                OR v.key_wrap_kind != 'symmetric'
                OR EXISTS (SELECT 1 FROM vault_rotations r WHERE r.vault_pk = v.pk))
         ORDER BY v.id",
    )
    .bind(user.user_id)
    .bind(&req.pending_account_key_id)
    .fetch_all(&mut *tx)
    .await?;
    if !remaining.is_empty() {
        return Err(ApiError::AccountKeyRotationIncomplete { remaining });
    }
    let requires_encryption: bool =
        sqlx::query_scalar("SELECT pending_public_wrap_rotation FROM users WHERE id = ?")
            .bind(user.user_id)
            .fetch_one(&mut *tx)
            .await?;
    if requires_encryption && req.encryption.is_none() {
        return Err(ApiError::Conflict(
            "account_encryption_rotation_unsupported",
        ));
    }
    let generation: i64 = sqlx::query_scalar(
        "UPDATE users
         SET account_key_id = pending_account_key_id,
             wrapped_account_key = pending_wrapped_account_key,
             pending_account_key_id = NULL, pending_wrapped_account_key = NULL,
             pending_account_key_generation = NULL, pending_public_wrap_rotation = 0,
             master_key_generation = master_key_generation + 1
         WHERE id = ?
         RETURNING master_key_generation",
    )
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    // 一時保存は前の世代のもの。確定したあとの DB に残さない。
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    // 封印は古い Account Key に結び付いている。登録した世代の最大値だけを維持する。
    sqlx::query("DELETE FROM account_encryption_keys WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM creator_registries WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    // 表示用のメタデータも、前の Account Key の署名鍵の分は残さない。
    sqlx::query("DELETE FROM creator_signer_meta WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    if let (Some(account_id), Some(encryption)) = (account_id, req.encryption) {
        let next = &req.pending_account_key_id;
        encryption.key.validate()?;
        let registry = encryption.registry;
        registry
            .validate_format()
            .map_err(|_| ApiError::BadRequest("invalid_creator_registry"))?;
        let last_generation: i64 =
            sqlx::query_scalar("SELECT account_encryption_generation FROM users WHERE id = ?")
                .bind(user.user_id)
                .fetch_one(&mut *tx)
                .await?;
        if encryption.key.account_key_id != *next
            || last_generation.checked_add(1) != Some(encryption.key.generation)
            || registry.account_id != account_id
            || registry.account_key_id != *next
            || registry.version != 1
            || !registry.signers.is_empty()
        {
            return Err(ApiError::Conflict("invalid_account_encryption_transition"));
        }
        super::account_encryption::store_key(&mut tx, user.user_id, &encryption.key).await?;
        let encoded = serde_json::to_string(&registry)
            .map_err(|_| ApiError::internal("署名鍵一覧を保存できません"))?;
        sqlx::query("INSERT INTO creator_registries (user_id, account_key_id, version, registry_json) VALUES (?, ?, ?, ?)")
            .bind(user.user_id).bind(next).bind(registry.version as i64).bind(encoded)
            .execute(&mut *tx).await?;
    }
    commit_and_checkpoint(&state, tx, "Account Key の作り直しの確定").await?;
    Ok(Json(AccountKeyRotationFinalized {
        master_key_generation: generation,
        account_key_id: req.pending_account_key_id,
    }))
}

// ---------------------------------------------------------------------------
// DELETE /account/account-key/rotation（ADR 0019 の 5）
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct AbortAccountKeyRotation {
    /// 取りやめる保留の Account Key の ID。
    pub pending_account_key_id: String,
}

/// `DELETE /account/account-key/rotation`：作り直しを取りやめる。204。
///
/// - 作り直しの途中でない・保留の ID が違えば 409 `account_key_changed`
/// - 保留の Account Key でラップした Vault か、保留の ID で始めたローテーションが 1 つでもあれば 409
///   `account_key_rotation_started`（前に進めて確定するしかない）
///
/// 始めるときに消した PRF・復旧キーのラップとパスキーは、取りやめても戻らない。
pub async fn abort(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<AbortAccountKeyRotation>,
) -> ApiResult<axum::http::StatusCode> {
    require_full_session(&user)?;
    validate_account_key_id(&req.pending_account_key_id)?;
    let mut tx = user.begin_write(&state).await?;
    let current = master_row(&mut *tx, user.user_id).await?;
    if current.pending_account_key_id.as_deref() != Some(req.pending_account_key_id.as_str()) {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    let started: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vaults WHERE user_id = ? AND account_key_id = ?)
             OR EXISTS (SELECT 1 FROM vault_rotations r JOIN vaults v ON v.pk = r.vault_pk
                        WHERE v.user_id = ? AND r.account_key_id = ?)",
    )
    .bind(user.user_id)
    .bind(&req.pending_account_key_id)
    .bind(user.user_id)
    .bind(&req.pending_account_key_id)
    .fetch_one(&mut *tx)
    .await?;
    if started {
        return Err(ApiError::Conflict("account_key_rotation_started"));
    }
    sqlx::query(
        "UPDATE users
         SET pending_account_key_id = NULL, pending_wrapped_account_key = NULL,
             pending_account_key_generation = NULL, pending_public_wrap_rotation = 0
         WHERE id = ?",
    )
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
