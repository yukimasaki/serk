//! アカウントの暗号化鍵ペアの登録と、Vault 作成時の受取先の照合（ADR 0020）。
//! サーバでは表記と現在の受取先を確認する。秘密鍵の封印と MAC の検証はクライアントが行う。

use axum::Json;
use axum::extract::State;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serk_core::account_encryption::{
    PRIVATE_KEY_PREFIX, PUBLIC_KEY_LEN, PUBLIC_KEY_MAC_PREFIX, VAULT_KEY_PREFIX,
};
use serk_core::envelope::NONCE_LEN;
use serk_core::keys::KEY_LEN;
use serk_core::transfer::is_usable_recipient;
use sqlx::{Sqlite, Transaction};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::SecretJson;
use crate::api::account::{
    account_identity, master_row, require_full_session, validate_account_key_id,
};
use crate::api::auth::{AuthUser, verify_auth_key};
use crate::api::passkeys::{ensure_session, optional_secret, passkey_count};
use crate::api::prf::ensure_reauthenticated;
use crate::error::{ApiError, ApiResult};

const AEAD_TAG_LEN: usize = 16;

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq, sqlx::FromRow)]
#[serde(deny_unknown_fields)]
pub struct AccountEncryptionKey {
    pub account_key_id: String,
    pub key_id: String,
    pub generation: i64,
    pub public_key: String,
    pub wrapped_private_key: String,
    pub public_key_mac: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutAccountEncryptionKey {
    pub key: AccountEncryptionKey,
    /// パスキーのないアカウントの本人確認に使う、既存の認証用 Auth Key。保存しない。
    #[serde(default, deserialize_with = "optional_secret")]
    pub current_auth_key: Option<Zeroizing<String>>,
}

#[derive(Serialize)]
pub struct AccountEncryptionState {
    pub account_id: String,
    /// 登録履歴が無ければ 0。作り直しの確定で鍵レコードを削除してもこの世代は維持する。
    pub last_generation: i64,
    pub key: Option<AccountEncryptionKey>,
}

impl AccountEncryptionKey {
    pub(crate) fn validate(&self) -> ApiResult<()> {
        validate_account_key_id(&self.account_key_id)?;
        validate_recipient(&self.key_id, self.generation)?;
        let private_envelope = self
            .wrapped_private_key
            .strip_prefix(PRIVATE_KEY_PREFIX)
            .and_then(|fields| fields.split_once(':'));
        if !usable_x25519_public_key(&self.public_key)
            || !private_envelope.is_some_and(|(nonce, ciphertext)| {
                encoded::<NONCE_LEN>(nonce) && encoded::<{ KEY_LEN + AEAD_TAG_LEN }>(ciphertext)
            })
            || !self
                .public_key_mac
                .strip_prefix(PUBLIC_KEY_MAC_PREFIX)
                .is_some_and(encoded::<32>)
        {
            return Err(ApiError::BadRequest("invalid_account_encryption_key"));
        }
        Ok(())
    }
}

fn decode_fixed<const N: usize>(field: &str) -> Option<[u8; N]> {
    let mut bytes = [0; N];
    if base64::encoded_len(N, false) == Some(field.len())
        && URL_SAFE_NO_PAD.decode_slice(field, &mut bytes) == Ok(N)
    {
        Some(bytes)
    } else {
        None
    }
}

fn encoded<const N: usize>(field: &str) -> bool {
    decode_fixed::<N>(field).is_some()
}

fn usable_x25519_public_key(field: &str) -> bool {
    decode_fixed::<PUBLIC_KEY_LEN>(field).is_some_and(|key| is_usable_recipient(&key))
}

fn validate_recipient(key_id: &str, generation: i64) -> ApiResult<()> {
    validate_account_key_id(key_id)
        .map_err(|_| ApiError::BadRequest("invalid_recipient_key_id"))?;
    if generation < 1 {
        return Err(ApiError::BadRequest("invalid_recipient_key_generation"));
    }
    Ok(())
}

async fn state_fields(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
) -> ApiResult<(i64, Option<AccountEncryptionKey>)> {
    let last_generation =
        sqlx::query_scalar("SELECT account_encryption_generation FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or(ApiError::Unauthorized)?;
    let key = sqlx::query_as(
        "SELECT account_key_id, key_id, generation, public_key, wrapped_private_key, public_key_mac
         FROM account_encryption_keys
         WHERE user_id = ? AND account_key_id = (SELECT account_key_id FROM users WHERE id = ?)",
    )
    .bind(user_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok((last_generation, key))
}

pub async fn get(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<AccountEncryptionState>> {
    require_full_session(&user)?;
    let (account_id, _, _) = account_identity(&state, user.user_id).await?;
    let mut tx = state.pool.begin().await?;
    let (last_generation, key) = state_fields(&mut tx, user.user_id).await?;
    tx.commit().await?;
    Ok(Json(AccountEncryptionState {
        account_id,
        last_generation,
        key,
    }))
}

pub async fn put(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(request): SecretJson<PutAccountEncryptionKey, 4096>,
) -> ApiResult<Json<AccountEncryptionState>> {
    require_full_session(&user)?;
    let proposed = request.key;
    proposed.validate()?;
    let auth_epoch = match request.current_auth_key {
        Some(auth_key) => Some(verify_auth_key(&state, user.user_id, &auth_key).await?),
        None => None,
    };
    let (account_id, _, _) = account_identity(&state, user.user_id).await?;
    let mut tx = user.begin_write(&state).await?;
    let account_key_id = active_account_key_id(&mut tx, user.user_id).await?;
    if proposed.account_key_id != account_key_id {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    let (last_generation, key) = state_fields(&mut tx, user.user_id).await?;
    if let Some(key) = key {
        if key != proposed {
            return Err(ApiError::Conflict("account_encryption_key_exists"));
        }
        tx.commit().await?;
        return Ok(Json(AccountEncryptionState {
            account_id,
            last_generation,
            key: Some(key),
        }));
    }

    if last_generation.checked_add(1) != Some(proposed.generation) {
        return Err(ApiError::Conflict("recipient_key_changed"));
    }
    if passkey_count(&mut *tx, user.user_id).await? > 0 {
        ensure_session(&state, &mut *tx, &user, true).await?;
    } else if auth_epoch.is_none() {
        return Err(ApiError::Forbidden("reauthentication_required"));
    }
    ensure_reauthenticated(&mut *tx, &user, auth_epoch).await?;
    // 古い版のサーバが Account Key を切り替えていた場合も、前のレコードは引き継がない。
    sqlx::query("DELETE FROM account_encryption_keys WHERE user_id = ? AND account_key_id <> ?")
        .bind(user.user_id)
        .bind(&proposed.account_key_id)
        .execute(&mut *tx)
        .await?;
    store_key(&mut tx, user.user_id, &proposed).await?;
    tx.commit().await?;
    Ok(Json(AccountEncryptionState {
        account_id,
        last_generation: proposed.generation,
        key: Some(proposed),
    }))
}

pub(crate) async fn store_key(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    proposed: &AccountEncryptionKey,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO account_encryption_keys
            (user_id, account_key_id, key_id, generation, public_key, wrapped_private_key, public_key_mac)
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(&proposed.account_key_id)
    .bind(&proposed.key_id)
    .bind(proposed.generation)
    .bind(&proposed.public_key)
    .bind(&proposed.wrapped_private_key)
    .bind(&proposed.public_key_mac)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE users SET account_encryption_generation = ? WHERE id = ?")
        .bind(proposed.generation)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn active_account_key_id(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
) -> ApiResult<String> {
    let current = master_row(&mut **tx, user_id).await?;
    if current.key_hierarchy != 2 {
        return Err(ApiError::Conflict("key_hierarchy_changed"));
    }
    if current.pending_account_key_id.is_some() {
        return Err(ApiError::Conflict("account_key_rotation_pending"));
    }
    current
        .account_key_id
        .ok_or_else(|| ApiError::internal("Account Key の ID がありません"))
}

pub(crate) fn validate_vault_wrap(wrapped: &str, key_id: &str, generation: i64) -> ApiResult<()> {
    validate_recipient(key_id, generation)?;
    let parts = wrapped
        .strip_prefix(VAULT_KEY_PREFIX)
        .and_then(|fields| fields.split_once(':'))
        .and_then(|(id, rest)| rest.split_once(':').map(|(enc, ct)| (id, enc, ct)));
    if !parts.is_some_and(|(id, enc, ct)| {
        id == key_id && usable_x25519_public_key(enc) && encoded::<{ KEY_LEN + AEAD_TAG_LEN }>(ct)
    }) {
        return Err(ApiError::BadRequest("invalid_envelope"));
    }
    Ok(())
}

/// Vault 作成と同じ書き込みトランザクションで、公開鍵の登録と世代を照合する。
pub(crate) async fn check_vault_recipient(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    key_id: &str,
    generation: i64,
    expected_account_key_id: Option<&str>,
) -> ApiResult<String> {
    let account_key_id = active_account_key_id(tx, user_id).await?;
    if let Some(expected) = expected_account_key_id
        && expected != account_key_id
    {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    let recipient: Option<(String, i64)> = sqlx::query_as(
        "SELECT key_id, generation FROM account_encryption_keys WHERE user_id = ? AND account_key_id = ?",
    )
    .bind(user_id)
    .bind(&account_key_id)
    .fetch_optional(&mut **tx)
    .await?;
    match recipient {
        Some((id, last)) if id == key_id && last == generation => Ok(account_key_id),
        Some(_) => Err(ApiError::Conflict("recipient_key_changed")),
        None => Err(ApiError::Conflict("recipient_key_unregistered")),
    }
}
