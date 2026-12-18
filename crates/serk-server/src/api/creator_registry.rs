//! Account Key で MAC 認証した署名鍵一覧を保存する（ADR 0020）。
//! サーバは登録の認可と形式を照合する。読み手は一覧の MAC と版を独立して検証する。

use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use serk_core::creator::{CreatorRegistry, SignedVaultWrap};
use sqlx::Sqlite;
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::SecretJson;
use crate::api::account::{account_identity, master_row, require_full_session};
use crate::api::auth::{AuthUser, verify_auth_key};
use crate::api::passkeys::{ensure_session, optional_secret, passkey_count};
use crate::api::prf::ensure_reauthenticated;
use crate::error::{ApiError, ApiResult};

pub(crate) async fn load<'e, E>(executor: E, user_id: i64) -> ApiResult<Option<CreatorRegistry>>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let encoded: Option<String> = sqlx::query_scalar(
        "SELECT r.registry_json FROM creator_registries r JOIN users u ON u.id = r.user_id
         WHERE r.user_id = ? AND r.account_key_id = u.account_key_id",
    )
    .bind(user_id)
    .fetch_optional(executor)
    .await?;
    encoded
        .map(|json| {
            serde_json::from_str(&json)
                .map_err(|_| ApiError::internal("署名鍵一覧の形式が不正です"))
        })
        .transpose()
}

pub async fn get(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Option<CreatorRegistry>>> {
    require_full_session(&user)?;
    Ok(Json(load(&state.pool, user.user_id).await?))
}

/// スコープ付きセッションが、保存した一覧の更新を検知するための参照値。
/// これはサーバの申告。クライアントが信頼の起点や、検証済みの版として採用する用途には使わない。
pub async fn checkpoint(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<Option<serk_core::creator::CreatorRegistryPin>>> {
    let registry = load(&state.pool, user.user_id).await?;
    let checkpoint = registry
        .as_ref()
        .map(CreatorRegistry::checkpoint)
        .transpose()
        .map_err(|_| ApiError::internal("署名鍵一覧の形式が不正です"))?;
    Ok(Json(checkpoint))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRegistry {
    registry: CreatorRegistry,
    #[serde(default, deserialize_with = "optional_secret")]
    current_auth_key: Option<Zeroizing<String>>,
    /// 失効すると開けなくなることを、利用者が確かめた Vault の ID。ここに無い Vault が、失効する鍵の
    /// 署名に依存していれば断る。
    #[serde(default)]
    acknowledged_vaults: Vec<String>,
}

/// 今回の更新で失効する署名鍵に依存し、`acknowledged` に無い Vault があるか。
///
/// Vault の作成も、同じ書き込みのトランザクションの順番待ちの中で一覧を照合する。ここで見たあとに、
/// 失効した鍵で Vault が作られることは無い。
async fn revokes_key_in_use(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: i64,
    previous: &CreatorRegistry,
    next: &CreatorRegistry,
    acknowledged: &[String],
) -> ApiResult<bool> {
    let revoked: Vec<&str> = previous
        .signers
        .iter()
        .filter(|old| !old.revoked)
        .filter(|old| {
            next.signers
                .iter()
                .any(|new| new.signer_id == old.signer_id && new.revoked)
        })
        .map(|old| old.signer_id.as_str())
        .collect();
    if revoked.is_empty() {
        return Ok(false);
    }
    let vaults: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, wrapped_key FROM vaults WHERE user_id = ? AND key_wrap_kind = 'hpke'",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(vaults.iter().any(|(id, wrapped)| {
        !acknowledged.contains(id)
            && SignedVaultWrap::parse(wrapped)
                .is_ok_and(|signed| revoked.contains(&signed.signer_id))
    }))
}

pub async fn put(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<UpdateRegistry>,
) -> ApiResult<Json<CreatorRegistry>> {
    require_full_session(&user)?;
    let registry = req.registry;
    registry
        .validate_format()
        .map_err(|_| ApiError::BadRequest("invalid_creator_registry"))?;
    let (account_id, _, _) = account_identity(&state, user.user_id).await?;
    if registry.account_id != account_id {
        return Err(ApiError::Conflict("account_identity_changed"));
    }
    let auth_epoch = match req.current_auth_key {
        Some(key) => Some(verify_auth_key(&state, user.user_id, &key).await?),
        None => None,
    };
    let mut tx = user.begin_write(&state).await?;
    let current = master_row(&mut *tx, user.user_id).await?;
    if current.key_hierarchy != 2
        || current.account_key_id.as_deref() != Some(&registry.account_key_id)
    {
        return Err(ApiError::Conflict("account_key_changed"));
    }
    if current.pending_account_key_id.is_some() {
        return Err(ApiError::Conflict("account_key_rotation_pending"));
    }
    let previous = load(&mut *tx, user.user_id).await?;
    if previous.as_ref() == Some(&registry) {
        tx.commit().await?;
        return Ok(Json(registry));
    }
    if previous
        .as_ref()
        .map_or(0, |prev| prev.version)
        .checked_add(1)
        != Some(registry.version)
    {
        return Err(ApiError::Conflict("creator_registry_changed"));
    }
    if let Some(previous) = &previous
        && previous.signers.iter().any(|old| {
            !registry.signers.iter().any(|new| {
                new.signer_id == old.signer_id
                    && new.public_key == old.public_key
                    && new.service_id == old.service_id
                    && (!old.revoked || new.revoked)
            })
        })
    {
        return Err(ApiError::BadRequest("invalid_creator_registry_transition"));
    }
    if let Some(previous) = &previous
        && revokes_key_in_use(
            &mut tx,
            user.user_id,
            previous,
            &registry,
            &req.acknowledged_vaults,
        )
        .await?
    {
        return Err(ApiError::Conflict("creator_key_in_use"));
    }
    if passkey_count(&mut *tx, user.user_id).await? > 0 {
        ensure_session(&state, &mut *tx, &user, true).await?;
    } else if auth_epoch.is_none() {
        return Err(ApiError::Forbidden("reauthentication_required"));
    }
    ensure_reauthenticated(&mut *tx, &user, auth_epoch).await?;

    let encoded = serde_json::to_string(&registry)
        .map_err(|_| ApiError::internal("署名鍵一覧を保存できません"))?;
    sqlx::query(
        "INSERT INTO creator_registries (user_id, account_key_id, version, registry_json)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(user_id) DO UPDATE SET account_key_id = excluded.account_key_id,
             version = excluded.version, registry_json = excluded.registry_json",
    )
    .bind(user.user_id)
    .bind(&registry.account_key_id)
    .bind(
        i64::try_from(registry.version)
            .map_err(|_| ApiError::BadRequest("invalid_creator_registry"))?,
    )
    .bind(encoded)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(registry))
}
