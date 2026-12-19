//! Account Key で MAC 認証した署名鍵一覧を保存する（ADR 0020）。
//! サーバは登録の認可と形式を照合する。読み手は一覧の MAC と版を独立して検証する。

use std::collections::HashMap;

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
use crate::db::now_ms;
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

/// 一覧の更新に合わせて、表示用のメタデータ（端末の名前・登録日時・失効日時）を記録する。
///
/// 一覧の JSON は MAC で認証された形式のまま変えないので、名前と日時は別の表に置く。端末の名前は、
/// この更新を行ったセッションの `sessions.device_name`（登録時に正規化済み）。
async fn record_signer_changes(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    user_id: i64,
    session_id: &str,
    previous: Option<&CreatorRegistry>,
    next: &CreatorRegistry,
) -> ApiResult<()> {
    let now = now_ms();
    let device_name: String = sqlx::query_scalar("SELECT device_name FROM sessions WHERE id = ?")
        .bind(session_id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or_default();
    for signer in &next.signers {
        let old = previous.and_then(|previous| {
            previous
                .signers
                .iter()
                .find(|old| old.signer_id == signer.signer_id)
        });
        match old {
            None => {
                sqlx::query(
                    "INSERT INTO creator_signer_meta
                     (user_id, signer_id, device_name, registered_at, revoked_at)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT(user_id, signer_id) DO NOTHING",
                )
                .bind(user_id)
                .bind(&signer.signer_id)
                .bind(&device_name)
                .bind(now)
                .bind(signer.revoked.then_some(now))
                .execute(&mut **tx)
                .await?;
            }
            Some(old) if !old.revoked && signer.revoked => {
                sqlx::query(
                    "UPDATE creator_signer_meta SET revoked_at = ?
                     WHERE user_id = ? AND signer_id = ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(user_id)
                .bind(&signer.signer_id)
                .execute(&mut **tx)
                .await?;
            }
            Some(_) => {}
        }
    }
    // 一覧から消えた署名鍵の行を残さない（Account Key の作り直しのあとの一覧にも無い）。
    let stored: Vec<String> =
        sqlx::query_scalar("SELECT signer_id FROM creator_signer_meta WHERE user_id = ?")
            .bind(user_id)
            .fetch_all(&mut **tx)
            .await?;
    for signer_id in stored {
        if !next.signers.iter().any(|s| s.signer_id == signer_id) {
            sqlx::query("DELETE FROM creator_signer_meta WHERE user_id = ? AND signer_id = ?")
                .bind(user_id)
                .bind(&signer_id)
                .execute(&mut **tx)
                .await?;
        }
    }
    Ok(())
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
    record_signer_changes(
        &mut tx,
        user.user_id,
        &user.session_id,
        previous.as_ref(),
        &registry,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(registry))
}

/// 一覧の 1 件（表示用）。署名鍵の公開情報と、サーバが記録した端末の名前・日時、その鍵で作った Vault の数。
#[derive(serde::Serialize)]
pub struct CreatorSignerInfo {
    signer_id: String,
    service_id: String,
    public_key: String,
    revoked: bool,
    device_name: String,
    /// この表を足す前の署名鍵は無い（null）。
    registered_at: Option<i64>,
    revoked_at: Option<i64>,
    vault_count: u32,
}

#[derive(serde::Serialize)]
pub struct CreatorSignerList {
    signers: Vec<CreatorSignerInfo>,
}

/// `GET /account/creator-keys/signers`：自分のアカウントの署名鍵の一覧（表示用）。
///
/// 一覧の JSON（MAC で認証する本体）はそのまま返し、ここではそれを端末の名前・日時・Vault の数と
/// 合わせて返す。メタデータはサーバの記録なので、MAC の認証の代わりにはならない。
pub async fn signers(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<CreatorSignerList>> {
    require_full_session(&user)?;
    let Some(registry) = load(&state.pool, user.user_id).await? else {
        return Ok(Json(CreatorSignerList {
            signers: Vec::new(),
        }));
    };
    let meta: Vec<(String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT signer_id, device_name, registered_at, revoked_at
         FROM creator_signer_meta WHERE user_id = ?",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    let meta: HashMap<String, (String, i64, Option<i64>)> = meta
        .into_iter()
        .map(|(signer_id, name, registered, revoked)| (signer_id, (name, registered, revoked)))
        .collect();
    let wraps: Vec<String> = sqlx::query_scalar(
        "SELECT wrapped_key FROM vaults WHERE user_id = ? AND key_wrap_kind = 'hpke'",
    )
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    let mut counts: HashMap<String, u32> = HashMap::new();
    for wrap in &wraps {
        if let Ok(signed) = SignedVaultWrap::parse(wrap) {
            *counts.entry(signed.signer_id.to_owned()).or_default() += 1;
        }
    }
    let signers = registry
        .signers
        .iter()
        .map(|signer| {
            let meta = meta.get(&signer.signer_id);
            CreatorSignerInfo {
                signer_id: signer.signer_id.clone(),
                service_id: signer.service_id.clone(),
                public_key: signer.public_key.clone(),
                revoked: signer.revoked,
                device_name: meta.map(|m| m.0.clone()).unwrap_or_default(),
                registered_at: meta.map(|m| m.1),
                revoked_at: meta.and_then(|m| m.2),
                vault_count: counts.get(&signer.signer_id).copied().unwrap_or(0),
            }
        })
        .collect();
    Ok(Json(CreatorSignerList { signers }))
}
