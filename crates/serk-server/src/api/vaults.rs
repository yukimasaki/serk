//! Vault の API（暗号化メタデータ・ラップ済み Vault Key・`sync_cursor`）。
//!
//! どのクエリも `user_id` で絞り、他のユーザーの Vault は存在しないものとして 404 を返す。
//!
//! - `version`（`ETag`）：Vault 自身（メタデータ・ラップ済み鍵）の最終変更の同期カウンタ。
//!   `PATCH` と `DELETE` の `If-Match` はこの値で照合する（ADR 0009）
//! - `sync_cursor`：Vault と中のアイテムの最終変更の同期カウンタ。中身ごと消す `DELETE` では
//!   `If-Match` に加えて `?sync_cursor=` でこの値も照合し、まだ見ていないアイテムの変更が
//!   あれば 409 を返す
//! - `generation`：作成したときの同期カウンタ。変わらない。同じ ID で作り直した Vault
//!   （別の Vault Key）と見分けるため、アイテムの作成で照合する

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::api::auth::AuthUser;
use crate::api::{ApiJson, if_match, validate_envelope, validate_id, with_etag};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Vault {
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
    /// 作成したときの同期カウンタ（Vault Key の世代）。
    pub generation: i64,
    pub version: i64,
    /// Vault とその中のアイテムの最終変更の同期カウンタ。
    pub sync_cursor: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

pub(crate) const VAULT_COLUMNS: &str =
    "id, encrypted_metadata, wrapped_key, generation, version, sync_cursor, created_at, updated_at";

/// 文字列のバイト数（DB の `data_bytes`・`payload_bytes` に入れる）。
pub(crate) fn byte_len(value: &str) -> i64 {
    i64::try_from(value.len()).unwrap_or(i64::MAX)
}

/// 自分の Vault の内部キー（`vaults.pk`）と世代（`vaults.generation`）を引く。無ければ 404。
pub(crate) async fn vault_pk_generation(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<(i64, i64)> {
    sqlx::query_as("SELECT pk, generation FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user_id)
        .bind(vault_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)
}

/// 自分の Vault の内部キー（`vaults.pk`）を引く。無ければ 404。
pub(crate) async fn vault_pk(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<i64> {
    sqlx::query_scalar("SELECT pk FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user_id)
        .bind(vault_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn fetch_vault(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<Vault> {
    sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE user_id = ? AND id = ?"
    ))
    .bind(user_id)
    .bind(vault_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)
}

pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    let vaults: Vec<Vault> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE user_id = ? ORDER BY created_at, id"
    ))
    .bind(user.user_id)
    .fetch_all(&state.pool)
    .await?;
    Ok(Json(serde_json::json!({ "vaults": vaults })))
}

#[derive(Deserialize)]
pub struct CreateVault {
    /// クライアントが決める ID（AAD に含めるため）。
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateVault>,
) -> ApiResult<Response> {
    validate_id(&req.id)?;
    validate_envelope(&req.encrypted_metadata)?;
    validate_envelope(&req.wrapped_key)?;

    let mut tx = db::begin_write(&state.pool).await?;
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    let now = now_ms();
    let inserted = sqlx::query(
        "INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user.user_id)
    .bind(&req.id)
    .bind(&req.encrypted_metadata)
    .bind(&req.wrapped_key)
    .bind(seq)
    .bind(seq)
    .bind(seq)
    .bind(byte_len(&req.encrypted_metadata) + byte_len(&req.wrapped_key))
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict("vault_exists"));
        }
        Err(e) => return Err(e.into()),
    }
    let vault = fetch_vault(&mut tx, user.user_id, &req.id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::CREATED, vault))
}

pub async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Response> {
    let mut tx = state.pool.begin().await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::OK, vault))
}

#[derive(Deserialize)]
pub struct UpdateVault {
    pub encrypted_metadata: Option<String>,
    /// 鍵ローテーションや Master Key の変更でラップし直した Vault Key。
    pub wrapped_key: Option<String>,
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateVault>,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    if req.encrypted_metadata.is_none() && req.wrapped_key.is_none() {
        return Err(ApiError::BadRequest("nothing_to_update"));
    }
    for value in [&req.encrypted_metadata, &req.wrapped_key]
        .into_iter()
        .flatten()
    {
        validate_envelope(value)?;
    }

    let mut tx = db::begin_write(&state.pool).await?;
    let current = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if current.version != expected {
        return Err(ApiError::VersionConflict {
            current_version: current.version,
        });
    }
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    sqlx::query(
        "UPDATE vaults
         SET encrypted_metadata = COALESCE(?, encrypted_metadata),
             wrapped_key = COALESCE(?, wrapped_key),
             data_bytes = ?,
             version = ?, sync_cursor = ?, updated_at = ?
         WHERE user_id = ? AND id = ?",
    )
    .bind(&req.encrypted_metadata)
    .bind(&req.wrapped_key)
    .bind(
        byte_len(
            req.encrypted_metadata
                .as_ref()
                .unwrap_or(&current.encrypted_metadata),
        ) + byte_len(req.wrapped_key.as_ref().unwrap_or(&current.wrapped_key)),
    )
    .bind(seq)
    .bind(seq)
    .bind(now_ms())
    .bind(user.user_id)
    .bind(&vault_id)
    .execute(&mut *tx)
    .await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::OK, vault))
}

#[derive(Deserialize)]
pub struct DeleteVaultQuery {
    /// 削除を決めたときに見ていた Vault の `sync_cursor`。
    pub sync_cursor: Option<i64>,
}

/// Vault を中のアイテムと履歴ごと完全に削除し、差分同期用の削除記録を残す。
///
/// 事前条件は 2 つ。`If-Match` は取得時の `ETag`（`version`）で、`?sync_cursor=` は取得時の
/// `sync_cursor`。どちらかが違えば 409 で、現在の値を返す（`current_version` と
/// `current_sync_cursor`）。`sync_cursor` が無ければ 400。
pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    Query(q): Query<DeleteVaultQuery>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let expected = if_match(&headers)?;
    let expected_cursor = q
        .sync_cursor
        .ok_or(ApiError::BadRequest("sync_cursor_required"))?;
    let mut tx = db::begin_write(&state.pool).await?;
    let current = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if current.version != expected || current.sync_cursor != expected_cursor {
        return Err(ApiError::VaultConflict {
            current_version: current.version,
            current_sync_cursor: current.sync_cursor,
        });
    }
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    let now = now_ms();
    sqlx::query("DELETE FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user.user_id)
        .bind(&vault_id)
        .execute(&mut *tx)
        .await?;
    // Vault ごと消したので、中のアイテムの個別の削除記録は要らない。
    sqlx::query("DELETE FROM tombstones WHERE user_id = ? AND vault_id = ?")
        .bind(user.user_id)
        .bind(&vault_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO tombstones (user_id, vault_id, item_id, change_seq, deleted_at)
         VALUES (?, ?, NULL, ?, ?)",
    )
    .bind(user.user_id)
    .bind(&vault_id)
    .bind(seq)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
