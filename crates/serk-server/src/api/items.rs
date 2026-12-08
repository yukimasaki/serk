//! アイテムの API（ADR 0008 / 0009）。
//!
//! - 更新・削除・復元は `If-Match`（期待する `version`）が必須。違えば 409
//! - 更新のたびに更新前の暗号文を `item_revisions` に残し、設定した世代数を超えた古いものを消す
//! - `DELETE` は既定でソフトデリート（`deleted_at` を付ける）。`?purge=true` で完全削除

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::api::auth::AuthUser;
use crate::api::vaults::vault_pk;
use crate::api::{ApiJson, if_match, validate_envelope, validate_id, with_etag};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Item {
    pub id: String,
    pub vault_id: String,
    pub encrypted_payload: String,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    /// ゴミ箱に入っていれば、入れた時刻。
    pub deleted_at: Option<i64>,
}

/// `items` を `i`、`vaults` を `v` として引くときの列。
pub(crate) const ITEM_COLUMNS: &str = "i.id, v.id AS vault_id, i.encrypted_payload, i.version, \
                                       i.created_at, i.updated_at, i.deleted_at";

#[derive(sqlx::FromRow)]
struct ItemState {
    pk: i64,
    version: i64,
    deleted_at: Option<i64>,
}

async fn item_state(
    tx: &mut Transaction<'_, Sqlite>,
    vault_pk: i64,
    item_id: &str,
) -> ApiResult<ItemState> {
    sqlx::query_as("SELECT pk, version, deleted_at FROM items WHERE vault_pk = ? AND id = ?")
        .bind(vault_pk)
        .bind(item_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)
}

async fn fetch_item(tx: &mut Transaction<'_, Sqlite>, item_pk: i64) -> ApiResult<Item> {
    sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk WHERE i.pk = ?"
    ))
    .bind(item_pk)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)
}

fn check_version(state: &ItemState, expected: i64) -> ApiResult<()> {
    if state.version == expected {
        Ok(())
    } else {
        Err(ApiError::VersionConflict {
            current_version: state.version,
        })
    }
}

/// アイテムの変更を差分同期のカウンタに反映する（アイテムと Vault の両方）。
async fn touch(tx: &mut Transaction<'_, Sqlite>, user_id: i64, vault_pk: i64) -> ApiResult<i64> {
    let seq = db::next_sync_seq(tx, user_id).await?;
    sqlx::query("UPDATE vaults SET sync_cursor = ? WHERE pk = ?")
        .bind(seq)
        .bind(vault_pk)
        .execute(&mut **tx)
        .await?;
    Ok(seq)
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    pub include_deleted: bool,
}

pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let filter = if q.include_deleted {
        ""
    } else {
        " AND i.deleted_at IS NULL"
    };
    let items: Vec<Item> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk
         WHERE i.vault_pk = ?{filter} ORDER BY i.created_at, i.id"
    ))
    .bind(vpk)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({ "items": items })))
}

#[derive(Deserialize)]
pub struct CreateItem {
    /// クライアントが決める ID（AAD に含めるため）。
    pub id: String,
    pub encrypted_payload: String,
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    ApiJson(req): ApiJson<CreateItem>,
) -> ApiResult<Response> {
    validate_id(&req.id)?;
    validate_envelope(&req.encrypted_payload)?;

    let mut tx = db::begin_write(&state.pool).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    let now = now_ms();
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO items (vault_pk, id, encrypted_payload, version, change_seq, created_at,
                            updated_at)
         VALUES (?, ?, ?, 1, ?, ?, ?) RETURNING pk",
    )
    .bind(vpk)
    .bind(&req.id)
    .bind(&req.encrypted_payload)
    .bind(seq)
    .bind(now)
    .bind(now)
    .fetch_one(&mut *tx)
    .await;
    let pk = match inserted {
        Ok(pk) => pk,
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict("item_exists"));
        }
        Err(e) => return Err(e.into()),
    };
    let item = fetch_item(&mut tx, pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::CREATED, item))
}

pub async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
) -> ApiResult<Response> {
    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    let item = fetch_item(&mut tx, st.pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::OK, item))
}

#[derive(Deserialize)]
pub struct UpdateItem {
    pub encrypted_payload: String,
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateItem>,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    validate_envelope(&req.encrypted_payload)?;

    let mut tx = db::begin_write(&state.pool).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    if st.deleted_at.is_some() {
        return Err(ApiError::Conflict("item_deleted"));
    }
    let now = now_ms();

    // 更新前の暗号文を履歴に残す（revision_number は更新前の version）。
    sqlx::query(
        "INSERT INTO item_revisions (item_pk, revision_number, encrypted_payload, created_at)
         SELECT pk, version, encrypted_payload, ? FROM items WHERE pk = ?",
    )
    .bind(now)
    .bind(st.pk)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "DELETE FROM item_revisions WHERE item_pk = ? AND pk NOT IN (
             SELECT pk FROM item_revisions WHERE item_pk = ?
             ORDER BY revision_number DESC LIMIT ?)",
    )
    .bind(st.pk)
    .bind(st.pk)
    .bind(i64::from(state.settings.item_revision_limit))
    .execute(&mut *tx)
    .await?;

    let seq = touch(&mut tx, user.user_id, vpk).await?;
    sqlx::query(
        "UPDATE items SET encrypted_payload = ?, version = version + 1, change_seq = ?,
                          updated_at = ?
         WHERE pk = ?",
    )
    .bind(&req.encrypted_payload)
    .bind(seq)
    .bind(now)
    .bind(st.pk)
    .execute(&mut *tx)
    .await?;
    let item = fetch_item(&mut tx, st.pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::OK, item))
}

#[derive(Deserialize)]
pub struct DeleteQuery {
    #[serde(default)]
    pub purge: bool,
}

/// 既定はソフトデリート（ゴミ箱へ）。`?purge=true` なら履歴ごと完全に削除する。
pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
    Query(q): Query<DeleteQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    let mut tx = db::begin_write(&state.pool).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    let now = now_ms();

    if q.purge {
        sqlx::query("DELETE FROM items WHERE pk = ?")
            .bind(st.pk)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO tombstones (user_id, vault_id, item_id, change_seq, deleted_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(user.user_id)
        .bind(&vault_id)
        .bind(&item_id)
        .bind(seq)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    if st.deleted_at.is_some() {
        return Err(ApiError::Conflict("item_deleted"));
    }
    sqlx::query(
        "UPDATE items SET deleted_at = ?, version = version + 1, change_seq = ?, updated_at = ?
         WHERE pk = ?",
    )
    .bind(now)
    .bind(seq)
    .bind(now)
    .bind(st.pk)
    .execute(&mut *tx)
    .await?;
    let item = fetch_item(&mut tx, st.pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::OK, item))
}

/// ゴミ箱のアイテムを元に戻す。
pub async fn restore(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    let mut tx = db::begin_write(&state.pool).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    if st.deleted_at.is_none() {
        return Err(ApiError::Conflict("item_not_deleted"));
    }
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    sqlx::query(
        "UPDATE items SET deleted_at = NULL, version = version + 1, change_seq = ?, updated_at = ?
         WHERE pk = ?",
    )
    .bind(seq)
    .bind(now_ms())
    .bind(st.pk)
    .execute(&mut *tx)
    .await?;
    let item = fetch_item(&mut tx, st.pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::OK, item))
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Revision {
    /// このスナップショットが現行だったときの `version`。
    pub revision_number: i64,
    pub encrypted_payload: String,
    /// 上書きされて履歴になった時刻。
    pub created_at: i64,
}

/// 暗号化された履歴の一覧（新しい順）。
pub async fn revisions(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
) -> ApiResult<Json<serde_json::Value>> {
    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    let revisions: Vec<Revision> = sqlx::query_as(
        "SELECT revision_number, encrypted_payload, created_at FROM item_revisions
         WHERE item_pk = ? ORDER BY revision_number DESC",
    )
    .bind(st.pk)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(serde_json::json!({ "revisions": revisions })))
}
