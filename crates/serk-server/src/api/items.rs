//! アイテムの API（ADR 0008 / 0009）。
//!
//! - `version`（`ETag`）は最終変更の同期カウンタ。同じ ID で作り直しても以前の値と重ならない
//! - `revision` はアイテムの中身の版番号。作成で 1、更新のたびに 1 増える。ゴミ箱への移動と
//!   復元では変わらない。クライアントはこの番号を AAD に入れて暗号化する（巻き戻しの検知、
//!   ADR 0006 / 0008）。サーバは復号できないので、作成・更新のリクエストの `revision` が
//!   次の版番号と合うことだけを確かめる
//! - 更新・削除・復元は `If-Match`（期待する `version`）が必須。違えば 409
//! - 更新のときは、クライアントが更新前の中身を履歴用（`record_kind = item_revision` と
//!   `revision_number = 更新前の revision`）に暗号化し直して一緒に送る。サーバはそれを
//!   `item_revisions` に残し、設定した世代数を超えた古いものを消す
//! - `DELETE` は既定でソフトデリート（`deleted_at` を付ける）。`?purge=true` で完全削除。
//!   ゴミ箱に入れて保持期限を過ぎたものは [`purge_expired_trash`] が完全削除する
//! - 作成では、クライアントが暗号化に使った Vault の世代（`vault_generation`）を照合する。
//!   同じ ID で作り直した Vault（別の Vault Key）に、古い鍵で暗号化したアイテムを入れさせない
//! - 作成と更新では、暗号化に使った鍵の世代（`key_epoch`）も照合する。ローテーションで
//!   替わる前の Vault Key で暗号化したアイテムを入れさせない（ADR 0013）
//! - 作成と更新は、アカウントの保存の上限（アイテムの数・バイト数）を照らす（[`quota`]、#192）。
//!   超えれば 409（`item_limit_exceeded` / `storage_limit_exceeded`）
//! - 暗号文は 1 つにつき [`MAX_ITEM_ENVELOPE_LEN`] まで。更新は暗号文を 2 つ送るので、
//!   本文の上限を作成の倍にしてある（[`CREATE_BODY_LIMIT`] / [`UPDATE_BODY_LIMIT`]）

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::api::auth::AuthUser;
use crate::api::page::{Candidate, ROW_OVERHEAD, plan_page, row_budget};
use crate::api::quota;
use crate::api::vaults::{byte_len, check_key_epoch, vault_key_state, vault_pk};
use crate::api::{ApiJson, if_match, validate_envelope, validate_id, with_etag};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

/// アイテムの暗号文（エンベロープ文字列）1 つの上限（バイト）。作成・更新・履歴に共通。
pub const MAX_ITEM_ENVELOPE_LEN: usize = 1536 * 1024;
/// 暗号文以外の JSON（キー名・ID・区切り）に見込む余裕。
const JSON_OVERHEAD: usize = 16 * 1024;
/// アイテムの作成の本文の上限（暗号文 1 つ分）。
pub const CREATE_BODY_LIMIT: usize = MAX_ITEM_ENVELOPE_LEN + JSON_OVERHEAD;
/// アイテムの更新の本文の上限（新しい暗号文と履歴用の暗号文の 2 つ分）。
pub const UPDATE_BODY_LIMIT: usize = 2 * MAX_ITEM_ENVELOPE_LEN + JSON_OVERHEAD;

/// アイテムの暗号文の形と大きさを確かめる。上限を超えたら 413。
fn validate_item_envelope(value: &str) -> ApiResult<()> {
    if value.len() > MAX_ITEM_ENVELOPE_LEN {
        return Err(ApiError::PayloadTooLarge);
    }
    validate_envelope(value)
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Item {
    pub id: String,
    pub vault_id: String,
    pub encrypted_payload: String,
    pub version: i64,
    /// 中身の版番号（AAD に入っている番号）。
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    /// ゴミ箱に入っていれば、入れた時刻。
    pub deleted_at: Option<i64>,
}

/// `items` を `i`、`vaults` を `v` として引くときの列。
pub(crate) const ITEM_COLUMNS: &str = "i.id, v.id AS vault_id, i.encrypted_payload, i.version, \
                                       i.revision, i.created_at, i.updated_at, i.deleted_at";

#[derive(sqlx::FromRow)]
struct ItemState {
    pk: i64,
    version: i64,
    revision: i64,
    deleted_at: Option<i64>,
}

async fn item_state(
    tx: &mut Transaction<'_, Sqlite>,
    vault_pk: i64,
    item_id: &str,
) -> ApiResult<ItemState> {
    sqlx::query_as(
        "SELECT pk, version, revision, deleted_at FROM items WHERE vault_pk = ? AND id = ?",
    )
    .bind(vault_pk)
    .bind(item_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)
}

async fn fetch_item(tx: &mut Transaction<'_, Sqlite>, item_pk: i64) -> ApiResult<Item> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk WHERE i.pk = ?"
    )))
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

/// リクエストの版番号が、保存後の版番号と合うかを確かめる。
///
/// 合わない版番号で暗号化された暗号文は、あとで誰も復号できないので受け付けない。
fn check_revision(requested: i64, next: i64) -> ApiResult<()> {
    if requested == next {
        Ok(())
    } else {
        Err(ApiError::Conflict("revision_mismatch"))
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
    /// 前のページの `cursor`。この値より大きい `version` のアイテムを返す。
    #[serde(default)]
    pub after: i64,
}

#[derive(Debug, Serialize)]
pub struct ItemPage {
    /// `version` の小さい順。
    pub items: Vec<Item>,
    /// 次のページを取るときに `after` に渡す値。
    pub cursor: i64,
    /// 続きがある。
    pub has_more: bool,
}

/// 一覧のページの境目を決めるクエリ（`ROW_OVERHEAD`・`vault_pk`・`after`・件数の上限）。
fn list_boundary_query(filter: &str) -> String {
    format!(
        "SELECT version AS seq, payload_bytes + ? AS size FROM items
         WHERE vault_pk = ? AND version > ?{filter} ORDER BY version LIMIT ?"
    )
}

/// Vault のアイテムの一覧。差分同期と同じく、件数とバイト数の上限でページに分ける。
///
/// `version` の小さい順に返す。一覧を取っているあいだに変わったアイテムは `version` が
/// 大きくなるので、後のページでもう一度返る（取りこぼしはしない）。
pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<ItemPage>> {
    if q.after < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    let max_changes = state.settings.page_max_changes.max(1);
    let max_bytes = row_budget(state.settings.page_max_bytes);
    let filter = if q.include_deleted {
        ""
    } else {
        " AND deleted_at IS NULL"
    };

    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    // 索引（`items_vault_version`）だけからページの終わりを決める。
    let limit = i64::try_from(max_changes.saturating_add(1)).unwrap_or(i64::MAX);
    let candidates: Vec<Candidate> =
        sqlx::query_as(sqlx::AssertSqlSafe(list_boundary_query(filter)))
            .bind(ROW_OVERHEAD)
            .bind(vpk)
            .bind(q.after)
            .bind(limit)
            .fetch_all(&mut *tx)
            .await?;
    let upto = plan_page(&candidates, false, max_changes, max_bytes);
    let last = upto.or(candidates.last().map(|c| c.seq)).unwrap_or(q.after);

    let items: Vec<Item> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk
         WHERE i.vault_pk = ? AND i.version > ? AND i.version <= ?{filter}
         ORDER BY i.version"
    )))
    .bind(vpk)
    .bind(q.after)
    .bind(last)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(ItemPage {
        items,
        cursor: last,
        has_more: upto.is_some(),
    }))
}

#[derive(Deserialize)]
pub struct CreateItem {
    /// クライアントが決める ID（AAD に含めるため）。
    pub id: String,
    pub encrypted_payload: String,
    /// 暗号化の AAD に入れた版番号。作成では 1。
    pub revision: i64,
    /// 暗号化に使った Vault Key の Vault の世代（Vault の `generation`）。
    pub vault_generation: i64,
    /// 暗号化に使った Vault Key の鍵の世代（Vault の `key_epoch`）。
    pub key_epoch: i64,
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    ApiJson(req): ApiJson<CreateItem>,
) -> ApiResult<Response> {
    validate_id(&req.id)?;
    validate_item_envelope(&req.encrypted_payload)?;
    check_revision(req.revision, 1)?;

    let mut tx = user.begin_write(&state).await?;
    let (vpk, generation, key_epoch) = vault_key_state(&mut tx, user.user_id, &vault_id).await?;
    if generation != req.vault_generation {
        // Vault が作り直されている。同期して新しい Vault Key で暗号化し直してもらう。
        return Err(ApiError::Conflict("vault_generation_mismatch"));
    }
    // 鍵がローテーションされている。同期して新しい Vault Key で暗号化し直してもらう。
    check_key_epoch(req.key_epoch, key_epoch)?;
    let before = quota::usage(&mut tx, user.user_id).await?;
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    let now = now_ms();
    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO items (vault_pk, user_id, id, encrypted_payload, payload_bytes, version,
                            revision, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING pk",
    )
    .bind(vpk)
    .bind(user.user_id)
    .bind(&req.id)
    .bind(&req.encrypted_payload)
    .bind(byte_len(&req.encrypted_payload))
    .bind(seq)
    .bind(req.revision)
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
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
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
    /// 新しい中身。AAD の版番号は `revision`。
    pub encrypted_payload: String,
    /// 新しい中身の版番号。更新前の `revision` + 1。
    pub revision: i64,
    /// 更新前の中身を `serk_core::encrypt_item_revision`（版番号は更新前の `revision`）で
    /// 暗号化したもの。
    pub encrypted_revision: String,
    /// 2 つの暗号文の暗号化に使った Vault Key の鍵の世代（Vault の `key_epoch`）。
    pub key_epoch: i64,
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateItem>,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    validate_item_envelope(&req.encrypted_payload)?;
    validate_item_envelope(&req.encrypted_revision)?;

    let mut tx = user.begin_write(&state).await?;
    let (vpk, _, key_epoch) = vault_key_state(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    if st.deleted_at.is_some() {
        return Err(ApiError::Conflict("item_deleted"));
    }
    check_revision(req.revision, st.revision + 1)?;
    check_key_epoch(req.key_epoch, key_epoch)?;
    let before = quota::usage(&mut tx, user.user_id).await?;
    let now = now_ms();

    // 更新前の中身を履歴に残す（revision_number は更新前の revision）。
    sqlx::query(
        "INSERT INTO item_revisions (item_pk, revision_number, encrypted_payload, created_at)
         VALUES (?, ?, ?, ?)",
    )
    .bind(st.pk)
    .bind(st.revision)
    .bind(&req.encrypted_revision)
    .bind(now)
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
    // 消えた履歴を暗号化し直した一時保存（保留中のローテーション、ADR 0013）も一緒に消す。
    // 残すと、保留したまま編集を繰り返すあいだ、保持の上限を超えた暗号文がたまり続ける。
    sqlx::query(PRUNE_STAGED_REVISIONS)
        .bind(vpk)
        .bind(st.pk)
        .bind(st.pk)
        .execute(&mut *tx)
        .await?;

    let seq = touch(&mut tx, user.user_id, vpk).await?;
    sqlx::query(
        "UPDATE items SET encrypted_payload = ?, payload_bytes = ?, version = ?, revision = ?,
                          updated_at = ?
         WHERE pk = ?",
    )
    .bind(&req.encrypted_payload)
    .bind(byte_len(&req.encrypted_payload))
    .bind(seq)
    .bind(req.revision)
    .bind(now)
    .bind(st.pk)
    .execute(&mut *tx)
    .await?;
    // 履歴が 1 世代増えるので、中身が同じ大きさでも増えることがある。
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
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
    let mut tx = user.begin_write(&state).await?;
    if q.purge {
        // ゴミ箱を通らず、履歴ごと消す。パスキーのあるアカウントには step-up を求める（#199、ADR 0015 の 4）。
        crate::api::account::ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
    }
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    let now = now_ms();

    if q.purge {
        purge_item(&mut tx, user.user_id, &vault_id, &item_id, st.pk, seq).await?;
        quota::cap_tombstones(&mut tx, user.user_id, state.settings.account_item_limit).await?;
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    if st.deleted_at.is_some() {
        return Err(ApiError::Conflict("item_deleted"));
    }
    sqlx::query("UPDATE items SET deleted_at = ?, version = ?, updated_at = ? WHERE pk = ?")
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
    let mut tx = user.begin_write(&state).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    check_version(&st, expected)?;
    if st.deleted_at.is_none() {
        return Err(ApiError::Conflict("item_not_deleted"));
    }
    let seq = touch(&mut tx, user.user_id, vpk).await?;
    sqlx::query("UPDATE items SET deleted_at = NULL, version = ?, updated_at = ? WHERE pk = ?")
        .bind(seq)
        .bind(now_ms())
        .bind(st.pk)
        .execute(&mut *tx)
        .await?;
    let item = fetch_item(&mut tx, st.pk).await?;
    tx.commit().await?;
    Ok(with_etag(item.version, StatusCode::OK, item))
}

/// アイテムを履歴ごと削除し、差分同期用の削除記録を残す。
async fn purge_item(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
    item_id: &str,
    item_pk: i64,
    seq: i64,
) -> ApiResult<()> {
    sqlx::query("DELETE FROM items WHERE pk = ?")
        .bind(item_pk)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO tombstones (user_id, vault_id, item_id, change_seq, deleted_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(vault_id)
    .bind(item_id)
    .bind(seq)
    .bind(now_ms())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct ExpiredItem {
    pk: i64,
    id: String,
    vault_pk: i64,
    vault_id: String,
    user_id: i64,
}

/// 1 回の書き込みのトランザクションで完全削除する、期限切れのゴミ箱のアイテムの数。
const TRASH_PURGE_BATCH_SIZE: i64 = 500;

/// ゴミ箱に入れてから `retention` を過ぎたアイテムを完全削除する（ADR 0008）。
///
/// 1 回の書き込みのトランザクションが長くならないよう、[`TRASH_PURGE_BATCH_SIZE`] 件ずつの
/// バッチに分けて消す（[`purge_expired_trash_with_batch`]）。
///
/// 明示的な完全削除と同じく、差分同期用の削除記録を残す。消した件数を返す。
///
/// `tombstone_cap` はアカウントごとの削除記録の上限（[`quota::cap_tombstones`]、0 なら上限なし）。
pub async fn purge_expired_trash(
    pool: &sqlx::SqlitePool,
    retention: std::time::Duration,
    tombstone_cap: u64,
) -> ApiResult<u64> {
    purge_expired_trash_with_batch(pool, retention, tombstone_cap, TRASH_PURGE_BATCH_SIZE).await
}

/// [`purge_expired_trash`] の本体。バッチの大きさを変えてテストできるように分けてある。
///
/// 1 バッチは 1 つの書き込みのトランザクション（[`db::begin_write`]）で、期限切れの取得・
/// 完全削除・アカウントごとの削除記録の上限の整理までを行ってからコミットする。
/// 保持期間が 0 のときは何も消さない（0 は「すぐ消す」ではなく、自動では消さないの意味。
/// 設定の取り違えで、ゴミ箱の全件を消さないため）。
pub async fn purge_expired_trash_with_batch(
    pool: &sqlx::SqlitePool,
    retention: std::time::Duration,
    tombstone_cap: u64,
    batch_size: i64,
) -> ApiResult<u64> {
    if retention.is_zero() {
        return Ok(0);
    }
    let batch_size = batch_size.max(1);
    let cutoff = now_ms().saturating_sub(i64::try_from(retention.as_millis()).unwrap_or(i64::MAX));
    let mut purged = 0u64;
    loop {
        let mut tx = db::begin_write(pool).await?;
        let expired: Vec<ExpiredItem> = sqlx::query_as(
            "SELECT i.pk, i.id, i.vault_pk, v.id AS vault_id, v.user_id
             FROM items i JOIN vaults v ON v.pk = i.vault_pk
             WHERE i.deleted_at IS NOT NULL AND i.deleted_at <= ?
             ORDER BY i.deleted_at LIMIT ?",
        )
        .bind(cutoff)
        .bind(batch_size)
        .fetch_all(&mut *tx)
        .await?;
        if expired.is_empty() {
            tx.rollback().await?;
            break;
        }
        for item in &expired {
            let seq = touch(&mut tx, item.user_id, item.vault_pk).await?;
            purge_item(
                &mut tx,
                item.user_id,
                &item.vault_id,
                &item.id,
                item.pk,
                seq,
            )
            .await?;
        }
        let mut users: Vec<i64> = expired.iter().map(|i| i.user_id).collect();
        users.sort_unstable();
        users.dedup();
        for user_id in users {
            quota::cap_tombstones(&mut tx, user_id, tombstone_cap).await?;
        }
        tx.commit().await?;
        purged += expired.len() as u64;
        // バッチの件数より少なければ、期限切れはもう残っていない。
        if i64::try_from(expired.len()).unwrap_or(i64::MAX) < batch_size {
            break;
        }
    }
    Ok(purged)
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Revision {
    /// このスナップショットが現行だったときの `revision`。
    pub revision_number: i64,
    pub encrypted_payload: String,
    /// 上書きされて履歴になった時刻。
    pub created_at: i64,
}

/// 消えた履歴の一時保存を消す。主キー（`vault_pk`, `item_pk`, `revision_number`）の先頭から
/// 絞り、ほかの Vault の一時保存を読まない（書き込みのトランザクションを長引かせないため）。
const PRUNE_STAGED_REVISIONS: &str =
    "DELETE FROM vault_rotation_revisions WHERE vault_pk = ? AND item_pk = ? AND revision_number NOT IN (
         SELECT revision_number FROM item_revisions WHERE item_pk = ?)";

/// 履歴の 1 ページの件数の上限（`limit` の最大）。
pub const MAX_REVISIONS_PAGE: u32 = 100;

#[derive(Debug, Default, Deserialize)]
pub struct RevisionsQuery {
    /// この版番号より古い履歴だけを返す（前のページの最後の `revision_number`）。
    pub before: Option<i64>,
    /// 1 ページの件数（1〜[`MAX_REVISIONS_PAGE`]）。無ければすべて返す。
    pub limit: Option<u32>,
}

/// 暗号化された履歴の一覧（新しい順）。
///
/// `limit` を付けるとページに分ける。続きがあれば `has_more` が `true` で、最後の
/// `revision_number` を `before` に入れて続きを取る。履歴の暗号文は 1 つで最大 1.5 MiB あり、
/// 保持の世代数を増やすと 1 つの応答が大きくなりすぎるため（ADR 0013）。
pub async fn revisions(
    State(state): State<AppState>,
    user: AuthUser,
    Path((vault_id, item_id)): Path<(String, String)>,
    Query(q): Query<RevisionsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    if q.limit.is_some_and(|n| n == 0 || n > MAX_REVISIONS_PAGE) {
        return Err(ApiError::BadRequest("invalid_limit"));
    }
    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let st = item_state(&mut tx, vpk, &item_id).await?;
    // 続きがあるかを知るために 1 件多く取る。`limit` が無ければすべて。
    let fetch = q.limit.map_or(-1, |n| i64::from(n) + 1);
    let mut revisions: Vec<Revision> = sqlx::query_as(
        "SELECT revision_number, encrypted_payload, created_at FROM item_revisions
         WHERE item_pk = ? AND revision_number < ? ORDER BY revision_number DESC LIMIT ?",
    )
    .bind(st.pk)
    .bind(q.before.unwrap_or(i64::MAX))
    .bind(fetch)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let has_more = q
        .limit
        .is_some_and(|n| revisions.len() > usize::try_from(n).unwrap_or(usize::MAX));
    if has_more {
        revisions.pop();
    }
    Ok(Json(
        serde_json::json!({ "revisions": revisions, "has_more": has_more }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 消えた履歴の一時保存を消すクエリは、一時保存を主キーで探す（全件を読まない）。
    #[tokio::test]
    async fn pruning_staged_revisions_searches_by_primary_key() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {PRUNE_STAGED_REVISIONS}"
        )))
        .bind(1)
        .bind(1)
        .bind(1)
        .fetch_all(&pool)
        .await
        .unwrap();
        let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
        assert!(
            detail
                .iter()
                .any(|d| d.starts_with("SEARCH vault_rotation_revisions")),
            "{detail:?}"
        );
        assert!(
            !detail
                .iter()
                .any(|d| d.starts_with("SCAN vault_rotation_revisions")),
            "{detail:?}"
        );
    }

    /// アイテムの完全削除（外部キーの連鎖で `item_pk` から一時保存を消す）は、一時保存の
    /// 両方のテーブルを索引で探す（全件を読まない）。
    #[tokio::test]
    async fn staged_rotation_rows_are_found_by_item() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        for table in ["vault_rotation_items", "vault_rotation_revisions"] {
            let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "EXPLAIN QUERY PLAN SELECT 1 FROM {table} WHERE item_pk = ?"
            )))
            .bind(1)
            .fetch_all(&pool)
            .await
            .unwrap();
            let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
            assert!(
                detail
                    .iter()
                    .any(|d| d.starts_with(&format!("SEARCH {table} USING"))
                        && d.contains("item_pk=?")),
                "{detail:?}"
            );
        }
    }

    /// 一覧の境目のクエリも、索引だけを番号順に読む。
    #[tokio::test]
    async fn list_boundary_query_reads_only_the_covering_index() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        for filter in ["", " AND deleted_at IS NULL"] {
            let sql = list_boundary_query(filter);
            let plan: Vec<(i64, i64, i64, String)> =
                sqlx::query_as(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")))
                    .bind(ROW_OVERHEAD)
                    .bind(1)
                    .bind(0)
                    .bind(10)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
            assert!(
                detail
                    .iter()
                    .any(|d| d.contains("USING COVERING INDEX items_vault_version")),
                "{detail:?}"
            );
            assert!(
                !detail.iter().any(|d| d.contains("TEMP B-TREE")),
                "{detail:?}"
            );
        }
    }
}
