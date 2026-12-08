//! 差分同期（ADR 0009）。
//!
//! `GET /api/v1/sync?since=<cursor>` は、`cursor` より後に変わった Vault・アイテムと、
//! 完全削除した Vault・アイテムの記録を返す。カーソルはユーザー単位の単調増加カウンタ。
//!
//! クライアントは `deleted` を先に適用し、そのあと `vaults` と `items` を上書きする。
//! 同じ ID で作り直されたものは、削除の記録より後のカウンタを持つので、この順で正しく残る。
//! ソフトデリートしたアイテムは `items` に `deleted_at` 付きで入る。
//!
//! `vaults` には、Vault 自身が変わったものに加え、中のアイテムだけが変わったものも入る
//! （`sync_cursor` で絞る）。クライアントは Vault ごとの `sync_cursor` も差分だけで更新できる。

use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::auth::AuthUser;
use crate::api::items::{ITEM_COLUMNS, Item};
use crate::api::vaults::{VAULT_COLUMNS, Vault};
use crate::error::{ApiError, ApiResult};

#[derive(Deserialize)]
pub struct SyncQuery {
    #[serde(default)]
    pub since: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
pub struct Deleted {
    pub vault_id: String,
    /// `None` なら Vault ごと削除した。
    pub item_id: Option<String>,
    pub change_seq: i64,
    pub deleted_at: i64,
}

#[derive(Debug, Serialize)]
pub struct SyncResponse {
    /// 次回の `since` に渡す値。
    pub cursor: i64,
    pub vaults: Vec<Vault>,
    pub items: Vec<Item>,
    pub deleted: Vec<Deleted>,
}

pub async fn sync(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<SyncQuery>,
) -> ApiResult<Json<SyncResponse>> {
    if q.since < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    // 一貫した断面を読むため、読み取りもトランザクションにまとめる。
    let mut tx = state.pool.begin().await?;
    let cursor: i64 = sqlx::query_scalar("SELECT sync_seq FROM users WHERE id = ?")
        .bind(user.user_id)
        .fetch_one(&mut *tx)
        .await?;
    if q.since > cursor {
        // 別のサーバや作り直した DB のカーソル。全件を取り直してもらう。
        return Err(ApiError::Gone("cursor_ahead"));
    }

    let vaults: Vec<Vault> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE user_id = ? AND sync_cursor > ?
         ORDER BY sync_cursor"
    ))
    .bind(user.user_id)
    .bind(q.since)
    .fetch_all(&mut *tx)
    .await?;
    let items: Vec<Item> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk
         WHERE v.user_id = ? AND i.version > ? ORDER BY i.version"
    ))
    .bind(user.user_id)
    .bind(q.since)
    .fetch_all(&mut *tx)
    .await?;
    let deleted: Vec<Deleted> = sqlx::query_as(
        "SELECT vault_id, item_id, change_seq, deleted_at FROM tombstones
         WHERE user_id = ? AND change_seq > ? ORDER BY change_seq",
    )
    .bind(user.user_id)
    .bind(q.since)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(SyncResponse {
        cursor,
        vaults,
        items,
        deleted,
    }))
}
