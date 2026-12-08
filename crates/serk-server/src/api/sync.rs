//! 差分同期（ADR 0009）。
//!
//! `GET /api/v1/sync?since=<cursor>` は、`cursor` より後に変わった Vault・アイテムと、
//! 完全削除した Vault・アイテムの記録を返す。カーソルはユーザー単位の単調増加カウンタ。
//!
//! 応答はページに分ける。1 回に返すのは、変更の件数が `Settings::page_max_changes`、
//! 暗号文のバイト数が `Settings::page_max_bytes` までで、カウンタの小さい順に返す。
//! `cursor` は返した分の最後のカウンタまでしか進めない。`has_more` が `true` なら、返った
//! `cursor` を `since` に渡して続きを取る。同じカウンタの変更（アイテムの変更と、それで進んだ
//! Vault の `sync_cursor` など）は同じページにまとめ、ページの境目で分けない。
//!
//! クライアントは各ページの `deleted` を先に適用し、そのあと `vaults` と `items` を上書きする。
//! 同じ ID で作り直されたものは、削除の記録より後のカウンタを持つので、この順で正しく残る。
//! ソフトデリートしたアイテムは `items` に `deleted_at` 付きで入る。
//!
//! `vaults` に入るもの：
//! - `sync_cursor` がページの範囲にある Vault（Vault 自身か、中のアイテムが変わった）
//! - 作成（`generation`）がページの範囲にある Vault。クライアントがまだ持っていない Vault で、
//!   このページのアイテムを復号するのに要る（ラップ済み鍵）。`sync_cursor` はページより先の
//!   値のことがあるので、Vault ごとの `sync_cursor` は `has_more` が `false` になってから使う
//!
//! ページの範囲より前に作られた Vault は、前のページで届いている。
//!
//! ページの境目は、索引（`vaults_user_cursor`・`vaults_user_generation`・
//! `items_user_version`・`tombstones_user_change`）を番号順に、上限 + 1 件まで読んで決める。
//! 表の行や暗号文は、決めた範囲の分だけ読む。

use axum::Json;
use axum::extract::{Query, State};
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::auth::AuthUser;
use crate::api::items::{ITEM_COLUMNS, Item};
use crate::api::page::{Candidate, ROW_OVERHEAD, merge_sources, plan_page};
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
    /// 次回の `since` に渡す値。返した変更の分までしか進まない。
    pub cursor: i64,
    /// 続きがある（`cursor` を `since` に渡してもう一度呼ぶ）。
    pub has_more: bool,
    pub vaults: Vec<Vault>,
    pub items: Vec<Item>,
    pub deleted: Vec<Deleted>,
}

/// ページの境目を決めるための、索引だけを番号順に読むクエリ。
///
/// どれも `ROW_OVERHEAD`・`user_id`・`since`・件数の上限を順に受け取る。
const BOUNDARY_QUERIES: [&str; 4] = [
    "SELECT sync_cursor AS seq, data_bytes + ? AS size FROM vaults
         WHERE user_id = ? AND sync_cursor > ? ORDER BY sync_cursor LIMIT ?",
    "SELECT generation AS seq, data_bytes + ? AS size FROM vaults
         WHERE user_id = ? AND generation > ? ORDER BY generation LIMIT ?",
    "SELECT version AS seq, payload_bytes + ? AS size FROM items
         WHERE user_id = ? AND version > ? ORDER BY version LIMIT ?",
    "SELECT change_seq AS seq, ? AS size FROM tombstones
         WHERE user_id = ? AND change_seq > ? ORDER BY change_seq LIMIT ?",
];

pub async fn sync(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<SyncQuery>,
) -> ApiResult<Json<SyncResponse>> {
    if q.since < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    let max_changes = state.settings.page_max_changes.max(1);
    let max_bytes = i64::try_from(state.settings.page_max_bytes).unwrap_or(i64::MAX);

    // 一貫した断面を読むため、読み取りもトランザクションにまとめる。
    let mut tx = state.pool.begin().await?;
    let current: i64 = sqlx::query_scalar("SELECT sync_seq FROM users WHERE id = ?")
        .bind(user.user_id)
        .fetch_one(&mut *tx)
        .await?;
    if q.since > current {
        // 別のサーバや作り直した DB のカーソル。全件を取り直してもらう。
        return Err(ApiError::Gone("cursor_ahead"));
    }

    // 暗号文を読む前に、索引だけからページの終わりを決める。
    let limit = max_changes.saturating_add(1);
    let limit_i64 = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut sources = Vec::with_capacity(4);
    for sql in BOUNDARY_QUERIES {
        let rows: Vec<Candidate> = sqlx::query_as(sql)
            .bind(ROW_OVERHEAD)
            .bind(user.user_id)
            .bind(q.since)
            .bind(limit_i64)
            .fetch_all(&mut *tx)
            .await?;
        sources.push(rows);
    }
    let (candidates, more_beyond) = merge_sources(sources, limit);
    let (upto, has_more) = match plan_page(&candidates, more_beyond, max_changes, max_bytes) {
        Some(upto) => (upto, true),
        None => (current, false),
    };

    let vaults: Vec<Vault> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults
         WHERE user_id = ?
           AND ((sync_cursor > ? AND sync_cursor <= ?) OR (generation > ? AND generation <= ?))
         ORDER BY generation"
    ))
    .bind(user.user_id)
    .bind(q.since)
    .bind(upto)
    .bind(q.since)
    .bind(upto)
    .fetch_all(&mut *tx)
    .await?;
    let items: Vec<Item> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk
         WHERE i.user_id = ? AND i.version > ? AND i.version <= ? ORDER BY i.version"
    ))
    .bind(user.user_id)
    .bind(q.since)
    .bind(upto)
    .fetch_all(&mut *tx)
    .await?;
    let deleted: Vec<Deleted> = sqlx::query_as(
        "SELECT vault_id, item_id, change_seq, deleted_at FROM tombstones
         WHERE user_id = ? AND change_seq > ? AND change_seq <= ? ORDER BY change_seq",
    )
    .bind(user.user_id)
    .bind(q.since)
    .bind(upto)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(Json(SyncResponse {
        cursor: upto,
        has_more,
        vaults,
        items,
        deleted,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 境目のクエリは、索引を番号順に読むだけで、表全体の並べ替え（一時 B-tree）をしない。
    #[tokio::test]
    async fn boundary_queries_read_only_covering_indexes() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        for sql in BOUNDARY_QUERIES {
            let plan: Vec<(i64, i64, i64, String)> =
                sqlx::query_as(&format!("EXPLAIN QUERY PLAN {sql}"))
                    .bind(ROW_OVERHEAD)
                    .bind(1)
                    .bind(0)
                    .bind(10)
                    .fetch_all(&pool)
                    .await
                    .unwrap();
            let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
            assert!(
                detail.iter().any(|d| d.contains("USING COVERING INDEX")),
                "{sql}: {detail:?}"
            );
            assert!(
                !detail.iter().any(|d| d.contains("TEMP B-TREE")),
                "{sql}: {detail:?}"
            );
        }
    }
}
