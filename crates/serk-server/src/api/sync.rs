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
//! 削除記録は、保持期間（`Settings::tombstone_retention`）を過ぎると定期処理
//! （[`purge_expired_tombstones`]）が消す。消した記録の番号の最大値は `users.tombstone_floor`、
//! 削除時刻の最大値は `users.tombstone_floor_at` に残す。`0 < since < tombstone_floor` の
//! 問い合わせには、原則として 410（`cursor_expired`）を返す。そのクライアントは消えた削除記録を
//! 受け取れないので、全件（`since=0`）を取り直す。
//!
//! 全件の取り直しは、ページに分かれると `tombstone_floor` より前のカーソルで続きを取る。数値の
//! カーソルだけでは、これと古い差分のカーソルを見分けられないので、サーバは続きのページの分の
//! 継続トークン（`continuation`、推測できない乱数）を応答に入れ、ハッシュを記録する
//! （`sync_continuations` テーブル）。クライアントは続きのページで、`since` とともに
//! トークンを [`CONTINUATION_HEADER`] ヘッダーで送る。URL のクエリに入れると、プロキシの
//! アクセスログに残るため。
//!
//! - `since=0` の応答と、継続トークンで受け付けた応答で、続き（`has_more`）のカーソルが下限より
//!   前なら、新しいトークンを作り、セッション・カーソル・取り直しを始めた時刻とともに記録する。
//!   それ以外の応答の `continuation` は `null`。未使用のトークンは、セッションごとに新しいものから
//!   [`MAX_CONTINUATIONS_PER_SESSION`] 件だけ残す（最初のページの取り直しが続いても増えない）
//! - `0 < since < tombstone_floor` は、送られたトークンが、そのセッションに記録した
//!   トークンで、位置が `since` と一致し、[`CONTINUATION_TTL_MS`] 以内に作ったもので、取り直しを
//!   始めた時刻が `tombstone_floor_at` より後のときだけ受け付ける。使ったトークンは消す。
//!   トークンが無いか合わなければ 410。トークンを送らない古いクライアントも 410 になる
//!   （位置の値をトークンとして扱うと、古いカーソルが通る限界が残るため。ADR 0009）
//! - `since=0` と `since >= tombstone_floor` では、トークンを見ない

use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use serde::{Deserialize, Serialize};

use crate::AppState;
use crate::api::auth::{AuthUser, new_token, token_hash};
use crate::api::items::{ITEM_COLUMNS, Item};
use crate::api::page::{Candidate, ROW_OVERHEAD, merge_sources, plan_page, row_budget};
use crate::api::vaults::{VAULT_COLUMNS, Vault};
use crate::db;
use crate::error::{ApiError, ApiResult};

/// 継続トークンの有効期間（ミリ秒）。
pub const CONTINUATION_TTL_MS: i64 = 24 * 60 * 60 * 1000;
/// セッションごとに残す未使用の継続トークンの件数。並んだ同期の分を残しつつ、最初のページの
/// 取り直しが続いても行が増え続けないようにする。
pub const MAX_CONTINUATIONS_PER_SESSION: i64 = 8;
/// 全件の取り直しの続きのトークンを送るヘッダー。
pub const CONTINUATION_HEADER: &str = "x-serk-sync-continuation";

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
    /// このページを読んだときの Master Key の世代（ADR 0012）。手元と違えば、ほかの端末が
    /// 第 2 段を切り替えた。
    pub master_key_generation: i64,
    /// 全件の取り直しの続きのトークン。`null` でなければ、続きのページで `cursor` を `since` に、
    /// トークンを [`CONTINUATION_HEADER`] ヘッダーに入れて送る。
    pub continuation: Option<String>,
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
    headers: HeaderMap,
    Query(q): Query<SyncQuery>,
) -> ApiResult<Json<SyncResponse>> {
    if q.since < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    let max_changes = state.settings.page_max_changes.max(1);
    let max_bytes = row_budget(state.settings.page_max_bytes);

    let now = db::now_ms();

    // 一貫した断面を読むため、読み取りもトランザクションにまとめる。
    let mut tx = state.pool.begin().await?;
    let (current, floor, floor_at, master_key_generation): (i64, i64, i64, i64) = sqlx::query_as(
        "SELECT sync_seq, tombstone_floor, tombstone_floor_at, master_key_generation
         FROM users WHERE id = ?",
    )
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if q.since > current {
        // 別のサーバや作り直した DB のカーソル。全件を取り直してもらう。
        return Err(ApiError::Gone("cursor_ahead"));
    }
    // 全件の取り直しの途中なら、それを始めた時刻と、受け付けた継続トークンのハッシュ。
    let mut used_token = None;
    let full_sync_started_at = if q.since == 0 {
        Some(now)
    } else if q.since < floor {
        let presented = headers
            .get(CONTINUATION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(token_hash);
        let started: Option<i64> = match &presented {
            Some(hash) => {
                sqlx::query_scalar(
                    "SELECT full_sync_started_at FROM sync_continuations
                     WHERE token_hash = ? AND session_id = ? AND cursor = ?
                       AND created_at > ? AND full_sync_started_at > ?",
                )
                .bind(hash)
                .bind(&user.session_id)
                .bind(q.since)
                .bind(now.saturating_sub(CONTINUATION_TTL_MS))
                .bind(floor_at)
                .fetch_optional(&mut *tx)
                .await?
            }
            None => None,
        };
        let Some(started) = started else {
            // このカーソルより後の削除記録を、保持期間を過ぎたので消している。全件を取り直して
            // もらう。
            return Err(ApiError::Gone("cursor_expired"));
        };
        used_token = presented;
        Some(started)
    } else {
        None
    };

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

    if let Some(hash) = used_token {
        // 使った継続トークンを消す。
        sqlx::query("DELETE FROM sync_continuations WHERE token_hash = ?")
            .bind(hash)
            .execute(&state.pool)
            .await?;
    }
    let mut continuation = None;
    if let Some(started) = full_sync_started_at.filter(|_| has_more && upto < floor) {
        let token = new_token("")?;
        sqlx::query(
            "INSERT INTO sync_continuations
                 (token_hash, session_id, cursor, full_sync_started_at, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(token_hash(&token))
        .bind(&user.session_id)
        .bind(upto)
        .bind(started)
        .bind(now)
        .execute(&state.pool)
        .await?;
        // 新しいものから決まった件数だけ残す。
        sqlx::query(
            "DELETE FROM sync_continuations
             WHERE session_id = ? AND rowid NOT IN (
                 SELECT rowid FROM sync_continuations WHERE session_id = ?
                 ORDER BY created_at DESC, rowid DESC LIMIT ?
             )",
        )
        .bind(&user.session_id)
        .bind(&user.session_id)
        .bind(MAX_CONTINUATIONS_PER_SESSION)
        .execute(&state.pool)
        .await?;
        continuation = Some(token.to_string());
    }

    Ok(Json(SyncResponse {
        cursor: upto,
        has_more,
        master_key_generation,
        continuation,
        vaults,
        items,
        deleted,
    }))
}

/// 期限切れの削除記録（`deleted_at <= ?`）だけを索引（`tombstones_deleted_at`）から抜き、
/// ユーザーごとに番号と削除時刻の最大値を 1 回で集計して、下限を上げる。
///
/// 期限切れの行を先に抜き出して（`MATERIALIZED`）から集計する。`GROUP BY user_id` をそのまま
/// 書くと、並べ替えを省くためにユーザーごとの索引（`tombstones_user_change`）で全行を読む
/// 計画になることがある。
const PURGE_FLOOR_QUERY: &str = "WITH old AS MATERIALIZED (
         SELECT user_id, change_seq, deleted_at FROM tombstones WHERE deleted_at <= ?
     ),
     expired AS (
         SELECT user_id, max(change_seq) AS floor, max(deleted_at) AS floor_at
         FROM old GROUP BY user_id
     )
     UPDATE users
     SET tombstone_floor = max(users.tombstone_floor, expired.floor),
         tombstone_floor_at = max(users.tombstone_floor_at, expired.floor_at)
     FROM expired WHERE users.id = expired.user_id";

/// 期限を過ぎた継続トークンを消す。
pub async fn purge_sync_bookkeeping(pool: &sqlx::SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM sync_continuations WHERE created_at <= ?")
        .bind(db::now_ms().saturating_sub(CONTINUATION_TTL_MS))
        .execute(pool)
        .await?;
    Ok(())
}

/// 保持期間を過ぎた削除記録を消し、消した件数を返す。
///
/// ユーザーごとに、消した記録の番号の最大値を `users.tombstone_floor`、削除時刻の最大値を
/// `users.tombstone_floor_at` に残す（差分同期は、それより前のカーソルに 410 を返す）。記録の更新と削除は 1 つのトランザクションで行う。
pub async fn purge_expired_tombstones(
    pool: &sqlx::SqlitePool,
    retention: std::time::Duration,
) -> Result<u64, sqlx::Error> {
    let retention_ms = i64::try_from(retention.as_millis()).unwrap_or(i64::MAX);
    let cutoff = db::now_ms().saturating_sub(retention_ms);
    let mut tx = db::begin_write(pool).await?;
    sqlx::query(PURGE_FLOOR_QUERY)
        .bind(cutoff)
        .execute(&mut *tx)
        .await?;
    let purged = sqlx::query("DELETE FROM tombstones WHERE deleted_at <= ?")
        .bind(cutoff)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await?;
    Ok(purged)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 掃除の集計は、期限切れの行だけを削除時刻の索引から読む（ユーザーごとの索引で保持中の
    /// 記録まで調べない）。
    #[tokio::test]
    async fn purge_reads_only_expired_rows_through_deleted_at_index() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        let plan: Vec<(i64, i64, i64, String)> =
            sqlx::query_as(&format!("EXPLAIN QUERY PLAN {PURGE_FLOOR_QUERY}"))
                .bind(0)
                .fetch_all(&pool)
                .await
                .unwrap();
        let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
        assert!(
            detail
                .iter()
                .any(|d| d.contains("tombstones USING COVERING INDEX tombstones_deleted_at")),
            "{detail:?}"
        );
        assert!(
            !detail.iter().any(|d| d.contains("tombstones_user_change")),
            "{detail:?}"
        );
    }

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
