//! 差分同期（ADR 0009）。
//!
//! `GET /api/v1/sync?since=<cursor>` は、`cursor` より後に変わった Vault・アイテムと、
//! 完全削除した Vault・アイテムの記録を返す。カーソルはユーザー単位の単調増加カウンタ。
//!
//! 応答はページに分ける。1 回に返すのは、変更の件数が `Settings::sync_page_max_changes`、
//! 暗号文のバイト数が `Settings::sync_page_max_bytes` までで、カウンタの小さい順に返す。
//! `cursor` は返した分の最後のカウンタまでしか進めない。`has_more` が `true` なら、返った
//! `cursor` を `since` に渡して続きを取る。同じカウンタの変更（アイテムの変更と、それで進んだ
//! Vault の `sync_cursor` など）は同じページにまとめ、ページの境目で分けない。
//!
//! クライアントは各ページの `deleted` を先に適用し、そのあと `vaults` と `items` を上書きする。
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
    /// 次回の `since` に渡す値。返した変更の分までしか進まない。
    pub cursor: i64,
    /// 続きがある（`cursor` を `since` に渡してもう一度呼ぶ）。
    pub has_more: bool,
    pub vaults: Vec<Vault>,
    pub items: Vec<Item>,
    pub deleted: Vec<Deleted>,
}

/// 1 件の JSON に見込む、暗号文以外の大きさ（ID・時刻・キー名）。
const ROW_OVERHEAD: i64 = 512;

/// ページを決めるための、変更ごとのカウンタと大きさ。
#[derive(sqlx::FromRow)]
struct ChangeSize {
    seq: i64,
    size: i64,
}

pub async fn sync(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<SyncQuery>,
) -> ApiResult<Json<SyncResponse>> {
    if q.since < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    let max_changes = state.settings.sync_page_max_changes.max(1);
    let max_bytes = i64::try_from(state.settings.sync_page_max_bytes).unwrap_or(i64::MAX);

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

    // 暗号文を読む前に、カウンタと大きさだけでページの終わりを決める。
    // 同じカウンタの変更は最大 3 件（Vault・アイテム・削除記録）なので、3 件多く読めば、
    // 最後のまとまりが途中で切れているかを判定できる。
    let fetch_limit = i64::try_from(max_changes.saturating_add(3)).unwrap_or(i64::MAX);
    let sizes: Vec<ChangeSize> = sqlx::query_as(
        "SELECT seq, size FROM (
             SELECT sync_cursor AS seq,
                    length(encrypted_metadata) + length(wrapped_key) + ? AS size
             FROM vaults WHERE user_id = ? AND sync_cursor > ?
             UNION ALL
             SELECT i.version AS seq, length(i.encrypted_payload) + ? AS size
             FROM items i JOIN vaults v ON v.pk = i.vault_pk
             WHERE v.user_id = ? AND i.version > ?
             UNION ALL
             SELECT change_seq AS seq, ? AS size
             FROM tombstones WHERE user_id = ? AND change_seq > ?
         ) ORDER BY seq LIMIT ?",
    )
    .bind(ROW_OVERHEAD)
    .bind(user.user_id)
    .bind(q.since)
    .bind(ROW_OVERHEAD)
    .bind(user.user_id)
    .bind(q.since)
    .bind(ROW_OVERHEAD)
    .bind(user.user_id)
    .bind(q.since)
    .bind(fetch_limit)
    .fetch_all(&mut *tx)
    .await?;
    let truncated = i64::try_from(sizes.len()).unwrap_or(i64::MAX) >= fetch_limit;
    let page = plan_page(&sizes, truncated, max_changes, max_bytes);

    let (upto, has_more) = match page {
        Some(upto) => (upto, true),
        None => (current, false),
    };

    let vaults: Vec<Vault> = sqlx::query_as(&format!(
        "SELECT {VAULT_COLUMNS} FROM vaults
         WHERE user_id = ? AND sync_cursor > ? AND sync_cursor <= ?
         ORDER BY sync_cursor"
    ))
    .bind(user.user_id)
    .bind(q.since)
    .bind(upto)
    .fetch_all(&mut *tx)
    .await?;
    let items: Vec<Item> = sqlx::query_as(&format!(
        "SELECT {ITEM_COLUMNS} FROM items i JOIN vaults v ON v.pk = i.vault_pk
         WHERE v.user_id = ? AND i.version > ? AND i.version <= ? ORDER BY i.version"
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

/// ページの最後のカウンタを決める。すべて返せるなら `None`。
///
/// `sizes` はカウンタの小さい順。`truncated` なら、`sizes` の後ろにも変更がある。
/// 同じカウンタの変更はまとめて入れるか入れないかを決め、最初のまとまりは上限を超えても入れる
/// （本体の取得はカウンタの範囲で絞るので、まとまりの一部だけを返すことはない）。
fn plan_page(
    sizes: &[ChangeSize],
    truncated: bool,
    max_changes: usize,
    max_bytes: i64,
) -> Option<i64> {
    let mut count = 0usize;
    let mut bytes = 0i64;
    let mut last_included: Option<i64> = None;
    let mut i = 0;
    while i < sizes.len() {
        let seq = sizes[i].seq;
        let mut j = i;
        let mut group_bytes = 0i64;
        while j < sizes.len() && sizes[j].seq == seq {
            group_bytes = group_bytes.saturating_add(sizes[j].size);
            j += 1;
        }
        let group_count = j - i;
        // 読んだ範囲の末尾で切れたまとまりは、完全かどうか分からないので入れない。
        let maybe_partial = truncated && j == sizes.len();
        let over =
            count + group_count > max_changes || bytes.saturating_add(group_bytes) > max_bytes;
        if last_included.is_some() && (over || maybe_partial) {
            return last_included;
        }
        count += group_count;
        bytes = bytes.saturating_add(group_bytes);
        last_included = Some(seq);
        i = j;
    }
    if truncated { last_included } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sizes(rows: &[(i64, i64)]) -> Vec<ChangeSize> {
        rows.iter()
            .map(|&(seq, size)| ChangeSize { seq, size })
            .collect()
    }

    #[test]
    fn returns_everything_when_under_limits() {
        assert_eq!(plan_page(&sizes(&[(1, 10), (2, 10)]), false, 10, 100), None);
    }

    #[test]
    fn stops_at_count_and_byte_limits_without_splitting_a_seq() {
        // 件数：2 件まで。seq 2 は 2 件のまとまりなので分けない。
        let rows = sizes(&[(1, 10), (2, 10), (2, 10), (3, 10)]);
        assert_eq!(plan_page(&rows, false, 2, 1000), Some(1));
        // バイト数：25 まで。
        assert_eq!(plan_page(&rows, false, 10, 25), Some(1));
        // 最初のまとまりは上限を超えても返す。
        assert_eq!(
            plan_page(&sizes(&[(5, 999), (6, 1)]), false, 10, 10),
            Some(5)
        );
    }

    #[test]
    fn does_not_include_a_possibly_partial_last_group() {
        let rows = sizes(&[(1, 10), (2, 10), (3, 10)]);
        assert_eq!(plan_page(&rows, true, 10, 1000), Some(2));
    }
}
