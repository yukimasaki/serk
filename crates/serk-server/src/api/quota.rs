//! アカウントごとの保存の上限（#192）。
//!
//! 1 つのアカウントがサーバのディスクを使い切れないよう、アイテムの数と、保存している暗号文の
//! バイト数に上限を置く。数はトリガーで `users` の列に持ち続ける（`migrations/0012_storage_quota.sql`）
//! ので、照らすたびに全件を合計しない。
//!
//! 書き込みの API は、書く前の数（[`usage`]）を読み、書いたあとに同じトランザクションの中で
//! [`check`] で照らす。超えていればエラーを返し、トランザクションは捨てられる（書いた分は残らない）。
//! 書き込みのトランザクションは `BEGIN IMMEDIATE` で直列なので、同時の書き込みでも上限を超えない。
//!
//! 照らすのは、その書き込みで数が増えたときだけ。上限を下げたあとで上限を超えているアカウントも、
//! 減らす書き込み（削除・小さくする更新）はできる。
//!
//! - アイテムの数：ゴミ箱のものを含む。ゴミ箱のものも、自動で消えるまでディスクを使うため
//! - バイト数：Vault のメタデータとラップ済み鍵、アイテム（ゴミ箱のものを含む）、履歴の合計
//! - 一時保存（ローテーションの暗号文 ADR 0013、預けたラップ ADR 0012・0016・0017）：確定するまで、
//!   今の分と並んで残る。バイト数とは別に数え、同じ上限で照らす（超えたら `staging_limit_exceeded`）。
//!   一時保存を合計に入れると、上限の近くのアカウントが鍵をローテーションできなくなるため
//! - 差分同期の削除記録：アイテムの数の上限までにし、超えたら古いものから消す（[`cap_tombstones`]）

use sqlx::{Sqlite, Transaction};

use crate::config::Settings;
use crate::error::{ApiError, ApiResult};

/// アカウントの使っている量。
#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::FromRow)]
pub struct Usage {
    pub item_count: i64,
    pub stored_bytes: i64,
    pub staged_bytes: i64,
}

/// アカウントの使っている量を読む。
pub async fn usage(tx: &mut Transaction<'_, Sqlite>, user_id: i64) -> ApiResult<Usage> {
    sqlx::query_as("SELECT item_count, stored_bytes, staged_bytes FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::Unauthorized)
}

/// 書いたあとの量を読み、書く前（`before`）より増えて上限を超えていればエラーにする。
pub async fn check(
    settings: &Settings,
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    before: &Usage,
) -> ApiResult<()> {
    let after = usage(tx, user_id).await?;
    judge(settings, before, &after)
}

fn exceeds(limit: u64, before: i64, after: i64) -> bool {
    limit > 0 && after > before && u64::try_from(after).unwrap_or(0) > limit
}

fn judge(settings: &Settings, before: &Usage, after: &Usage) -> ApiResult<()> {
    if exceeds(
        settings.account_item_limit,
        before.item_count,
        after.item_count,
    ) {
        return Err(ApiError::QuotaExceeded {
            code: "item_limit_exceeded",
            limit: settings.account_item_limit,
        });
    }
    let bytes = settings.account_storage_limit_bytes;
    if exceeds(bytes, before.stored_bytes, after.stored_bytes) {
        return Err(ApiError::QuotaExceeded {
            code: "storage_limit_exceeded",
            limit: bytes,
        });
    }
    // 一時保存は、確定するか取りやめれば空く（アイテムを消しても空かない）ので、別のコードにする。
    if exceeds(bytes, before.staged_bytes, after.staged_bytes) {
        return Err(ApiError::QuotaExceeded {
            code: "staging_limit_exceeded",
            limit: bytes,
        });
    }
    Ok(())
}

/// 差分同期の削除記録が `cap` 件を超えていたら、古いもの（変更番号の小さいもの）から消し、
/// 差分同期の下限（`tombstone_floor`・`tombstone_floor_at`）を上げる。`cap` が 0 なら何もしない。
///
/// 削除記録は完全削除のたびに 1 行増え、保持期間（既定 90 日）まで残る。作っては完全に削除する
/// ことを繰り返すと、アイテムの上限の中でディスクを使い続けられるため、アカウントごとの件数を
/// アイテムの数の上限までにする。下限より前のカーソルの差分同期は 410 になり、クライアントは
/// 全件を取り直す（期限で消したときと同じ。ADR 0009）。
pub async fn cap_tombstones(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    cap: u64,
) -> ApiResult<()> {
    if cap == 0 {
        return Ok(());
    }
    let count: i64 = sqlx::query_scalar("SELECT tombstone_count FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?
        .unwrap_or(0);
    let excess = count.saturating_sub(i64::try_from(cap).unwrap_or(i64::MAX));
    if excess <= 0 {
        return Ok(());
    }
    sqlx::query(CAP_FLOOR_QUERY)
        .bind(user_id)
        .bind(excess)
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "DELETE FROM tombstones WHERE pk IN (
             SELECT pk FROM tombstones WHERE user_id = ? ORDER BY change_seq LIMIT ?)",
    )
    .bind(user_id)
    .bind(excess)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// 削除記録が `cap` 件を超えているアカウントすべてに [`cap_tombstones`] を当てる（定期処理）。
///
/// 上限を下げたときと、この上限が入る前からの削除記録に当てるため。整理したアカウントの数を返す。
pub async fn cap_all_tombstones(pool: &sqlx::SqlitePool, cap: u64) -> ApiResult<u64> {
    if cap == 0 {
        return Ok(0);
    }
    let mut tx = crate::db::begin_write(pool).await?;
    let users: Vec<i64> = sqlx::query_scalar("SELECT id FROM users WHERE tombstone_count > ?")
        .bind(i64::try_from(cap).unwrap_or(i64::MAX))
        .fetch_all(&mut *tx)
        .await?;
    for &user_id in &users {
        cap_tombstones(&mut tx, user_id, cap).await?;
    }
    tx.commit().await?;
    Ok(users.len() as u64)
}

/// 消す削除記録（変更番号の小さい `?` 件）の番号と時刻の最大値まで、下限を上げる。
const CAP_FLOOR_QUERY: &str = "WITH old AS (
         SELECT change_seq, deleted_at FROM tombstones WHERE user_id = ?
         ORDER BY change_seq LIMIT ?
     )
     UPDATE users
     SET tombstone_floor = max(tombstone_floor, (SELECT max(change_seq) FROM old)),
         tombstone_floor_at = max(tombstone_floor_at, (SELECT max(deleted_at) FROM old))
     WHERE id = ?";

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(items: u64, bytes: u64) -> Settings {
        Settings {
            account_item_limit: items,
            account_storage_limit_bytes: bytes,
            ..Settings::default()
        }
    }

    fn usage(item_count: i64, stored_bytes: i64, staged_bytes: i64) -> Usage {
        Usage {
            item_count,
            stored_bytes,
            staged_bytes,
        }
    }

    #[test]
    fn allows_up_to_the_limit() {
        let s = settings(3, 100);
        assert!(judge(&s, &usage(2, 90, 0), &usage(3, 100, 0)).is_ok());
        assert!(judge(&s, &usage(0, 0, 90), &usage(0, 0, 100)).is_ok());
    }

    #[test]
    fn rejects_growth_past_the_limit() {
        let s = settings(3, 100);
        assert!(matches!(
            judge(&s, &usage(3, 10, 0), &usage(4, 20, 0)),
            Err(ApiError::QuotaExceeded {
                code: "item_limit_exceeded",
                limit: 3
            })
        ));
        assert!(matches!(
            judge(&s, &usage(1, 100, 0), &usage(1, 101, 0)),
            Err(ApiError::QuotaExceeded {
                code: "storage_limit_exceeded",
                limit: 100
            })
        ));
        assert!(matches!(
            judge(&s, &usage(1, 100, 100), &usage(1, 100, 101)),
            Err(ApiError::QuotaExceeded {
                code: "staging_limit_exceeded",
                ..
            })
        ));
    }

    /// 上限を下げたあとで超えているアカウントも、減らす書き込みはできる。
    #[test]
    fn allows_shrinking_while_over_the_limit() {
        let s = settings(3, 100);
        assert!(judge(&s, &usage(10, 500, 0), &usage(9, 400, 0)).is_ok());
        assert!(judge(&s, &usage(10, 500, 0), &usage(10, 500, 0)).is_ok());
    }

    #[test]
    fn zero_means_no_limit() {
        let s = settings(0, 0);
        assert!(judge(&s, &usage(0, 0, 0), &usage(1_000_000, i64::MAX, i64::MAX)).is_ok());
    }
}
