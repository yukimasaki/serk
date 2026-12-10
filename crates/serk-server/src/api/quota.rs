//! アカウントごとの保存の上限（#192）。
//!
//! 1 つのアカウントがサーバのディスクを使い切れないよう、アイテムの数と、保存している暗号文の
//! バイト数に上限を置く。数はトリガーで `users` の列に持ち続ける（`migrations/0011_storage_quota.sql`）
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
//! - ローテーションの一時保存（ADR 0013）：切り替えるまで、暗号化し直した分が今の分と並んで残る。
//!   バイト数とは別に数え、同じ上限で照らす。一時保存を数えに入れると、上限の近くのアカウントが
//!   鍵をローテーションできなくなるため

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
    if exceeds(bytes, before.stored_bytes, after.stored_bytes)
        || exceeds(bytes, before.staged_bytes, after.staged_bytes)
    {
        return Err(ApiError::QuotaExceeded {
            code: "storage_limit_exceeded",
            limit: bytes,
        });
    }
    Ok(())
}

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
                code: "storage_limit_exceeded",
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
