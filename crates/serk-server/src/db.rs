//! SQLite（WAL モード）への接続（ADR 0002）。
//!
//! 将来 PostgreSQL へ広げるため、ハンドラから SQL を直接書かず、このモジュール（と今後のリポジトリトレイト）を経由する。

use std::str::FromStr as _;

use sqlx::SqlitePool;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

/// 接続プールを作る。ファイル DB は WAL モードで開く。
pub async fn connect(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    SqlitePoolOptions::new().connect_with(options).await
}

/// テスト用のインメモリ DB。接続ごとに別 DB にならないよう、接続数を 1 に固定する。
pub async fn connect_in_memory() -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")?;
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
}

/// DB に到達できるかを確かめる。
pub async fn ping(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1").execute(pool).await.map(|_| ())
}
