//! SQLite（WAL モード）への接続とマイグレーション（ADR 0002）。
//!
//! 将来 PostgreSQL へ広げるため、SQL はこのクレートの API モジュールにまとめ、`sqlx` の
//! 汎用 API（`query` / `query_as`）だけを使う。

use std::str::FromStr as _;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Sqlite, SqlitePool, Transaction};

/// 起動時に適用するマイグレーション（`migrations/`）。
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// 接続プールを作り、マイグレーションを適用する。ファイル DB は WAL モードで開く。
pub async fn connect(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().connect_with(options).await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// テスト用のインメモリ DB。接続ごとに別 DB にならないよう、接続数を 1 に固定する。
pub async fn connect_in_memory() -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// DB に到達できるかを確かめる。
pub async fn ping(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT 1").execute(pool).await.map(|_| ())
}

/// 書き込み用のトランザクションを始める。
///
/// `BEGIN IMMEDIATE` で最初から書き込みロックを取り、版の確認から更新までを他の書き込みと直列にする。
pub async fn begin_write(pool: &SqlitePool) -> Result<Transaction<'static, Sqlite>, sqlx::Error> {
    pool.begin_with("BEGIN IMMEDIATE").await
}

/// ユーザーの差分同期カウンタを 1 進め、新しい値を返す。
pub async fn next_sync_seq(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("UPDATE users SET sync_seq = sync_seq + 1 WHERE id = ? RETURNING sync_seq")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
}

/// サーバ固有の 32 バイトの秘密を読む。無ければ作って保存する。
pub async fn server_secret(pool: &SqlitePool) -> anyhow::Result<[u8; 32]> {
    const KEY: &str = "server_secret";
    let mut fresh = [0u8; 32];
    getrandom::getrandom(&mut fresh).map_err(|_| anyhow::anyhow!("乱数の取得に失敗しました"))?;
    sqlx::query("INSERT OR IGNORE INTO server_settings (key, value) VALUES (?, ?)")
        .bind(KEY)
        .bind(fresh.as_slice())
        .execute(pool)
        .await?;
    let stored: Vec<u8> = sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
        .bind(KEY)
        .fetch_one(pool)
        .await?;
    stored
        .try_into()
        .map_err(|_| anyhow::anyhow!("server_secret の長さが不正です"))
}

/// 現在時刻（UNIX エポックからのミリ秒）。
pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
