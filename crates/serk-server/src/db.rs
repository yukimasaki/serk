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
///
/// DB には認証の検証子・アカウント情報・サーバ固有の秘密が入るので、Unix ではファイルを
/// 所有者だけが読み書きできる権限（`0600`）にしてから開く（AGENTS.md の原則 5）。
pub async fn connect(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(database_url)?
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let path = db_file_path(&options);
    if let Some(path) = &path {
        // `mode=rwc`（無ければ作る）のときだけ、先に 0600 で空のファイルを作る。
        let may_create = database_url.contains("mode=rwc");
        restrict_permissions(path, may_create).map_err(sqlx::Error::Io)?;
    }
    let pool = SqlitePoolOptions::new().connect_with(options).await?;
    if let Some(path) = &path {
        // WAL と共有メモリのファイルは開いたときに作られる。SQLite は DB ファイルと同じ権限で
        // 作るが、以前の権限のまま残っていたものも含めて揃える。
        restrict_permissions(path, false).map_err(sqlx::Error::Io)?;
    }
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// ファイル DB ならそのパスを返す（インメモリなら `None`）。
fn db_file_path(options: &SqliteConnectOptions) -> Option<std::path::PathBuf> {
    let path = options.get_filename();
    let name = path.to_string_lossy();
    if name.is_empty() || name == ":memory:" || name.starts_with("file::memory:") {
        None
    } else {
        Some(path.to_path_buf())
    }
}

/// DB ファイルと付随ファイル（`-wal`・`-shm`・`-journal`）を所有者専用（`0600`）にする。
///
/// `create` なら、DB ファイルが無いときに `0600` で空のファイルを作る（SQLite が既定の
/// umask の権限で作る前に用意する）。
#[cfg(unix)]
fn restrict_permissions(path: &std::path::Path, create: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    if create {
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    let mut targets = vec![path.to_path_buf()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        targets.push(name.into());
    }
    for target in targets {
        match std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &std::path::Path, _create: bool) -> std::io::Result<()> {
    Ok(())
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
