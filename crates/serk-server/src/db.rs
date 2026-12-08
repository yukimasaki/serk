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
    let target = DbTarget::of(&options)?;
    let path = match &target {
        DbTarget::File { path, .. } => Some(path.clone()),
        DbTarget::Memory => None,
    };
    if let DbTarget::File { path, create } = &target {
        // 無ければ作る（`mode=rwc`）ときだけ、先に 0600 で空のファイルを作る。
        restrict_permissions(path, *create).map_err(sqlx::Error::Io)?;
    }
    let pool = match target {
        DbTarget::Memory => memory_pool_options(),
        DbTarget::File { .. } => SqlitePoolOptions::new(),
    }
    .connect_with(options)
    .await?;
    if let Some(path) = &path {
        // WAL と共有メモリのファイルは開いたときに作られる。SQLite は DB ファイルと同じ権限で
        // 作るが、以前の権限のまま残っていたものも含めて揃える。
        restrict_permissions(path, false).map_err(sqlx::Error::Io)?;
    }
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// インメモリ DB のプール設定。
///
/// インメモリ DB は、最後の接続が閉じると中身ごと消える（適用したマイグレーションも消える）。
/// そこで接続を 1 本に固定し、アイドル時間と寿命による回収を止めて、サーバが動いているあいだ
/// 同じ接続を使い続ける。
fn memory_pool_options() -> SqlitePoolOptions {
    SqlitePoolOptions::new()
        .min_connections(1)
        .max_connections(1)
        .idle_timeout(None)
        .max_lifetime(None)
}

/// 接続先。`SqliteConnectOptions` が URL を解析した結果から決める。
#[derive(Debug, PartialEq, Eq)]
enum DbTarget {
    /// インメモリ DB（ファイルを開かない）。
    Memory,
    /// ファイル DB。`create` なら、無いときに作る（`mode=rwc`）。
    File {
        path: std::path::PathBuf,
        create: bool,
    },
}

impl DbTarget {
    /// sqlx が URL を解析した結果（`in_memory`・`create_if_missing`）で判定する。
    ///
    /// sqlx はこの 2 つを読む API を公開していないので、ファイル名を空にした写しの `Debug`
    /// 表記から読む。URL を自前で解釈しないので、sqlx がファイル DB として開くものは必ず
    /// ファイルとして扱う。sqlx の更新で表記が変わって読めなければ、起動を止める。
    fn of(options: &SqliteConnectOptions) -> Result<Self, sqlx::Error> {
        let debug = format!("{:?}", options.clone().filename(""));
        let flags = debug
            .strip_prefix("SqliteConnectOptions { filename: \"\", ")
            .ok_or_else(unreadable_options)?;
        let flag = |name: &str| -> Result<bool, sqlx::Error> {
            let value = flags
                .split(", ")
                .find_map(|part| part.strip_prefix(name)?.strip_prefix(": "))
                .ok_or_else(unreadable_options)?;
            value.parse().map_err(|_| unreadable_options())
        };
        if flag("in_memory")? {
            return Ok(Self::Memory);
        }
        // sqlx は `SQLITE_OPEN_URI` を付けて開くので、`file:` で始まる名前は SQLite が URI として
        // 解釈し、別のパスを開く。`vfs` を指定したときも、実際に開くファイルが決まらない。
        // `:memory:` という名前（パーセントエンコードした表記から来る）は、SQLite がインメモリ
        // DB として開く。どれも 0600 にするファイルを確定できないので、起動を止める。
        let path = options.get_filename();
        let name = path.to_string_lossy();
        let is_uri = name
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("file:"));
        if name.is_empty() || name == ":memory:" || is_uri || !flags.contains("vfs: None") {
            return Err(sqlx::Error::Configuration(
                "DB の接続先には、ファイルのパス（`sqlite://<パス>`）かインメモリ DB を指定してください（`file:` の URI と `vfs` は使えません）"
                    .into(),
            ));
        }
        Ok(Self::File {
            path: path.to_path_buf(),
            create: flag("create_if_missing")?,
        })
    }
}

fn unreadable_options() -> sqlx::Error {
    sqlx::Error::Configuration(
        "SQLite の接続設定を読めません（sqlx の版を確かめてください）".into(),
    )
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
    let pool = memory_pool_options().connect_with(options).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn target(url: &str) -> DbTarget {
        DbTarget::of(&SqliteConnectOptions::from_str(url).unwrap()).unwrap()
    }

    #[test]
    fn target_follows_sqlx_parsing() {
        for url in [
            "sqlite::memory:",
            "sqlite://:memory:",
            "sqlite://serk.db?mode=memory",
            "sqlite://serk.db?cache=shared&mode=memory",
        ] {
            assert_eq!(target(url), DbTarget::Memory, "{url}");
        }
        assert_eq!(
            target("sqlite://serk.db?mode=rwc"),
            DbTarget::File {
                path: "serk.db".into(),
                create: true
            }
        );
        assert_eq!(
            target("sqlite://serk.db"),
            DbTarget::File {
                path: "serk.db".into(),
                create: false
            }
        );
        // ファイル名が `:memory:` で終わっても、sqlx はファイルとして開く。
        assert_eq!(
            target("sqlite://data/x:memory:?mode=rwc"),
            DbTarget::File {
                path: "data/x:memory:".into(),
                create: true
            }
        );
    }

    #[test]
    fn target_rejects_names_sqlite_reads_differently() {
        for url in [
            "sqlite://file:serk.db",
            "sqlite:FILE:serk.db?mode=rwc",
            "sqlite://file:serk.db%3Fmode=rwc",
            "sqlite://%3Amemory%3A",
            "sqlite://",
            "sqlite://serk.db?vfs=unix-none",
        ] {
            let options = SqliteConnectOptions::from_str(url).unwrap();
            assert!(
                matches!(DbTarget::of(&options), Err(sqlx::Error::Configuration(_))),
                "{url}"
            );
        }
    }

    /// インメモリ DB の接続は回収されない（回収されると中身とスキーマが消える）。
    #[test]
    fn memory_pool_keeps_its_only_connection() {
        let options = memory_pool_options();
        assert_eq!(options.get_max_connections(), 1);
        assert_eq!(options.get_min_connections(), 1);
        assert_eq!(options.get_idle_timeout(), None);
        assert_eq!(options.get_max_lifetime(), None);
    }

    /// 名前付きのインメモリ DB は、同じ名前のファイルの権限を変えない。
    #[cfg(unix)]
    #[tokio::test]
    async fn named_memory_db_leaves_same_named_file_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("serk-db-mem-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("serk.db");
        std::fs::write(&file, b"").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let pool = connect(&format!("sqlite://{}?mode=memory", file.display()))
            .await
            .unwrap();
        pool.close().await;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
