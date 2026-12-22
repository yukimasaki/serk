//! SQLite（WAL モード）への接続とマイグレーション（ADR 0002）。
//!
//! 将来 PostgreSQL へ広げるため、SQL はこのクレートの API モジュールにまとめ、`sqlx` の
//! 汎用 API（`query` / `query_as`）だけを使う。

use std::str::FromStr as _;

use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Sqlite, SqlitePool, Transaction};

use crate::config::Argon2Cost;

/// 起動時に適用するマイグレーション（`migrations/`）。
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// 接続プールを作り、マイグレーションを適用する。ファイル DB は WAL モードで開く。
///
/// DB には認証の検証子・アカウント情報・サーバ固有の秘密が入るので、Unix ではファイルを
/// 所有者だけが読み書きできる権限（`0600`）にしてから開く（AGENTS.md の原則 5）。
pub async fn connect(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let target = DbTarget::parse(database_url)?;
    let pool = match &target {
        DbTarget::Memory => {
            memory_pool_options()
                .connect_with(memory_options()?)
                .await?
        }
        DbTarget::File(file) => {
            file.prepare().map_err(sqlx::Error::Io)?;
            let pool = SqlitePoolOptions::new()
                .connect_with(file.options())
                .await?;
            // 開いたときに作られた付随ファイルも揃える。
            restrict_permissions(&file.path, false).map_err(sqlx::Error::Io)?;
            pool
        }
    };
    MIGRATOR.run(&pool).await?;
    Ok(pool)
}

/// 既にある DB を、作らずに、migration も当てずに開く（管理者のサブコマンド用）。
///
/// サーバの起動（[`connect`]）と違い、ファイルが無ければ作らずに止め（接続先の打ち間違いで空の DB を
/// 作らない）、当たっていない migration があっても当てずに止める（動いているサーバより新しい版の
/// バイナリで、サーバが動いたまま migration をかけない）。インメモリ DB は開かない。
pub async fn connect_existing(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let pool = open_existing(database_url).await?;
    ensure_migrated(&pool).await?;
    Ok(pool)
}

/// 既にある serk-server の DB のファイルを開く。無ければ作らずに止める。migration の過不足は見ない。
async fn open_existing(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    let DbTarget::File(mut file) = DbTarget::parse(database_url)? else {
        return Err(config_error(
            "インメモリ DB は、管理のコマンドでは開けません（サーバのプロセスの中にしか無いため）",
        ));
    };
    file.create = false;
    if !file.path.is_file() {
        return Err(config_error(&format!(
            "DB のファイルがありません：{}（SERK_DATABASE_URL を確かめてください）",
            file.path.display()
        )));
    }
    ensure_serk_database(&file).await?;
    file.prepare().map_err(sqlx::Error::Io)?;
    let pool = SqlitePoolOptions::new()
        .connect_with(file.options())
        .await?;
    restrict_permissions(&file.path, false).map_err(sqlx::Error::Io)?;
    Ok(pool)
}

/// 復元した DB を、作らずに、migration も当てずに開く（サーバを起動する前の管理のコマンド用）。
///
/// 古い版の DB も開ける。足りない migration は [`migrate`] で当てる。空のファイルや、serk-server の
/// ものではない DB なら、何も書かずに止める。
pub async fn connect_restored(database_url: &str) -> Result<SqlitePool, sqlx::Error> {
    open_existing(database_url).await
}

/// 足りない migration を当てる。サーバを止めているときだけ使う。
///
/// 中身が違う migration や、このバイナリが知らない（新しい版のサーバの）migration が当たっていれば、
/// 何も当てずに止める。
pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    MIGRATOR.run(pool).await.map_err(Into::into)
}

/// DB のファイルが serk-server のものか（migration の記録があるか）を、何も書かずに確かめる。
///
/// ふだんの接続は WAL への切り替えと権限の変更でファイルを書くので、その前に別の接続で見る。
async fn ensure_serk_database(file: &FileDb) -> Result<(), sqlx::Error> {
    use sqlx::{ConnectOptions as _, Connection as _};

    let mut conn = SqliteConnectOptions::new()
        .filename(&file.path)
        .create_if_missing(false)
        .connect()
        .await?;
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&mut conn)
    .await?;
    conn.close().await?;
    if found == 0 {
        return Err(config_error(&format!(
            "serk-server の DB ではありません：{}（SERK_DATABASE_URL を確かめてください）",
            file.path.display()
        )));
    }
    Ok(())
}

/// DB に当たっている migration が、このバイナリの migration と過不足なく同じかを確かめる。
///
/// 当たっていないもの・失敗したもの・中身（チェックサム）が違うもの・このバイナリが知らないもの
/// （サーバのほうが新しい）があれば止める。
pub async fn ensure_migrated(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    let applied: Vec<(i64, Vec<u8>, bool)> =
        sqlx::query_as("SELECT version, checksum, success FROM _sqlx_migrations ORDER BY version")
            .fetch_all(pool)
            .await
            .map_err(|_| {
                config_error("DB に migration の記録がありません（サーバを一度起動してください）")
            })?;
    let known: Vec<(i64, &[u8])> = MIGRATOR
        .iter()
        .filter(|m| m.migration_type.is_up_migration())
        .map(|m| (m.version, m.checksum.as_ref()))
        .collect();
    let matches = applied.len() == known.len()
        && applied
            .iter()
            .zip(&known)
            .all(|((v, sum, ok), (kv, ksum))| *ok && v == kv && sum.as_slice() == *ksum);
    if matches {
        Ok(())
    } else {
        Err(config_error(
            "DB の migration が、このバイナリと合いません。動いているサーバと同じ版の serk-server で実行してください",
        ))
    }
}

/// インメモリ DB の接続設定。
fn memory_options() -> Result<SqliteConnectOptions, sqlx::Error> {
    Ok(SqliteConnectOptions::from_str("sqlite::memory:")?
        .foreign_keys(true)
        .pragma("secure_delete", "ON"))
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

/// 接続先。`SERK_DATABASE_URL` を自前で解釈して決める。
///
/// sqlx の URL の解析結果（インメモリか、無ければ作るか）を読む公開の API は無い。そこで URL は
/// このモジュールで解釈し、ファイル DB の接続設定もその結果から組み立てる（sqlx に URL を渡さない）。
/// 0600 にするファイルと実際に開くファイルが、必ず同じになる。
#[derive(Debug, PartialEq, Eq)]
enum DbTarget {
    /// インメモリ DB（ファイルを開かない）。
    Memory,
    File(FileDb),
}

/// ファイル DB の接続先。
#[derive(Debug, PartialEq, Eq)]
struct FileDb {
    path: std::path::PathBuf,
    /// 無いときに作る（`mode=rwc`）。
    create: bool,
    /// 読み取り専用（`mode=ro`）。
    read_only: bool,
    /// 共有キャッシュ（`cache=shared`）。
    shared_cache: bool,
    /// 変更されないファイルとして開く（`immutable=true`）。
    immutable: bool,
}

impl FileDb {
    /// 開く前に、DB ファイルと付随ファイルを 0600 にする。SQLite は WAL と共有メモリのファイルを
    /// DB ファイルと同じ権限で作るため。無ければ作る（`mode=rwc`）ときは、0600 で空のファイルを
    /// 先に作る。
    fn prepare(&self) -> std::io::Result<()> {
        restrict_permissions(&self.path, self.create)
    }

    fn options(&self) -> SqliteConnectOptions {
        SqliteConnectOptions::new()
            .filename(&self.path)
            .create_if_missing(self.create)
            .read_only(self.read_only)
            .shared_cache(self.shared_cache)
            .immutable(self.immutable)
            .journal_mode(SqliteJournalMode::Wal)
            .foreign_keys(true)
            // 行を消したり置き換えたりしたときに、旧い内容（旧いラップ・検証子）を DB ファイルの
            // 空きページに残さず、ゼロで上書きする（ADR 0012 の 8 節）。
            .pragma("secure_delete", "ON")
    }
}

impl DbTarget {
    /// `sqlite://<パス>[?<引数>]`・`sqlite:<パス>`・`sqlite::memory:` を解釈する。
    ///
    /// - パスはパーセントエンコードを解く（`?` や `#` を含む名前のため）
    /// - 引数は `mode`（`ro`・`rw`・`rwc`・`memory`）・`cache`（`private`・`shared`）・
    ///   `immutable`（`true`・`false`・`1`・`0`）だけを受け付ける。`vfs` など、実際に開く
    ///   ファイルが決まらないものや知らない引数は断る
    /// - sqlx は `SQLITE_OPEN_URI` を付けて開くので、`file:` で始まるパスは SQLite が URI として
    ///   解釈し、別のパスを開く。`:memory:` という名前（パーセントエンコードした表記から来る）は
    ///   インメモリ DB として開かれる。どれも 0600 にするファイルを確定できないので断る
    fn parse(url: &str) -> Result<Self, sqlx::Error> {
        let rest = url
            .strip_prefix("sqlite://")
            .or_else(|| url.strip_prefix("sqlite:"))
            .ok_or_else(|| {
                config_error("DB の接続先は `sqlite://<パス>` の形で指定してください")
            })?;
        let (raw_path, query) = match rest.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (rest, None),
        };

        let mut memory = raw_path == ":memory:";
        let mut create = false;
        let mut read_only = false;
        let mut shared_cache = false;
        let mut immutable = false;
        for pair in query
            .unwrap_or_default()
            .split('&')
            .filter(|p| !p.is_empty())
        {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = percent_decode(key.replace('+', " ").as_str())?;
            let value = percent_decode(value.replace('+', " ").as_str())?;
            match (key.as_str(), value.as_str()) {
                ("mode", "ro") => read_only = true,
                ("mode", "rw") => {}
                ("mode", "rwc") => create = true,
                ("mode", "memory") => memory = true,
                ("cache", "private") => shared_cache = false,
                ("cache", "shared") => shared_cache = true,
                ("immutable", "true" | "1") => immutable = true,
                ("immutable", "false" | "0") => immutable = false,
                ("vfs", _) => {
                    return Err(config_error(
                        "DB の接続先に `vfs` は指定できません（開くファイルが決まらないため）",
                    ));
                }
                _ => {
                    return Err(config_error(&format!(
                        "DB の接続先の引数 `{key}` は使えません（mode・cache・immutable だけを受け付けます）"
                    )));
                }
            }
        }
        if memory {
            return Ok(Self::Memory);
        }

        let name = percent_decode(raw_path)?;
        let is_uri = name
            .get(..5)
            .is_some_and(|head| head.eq_ignore_ascii_case("file:"));
        if name.is_empty() || name == ":memory:" || is_uri {
            return Err(config_error(
                "DB の接続先には、ファイルのパス（`sqlite://<パス>`）かインメモリ DB を指定してください（`file:` の URI は使えません）",
            ));
        }
        Ok(Self::File(FileDb {
            path: name.into(),
            create,
            read_only,
            shared_cache,
            immutable,
        }))
    }
}

fn config_error(message: &str) -> sqlx::Error {
    sqlx::Error::Configuration(message.to_owned().into())
}

/// `%XX`（`X` は 16 進の数字）を解く。それ以外の `%` はそのまま残す。解いた結果が UTF-8 で
/// なければ断る。
fn percent_decode(value: &str) -> Result<String, sqlx::Error> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        // 16 進の数字が 2 桁そろったときだけ解く（`%+1` などはそのまま残す）。
        let decoded = match bytes.get(i..i + 3) {
            Some(&[b'%', hi, lo]) if hi.is_ascii_hexdigit() && lo.is_ascii_hexdigit() => {
                std::str::from_utf8(&[hi, lo])
                    .ok()
                    .and_then(|hex| u8::from_str_radix(hex, 16).ok())
            }
            _ => None,
        };
        match decoded {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| config_error("DB の接続先のパスが UTF-8 ではありません"))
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
    let pool = memory_pool_options()
        .connect_with(memory_options()?)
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

/// この DB で使うクライアントの KDF の既定（`Settings::default_client_kdf`）を決める。
///
/// 最初の起動で `proposed`（登録済みのアカウントがあれば、そのコスト）を DB に記録し、以後は
/// 記録した値を返す。登録済みのアカウントは
/// 登録したときの既定のコストを持つので、コードの既定を後から変えて存在しないアカウントに
/// 新しい値を返すと、`kdf-params` の応答のコストから登録済みかが分かってしまう。DB ごとに
/// 既定を固定して、それを防ぐ。
pub async fn pinned_client_kdf(
    pool: &SqlitePool,
    proposed: Argon2Cost,
) -> anyhow::Result<Argon2Cost> {
    const KEY: &str = "client_kdf_default";
    let mut tx = begin_write(pool).await?;
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
            .bind(KEY)
            .fetch_optional(&mut *tx)
            .await?;
    let stored = match stored {
        Some(stored) => stored,
        None => {
            // 記録が無い DB（この仕組みより前に作った DB）では、登録済みのアカウントのコストを
            // 引き継ぐ。コストが混ざっていれば、いちばん多いもの（同数なら最後に登録したもの）。
            // アカウントが無ければ `proposed` を記録する。
            let registered: Option<(u32, u32, u32)> = sqlx::query_as(
                "SELECT kdf_memory_kib, kdf_iterations, kdf_parallelism FROM users
                 GROUP BY kdf_memory_kib, kdf_iterations, kdf_parallelism
                 ORDER BY count(*) DESC, max(id) DESC LIMIT 1",
            )
            .fetch_optional(&mut *tx)
            .await?;
            let encoded = encode_cost(registered.map_or(
                proposed,
                |(memory_kib, iterations, parallelism)| Argon2Cost {
                    memory_kib,
                    iterations,
                    parallelism,
                },
            ));
            sqlx::query("INSERT INTO server_settings (key, value) VALUES (?, ?)")
                .bind(KEY)
                .bind(&encoded)
                .execute(&mut *tx)
                .await?;
            encoded
        }
    };
    tx.commit().await?;
    let mut fields = stored
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b));
    let (Some(memory_kib), Some(iterations), Some(parallelism), None, 12) = (
        fields.next(),
        fields.next(),
        fields.next(),
        fields.next(),
        stored.len(),
    ) else {
        anyhow::bail!("client_kdf_default の長さが不正です");
    };
    let pinned = Argon2Cost {
        memory_kib,
        iterations,
        parallelism,
    };
    if pinned != proposed {
        tracing::warn!(
            ?pinned,
            ?proposed,
            "クライアントの KDF の既定は、この DB に記録した値を使います（既定を変えると登録済みかが分かるため）"
        );
    }
    Ok(pinned)
}

/// KDF のコストを `server_settings` に入れる形（`u32` のリトルエンディアン 3 つ）にする。
fn encode_cost(cost: Argon2Cost) -> Vec<u8> {
    [cost.memory_kib, cost.iterations, cost.parallelism]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect()
}

/// [`encode_cost`] を並べたものを読む。長さが 12 の倍数でなければ `None`。
fn decode_costs(bytes: &[u8]) -> Option<Vec<Argon2Cost>> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(12) {
        return None;
    }
    bytes
        .as_chunks::<12>()
        .0
        .iter()
        .map(|c| {
            let field = |i: usize| c.get(i..i + 4)?.try_into().ok().map(u32::from_le_bytes);
            Some(Argon2Cost {
                memory_kib: field(0)?,
                iterations: field(4)?,
                parallelism: field(8)?,
            })
        })
        .collect()
}

async fn read_setting(
    tx: &mut Transaction<'_, Sqlite>,
    key: &str,
) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
        .bind(key)
        .fetch_optional(&mut **tx)
        .await
}

async fn write_setting(
    tx: &mut Transaction<'_, Sqlite>,
    key: &str,
    value: &[u8],
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO server_settings (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value")
        .bind(key)
        .bind(value)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

const VERIFIER_LAYERS_KEY: &str = "verifier_layers";
const KDF_TARGET_KEY: &str = "kdf_target_max";

/// 検証子の層のコストの並びを決め、目標のコストが上がっていれば層を 1 つ足す（ADR 0012 の 2 節）。
///
/// - 並びの記録が無い DB では、1 層目のコスト（`cost_0`）を記録する。登録済みのアカウントが
///   あれば、その `users.verifier_*`（全アカウントで同じでなければ起動しない）、無ければ `proposed`。
///   以後コードの既定（`Settings::verifier_cost`）が変わっても、この値を使う
/// - `target` が `Some` なら、記録した最も高い目標と比べる。どれか 1 つでも低ければ起動しない
///   （目標は上げることしかできない）。記録と違えば（上がっていれば）、目標を記録し、並びの最後に
///   目標のコストの層を足す。どちらも同じトランザクションで書く
///
/// 戻り値は、記録した並び。アカウントの検証子に層を重ねるのは [`apply_verifier_layers`]。
pub async fn pinned_verifier_layers(
    pool: &SqlitePool,
    proposed: Argon2Cost,
    target: Option<Argon2Cost>,
) -> anyhow::Result<Vec<Argon2Cost>> {
    let mut tx = begin_write(pool).await?;
    let mut layers = match read_setting(&mut tx, VERIFIER_LAYERS_KEY).await? {
        Some(stored) => decode_costs(&stored)
            .ok_or_else(|| anyhow::anyhow!("verifier_layers の長さが不正です"))?,
        None => {
            let registered: Vec<(u32, u32, u32, i64)> = sqlx::query_as(
                "SELECT verifier_memory_kib, verifier_iterations, verifier_parallelism,
                        max(verifier_layers)
                 FROM users
                 GROUP BY verifier_memory_kib, verifier_iterations, verifier_parallelism",
            )
            .fetch_all(&mut *tx)
            .await?;
            let cost_0 = match registered.as_slice() {
                [] => proposed,
                [(memory_kib, iterations, parallelism, 0)] => Argon2Cost {
                    memory_kib: *memory_kib,
                    iterations: *iterations,
                    parallelism: *parallelism,
                },
                _ => anyhow::bail!(
                    "アカウントの検証子のコスト（users.verifier_*）がそろっていないため、検証子の層を始められません"
                ),
            };
            vec![cost_0]
        }
    };
    if let Some(target) = target {
        let recorded = match read_setting(&mut tx, KDF_TARGET_KEY).await? {
            Some(stored) => Some(
                decode_costs(&stored)
                    .and_then(|v| v.first().copied())
                    .ok_or_else(|| anyhow::anyhow!("kdf_target_max の長さが不正です"))?,
            ),
            None => None,
        };
        if let Some(recorded) = recorded.filter(|r| !target.at_least(r)) {
            anyhow::bail!(
                "SERK_KDF_TARGET（{target:?}）が、この DB で使った目標（{recorded:?}）より低いので起動しません。目標は上げることしかできません"
            );
        }
        if recorded != Some(target) {
            write_setting(&mut tx, KDF_TARGET_KEY, &encode_cost(target)).await?;
            layers.push(target);
            tracing::info!(
                ?target,
                layers = layers.len(),
                "鍵導出の目標を記録し、検証子に層を足します"
            );
        }
    }
    let encoded: Vec<u8> = layers.iter().flat_map(|c| encode_cost(*c)).collect();
    write_setting(&mut tx, VERIFIER_LAYERS_KEY, &encoded).await?;
    tx.commit().await?;
    Ok(layers)
}

/// 記録した最も高い目標（`kdf_target_max`）を読む。
pub async fn recorded_kdf_target(pool: &SqlitePool) -> anyhow::Result<Option<Argon2Cost>> {
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
            .bind(KDF_TARGET_KEY)
            .fetch_optional(pool)
            .await?;
    match stored {
        Some(stored) => Ok(Some(
            decode_costs(&stored)
                .and_then(|v| v.first().copied())
                .ok_or_else(|| anyhow::anyhow!("kdf_target_max の長さが不正です"))?,
        )),
        None => Ok(None),
    }
}

/// 全アカウントの検証子に、`layers` のまだ重ねていない層を重ねる（ADR 0012 の 2-1）。
///
/// 戻り値は、層を重ねたアカウントの数。
///
/// 保存してある検証子に Argon2id をもう一度当てるだけで、Auth Key は要らない。アカウントごとに
/// トランザクションで書くので、途中で止まっても次の起動で残りを重ねる。全アカウントが同じ層の
/// 数になるまで返らない（呼び出し側は、そのあとで要求を受け付ける）。
///
/// 重ねた行と同じトランザクションで「VACUUM が要る」印を書く。旧い検証子を DB ファイルから消すのは
/// 次の起動の [`vacuum_if_needed`]（印は VACUUM が済んでから消すので、途中で止まってもやり直す）。
///
/// `slots` を渡すと、1 つのアカウントを計算するたびに、登録・ログインと同じ同時実行の枠を取る
/// （要求を受け付けたあとの定期処理で、鍵の検証のメモリの予算を超えないように）。
pub async fn apply_verifier_layers(
    pool: &SqlitePool,
    layers: &[Argon2Cost],
    slots: Option<&tokio::sync::Semaphore>,
) -> anyhow::Result<usize> {
    let full = i64::try_from(layers.len().saturating_sub(1))?;
    let pending: Vec<(i64, i64)> = sqlx::query_as(
        // 並びより多く重ねた行は、同じ DB を使う別のプロセスが目標を上げたもの。ここでは触らない。
        "SELECT id, verifier_layers FROM users WHERE verifier_layers < ? ORDER BY id",
    )
    .bind(full)
    .fetch_all(pool)
    .await?;
    if pending.is_empty() {
        return Ok(0);
    }
    let total = pending.len();
    let mut layered_rows = 0;
    tracing::info!(
        total,
        "検証子に層を重ねます（終わるまで要求を受け付けません）"
    );
    for (done, (user_id, _)) in pending.into_iter().enumerate() {
        let _permit = match slots {
            Some(slots) => Some(slots.acquire().await?),
            None => None,
        };
        if layer_one_account(pool, user_id, layers, full).await? {
            layered_rows += 1;
        }
        let done = done + 1;
        if done == total || done % 50 == 0 {
            tracing::info!(done, total, "検証子に層を重ねています");
        }
    }
    Ok(layered_rows)
}

/// [`layer_one_account`] が、ほかのプロセスとの書き込みの競合で計算し直す回数の上限。
const LAYER_ATTEMPTS: u32 = 5;

/// 1 つのアカウントの検証子に、まだ重ねていない層を重ねる。重ねたら `true`、もう重なっていた・
/// アカウントが消えていたら `false`。
///
/// Argon2id は書き込みのロックの外で計算し（ロックを持ったまま計算すると、そのあいだほかの書き込みが
/// 待たされて時間切れになる）、読んだときから検証子も層の数も変わっていないときだけ書く。あいだに
/// 別のプロセスが書き換えていたら（たとえば、低い目標のプロセスが途中までの層を重ねた）、読み直して
/// 残りの層を計算し直す。
async fn layer_one_account(
    pool: &SqlitePool,
    user_id: i64,
    layers: &[Argon2Cost],
    full: i64,
) -> anyhow::Result<bool> {
    for _ in 0..LAYER_ATTEMPTS {
        let row: Option<(Vec<u8>, Vec<u8>, i64)> = sqlx::query_as(
            "SELECT verifier, verifier_salt, verifier_layers FROM users WHERE id = ?",
        )
        .bind(user_id)
        .fetch_optional(pool)
        .await?;
        let Some((verifier, salt, have)) = row.filter(|(_, _, have)| *have < full) else {
            return Ok(false);
        };
        if have < 0 {
            anyhow::bail!(
                "アカウントの検証子の層の数（{have}）が、記録した並び（{full}）と合いません"
            );
        }
        let read: [u8; crate::verifier::VERIFIER_LEN] = verifier
            .try_into()
            .map_err(|_| anyhow::anyhow!("検証子の長さが不正です"))?;
        let read = zeroize::Zeroizing::new(read);
        let verifier = read.clone();
        let from = usize::try_from(have)? + 1;
        let layers_owned = layers.to_vec();
        let layered = tokio::task::spawn_blocking(move || {
            crate::verifier::add_layers(&verifier, &salt, from, &layers_owned)
        })
        .await?
        .map_err(|_| anyhow::anyhow!("検証子の層の計算に失敗しました"))?;
        let mut tx = begin_write(pool).await?;
        let updated = sqlx::query(
            "UPDATE users SET verifier = ?, verifier_layers = ?
             WHERE id = ? AND verifier_layers = ? AND verifier = ?",
        )
        .bind(layered.as_slice())
        .bind(full)
        .bind(user_id)
        .bind(have)
        .bind(read.as_slice())
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            // 読んだあとに書き換えられた。読み直して計算し直す。
            continue;
        }
        // 旧い検証子は、DB ファイルの空きページ（VACUUM で消す）と WAL（切り詰めで消す）に残りうる。
        // どちらの印も、置き換えたのと同じトランザクションで書く。
        mark_vacuum_pending(&mut tx).await?;
        mark_wal_pending(&mut tx).await?;
        tx.commit().await?;
        return Ok(true);
    }
    anyhow::bail!("検証子の層を重ねるあいだ、ほかの書き込みと競合し続けました")
}

const VACUUMED_KEY: &str = "vacuumed_with_secure_delete";
const WAL_PENDING_KEY: &str = "wal_checkpoint_pending";

/// 「旧い値が WAL に残っているかもしれない」印を書く（ADR 0012 の 8 節）。旧い値を置き換えるのと
/// 同じトランザクションで書けば、コミットの直後にプロセスが落ちても、印が残って次の起動で切り詰める。
///
/// 印の値は書くたびに変わる乱数にする。切り詰めたあとに印を消すときは、切り詰める前に読んだ値と
/// 同じときだけ消すので、そのあいだに別の切り替えが書いた印は残る。
pub async fn mark_wal_pending(tx: &mut Transaction<'_, Sqlite>) -> Result<(), sqlx::Error> {
    write_setting(tx, WAL_PENDING_KEY, &random_token()?).await
}

/// 印の値が `read`（切り詰める前に読んだ値）のときだけ印を消す。あいだに別の切り替えが書いた印は
/// 値が違うので残る。消したら `true`。
pub async fn clear_wal_pending(
    tx: &mut Transaction<'_, Sqlite>,
    read: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM server_settings WHERE key = ? AND value = ?")
        .bind(WAL_PENDING_KEY)
        .bind(read)
        .execute(&mut **tx)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// 印の値（無ければ `None`）。
pub async fn wal_pending(pool: &SqlitePool) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
        .bind(WAL_PENDING_KEY)
        .fetch_optional(pool)
        .await
}

/// 印があれば（`force` なら印が無くても）WAL を切り詰め、切り詰め終えたら印を消す。終わらなければ
/// 印を残す（次の定期処理か起動でやり直す）。印を消す書き込みは WAL に入るが、旧い値は含まない。
pub async fn checkpoint_if_pending(
    pool: &SqlitePool,
    what: &str,
    mode: CheckpointMode,
    force: bool,
) -> Result<(), sqlx::Error> {
    let pending = wal_pending(pool).await?;
    if pending.is_none() && !force {
        return Ok(());
    }
    // 先に切り詰め、そのあとで印を書き換える（書き込みのトランザクションを開いたまま切り詰めると、
    // 自分のロックで切り詰めが進まない）。
    let truncated = checkpoint_or_warn(pool, what, mode).await;
    if !truncated && pending.is_some() {
        // 印はすでにある。書き直さない。書き直すと、そのあいだに別のプロセスや起動が切り詰めを終えて
        // 消した印を、遅れて書き戻してしまう（印が消えたのは、旧い値を置き換えたあとに切り詰めが
        // 終わったからなので、書き戻す必要が無い）。
        return Ok(());
    }
    let mut tx = begin_write(pool).await?;
    if truncated {
        // 切り詰める前に読んだ印だけを消す（あいだに書かれた印は、その分がまだ WAL にあるかも
        // しれないので残す）。印が無かったとき（`force`）は何も消さない。
        if let Some(read) = &pending {
            clear_wal_pending(&mut tx, read).await?;
        }
    } else {
        // 印が無いまま（`force`）切り詰められなかったときだけ、印を書く。
        mark_wal_pending(&mut tx).await?;
    }
    tx.commit().await
}
const VACUUM_PENDING_KEY: &str = "vacuum_pending";

/// 書くたびに変わる 16 バイトの乱数（印の値に使う）。
fn random_token() -> Result<[u8; 16], sqlx::Error> {
    let mut token = [0u8; 16];
    getrandom::getrandom(&mut token)
        .map_err(|_| sqlx::Error::Protocol("乱数の取得に失敗しました".into()))?;
    Ok(token)
}

/// 「VACUUM が要る」印を書く。値は書くたびに変わる乱数にし、VACUUM の前に読んだ値と同じときだけ
/// 消す（[`clear_vacuum_pending`]）。VACUUM のあいだに別のプロセスが検証子へ層を重ねて書いた印は、
/// その分の旧い値をまだ消していないので残る。
pub async fn mark_vacuum_pending(tx: &mut Transaction<'_, Sqlite>) -> Result<(), sqlx::Error> {
    write_setting(tx, VACUUM_PENDING_KEY, &random_token()?).await
}

/// 「VACUUM が要る」印の値が `read`（VACUUM の前に読んだ値）のときだけ消す。消したら `true`。
pub async fn clear_vacuum_pending(
    tx: &mut Transaction<'_, Sqlite>,
    read: &[u8],
) -> Result<bool, sqlx::Error> {
    sqlx::query("DELETE FROM server_settings WHERE key = ? AND value = ?")
        .bind(VACUUM_PENDING_KEY)
        .bind(read)
        .execute(&mut **tx)
        .await
        .map(|r| r.rows_affected() > 0)
}

/// 「VACUUM が要る」印の値（無ければ `None`）。
pub async fn vacuum_pending(pool: &SqlitePool) -> Result<Option<Vec<u8>>, sqlx::Error> {
    sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
        .bind(VACUUM_PENDING_KEY)
        .fetch_optional(pool)
        .await
}

/// DB を作り直し（`VACUUM`）、空きページに残った旧い値を消す（ADR 0012 の 8 節）。
///
/// `secure_delete` は、有効にしたあとに消したり置き換えたりした値しかゼロで上書きしない。
/// 有効にする前の版が残した旧い値（旧い検証子やラップ）は、DB ファイルの空きページに残りうる。
/// そこで次のときに作り直し、そのあと WAL を切り詰める。
/// - この版で最初に起動したとき（`server_settings` に済みの印が無いとき）
/// - 検証子に層を重ねたあと（[`apply_verifier_layers`] が書いた印があるとき）
///
/// WAL モードの `VACUUM` は作り直したページを WAL に書くので、チェックポイントで DB ファイルへ
/// 写し終えてから印を片付ける。どこで止まっても、次の起動でやり直す。
///
/// 要求を受け付ける前（起動のとき）にだけ呼ぶ。`VACUUM` は DB の大きさに比例して時間がかかる。
pub async fn vacuum_if_needed(pool: &SqlitePool) -> anyhow::Result<bool> {
    let mut tx = begin_write(pool).await?;
    let done = read_setting(&mut tx, VACUUMED_KEY).await?.is_some();
    let pending = read_setting(&mut tx, VACUUM_PENDING_KEY).await?;
    tx.commit().await?;
    if done && pending.is_none() {
        return Ok(false);
    }
    tracing::info!("DB を作り直し（VACUUM）、空きページに残った旧い値を消します");
    sqlx::query("VACUUM").execute(pool).await?;
    if !checkpoint(pool, CheckpointMode::Startup).await? {
        tracing::warn!(
            "VACUUM のあとに WAL を切り詰められませんでした。次の起動で作り直しをやり直します"
        );
        return Ok(false);
    }
    let mut tx = begin_write(pool).await?;
    write_setting(&mut tx, VACUUMED_KEY, &[1]).await?;
    // VACUUM の前に読んだ印だけを消す（あいだに書かれた印は残し、次の起動でもう一度作り直す）。
    if let Some(read) = &pending {
        clear_vacuum_pending(&mut tx, read).await?;
    }
    tx.commit().await?;
    checkpoint_or_warn(pool, "VACUUM", CheckpointMode::Startup).await;
    Ok(true)
}

/// WAL をチェックポイントして切り詰め、旧い値を WAL のファイルに残さない（ADR 0012 の 8 節）。
///
/// ほかの接続の読み取りが WAL を使っていると、SQLite は接続の busy_timeout まで待ったあと、エラーでは
/// なく結果の行の先頭（`busy`）に 1 を返して切り詰めを諦める。そのときは少し待って `attempts` 回まで
/// 試し直す。切り詰めが終われば `true`、試し直しても終わらなければ `false`（呼び出し側がログに残す）。
///
/// 切り詰めは、読み取りの終わりを待つあいだ書き込みのロックを持つ。要求を受け付けたあと
/// （[`CheckpointMode::Running`]）は、待ち時間を短くした接続で 1 回だけ試し、ほかの書き込みを
/// 待たせない。
pub async fn checkpoint(pool: &SqlitePool, mode: CheckpointMode) -> Result<bool, sqlx::Error> {
    let mut conn = pool.acquire().await?;
    let (attempts, busy_timeout_ms) = match mode {
        CheckpointMode::Startup => (3, None),
        CheckpointMode::Running => (1, Some(RUNNING_BUSY_TIMEOUT_MS)),
    };
    if let Some(ms) = busy_timeout_ms {
        sqlx::query(sqlx::AssertSqlSafe(format!("PRAGMA busy_timeout = {ms}")))
            .execute(&mut *conn)
            .await?;
    }
    let mut result = Ok(false);
    for attempt in 1..=attempts {
        let row: Result<(i64, i64, i64), sqlx::Error> =
            sqlx::query_as("PRAGMA wal_checkpoint(TRUNCATE)")
                .fetch_one(&mut *conn)
                .await;
        match row {
            Ok((0, _, _)) => {
                result = Ok(true);
                break;
            }
            Ok(_) => {}
            Err(err) => {
                result = Err(err);
                break;
            }
        }
        if attempt < attempts {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    if busy_timeout_ms.is_some() {
        // 接続はプールに戻るので、待ち時間を既定に戻す。
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "PRAGMA busy_timeout = {DEFAULT_BUSY_TIMEOUT_MS}"
        )))
        .execute(&mut *conn)
        .await?;
    }
    result
}

/// チェックポイントをどこで流すか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointMode {
    /// 起動のとき（要求を受け付ける前）。読み取りの終わりを既定の時間まで待ち、3 回まで試す。
    Startup,
    /// 要求を受け付けたあと（切り替えのあと・定期処理）。待ち時間を短くして 1 回だけ試す。
    Running,
}

/// [`CheckpointMode::Running`] の接続の待ち時間（ミリ秒）。
const RUNNING_BUSY_TIMEOUT_MS: u32 = 50;
/// sqlx の SQLite の接続の既定の待ち時間（ミリ秒）。
const DEFAULT_BUSY_TIMEOUT_MS: u32 = 5_000;

/// [`checkpoint`] を流し、終わらなければ警告を残す。`what` は何のあとのチェックポイントか。
/// 切り詰め終えたら `true`。
pub async fn checkpoint_or_warn(pool: &SqlitePool, what: &str, mode: CheckpointMode) -> bool {
    match checkpoint(pool, mode).await {
        Ok(true) => true,
        Ok(false) => {
            tracing::warn!(
                what,
                "WAL を切り詰められませんでした（読み取り中の接続があります）。旧い値が WAL に残っている可能性があるので、定期処理で切り詰め直します"
            );
            false
        }
        Err(err) => {
            tracing::warn!(what, error = %err, "WAL のチェックポイントに失敗しました");
            false
        }
    }
}

/// DB に記録した検証子の層の数（コストの並びの長さ）。記録が無ければ `None`。
///
/// 同じ DB を使う別のプロセスが目標を上げると、ここが起動のときに読んだ数より大きくなる
/// （ADR 0012 の 2-1）。登録とログインはこれを比べ、古いプロセスでは断る。
pub async fn recorded_verifier_layer_count<'e, E>(executor: E) -> Result<Option<usize>, sqlx::Error>
where
    E: sqlx::Executor<'e, Database = Sqlite>,
{
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_settings WHERE key = ?")
            .bind(VERIFIER_LAYERS_KEY)
            .fetch_optional(executor)
            .await?;
    Ok(stored.map(|v| v.len() / 12))
}

// ---------------------------------------------------------------------------
// アカウントの外向きの ID と、使った最大の `users.id`（ADR 0016 の 2-3・3-3）
// ---------------------------------------------------------------------------

/// `users.public_id` の長さ（バイト）。
pub const PUBLIC_ID_LEN: usize = 16;

const PUBLIC_ID_LABEL: &[u8] = b"serk/v1/account-public-id";

/// 0009 の migration より前からある行に入れる `public_id`。サーバの秘密と、行の `id`・`created_at`・
/// `kdf_salt` から HMAC-SHA256 で決まる（バックアップを戻して migration をかけ直しても同じ値になる）。
pub fn derived_public_id(
    server_secret: &[u8; 32],
    id: i64,
    created_at: i64,
    kdf_salt: &[u8],
) -> Result<[u8; PUBLIC_ID_LEN], sqlx::Error> {
    use hmac::{Hmac, Mac as _};
    // HMAC は鍵の長さを問わないので、ここでは失敗しない。
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(server_secret)
        .map_err(|_| config_error("HMAC の鍵を作れませんでした"))?;
    mac.update(PUBLIC_ID_LABEL);
    mac.update(&id.to_be_bytes());
    mac.update(&created_at.to_be_bytes());
    mac.update(
        &u64::try_from(kdf_salt.len())
            .unwrap_or(u64::MAX)
            .to_be_bytes(),
    );
    mac.update(kdf_salt);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; PUBLIC_ID_LEN];
    out.copy_from_slice(&digest[..PUBLIC_ID_LEN]);
    Ok(out)
}

/// `public_id` の無い行に、[`derived_public_id`] の値を入れる（起動のときと `GET /account`）。
///
/// 0009 の migration より前からある行と、`public_id` を知らない古い版のプロセスが登録した行が対象。
/// 入れた行の数を返す。
pub async fn backfill_public_ids(
    pool: &SqlitePool,
    server_secret: &[u8; 32],
) -> Result<u64, sqlx::Error> {
    let mut tx = begin_write(pool).await?;
    let rows: Vec<(i64, i64, Vec<u8>)> =
        sqlx::query_as("SELECT id, created_at, kdf_salt FROM users WHERE public_id IS NULL")
            .fetch_all(&mut *tx)
            .await?;
    let mut filled = 0;
    for (id, created_at, salt) in rows {
        let public_id = derived_public_id(server_secret, id, created_at, &salt)?;
        filled += sqlx::query("UPDATE users SET public_id = ? WHERE id = ? AND public_id IS NULL")
            .bind(public_id.as_slice())
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    tx.commit().await?;
    Ok(filled)
}

const MAX_USER_ID_KEY: &str = "max_user_id";

/// 新しいアカウントの `users.id` を決め、使った最大の値として記録する（挿入と同じ書き込みの
/// トランザクションで呼ぶ）。
///
/// 記録と、今ある行の最大の `id` の大きいほうに 1 を足す。記録の無い DB（0009 の前から使っている、
/// まだ誰も登録していない）では、今ある行から始める。消したアカウントの `id` を使い直さないので、
/// アカウントを消して登録し直しても、古い要求が新しいアカウントに当たらない。
pub async fn next_user_id(tx: &mut Transaction<'_, Sqlite>) -> Result<i64, sqlx::Error> {
    let next = used_user_id_max(tx)
        .await?
        .checked_add(1)
        .ok_or_else(|| config_error("users.id が上限に達しました"))?;
    write_setting(tx, MAX_USER_ID_KEY, &next.to_be_bytes()).await?;
    Ok(next)
}

/// これまでに使った最大の `users.id`（記録と、今ある行の最大の大きいほう）。
async fn used_user_id_max(tx: &mut Transaction<'_, Sqlite>) -> Result<i64, sqlx::Error> {
    let recorded = read_setting(tx, MAX_USER_ID_KEY)
        .await?
        .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
        .map_or(0, i64::from_be_bytes);
    let existing: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(id), 0) FROM users")
        .fetch_one(&mut **tx)
        .await?;
    Ok(recorded.max(existing))
}

// ---------------------------------------------------------------------------
// アカウントの削除（ADR 0016 の 4-2・5）
// ---------------------------------------------------------------------------

/// アカウントの行を消す（書き込みのトランザクションの中で呼ぶ）。
///
/// `users` を参照するテーブルは、どれも `ON DELETE CASCADE`（`foreign_keys` を有効にしてある）なので、
/// セッション・Vault・アイテム・履歴・墓標・一時保存・パスキー・復旧コード・保留中のログインなどは
/// この 1 文で消える。`secure_delete` で、消した行の中身は DB ファイルの中でゼロになる。呼ぶ側は
/// 同じトランザクションで [`mark_wal_pending`] を記録し、コミットのあとに WAL を切り詰める。
///
/// そのメールアドレスに宛てた未使用の招待もここで消す（招待の行は `users` を参照しないので連鎖では
/// 消えない。ADR 0016 の 5-1）。本人の削除でも、管理者のサブコマンドの削除でも同じ。
pub async fn delete_user(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
) -> Result<(), sqlx::Error> {
    // 消す前に、使った最大の `id` を記録する。0009 より前から使っていて、そのあと誰も登録していない
    // DB には記録が無いので、いちばん大きい `id` の行を消すと、次の登録が同じ `id` を使い直して
    // しまう（ADR 0016 の 2-3）。
    let max = used_user_id_max(tx).await?.max(user_id);
    write_setting(tx, MAX_USER_ID_KEY, &max.to_be_bytes()).await?;
    let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await?;
    if let Some(email) = email {
        crate::api::invites::delete_unused_for(tx, &email).await?;
    }
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// 管理者の削除のサブコマンドで、確認の前に出すアカウント。
#[derive(Debug, Clone)]
pub struct AccountRef {
    pub id: i64,
    /// 外向きの ID（`users.public_id`）。0009 より前の行で、まだ埋めていなければ `None`。
    pub public_id: Option<Vec<u8>>,
    pub email: String,
}

/// 正規化したメールアドレスで、アカウントを引く。
pub async fn find_account(
    pool: &SqlitePool,
    email: &str,
) -> Result<Option<AccountRef>, sqlx::Error> {
    let row: Option<(i64, Option<Vec<u8>>, String)> =
        sqlx::query_as("SELECT id, public_id, email FROM users WHERE email = ?")
            .bind(email)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(id, public_id, email)| AccountRef {
        id,
        public_id,
        email,
    }))
}

/// 管理者の削除（ADR 0016 の 4-2）。確認したときの `id`・`public_id`・メールアドレスがどれも今の行と
/// 同じときだけ消す（確認のあいだに対象がメールアドレスを変え、別の人が元のアドレスで登録しても、
/// 別のアカウントを消さない）。消したら `true`。消したあと WAL を切り詰める（切り詰められなければ
/// 印が残り、サーバの起動と定期処理が切り詰め直す）。
pub async fn delete_confirmed_account(
    pool: &SqlitePool,
    account: &AccountRef,
) -> Result<bool, sqlx::Error> {
    let mut tx = begin_write(pool).await?;
    let current: Option<(Option<Vec<u8>>, String)> =
        sqlx::query_as("SELECT public_id, email FROM users WHERE id = ?")
            .bind(account.id)
            .fetch_optional(&mut *tx)
            .await?;
    if current != Some((account.public_id.clone(), account.email.clone())) {
        return Ok(false);
    }
    delete_user(&mut tx, account.id).await?;
    mark_wal_pending(&mut tx).await?;
    tx.commit().await?;
    checkpoint_if_pending(pool, "アカウントの削除", CheckpointMode::Startup, false).await?;
    Ok(true)
}

/// すべてのログインを無効にした結果（[`revoke_all_sessions`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevokedAll {
    /// 失効させたセッションの数。
    pub sessions: u64,
    /// 取り消した、済んでいないログイン・承認・復旧の数。
    pub pending: u64,
}

/// 失効していないセッションの数（期限の切れたものも数える）。
pub async fn count_active_sessions(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT count(*) FROM sessions WHERE revoked_at IS NULL")
        .fetch_one(pool)
        .await
}

/// すべてのアカウントのセッションを失効させ、済んでいないログインを取り消す（ADR 0007 の 2-2）。
///
/// DB をバックアップから復元すると、そのあとに失効させたセッションも、使用済みのリフレッシュトークンも
/// 使えるものとして戻る。種類（WebUI・CLI・拡張）を問わず、`sessions` テーブルの行をすべて失効させる。
/// 済んでいないログインも、承認の済んだものからセッションを受け取れるので、同じトランザクションで消す。
/// アカウント・パスキー・Vault には触れない。
pub async fn revoke_all_sessions(pool: &SqlitePool) -> Result<RevokedAll, sqlx::Error> {
    let mut tx = begin_write(pool).await?;
    let sessions = sqlx::query("UPDATE sessions SET revoked_at = ? WHERE revoked_at IS NULL")
        .bind(now_ms())
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let mut pending = 0;
    for delete in [
        "DELETE FROM pending_logins",
        "DELETE FROM cli_approval_requests",
        "DELETE FROM extension_approval_requests",
        "DELETE FROM recovery_attempts",
    ] {
        pending += sqlx::query(delete).execute(&mut *tx).await?.rows_affected();
    }
    // パスキーの確認の途中のチャレンジ。取り消した数には入れない（それだけではログインにならないため）。
    for delete in [
        "DELETE FROM webauthn_challenges",
        "DELETE FROM passkey_unlock_challenges",
    ] {
        sqlx::query(delete).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(RevokedAll { sessions, pending })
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
        DbTarget::parse(url).unwrap()
    }

    fn file(path: &str, create: bool) -> DbTarget {
        DbTarget::File(FileDb {
            path: path.into(),
            create,
            read_only: false,
            shared_cache: false,
            immutable: false,
        })
    }

    #[test]
    fn target_reads_memory_and_file_urls() {
        for url in [
            "sqlite::memory:",
            "sqlite://:memory:",
            "sqlite://serk.db?mode=memory",
            "sqlite://serk.db?cache=shared&mode=memory",
        ] {
            assert_eq!(target(url), DbTarget::Memory, "{url}");
        }
        assert_eq!(target("sqlite://serk.db?mode=rwc"), file("serk.db", true));
        assert_eq!(target("sqlite:serk.db?mode=rwc"), file("serk.db", true));
        assert_eq!(target("sqlite://serk.db"), file("serk.db", false));
        assert_eq!(
            target("sqlite:///var/lib/serk.db"),
            file("/var/lib/serk.db", false)
        );
        // ファイル名が `:memory:` で終わってもファイル。`?` はパーセントエンコードで書ける。
        assert_eq!(
            target("sqlite://data/x:memory:?mode=rwc"),
            file("data/x:memory:", true)
        );
        assert_eq!(target("sqlite://a%3Fb.db"), file("a?b.db", false));
        // 16 進の数字が 2 桁そろわない `%` は、そのままのファイル名にする。
        assert_eq!(target("sqlite://a%+1.db"), file("a%+1.db", false));
        assert_eq!(target("sqlite://a%-f%zz%4.db"), file("a%-f%zz%4.db", false));
        assert_eq!(target("sqlite://a%2.db%"), file("a%2.db%", false));
        assert_eq!(
            target("sqlite://serk.db?mode=ro&cache=shared&immutable=1"),
            DbTarget::File(FileDb {
                path: "serk.db".into(),
                create: false,
                read_only: true,
                shared_cache: true,
                immutable: true,
            })
        );
    }

    /// 開くファイルは、解釈したパスそのもの（sqlx に URL を解釈させない）。
    #[test]
    fn file_options_open_the_parsed_path() {
        let DbTarget::File(db) = target("sqlite://dir/a%20b.db?mode=rwc") else {
            panic!("ファイル DB のはず");
        };
        let options = db.options();
        assert_eq!(options.get_filename(), std::path::Path::new("dir/a b.db"));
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
            "sqlite://serk.db?mode=wat",
            "sqlite://serk.db?journal=wal",
            "postgres://localhost/serk",
            "serk.db",
        ] {
            assert!(
                matches!(DbTarget::parse(url), Err(sqlx::Error::Configuration(_))),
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

    /// 作らない（`mode=rw`）ときも、既にある DB ファイルと付随ファイルを開く前に 0600 にする。
    #[cfg(unix)]
    #[test]
    fn existing_files_are_restricted_before_opening() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir =
            std::env::temp_dir().join(format!("serk-db-perm-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("serk.db");
        let wal = dir.join("serk.db-wal");
        for f in [&path, &wal] {
            std::fs::write(f, b"").unwrap();
            std::fs::set_permissions(f, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let DbTarget::File(db) = target(&format!("sqlite://{}?mode=rw", path.display())) else {
            panic!("ファイル DB のはず");
        };
        db.prepare().unwrap();
        for f in [&path, &wal] {
            let mode = std::fs::metadata(f).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", f.display());
        }
        std::fs::remove_dir_all(&dir).unwrap();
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

    /// 0012 まで当たった DB に 0013（#192 の保存の上限）を当てると、既存の行から量を数え直す。
    #[tokio::test]
    async fn storage_quota_migration_counts_existing_rows() {
        let pool = memory_pool_options()
            .connect_with(memory_options().unwrap())
            .await
            .unwrap();
        for m in MIGRATOR.iter().filter(|m| m.version < 13) {
            sqlx::raw_sql(sqlx::AssertSqlSafe(m.sql.as_str().to_owned()))
                .execute(&pool)
                .await
                .unwrap();
        }
        sqlx::raw_sql(
            "INSERT INTO users (id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                                kdf_salt, verifier, verifier_salt, verifier_memory_kib,
                                verifier_iterations, verifier_parallelism, created_at)
             VALUES (1, 'a@example.com', 8, 1, 1, x'00', x'00', x'00', 8, 1, 1, 0),
                    (2, 'b@example.com', 8, 1, 1, x'00', x'00', x'00', 8, 1, 1, 0);
             INSERT INTO vaults (pk, user_id, id, encrypted_metadata, wrapped_key, generation,
                                 version, sync_cursor, data_bytes, created_at, updated_at)
             VALUES (1, 1, 'v', 'mmmm', 'kk', 1, 1, 1, 6, 0, 0),
                    (2, 2, 'v', 'm', 'k', 1, 1, 1, 2, 0, 0);
             INSERT INTO items (pk, vault_pk, user_id, id, encrypted_payload, payload_bytes,
                                version, created_at, updated_at, deleted_at)
             VALUES (1, 1, 1, 'a', 'pppppppppp', 10, 2, 0, 0, NULL),
                    (2, 1, 1, 'b', 'ppppp', 5, 3, 0, 0, 1),
                    (3, 2, 2, 'a', 'p', 1, 2, 0, 0, NULL);
             INSERT INTO item_revisions (item_pk, revision_number, encrypted_payload, created_at)
             VALUES (1, 1, 'rrr', 0), (2, 1, 'rr', 0);
             INSERT INTO vault_rotations (vault_pk, rotation_id, key_epoch, wrapped_key,
                                          encrypted_metadata, base_version, created_at)
             VALUES (1, 'rot', 2, 'KK', 'MMM', 1, 0);
             INSERT INTO vault_rotation_items (vault_pk, item_pk, item_version, encrypted_payload)
             VALUES (1, 1, 2, 'ssssssss');
             INSERT INTO vault_rotation_revisions
                 (vault_pk, item_pk, revision_number, item_version, encrypted_payload)
             VALUES (1, 1, 1, 2, 'ssss');",
        )
        .execute(&pool)
        .await
        .unwrap();
        let m = MIGRATOR.iter().find(|m| m.version == 13).unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(m.sql.as_str().to_owned()))
            .execute(&pool)
            .await
            .unwrap();

        let usage: Vec<(i64, i64, i64)> =
            sqlx::query_as("SELECT item_count, stored_bytes, staged_bytes FROM users ORDER BY id")
                .fetch_all(&pool)
                .await
                .unwrap();
        // 1 人目：Vault 6 + アイテム 10 + 5（ゴミ箱）+ 履歴 3 + 2。一時保存は 2 + 3 + 8 + 4。
        assert_eq!(usage, [(2, 26, 17), (1, 3, 0)]);

        // 当てたあとの変更はトリガーが追う。
        sqlx::raw_sql(
            "DELETE FROM vault_rotations WHERE vault_pk = 1;
             DELETE FROM items WHERE pk = 2;
             UPDATE items SET encrypted_payload = 'pp', payload_bytes = 2 WHERE pk = 1;",
        )
        .execute(&pool)
        .await
        .unwrap();
        let usage: (i64, i64, i64) =
            sqlx::query_as("SELECT item_count, stored_bytes, staged_bytes FROM users WHERE id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(usage, (1, 6 + 2 + 3, 0));
    }
}
