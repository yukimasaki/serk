//! 環境変数からの設定読み込み。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context as _;

/// 既定の待ち受けアドレス（ローカルホストのみ）。
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
/// 既定の DB（カレントディレクトリの SQLite ファイル。無ければ作る）。
pub const DEFAULT_DATABASE_URL: &str = "sqlite://serk.db?mode=rwc";
/// アイテムごとに保持する履歴の既定の世代数（ADR 0008）。
pub const DEFAULT_ITEM_REVISION_LIMIT: u32 = 20;

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: String,
    pub settings: Settings,
}

impl Config {
    /// `SERK_BIND`・`SERK_DATABASE_URL`・`SERK_ITEM_REVISION_LIMIT` から読む。未設定なら既定値。
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = std::env::var("SERK_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());
        let bind = bind
            .parse()
            .with_context(|| format!("SERK_BIND の値が不正です: {bind}"))?;
        let database_url =
            std::env::var("SERK_DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_owned());
        let mut settings = Settings::default();
        if let Ok(limit) = std::env::var("SERK_ITEM_REVISION_LIMIT") {
            settings.item_revision_limit = limit
                .parse()
                .with_context(|| format!("SERK_ITEM_REVISION_LIMIT の値が不正です: {limit}"))?;
        }
        Ok(Self {
            bind,
            database_url,
            settings,
        })
    }
}

/// Argon2id のパラメータ（ソルトを除く）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// API の動作設定。
#[derive(Debug, Clone)]
pub struct Settings {
    /// Auth Key から検証子を作るサーバ側 Argon2id のコスト。
    pub verifier_cost: Argon2Cost,
    /// 存在しないアカウントに `kdf-params` で返すダミーのコスト（実在アカウントの既定値に合わせる）。
    pub default_client_kdf: Argon2Cost,
    /// アイテムごとに保持する履歴の世代数。
    pub item_revision_limit: u32,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    /// 連続でログインに失敗してよい回数。超えたら `login_lockout` のあいだ 429 を返す。
    pub login_max_failures: u32,
    pub login_lockout: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            // OWASP の推奨（19 MiB・2 回・並列度 1）。
            verifier_cost: Argon2Cost {
                memory_kib: 19 * 1024,
                iterations: 2,
                parallelism: 1,
            },
            // serk-core の `KdfParams::recommended` と同じ値。
            default_client_kdf: Argon2Cost {
                memory_kib: 64 * 1024,
                iterations: 3,
                parallelism: 1,
            },
            item_revision_limit: DEFAULT_ITEM_REVISION_LIMIT,
            access_token_ttl: Duration::from_secs(15 * 60),
            refresh_token_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            login_max_failures: 5,
            login_lockout: Duration::from_secs(60),
        }
    }
}

impl Settings {
    /// テスト用（Argon2id を最小コストにして速くする）。
    pub fn for_tests() -> Self {
        Self {
            verifier_cost: Argon2Cost {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            ..Self::default()
        }
    }
}
