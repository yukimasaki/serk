//! 環境変数からの設定読み込み。

use std::net::SocketAddr;

use anyhow::Context as _;

/// 既定の待ち受けアドレス（ローカルホストのみ）。
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
/// 既定の DB（カレントディレクトリの SQLite ファイル。無ければ作る）。
pub const DEFAULT_DATABASE_URL: &str = "sqlite://serk.db?mode=rwc";

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: String,
}

impl Config {
    /// `SERK_BIND` と `SERK_DATABASE_URL` から読む。未設定なら既定値。
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = std::env::var("SERK_BIND").unwrap_or_else(|_| DEFAULT_BIND.to_owned());
        let bind = bind
            .parse()
            .with_context(|| format!("SERK_BIND の値が不正です: {bind}"))?;
        let database_url =
            std::env::var("SERK_DATABASE_URL").unwrap_or_else(|_| DEFAULT_DATABASE_URL.to_owned());
        Ok(Self { bind, database_url })
    }
}
