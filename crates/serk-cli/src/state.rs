//! この端末に置く状態：アカウントの設定、セッション、暗号化ローカルキャッシュ（ADR 0009）。
//!
//! 置き場所は `SERK_HOME`、無ければ `$XDG_CONFIG_HOME/serk`（`~/.config/serk`）。フォルダは
//! 所有者だけが入れる権限（`0700`）で作り、ファイルは所有者だけが読める権限（`0600`）で、
//! 名前の無い一時ファイルに書いてから置き換える（[`crate::output::write_secret_file`]）。
//!
//! | ファイル | 中身 |
//! |---|---|
//! | `account.json` | サーバの URL、メールアドレス、KDF のパラメータ、解錠の方式、エージェントの設定 |
//! | `session.json` | アクセストークンとリフレッシュトークン（暗号文を取りに行くためだけの資格） |
//! | `cache.json` | サーバから受け取った暗号文（AEAD エンベロープ）そのままと、同期のカーソル |
//!
//! 平文のシークレット、Master Key、Vault Key、Secret Key はディスクに書かない。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::output;

/// 状態のフォルダ。
#[derive(Debug, Clone)]
pub struct Home(PathBuf);

impl Home {
    /// 環境変数から置き場所を決める。
    pub fn from_env() -> anyhow::Result<Self> {
        if let Some(dir) = std::env::var_os("SERK_HOME").filter(|v| !v.is_empty()) {
            return Ok(Self(PathBuf::from(dir)));
        }
        if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
            return Ok(Self(PathBuf::from(dir).join("serk")));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .context("HOME が設定されていないので、状態の置き場所を決められません（SERK_HOME で指定できます）")?;
        Ok(Self(PathBuf::from(home).join(".config").join("serk")))
    }

    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// フォルダを所有者だけが入れる権限で作る。既にあれば権限を絞り直す。
    pub fn ensure_dir(&self) -> anyhow::Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
            builder.mode(0o700);
            builder
                .create(&self.0)
                .with_context(|| format!("{} を作れません", self.0.display()))?;
            std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("{} の権限を変えられません", self.0.display()))?;
        }
        #[cfg(not(unix))]
        builder
            .create(&self.0)
            .with_context(|| format!("{} を作れません", self.0.display()))?;
        Ok(())
    }

    fn read<T: for<'de> Deserialize<'de>>(&self, name: &str) -> anyhow::Result<Option<T>> {
        let path = self.path(name);
        let Some(bytes) = output::read_secret_file(&path)
            .with_context(|| format!("{} を読めません", path.display()))?
        else {
            return Ok(None);
        };
        // serde のエラー文は入力の断片を含むことがあるので、ファイル名だけを返す。
        let value = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("{} の形式が不正です", path.display()))?;
        Ok(Some(value))
    }

    fn write<T: Serialize>(&self, name: &str, value: &T) -> anyhow::Result<()> {
        self.ensure_dir()?;
        let bytes = serk_core::json::to_vec_zeroizing(value)
            .map_err(|_| anyhow::anyhow!("{name} を書き出せません"))?;
        let path = self.path(name);
        output::write_secret_file(&path, &bytes, 0o600)
            .with_context(|| format!("{} に書き込めません", path.display()))
    }

    fn remove(&self, name: &str) -> anyhow::Result<bool> {
        let path = self.path(name);
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("{} を消せません", path.display())),
        }
    }

    pub fn load_account(&self) -> anyhow::Result<Option<Account>> {
        self.read(ACCOUNT)
    }

    pub fn account(&self) -> anyhow::Result<Account> {
        self.load_account()?
            .context("ログインしていません。`serk login` を実行してください")
    }

    pub fn save_account(&self, account: &Account) -> anyhow::Result<()> {
        self.write(ACCOUNT, account)
    }

    pub fn load_session(&self) -> anyhow::Result<Option<Session>> {
        self.read(SESSION)
    }

    pub fn save_session(&self, session: &Session) -> anyhow::Result<()> {
        self.write(SESSION, session)
    }

    pub fn remove_session(&self) -> anyhow::Result<bool> {
        self.remove(SESSION)
    }

    pub fn load_cache(&self) -> anyhow::Result<Cache> {
        Ok(self.read(CACHE)?.unwrap_or_default())
    }

    pub fn save_cache(&self, cache: &Cache) -> anyhow::Result<()> {
        self.write(CACHE, cache)
    }

    /// この端末の状態をすべて消す。消したファイルの名前を返す。
    pub fn purge(&self) -> anyhow::Result<Vec<&'static str>> {
        let mut removed = Vec::new();
        for name in [CACHE, SESSION, ACCOUNT] {
            if self.remove(name)? {
                removed.push(name);
            }
        }
        // 空になったフォルダは消す（ほかのファイルを利用者が置いていれば残す）。
        let _ = std::fs::remove_dir(&self.0);
        Ok(removed)
    }
}

const ACCOUNT: &str = "account.json";
const SESSION: &str = "session.json";
const CACHE: &str = "cache.json";

/// 解錠の方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// WSL2：Windows の常駐エージェントに Vault Key を預け、暗号化と復号を任せる。
    Agent,
    /// Linux ネイティブ：Master Key をカーネルの鍵束（メモリだけ）に期限付きで置く。
    Keyring,
}

/// サーバの KDF パラメータ（`/auth/kdf-params` の応答と同じ形。ソルトは base64url）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

/// エージェント連携の設定。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentConfig {
    /// NTFS 上に置いたブリッジ（`serk-wsl-bridge.exe`）の、WSL から見たパス。
    pub bridge: PathBuf,
    /// 既定と違うパイプ名（`\\.\pipe\<名前>`）。無ければブリッジの既定。
    #[serde(default)]
    pub pipe: Option<String>,
    /// エージェントの端末鍵で暗号化した Secret Key（エンベロープ）。
    #[serde(default)]
    pub sealed_secret_key: Option<String>,
    /// エージェントの端末鍵で暗号化した Vault の名前の一覧（エンベロープ）。
    #[serde(default)]
    pub sealed_vault_names: Option<String>,
    /// エージェントに Vault Key を預けた Vault の ID。
    #[serde(default)]
    pub stored_vaults: Vec<String>,
}

/// `account.json`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub server: String,
    pub email: String,
    pub kdf: KdfDto,
    pub device_name: String,
    pub mode: Mode,
    /// 短い識別子（鍵束やエージェントの鍵の名前に使う。[`Account::tag_for`]）。
    pub tag: String,
    #[serde(default)]
    pub agent: Option<AgentConfig>,
}

impl Account {
    /// 鍵束の鍵やエージェントの鍵の名前に使う識別子。サーバ・メールアドレスと、状態のフォルダから
    /// 決める（同じアカウントで別の `SERK_HOME` を使っても、片方の `lock` や `logout` がもう片方の
    /// 鍵を消さないように）。
    pub fn tag_for(server: &str, email: &str, home: &Path) -> String {
        use sha2::Digest as _;
        let home = std::fs::canonicalize(home).unwrap_or_else(|_| home.to_owned());
        let mut h = sha2::Sha256::new();
        h.update(b"serk/v1/account-tag");
        h.update(server.as_bytes());
        h.update([0]);
        h.update(email.as_bytes());
        h.update([0]);
        h.update(home.as_os_str().as_encoded_bytes());
        h.finalize()[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn kdf_params(&self) -> anyhow::Result<serk_core::KdfParams> {
        use base64::Engine as _;
        let salt = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&self.kdf.salt)
            .map_err(|_| anyhow::anyhow!("account.json の KDF のソルトが不正です"))?;
        Ok(serk_core::KdfParams {
            memory_kib: self.kdf.memory_kib,
            iterations: self.kdf.iterations,
            parallelism: self.kdf.parallelism,
            salt,
        })
    }
}

/// `session.json`。
#[derive(Serialize, Deserialize)]
pub struct Session {
    pub session_id: String,
    #[serde(
        serialize_with = "ser_secret",
        deserialize_with = "serk_core::json::secret_zeroizing_string"
    )]
    pub access_token: Zeroizing<String>,
    pub access_expires_at: i64,
    #[serde(
        serialize_with = "ser_secret",
        deserialize_with = "serk_core::json::secret_zeroizing_string"
    )]
    pub refresh_token: Zeroizing<String>,
    pub refresh_expires_at: i64,
}

fn ser_secret<S: serde::Serializer>(v: &Zeroizing<String>, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(v)
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("session_id", &self.session_id)
            .finish_non_exhaustive()
    }
}

/// キャッシュした Vault（暗号文のまま）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedVault {
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
    pub generation: i64,
    pub version: i64,
    pub sync_cursor: i64,
}

/// キャッシュしたアイテム（暗号文のまま）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedItem {
    pub id: String,
    pub vault_id: String,
    pub encrypted_payload: String,
    pub version: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub deleted_at: Option<i64>,
}

/// `cache.json`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cache {
    /// 次の差分同期の `since`。
    pub cursor: i64,
    /// 同期を終えた時刻（ミリ秒）。
    #[serde(default)]
    pub synced_at: Option<i64>,
    pub vaults: BTreeMap<String, CachedVault>,
    /// Vault の ID ごとのアイテム。
    pub items: BTreeMap<String, BTreeMap<String, CachedItem>>,
}

impl Cache {
    pub fn item(&self, vault_id: &str, item_id: &str) -> Option<&CachedItem> {
        self.items.get(vault_id)?.get(item_id)
    }

    /// Vault のアイテム（ゴミ箱のものを含めるかを選ぶ）。
    pub fn items_in<'a>(
        &'a self,
        vault_id: &str,
        include_deleted: bool,
    ) -> impl Iterator<Item = &'a CachedItem> + 'a {
        self.items
            .get(vault_id)
            .into_iter()
            .flat_map(|m| m.values())
            .filter(move |i| include_deleted || i.deleted_at.is_none())
    }

    pub fn upsert_item(&mut self, item: CachedItem) {
        self.items
            .entry(item.vault_id.clone())
            .or_default()
            .insert(item.id.clone(), item);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn files_are_owner_only_and_purge_removes_them() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TempDir::new();
        let home = Home::new(tmp.path().join("serk"));
        let mut cache = Cache {
            cursor: 3,
            ..Cache::default()
        };
        cache.upsert_item(CachedItem {
            id: "i".into(),
            vault_id: "v".into(),
            encrypted_payload: "v1:x".into(),
            version: 3,
            created_at: 1,
            updated_at: 2,
            deleted_at: None,
        });
        home.save_cache(&cache).unwrap();
        assert_eq!(home.load_cache().unwrap(), cache);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(home.dir()), 0o700);
        assert_eq!(mode(&home.dir().join("cache.json")), 0o600);

        assert_eq!(home.purge().unwrap(), vec!["cache.json"]);
        assert!(!home.dir().exists());
    }

    #[test]
    fn tag_differs_per_home() {
        let a = Account::tag_for("https://s.example.com", "a@example.com", Path::new("/x/1"));
        let b = Account::tag_for("https://s.example.com", "a@example.com", Path::new("/x/2"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);
    }

    #[test]
    fn session_debug_hides_tokens() {
        let s = Session {
            session_id: "s".into(),
            access_token: Zeroizing::new("serk_at_SECRETVALUE".into()),
            access_expires_at: 0,
            refresh_token: Zeroizing::new("serk_rt_SECRETVALUE".into()),
            refresh_expires_at: 0,
        };
        assert!(!format!("{s:?}").contains("SECRETVALUE"));
    }
}
