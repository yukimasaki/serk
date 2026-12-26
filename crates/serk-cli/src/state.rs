//! この端末に置く状態：アカウントの設定、セッション、暗号化ローカルキャッシュ（ADR 0009）。
//!
//! 置き場所は `SERK_HOME`、無ければ `$XDG_CONFIG_HOME/serk`（`~/.config/serk`）。フォルダは
//! 所有者だけが入れる権限（`0700`）で作り、ファイルは所有者だけが読める権限（`0600`）で、
//! 名前の無い一時ファイルに書いてから置き換える（[`crate::output::write_secret_file`]）。
//!
//! | ファイル | 中身 |
//! |---|---|
//! | `account.json` | サーバの URL、メールアドレス、KDF のパラメータ（第 1 段と、第 2 段の世代ごとの値と候補）、解錠の方式、エージェントの設定 |
//! | `session.json` | アクセストークンとリフレッシュトークン（暗号文を取りに行くためだけの資格） |
//! | `cache.json` | サーバから受け取った暗号文（AEAD エンベロープ）そのままと、同期のカーソル |
//!
//! 平文のシークレット、Master Key、Vault Key、Secret Key はディスクに書かない。

use serk_core::local_transfer::ServerAccount;
use std::collections::{BTreeMap, BTreeSet};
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
            Err(e) => Err(e).with_context(|| format!("{} を削除できません", path.display())),
        }
    }

    pub fn load_account(&self) -> anyhow::Result<Option<Account>> {
        let mut account: Option<Account> = self.read(ACCOUNT)?;
        if let Some(account) = &mut account {
            account.check_stored_scopes();
        }
        Ok(account)
    }

    pub fn account(&self) -> anyhow::Result<Account> {
        self.load_account()?
            .context("ログインしていません。`serk login` を実行してください")
    }

    /// `account.json` を保存する。第 2 段のパラメータ（`kdf_known`・`kdf_candidate`）は、
    /// ディスクにある同じアカウントの値を残す（変えるのは [`Home::update_master_kdf`] だけ）。
    ///
    /// 読み込んでから保存するまでのあいだに、ほかのプロセスが世代を足していることがある。
    /// 手元の古い写しで上書きすると、キャッシュを開くのに要る世代が消えるため（ADR 0012 の 6-1）。
    /// `account.json` のロックの中で、ディスクの `account.json` を読み、`f` で変えて書く。読んでから書くまでに、
    /// ほかのプロセス（ログアウトなど）の保存が挟まらない。`account.json` が無ければ書かない（`None`）。
    /// `f` がエラーを返したら書かない。
    pub fn update_account<T>(
        &self,
        f: impl FnOnce(&mut Account) -> anyhow::Result<T>,
    ) -> anyhow::Result<Option<T>> {
        let _guard = self.lock(ACCOUNT_LOCK)?;
        let Some(mut account) = self.load_account()? else {
            return Ok(None);
        };
        let r = f(&mut account)?;
        self.write(ACCOUNT, &account)?;
        Ok(Some(r))
    }

    /// `account.json` のロックの中で、今の内容を見て `f` を行う（ファイルは書かない）。そのあいだ、ほかの
    /// プロセスはログインの設定を保存できない。
    pub(crate) fn with_account<T>(
        &self,
        f: impl FnOnce(Option<Account>) -> T,
    ) -> anyhow::Result<T> {
        let _guard = self.lock(ACCOUNT_LOCK)?;
        Ok(f(self.load_account()?))
    }

    pub fn save_account(&self, account: &Account) -> anyhow::Result<()> {
        self.replace_account(|_| Ok(account.clone())).map(drop)
    }

    /// `account.json` のロックの中で、今の内容から作ったアカウントに置き換え、保存したものを返す。
    /// 引き継ぐ値は [`Home::save_account`] と同じ。`build` がエラーを返したら書かない。
    pub(crate) fn replace_account(
        &self,
        build: impl FnOnce(Option<&Account>) -> anyhow::Result<Account>,
    ) -> anyhow::Result<Account> {
        let _guard = self.lock(ACCOUNT_LOCK)?;
        let disk = self.load_account()?;
        let mut account = build(disk.as_ref())?;
        if let Some(disk) = disk {
            if disk.server == account.server && disk.email == account.email {
                account.kdf_known = disk.kdf_known;
                account.kdf_candidate = disk.kdf_candidate;
                // 控えたアカウントの ID も、手元の写しが古くて持っていなければ残す。
                if account.account_id.is_none() {
                    account.account_id = disk.account_id;
                }
                // 作り直しの確定の控えは、[`Home::update_master_kdf`] でだけ変える。
                account.finalizing_account_key_id = disk.finalizing_account_key_id;
                // 捨てた Account Key の ID は、手元の写しが古くても消さない。
                account
                    .discarded_account_key_ids
                    .extend(disk.discarded_account_key_ids);
            }
            // 知らせた時刻はアカウントの ID ごとなので、ほかのアカウントでログインし直しても残す。
            for (id, at) in disk.recovery_notified {
                let mine = account.recovery_notified.entry(id).or_insert(at);
                *mine = (*mine).max(at);
            }
        }
        self.write(ACCOUNT, &account)?;
        Ok(account)
    }

    /// `account.json` の第 2 段のパラメータを、ロックの中で読み直してから変えて保存する。
    /// 変えたあとのアカウントを返す。
    pub fn update_master_kdf<T>(
        &self,
        f: impl FnOnce(&mut Account) -> anyhow::Result<T>,
    ) -> anyhow::Result<(Account, T)> {
        let _guard = self.lock(ACCOUNT_LOCK)?;
        let mut account = self.account()?;
        let out = f(&mut account)?;
        self.write(ACCOUNT, &account)?;
        Ok((account, out))
    }

    /// 承認したアカウントと現行のローカル設定の照合、セッションの入れ替えを直列に行う。
    pub(crate) fn save_approval_login(
        &self,
        session: &Session,
        update: impl FnOnce(Option<Account>) -> anyhow::Result<Account>,
    ) -> anyhow::Result<Option<Session>> {
        let _session_guard = self.lock(SESSION_LOCK)?;
        let _account_guard = self.lock(ACCOUNT_LOCK)?;
        let previous_account = self.load_account()?;
        let previous_session = self.load_session()?;
        anyhow::ensure!(
            previous_account.is_some() || previous_session.is_none(),
            "このデバイスのアカウントを確認できません。`serk purge` でデバイスの設定を削除してからログインしてください"
        );
        let account = update(previous_account.clone())?;
        self.write(ACCOUNT, &account)?;
        if let Err(e) = self.save_session(session) {
            match previous_account {
                Some(previous) => self.write(ACCOUNT, &previous),
                None => self.remove(ACCOUNT).map(drop),
            }
            .context("セッションを保存できず、デバイスの設定も復元できませんでした")?;
            return Err(e);
        }
        Ok(previous_session)
    }

    pub fn load_session(&self) -> anyhow::Result<Option<Session>> {
        self.read(SESSION)
    }

    /// ログインし直して作ったセッションに入れ替え、入れ替える前のセッションを返す。
    ///
    /// `expected` は、ログインし直す前のセッションの ID。承認を待つあいだに、ログアウトした・別のセッションに
    /// 変わったなら、保存せずに断る（ログアウトを取り消さない、新しいセッションを上書きしない）。
    pub(crate) fn replace_session(
        &self,
        tag: &str,
        expected: Option<&str>,
        session: &Session,
    ) -> anyhow::Result<Option<Session>> {
        let _session_guard = self.lock(SESSION_LOCK)?;
        let previous = self.unchanged_session(tag, expected)?;
        self.save_session(session)?;
        Ok(previous)
    }

    /// 承認を待つ前（アカウントの `tag` とセッションの ID）から、端末のログインの状態が変わっていないことを
    /// 確かめ、今のセッションを返す。
    pub(crate) fn unchanged_session(
        &self,
        tag: &str,
        expected: Option<&str>,
    ) -> anyhow::Result<Option<Session>> {
        let account = self.account()?;
        // 読めない（壊れた）セッションは、無いものとして扱う。
        let previous = self.load_session().ok().flatten();
        anyhow::ensure!(
            account.tag == tag
                && !account.logged_out
                && previous.as_ref().map(|s| s.session_id.as_str()) == expected,
            "承認を待つあいだに、このデバイスのログインの状態が変わりました。もう一度実行してください"
        );
        Ok(previous)
    }

    pub fn save_session(&self, session: &Session) -> anyhow::Result<()> {
        self.write(SESSION, session)
    }

    pub(crate) fn lock_vault_creation(&self) -> anyhow::Result<DirLock> {
        self.lock(VAULT_CREATE_LOCK)
    }

    pub(crate) fn pending_vault_creation(&self) -> anyhow::Result<Option<PendingVaultCreation>> {
        self.read(VAULT_CREATE)
    }

    pub(crate) fn save_pending_vault_creation(
        &self,
        pending: &PendingVaultCreation,
    ) -> anyhow::Result<()> {
        self.write(VAULT_CREATE, pending)
    }

    pub(crate) fn clear_pending_vault_creation(&self) -> anyhow::Result<()> {
        self.remove(VAULT_CREATE).map(drop)
    }

    pub fn load_cache(&self) -> anyhow::Result<Cache> {
        let mut cache: Cache = self.read(CACHE)?.unwrap_or_default();
        if !cache.has_valid_ids() {
            // ID を確かめる前の版が保存したもの。使わずに、次の同期で全件を取り直す。
            return Ok(Cache::default());
        }
        cache.attach_account_encryption();
        Ok(cache)
    }

    pub fn creator_pin(&self) -> anyhow::Result<Option<serk_core::creator::CreatorRegistryPin>> {
        self.read(CREATOR_PIN)
    }

    /// 検証済みの版を記録する。初回の控えは信頼済みの経路から取り込む。
    pub fn creator_pending(
        &self,
    ) -> anyhow::Result<Option<serk_core::creator::CreatorRegistryPin>> {
        self.read(CREATOR_PENDING)
    }

    pub fn save_creator_pending(
        &self,
        pin: &serk_core::creator::CreatorRegistryPin,
    ) -> anyhow::Result<()> {
        let _guard = self.lock(CREATOR_PIN_LOCK)?;
        if let Some(pending) = self.creator_pending()? {
            if pending == *pin {
                return Ok(());
            }
            anyhow::ensure!(
                pending.account_id == pin.account_id
                    && pending.account_key_id != pin.account_key_id,
                "先に保留中の署名鍵一覧の登録を確認してください"
            );
            // 呼び出し元は更新先の Account Key を開いたうえで、サーバの現在の鍵を確認している。
        }
        self.write(CREATOR_PENDING, pin)
    }

    pub fn clear_creator_pending(
        &self,
        pin: &serk_core::creator::CreatorRegistryPin,
    ) -> anyhow::Result<()> {
        let _guard = self.lock(CREATOR_PIN_LOCK)?;
        if self.creator_pending()?.as_ref() == Some(pin) {
            self.remove(CREATOR_PENDING)?;
        }
        Ok(())
    }

    pub fn save_creator_pin(
        &self,
        pin: &serk_core::creator::CreatorRegistryPin,
        trusted_import: bool,
    ) -> anyhow::Result<()> {
        let _guard = self.lock(CREATOR_PIN_LOCK)?;
        match self.creator_pin()? {
            Some(old)
                if old.account_id == pin.account_id && old.account_key_id == pin.account_key_id =>
            {
                anyhow::ensure!(
                    old.version < pin.version || old == *pin,
                    "署名鍵一覧が以前のバージョンに戻されたか、同じバージョンで内容が変わりました"
                );
                if old == *pin {
                    return Ok(());
                }
            }
            _ => anyhow::ensure!(
                trusted_import,
                "署名鍵一覧の確認済みのバージョンがありません"
            ),
        }
        self.write(CREATOR_PIN, pin)
    }

    /// 確認値 `pin` と完全に同じ一覧の写し。無い・壊れている・違う版のものなら `None`。
    ///
    /// 確かめるのはダイジェストだけ。使う前に MAC を確かめる。
    pub(crate) fn creator_registry_copy(
        &self,
        pin: &serk_core::creator::CreatorRegistryPin,
    ) -> Option<serk_core::creator::CreatorRegistry> {
        let copy: serk_core::creator::CreatorRegistry =
            self.read(CREATOR_REGISTRY).ok().flatten()?;
        copy.checkpoint()
            .is_ok_and(|own| own == *pin)
            .then_some(copy)
    }

    /// この Account Key で最後に確かめた一覧の写し。確認値だけを新しく取り込むと、確認値より古いことがある。
    ///
    /// MAC は確かめていない。受け入れを断る向きか、失効を足す向きにだけ使い、署名鍵を足すか版を使うなら、先に MAC を
    /// 確かめる。
    pub(crate) fn last_creator_registry(
        &self,
        account_id: &str,
        account_key_id: &str,
    ) -> Option<serk_core::creator::CreatorRegistry> {
        let copy: serk_core::creator::CreatorRegistry =
            self.read(CREATOR_REGISTRY).ok().flatten()?;
        (copy.account_id == account_id
            && copy.account_key_id == account_key_id
            && copy.checkpoint().is_ok())
        .then_some(copy)
    }

    /// `registry` が確認値と同じ版・同じ内容なら、写しを残す（サーバを復元したあとに登録し直すため。#390）。
    /// 残せなくても、呼び出し元の処理は止めない。
    pub(crate) fn remember_creator_registry(&self, registry: &serk_core::creator::CreatorRegistry) {
        static WARNED: std::sync::Once = std::sync::Once::new();
        let saved = || -> anyhow::Result<()> {
            let _guard = self.lock(CREATOR_PIN_LOCK)?;
            let Some(pin) = self.creator_pin()? else {
                return Ok(());
            };
            // ダイジェストは MAC を含まない。MAC だけが違う写しも、確かめた一覧で書き直す。
            if registry.checkpoint()? != pin
                || self.creator_registry_copy(&pin).as_ref() == Some(registry)
            {
                return Ok(());
            }
            self.write(CREATOR_REGISTRY, registry)
        };
        if let Err(e) = saved() {
            WARNED.call_once(|| {
                eprintln!("警告: 署名鍵一覧の写しを保存できませんでした（{e:#}）");
            });
        }
    }

    /// 登録し終えた一覧を、キャッシュにも入れる（一覧を持つときだけ）。次の同期まで、前の一覧と確認値が
    /// 食い違って、公開鍵ラップの Vault を使えなくなるのを防ぐ。
    pub(crate) fn cache_creator_registry(
        &self,
        registry: &serk_core::creator::CreatorRegistry,
    ) -> anyhow::Result<()> {
        let _guard = self.lock_cache()?;
        let mut cache = self.load_cache()?;
        if cache.creator_registry.as_ref().is_some_and(|cached| {
            cached.account_id == registry.account_id && cached.version < registry.version
        }) {
            cache.creator_registry = Some(registry.clone());
            self.save_cache(&cache)?;
        }
        Ok(())
    }

    pub fn save_cache(&self, cache: &Cache) -> anyhow::Result<()> {
        self.write(CACHE, cache)
    }

    /// 確認済みの版番号（巻き戻しを比べる基準）。読み書きは [`Home::lock_cache`] の中で行う。
    pub fn load_known(&self) -> anyhow::Result<KnownRevisions> {
        Ok(self.read(KNOWN)?.unwrap_or_default())
    }

    /// `known-revisions.json` の中身（バイト列）。無ければ `None`。前回と同じかを比べるため。
    pub fn load_known_raw(&self) -> anyhow::Result<Option<Zeroizing<Vec<u8>>>> {
        let path = self.path(KNOWN);
        output::read_secret_file(&path).with_context(|| format!("{} を読めません", path.display()))
    }

    /// [`Home::load_known_raw`] のバイト列を読む。
    pub fn parse_known(&self, raw: Option<&[u8]>) -> anyhow::Result<KnownRevisions> {
        match raw {
            None => Ok(KnownRevisions::default()),
            Some(bytes) => serde_json::from_slice(bytes)
                .map_err(|_| anyhow::anyhow!("{} の形式が不正です", self.path(KNOWN).display())),
        }
    }

    pub fn save_known(&self, known: &KnownRevisions) -> anyhow::Result<()> {
        self.write(KNOWN, known)
    }

    /// AAD の検証を通った版番号を、確認済みの版番号に足して保存する（同期とは別に）。
    pub fn note_verified(&self, verified: &[Verified]) -> anyhow::Result<()> {
        self.note_verified_all(verified, &[])
    }

    /// アイテムの版番号と Vault の鍵の世代を、確認済みのものに足して保存する。
    pub fn note_verified_all(
        &self,
        items: &[Verified],
        vaults: &[VerifiedVault],
    ) -> anyhow::Result<()> {
        if items.is_empty() && vaults.is_empty() {
            return Ok(());
        }
        let guard = self.lock_cache()?;
        self.note_verified_locked(items, vaults, guard)
    }

    /// [`Home::note_verified_all`] を、`cache.lock` を `wait` まで待って行う。ほかのプロセスが
    /// 同期で持ったままなら、保存せずにエラーを返す（解錠を、ほかの同期の終わりまで待たせないため）。
    pub fn note_verified_all_within(
        &self,
        items: &[Verified],
        vaults: &[VerifiedVault],
        wait: std::time::Duration,
    ) -> anyhow::Result<()> {
        if items.is_empty() && vaults.is_empty() {
            return Ok(());
        }
        let guard = self
            .lock_cache_within(wait)?
            .context("ほかの serk の同期が終わらないので、保存できませんでした")?;
        self.note_verified_locked(items, vaults, guard)
    }

    fn note_verified_locked(
        &self,
        items: &[Verified],
        vaults: &[VerifiedVault],
        _guard: DirLock,
    ) -> anyhow::Result<()> {
        let mut known = self.load_known()?;
        for v in items {
            known.note(v);
        }
        for v in vaults {
            known.note_vault(v);
        }
        self.save_known(&known)
    }

    /// この端末の状態をすべて消す。中身が壊れていても消す。消したファイルの名前と、消せなかった
    /// ファイルの理由を返す（1 つ消せなくても、残りは消す）。
    pub fn purge(&self) -> (Vec<&'static str>, Vec<String>) {
        let mut removed = Vec::new();
        let mut failed = Vec::new();
        // `account.json` を使っているプロセスを待ち、消し終えるまで新しいログインを保存させない。鍵束の
        // ロックは、持ったままほかのロックを取る処理が無いので、このあとに取ってよい。
        let account_guard = if self.path(ACCOUNT_LOCK).exists() {
            self.lock(ACCOUNT_LOCK)
                .map_err(|e| failed.push(format!("{e:#}")))
                .ok()
        } else {
            None
        };
        let keyring_guard = if self.path(KEYRING_LOCK).exists() {
            match self.lock_keyring() {
                Ok(guard) => Some(guard),
                Err(e) => {
                    failed.push(format!("{e:#}"));
                    None
                }
            }
        } else {
            None
        };
        for name in [
            CACHE,
            KNOWN,
            SESSION,
            ACCOUNT,
            SESSION_LOCK,
            CACHE_LOCK,
            CREATOR_PIN,
            CREATOR_PENDING,
            CREATOR_REGISTRY,
            CREATOR_PIN_LOCK,
            VAULT_CREATE,
            VAULT_CREATE_LOCK,
            ACCOUNT_LOCK,
        ] {
            match self.remove(name) {
                Ok(true) => removed.push(name),
                Ok(false) => {}
                Err(e) => failed.push(format!("{e:#}")),
            }
        }
        if let Some(_guard) = keyring_guard {
            match self.remove(KEYRING_LOCK) {
                Ok(true) => removed.push(KEYRING_LOCK),
                Ok(false) => {}
                Err(e) => failed.push(format!("{e:#}")),
            }
        }
        // 空になったフォルダは消す（ほかのファイルを利用者が置いていれば残す）。
        let _ = std::fs::remove_dir(&self.0);
        drop(account_guard);
        (removed, failed)
    }

    /// ファイル出力のディレクトリロックと独立に、鍵束の操作を直列化する。
    #[cfg(target_os = "linux")]
    pub(crate) fn lock_keyring(&self) -> anyhow::Result<DirLock> {
        use std::os::unix::fs::OpenOptionsExt as _;

        let path = self.path(KEYRING_LOCK);
        loop {
            // 既存ファイルは、ファイルシステムが読み取り専用でも flock を取得できる。
            let guard = match std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
                .open(&path)
            {
                Ok(file) => {
                    rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
                        .context("鍵束のロックを取得できません")?;
                    DirLock(Some(file))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.lock_file(KEYRING_LOCK)?
                }
                Err(e) => return Err(e).context("鍵束のロックファイルを開けません"),
            };
            // 消去中に古いファイルを開いて待っていた場合は、現在のファイルを開き直す。
            if self.is_current_lock(KEYRING_LOCK, &guard)? {
                return Ok(guard);
            }
        }
    }

    /// 取ったロックが、今のパスにあるファイルのものか。待つあいだに [`Home::purge`] が消していれば偽。
    #[cfg(target_os = "linux")]
    fn is_current_lock(&self, name: &str, guard: &DirLock) -> anyhow::Result<bool> {
        use std::os::unix::fs::MetadataExt as _;
        let path = self.path(name);
        let locked = guard.0.as_ref().context("ロックがありません")?.metadata()?;
        match std::fs::symlink_metadata(&path) {
            Ok(current) => Ok(current.ino() == locked.ino() && current.dev() == locked.dev()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e).with_context(|| format!("{} を確認できません", path.display())),
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn lock_keyring(&self) -> anyhow::Result<DirLock> {
        Ok(DirLock(None))
    }

    /// プロセス間のロック（`flock`）を取る。戻り値を捨てると外れる。
    ///
    /// - `session.lock`：トークンの取り替えと、`session.json` の削除
    /// - `cache.lock`：キャッシュの読み込みから同期・保存まで
    ///
    /// 同じプロセスでも、別に開いたファイルの `flock` は互いに待つ。両方を取るときは、
    /// いつも `cache.lock` を先に取る（逆の順で取る処理は無い）。
    #[cfg(target_os = "linux")]
    fn lock(&self, name: &str) -> anyhow::Result<DirLock> {
        loop {
            self.ensure_dir()?;
            let guard = self.lock_file(name)?;
            if self.is_current_lock(name, &guard)? {
                return Ok(guard);
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn lock_file(&self, name: &str) -> anyhow::Result<DirLock> {
        use std::os::unix::fs::OpenOptionsExt as _;
        let path = self.path(name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .with_context(|| format!("{} を開けません", path.display()))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)
            .with_context(|| format!("{} をロックできません", path.display()))?;
        Ok(DirLock(Some(file)))
    }

    #[cfg(not(target_os = "linux"))]
    fn lock(&self, _name: &str) -> anyhow::Result<DirLock> {
        Ok(DirLock(None))
    }

    /// [`Home::lock`] を、`wait` まで待って取る。取れなければ `None`（ほかのプロセスが持ったまま）。
    #[cfg(target_os = "linux")]
    fn lock_within(
        &self,
        name: &str,
        wait: std::time::Duration,
    ) -> anyhow::Result<Option<DirLock>> {
        use std::os::unix::fs::OpenOptionsExt as _;
        self.ensure_dir()?;
        let path = self.path(name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .with_context(|| format!("{} を開けません", path.display()))?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => return Ok(Some(DirLock(Some(file)))),
                Err(e) if e == rustix::io::Errno::WOULDBLOCK => {
                    if std::time::Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(e) => {
                    return Err(anyhow::Error::new(e))
                        .with_context(|| format!("{} をロックできません", path.display()));
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn lock_within(
        &self,
        _name: &str,
        _wait: std::time::Duration,
    ) -> anyhow::Result<Option<DirLock>> {
        Ok(Some(DirLock(None)))
    }

    /// [`Home::lock_cache`] を `wait` まで待って取る。
    pub fn lock_cache_within(&self, wait: std::time::Duration) -> anyhow::Result<Option<DirLock>> {
        self.lock_within(CACHE_LOCK, wait)
    }

    /// キャッシュの読み込みから保存までを、ほかのプロセスと直列にするロック。
    pub fn lock_cache(&self) -> anyhow::Result<DirLock> {
        self.lock(CACHE_LOCK)
    }

    /// セッションのロックを取ってから `session.json` を消す（ほかのプロセスのトークンの
    /// 取り替えと重ならないように）。
    pub fn remove_session(&self) -> anyhow::Result<bool> {
        let _guard = self.lock(SESSION_LOCK)?;
        self.remove(SESSION)
    }

    /// ディスクのセッションが `session_id` のものなら消す（セッションのロックの中で比べる）。
    pub fn remove_session_if(&self, session_id: &str) -> anyhow::Result<bool> {
        let _guard = self.lock(SESSION_LOCK)?;
        match self.load_session() {
            Ok(Some(s)) if s.session_id == session_id => self.remove(SESSION),
            Ok(_) => Ok(false),
            // 読めない（壊れた）セッションは、今までどおり消す。
            Err(_) => self.remove(SESSION),
        }
    }
}

/// [`Home::lock_cache`] などのロック。ドロップで外れる。
pub struct DirLock(#[allow(dead_code)] Option<std::fs::File>);

impl crate::api::SessionStore for Home {
    fn lock_session(&self) -> Result<Box<dyn std::any::Any>, String> {
        self.lock(SESSION_LOCK)
            .map(|l| Box::new(l) as Box<dyn std::any::Any>)
            .map_err(|e| format!("{e:#}"))
    }

    fn load_session(&self) -> Result<Option<Session>, String> {
        Home::load_session(self).map_err(|e| format!("{e:#}"))
    }

    fn save_session(&self, session: &Session) -> Result<(), String> {
        Home::save_session(self, session).map_err(|e| format!("{e:#}"))
    }
}

const ACCOUNT: &str = "account.json";
const SESSION: &str = "session.json";
const VAULT_CREATE: &str = "vault-create.json";
const VAULT_CREATE_LOCK: &str = "vault-create.lock";
const CACHE: &str = "cache.json";
const KNOWN: &str = "known-revisions.json";
const CREATOR_PIN: &str = "creator-registry-pin.json";
const CREATOR_PENDING: &str = "creator-registry-pending.json";
/// 確認値と同じ版の、署名鍵一覧の本文（公開鍵と ID と MAC。秘密の値は無い）。
const CREATOR_REGISTRY: &str = "creator-registry.json";
const CREATOR_PIN_LOCK: &str = "creator-registry-pin.lock";
const SESSION_LOCK: &str = "session.lock";
const CACHE_LOCK: &str = "cache.lock";
const ACCOUNT_LOCK: &str = "account.lock";
const KEYRING_LOCK: &str = "keyring.lock";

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

fn default_true() -> bool {
    true
}

/// エージェント連携の設定。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentConfig {
    /// NTFS 上に置いたブリッジ（`serk-wsl-bridge.exe`）の、WSL から見たパス。
    pub bridge: PathBuf,
    /// 利用者のユーザーで動くエージェント（user モード）に、このアカウントの鍵を預けたことがあり、
    /// まだ消したと確かめていないか（#42 より前のアカウントは、記録が無いので `true`）。サービスモードで
    /// 話していても、これが `true` なら、ロックと鍵の削除を user モードのエージェントにも送る。
    /// ログアウトで鍵を消せたら `false` にする。
    #[serde(default = "default_true")]
    pub user_mode_keys: bool,
    /// 既定と違うパイプ名（`\\.\pipe\<名前>`）。無ければブリッジの既定。
    #[serde(default)]
    pub pipe: Option<String>,
    /// エージェントの端末鍵で暗号化した Secret Key（エンベロープ）。
    #[serde(default)]
    pub sealed_secret_key: Option<String>,
    /// エージェントの端末鍵で暗号化した Vault の名前の一覧（エンベロープ）。
    #[serde(default)]
    pub sealed_vault_names: Option<String>,
    /// `sealed_secret_key` と `sealed_vault_names` を、サービス（サービスモード）の端末鍵で封印したか。
    /// `serk agent migrate` を、鍵を預け終えたあとからやり直すときに、サービスの端末鍵を作り直さないため。
    #[serde(default)]
    pub sealed_by_service: bool,
    /// エージェントに Vault Key を預けた Vault と、預けたときの世代・版。
    #[serde(default)]
    pub stored: BTreeMap<String, StoredVault>,
    /// `sealed_vault_names` に高機密の印（`serk:sensitive`）を入れたか（#125）。偽なら、印を足す前の CLI が
    /// 封印した一覧なので、`serk unlock` で預け直して印を入れる。
    #[serde(default)]
    pub sealed_marks: bool,
    /// 利用者が `serk agent forget --vault` で、最後の 1 つの Vault の登録を解除した。`stored` が空でも、
    /// 最初の登録がまだの端末とは違い、登録を求めない（#417）。知らない版が書き直すと落ちるが、偽に戻るだけ。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unregistered_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingVaultCreation {
    pub account: serk_core::vault_creation::CreatorServiceAccount,
    /// 作成の要求の ID（再開の目印）。前の版の控えでは、Vault の ID と同じ値。
    #[serde(alias = "id")]
    pub request_id: String,
    pub request_digest: String,
    pub server_generation: Option<i64>,
    /// サービスが作った下書き。Vault の ID もここに入る。サーバに送る前に控える。
    pub draft: Option<serk_core::vault_creation::CreatedVault>,
}

impl PendingVaultCreation {
    /// サービスが決めた Vault の ID。下書きを受け取る前は `None`。
    pub fn vault_id(&self) -> Option<&str> {
        self.draft.as_ref().map(|draft| draft.id.as_str())
    }
}

/// エージェントに鍵を預けたときの Vault の世代（作り直すと変わる）・鍵の世代（ローテーションで
/// 変わる）・版・名前の暗号文のダイジェスト（名前を変えると変わる）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredVault {
    pub generation: i64,
    #[serde(default)]
    pub key_epoch: i64,
    pub version: i64,
    /// 預けたときの `encrypted_metadata` の SHA-256（先頭 16 バイトの 16 進）。無ければ（古い設定）
    /// `version` で比べる。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<String>,
    /// 鍵を預けた時点の名前と高機密の印を封印済みの一覧で確認できない。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub metadata_unverified: bool,
    /// WebUI から預けた鍵は Chrome 拡張の解錠用の名前空間と分ける。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub web_deposited: bool,
    /// 預託時に検証した公開鍵ラップの識別情報と暗号文のダイジェスト。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_wrap: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_checkpoint: Option<serk_core::creator::CreatorRegistryPin>,
    /// どのサーバのどのアカウントの鍵として預けたか（[`ServerAccount::slot`]。#368）。無ければ、サーバと
    /// アカウントを鍵の ID に入れる前の版で預けた鍵で、今の ID では見つからない。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// `scope` が、この端末の設定のサーバとアカウントのものか。`account.json` を読むたびに確かめる
    /// （[`Account::check_stored_scopes`]）。
    #[serde(skip)]
    pub in_scope: bool,
}

/// `encrypted_metadata` のダイジェスト（[`StoredVault::metadata`]）。
fn metadata_digest(encrypted_metadata: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::new()
        .chain_update(b"serk/v1/agent-vault-metadata")
        .chain_update(encrypted_metadata.as_bytes())
        .finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn public_wrap_digest(v: &CachedVault) -> Option<String> {
    use sha2::Digest as _;

    if v.wrapping.is_symmetric() {
        return None;
    }
    let mut hash = sha2::Sha256::new();
    for field in [
        v.wrapping.key_wrap_kind.as_deref(),
        v.account_key_id.as_deref(),
        v.wrapping.recipient_key_id.as_deref(),
        Some(v.wrapped_key.as_str()),
    ] {
        hash.update([u8::from(field.is_some())]);
        let bytes = field.unwrap_or_default().as_bytes();
        hash.update((bytes.len() as u64).to_be_bytes());
        hash.update(bytes);
    }
    hash.update(
        v.wrapping
            .recipient_key_generation
            .unwrap_or_default()
            .to_be_bytes(),
    );
    Some(hash.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn registry_checkpoint(v: &CachedVault) -> Option<serk_core::creator::CreatorRegistryPin> {
    v.creator_registry
        .as_ref()
        .and_then(|registry| registry.checkpoint().ok())
}

/// 控えの鍵と、同期した Vault の鍵の関係（[`StoredVault::key_match`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMatch {
    Same,
    /// ラップは 1 バイトも変わらず、署名鍵の一覧だけが新しい版になった。新しい一覧で署名が有効だと
    /// 確かめ、この鍵で名前を復号できるまでは使わない（ほかの端末の登録と失効のどちらでも起きる）。
    NewerRegistry,
    /// 作り直し・ローテーション・一覧の巻き戻し・同じ版で中身の違う一覧。
    Changed,
}

impl StoredVault {
    /// `account` のサーバとアカウントの鍵として預けた `v`。
    pub fn of(v: &CachedVault, account: &ServerAccount) -> Self {
        Self {
            generation: v.generation,
            key_epoch: v.key_epoch,
            version: v.version,
            metadata: Some(metadata_digest(&v.encrypted_metadata)),
            metadata_unverified: false,
            web_deposited: false,
            public_wrap: public_wrap_digest(v),
            creator_checkpoint: registry_checkpoint(v),
            scope: Some(account.slot().to_owned()),
            in_scope: true,
        }
    }

    pub fn without_verified_metadata(v: &CachedVault, account: &ServerAccount) -> Self {
        Self {
            metadata_unverified: true,
            web_deposited: true,
            ..Self::of(v, account)
        }
    }

    pub fn has_confirmed_metadata(&self, v: &CachedVault) -> bool {
        !self.metadata_unverified && self.matches(v)
    }

    /// 今の名前と印を、この Vault の鍵で確かめたあとの控え。
    ///
    /// 鍵の預け方（`web_deposited`・`public_wrap`）は変えない。呼び出し側は、[`Self::key_match`] が
    /// [`KeyMatch::Changed`] でない控えと、復号できた `v` だけを渡す。
    pub fn confirmed(&self, v: &CachedVault) -> Self {
        Self {
            version: v.version,
            metadata: Some(metadata_digest(&v.encrypted_metadata)),
            metadata_unverified: false,
            creator_checkpoint: registry_checkpoint(v),
            ..self.clone()
        }
    }

    /// 預けた鍵が、この Vault の今の鍵か（作り直されておらず、ローテーションもされていない）。
    pub fn same_key(&self, v: &CachedVault) -> bool {
        self.key_match(v) == KeyMatch::Same
    }

    /// 預けた鍵と、この Vault の今の鍵を比べる。別のサーバかアカウントのものとして預けた鍵と、前の形の ID で
    /// 預けた鍵は、今の ID では見つからないので、違う鍵とみなす。
    pub fn key_match(&self, v: &CachedVault) -> KeyMatch {
        if self.in_scope {
            self.wrap_match(v)
        } else {
            KeyMatch::Changed
        }
    }

    /// 預けた ID の形によらず、同じ鍵の、`v` より新しい名前を確かめてあるか（サーバが古い名前を返した疑い）。
    pub fn is_newer_than(&self, v: &CachedVault) -> bool {
        self.wrap_match(v) == KeyMatch::Same && self.version > v.version && !self.same_metadata(v)
    }

    fn wrap_match(&self, v: &CachedVault) -> KeyMatch {
        if self.generation != v.generation
            || self.key_epoch != v.key_epoch
            || self.public_wrap != public_wrap_digest(v)
        {
            return KeyMatch::Changed;
        }
        let current = registry_checkpoint(v);
        if self.creator_checkpoint == current {
            return KeyMatch::Same;
        }
        match (&self.creator_checkpoint, &current) {
            (Some(old), Some(new))
                if old.account_id == new.account_id
                    && old.account_key_id == new.account_key_id
                    && old.version < new.version =>
            {
                KeyMatch::NewerRegistry
            }
            _ => KeyMatch::Changed,
        }
    }

    /// 預けた鍵と名前が、この Vault の今のものか（作り直されておらず、鍵も名前も変わっていない）。
    ///
    /// `version` だけが進んだ Vault（第 2 段の切り替えでラップだけを置き換えた。ADR 0012 の 6 節）は、
    /// 鍵も名前も変わらないので、預け直しを求めない。名前の暗号文で比べ、ダイジェストの無い
    /// 古い設定だけは `version` で比べる。
    pub fn matches(&self, v: &CachedVault) -> bool {
        self.same_key(v) && self.same_metadata(v)
    }

    fn same_metadata(&self, v: &CachedVault) -> bool {
        match &self.metadata {
            Some(d) => *d == metadata_digest(&v.encrypted_metadata),
            None => self.version == v.version,
        }
    }
}

impl AgentConfig {
    /// エージェントに預けた鍵か名前が古い（まだ預けていない、作り直された、鍵や名前が変わった）Vault。
    /// パスワードで預け直せるもの（対称ラップ）だけを返す。
    ///
    /// サービスでは、この端末で使う Vault だけを選んで預けられるので、控えの無い Vault は数えない
    /// （[`Self::unregistered_vaults`]）。控えがあれば、鍵が使えなくなっていても数える。
    pub fn stale_vaults<'a>(&self, cache: &'a Cache) -> Vec<&'a str> {
        cache
            .vaults
            .values()
            .filter(|v| v.wrapping.is_symmetric())
            .filter(|v| match self.stored.get(&v.id) {
                Some(stored) => !stored.matches(v),
                None => !self.selects_vaults(),
            })
            .map(|v| v.id.as_str())
            .collect()
    }

    /// 使う Vault を選んで預けた端末か。控えが 1 つも無ければ、利用者がすべての登録を解除したときを除いて、
    /// 最初の登録がまだ済んでいない。
    pub fn selects_vaults(&self) -> bool {
        self.sealed_by_service && (!self.stored.is_empty() || self.unregistered_all)
    }

    /// パスワードで鍵を預け直すときに、この Vault も預けるか。使う Vault を選んだ端末では、控えのあるものだけ。
    pub fn registers(&self, vault_id: &str) -> bool {
        !self.selects_vaults() || self.stored.contains_key(vault_id)
    }

    /// Vault の登録を解除する（控えを消す）。
    pub fn unregister(&mut self, vault_id: &str) {
        if self.stored.remove(vault_id).is_some() && self.stored.is_empty() {
            self.unregistered_all = true;
        }
    }

    /// 預けた鍵は使えるが、今の名前と印を確かめていない Vault。
    pub fn unconfirmed_vaults(&self, cache: &Cache) -> Vec<String> {
        cache
            .vaults
            .values()
            .filter(|v| {
                self.stored.get(&v.id).is_some_and(|s| {
                    s.key_match(v) != KeyMatch::Changed && !s.has_confirmed_metadata(v)
                })
            })
            .map(|v| v.id.clone())
            .collect()
    }

    /// 控えがあるのに `cache` に無く、サーバで削除されたとも確認できない Vault。
    ///
    /// 控えの版まで同期していないキャッシュ（同期に成功していない、作成のあとの同期に失敗した）では、
    /// まだ取り込んでいないだけのことがある。控えの版まで同期していて無ければ、サーバで削除されている。
    pub fn unsynced_vaults(&self, cache: &Cache) -> Vec<&str> {
        self.stored
            .iter()
            .filter(|(id, stored)| !cache.vaults.contains_key(*id) && stored.version > cache.cursor)
            .map(|(id, _)| id.as_str())
            .collect()
    }

    /// この端末では使わないとみなす、一度も鍵を預けていない Vault（対称ラップ）。
    pub fn unregistered_vaults<'a>(&self, cache: &'a Cache) -> Vec<&'a str> {
        cache
            .vaults
            .values()
            .filter(|v| {
                v.wrapping.is_symmetric()
                    && self.selects_vaults()
                    && !self.stored.contains_key(&v.id)
            })
            .map(|v| v.id.as_str())
            .collect()
    }

    /// 使える鍵を預けていない Vault（まだ預けていない、作り直された、鍵が変わった）。
    pub fn undeposited_vaults<'a>(&self, cache: &'a Cache) -> Vec<&'a str> {
        cache
            .vaults
            .values()
            .filter(|v| {
                self.stored
                    .get(&v.id)
                    .is_none_or(|s| s.key_match(v) == KeyMatch::Changed)
            })
            .map(|v| v.id.as_str())
            .collect()
    }

    /// [`Self::undeposited_vaults`] のうち、パスワードでは預けられない Vault（公開鍵ラップ）。
    pub fn undeposited_created_vaults<'a>(&self, cache: &'a Cache) -> Vec<&'a str> {
        self.undeposited_vaults(cache)
            .into_iter()
            .filter(|id| !cache.vaults[*id].wrapping.is_symmetric())
            .collect()
    }

    /// どのエージェントにも鍵を預けていない。
    pub fn has_no_keys(&self) -> bool {
        self.stored.is_empty()
            && self.sealed_secret_key.is_none()
            && self.sealed_vault_names.is_none()
    }

    /// 控えが、Windows Hello で作った Vault のものだけか。`sealed_by_service` を立て忘れた端末の候補で、
    /// 立てる前に、鍵がすべてサービスにあることも確かめる。
    pub fn only_created_vaults(&self) -> bool {
        !self.stored.is_empty()
            && self.sealed_secret_key.is_none()
            && self.sealed_vault_names.is_none()
            && self
                .stored
                .values()
                .all(|s| s.public_wrap.is_some() && !s.web_deposited)
    }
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
    /// `serk logout` した。ログインし直すまで解錠しない（エージェントには鍵を消すコマンドが
    /// 無く、預けた鍵が残るため、この印で止める）。
    #[serde(default)]
    pub logged_out: bool,
    /// WebUI でログインを承認した端末。セッションの期限切れ後も解錠でパスワードを求めない。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub approval_login: bool,
    /// サーバがコミットした、世代ごとの第 2 段のパラメータ（ADR 0012 の 6-1）。ディスクのキャッシュを
    /// 開くのに要る世代と、サーバの今の世代を含む。空なら、v1（世代 0、第 2 段なし）だけとみなす
    /// （第 2 段を知らない版が書いた `account.json`）。
    #[serde(default)]
    pub kdf_known: Vec<KnownMasterKdf>,
    /// 自分が送った（送ろうとしている）、まだコミットを確かめていない切り替えの候補。
    #[serde(default)]
    pub kdf_candidate: Option<KdfCandidate>,
    /// `serk agent set-policy --from-marks` で、高機密の印から作って適用したポリシーの控え（#125）。
    /// 印とポリシーのずれを `serk agent status` で知らせるのに使う。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_marks: Option<PolicyMarks>,
    /// サーバのアカウントの ID（`GET /account` の `account_id`、ADR 0016 の 3-3）。オンラインで解錠
    /// したときに控え、違う ID が返ったら同期を止める。`GET /account` の無いサーバでは `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    /// Account Key の作り直し（ADR 0019）で、確定を送った保留の Account Key の ID。確定の応答も、その
    /// あとの状態の取り直しも届かなかったとき、次の実行でこの ID が今の Account Key なら、作り直しを
    /// 始め直さずに、同期と手元の鍵の更新だけを済ませる。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finalizing_account_key_id: Option<String>,
    /// 捨てた Account Key の ID（作り直しで今でなくなったもの、取りやめた・始め直した保留のもの）。サーバが
    /// 出し直しても、今の・保留の Account Key として受け付けない（巻き戻しを見分けるため）。世代を片付けても
    /// 消さない。ID は秘密ではない。
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub discarded_account_key_ids: BTreeSet<String>,
    /// この端末で知らせた、復旧キーでの再設定の時刻（`GET /account` の `recovery_used_at`、ADR 0018 の 6）。
    /// アカウントの ID ごと。同じ知らせを繰り返さない。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub recovery_notified: BTreeMap<String, i64>,
}

/// [`Account::discarded_account_key_ids`] の数の上限。作り直し 1 回で多くて 2 つ増える。超えるときは古いものを
/// 消さず、取り込みを断る（消すと、その ID の出し直しを見分けられなくなる）。
pub const MAX_DISCARDED_ACCOUNT_KEYS: usize = 4096;

/// 高機密の印から作って適用したポリシーの控え（[`Account::policy_marks`]）。
///
/// サービスのポリシーは利用者から読めない（ADR 0011 の 2）ので、適用した版番号と、そのポリシーで
/// 毎回の承認になる、このアカウントの Vault を控えておき、サービスの版番号と今の印に照らす。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyMarks {
    /// 対象 Vault の強化だけを確認した控え。ほかの Vault のポリシーは分からない。
    #[serde(default)]
    pub partial: bool,
    /// 個別設定を持たず、既定の都度承認を継承していることをサービスが確認した Vault。
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub inherited_prompt: BTreeSet<String>,
    /// サービスが適用した版番号。
    pub version: u64,
    /// このアカウントの Vault のうち、ポリシーの `vaults` で毎回の承認（`require_prompt_every_time: true`）に
    /// したもの。
    pub prompt: BTreeSet<String>,
    /// このアカウントの Vault のうち、ポリシーの `vaults` で毎回の承認にしないとしたもの。
    pub no_prompt: BTreeSet<String>,
    /// `default_vault` が毎回の承認か（`vaults` に無い Vault に当たる）。
    pub default_prompt: bool,
}

impl PolicyMarks {
    /// 控えた版のポリシーで、この Vault を毎回の承認にしたか。
    pub fn prompts(&self, vault_id: &str) -> bool {
        self.prompt.contains(vault_id)
            || self.inherited_prompt.contains(vault_id)
            || (self.default_prompt && !self.no_prompt.contains(vault_id))
    }
}

/// 第 2 段のパラメータ（`/account/master-kdf` の応答と同じ形。ソルトは base64url の 16 バイト）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasterKdfDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

impl MasterKdfDto {
    pub fn cost(&self) -> serk_core::KdfCost {
        serk_core::KdfCost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }
}

/// 1 つの世代の、サーバがコミットした第 2 段のパラメータと鍵の階層（ADR 0012 の 6-1、ADR 0017 の 1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownMasterKdf {
    /// Master Key の世代（`users.master_key_generation`）。
    pub generation: i64,
    /// 第 2 段のパラメータ。`None` なら v1（第 2 段なし）。
    #[serde(default)]
    pub master_kdf: Option<MasterKdfDto>,
    /// 鍵の階層の版（1 = Master Key が Vault Key を直接ラップ、2 = Account Key を挟む）。欄の無い
    /// 古い `account.json` は 1 として読む。
    #[serde(default = "hierarchy_v1", skip_serializing_if = "is_hierarchy_v1")]
    pub key_hierarchy: i64,
    /// 版 2：Account Key の ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_key_id: Option<String>,
    /// 版 2：この世代の Master Key で包んだ Account Key（エンベロープ）。オフラインでもキャッシュの
    /// Vault Key を開けるよう、同じ世代のキャッシュと組で控える（ADR 0017 の 1「端末の手元の控え」）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_account_key: Option<String>,
    /// 版 2 で Account Key の作り直しの途中（ADR 0019 の 8）：保留の Account Key の ID。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_account_key_id: Option<String>,
    /// 保留の Account Key を、この世代の Master Key で包んだもの。保留の ID でラップした Vault を
    /// キャッシュに入れる前に控える（オフラインでもその Vault を開けるように）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_wrapped_account_key: Option<String>,
    /// 取りやめ・始め直しで消えた保留の Account Key のうち、手元のキャッシュの Vault がまだその ID で
    /// ラップしてあるもの。削除を当てた新しいキャッシュを保存して、要らなくなったら消す
    /// （[`crate::masterkdf::prune_retired`]）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_account_keys: Vec<RetiredAccountKey>,
}

/// 消えた保留の Account Key の控え（[`KnownMasterKdf::retired_account_keys`]）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetiredAccountKey {
    pub id: String,
    /// その世代の Master Key で包んだもの。
    pub wrapped: String,
}

fn hierarchy_v1() -> i64 {
    1
}

fn is_hierarchy_v1(v: &i64) -> bool {
    *v == 1
}

/// 版 2 の世代の Account Key の控え（[`KnownMasterKdf::account_key`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownAccountKey<'a> {
    pub id: &'a str,
    pub wrapped: &'a str,
}

impl KnownMasterKdf {
    /// 版 1 の世代。
    pub fn v1(generation: i64, master_kdf: Option<MasterKdfDto>) -> Self {
        Self {
            generation,
            master_kdf,
            key_hierarchy: 1,
            account_key_id: None,
            wrapped_account_key: None,
            pending_account_key_id: None,
            pending_wrapped_account_key: None,
            retired_account_keys: Vec::new(),
        }
    }

    /// 版 2 の世代（`wrapped_account_key` はこの世代の Master Key で包んだ Account Key）。
    pub fn v2(
        generation: i64,
        master_kdf: MasterKdfDto,
        account_key_id: String,
        wrapped_account_key: String,
    ) -> Self {
        Self {
            generation,
            master_kdf: Some(master_kdf),
            key_hierarchy: 2,
            account_key_id: Some(account_key_id),
            wrapped_account_key: Some(wrapped_account_key),
            pending_account_key_id: None,
            pending_wrapped_account_key: None,
            retired_account_keys: Vec::new(),
        }
    }

    /// 保留の Account Key（作り直しの途中）を付ける。
    pub fn with_pending(mut self, pending: Option<(String, String)>) -> Self {
        (
            self.pending_account_key_id,
            self.pending_wrapped_account_key,
        ) = match pending {
            Some((id, wrapped)) => (Some(id), Some(wrapped)),
            None => (None, None),
        };
        self
    }

    /// 版 2 なら、Account Key の ID と包んだ Account Key。版 1 なら `None`。欄の組が合わない
    /// （版 2 なのに ID かラップが無い、版 1 なのにある、版が 1・2 以外、版 2 なのに第 2 段が無い）
    /// ときはエラー。
    pub fn account_key(&self) -> anyhow::Result<Option<KnownAccountKey<'_>>> {
        let bad = || {
            anyhow::anyhow!(
                "account.json の世代 {} の鍵の階層の控えが不正です。`serk login` をやり直してください",
                self.generation
            )
        };
        match (
            self.key_hierarchy,
            self.account_key_id.as_deref(),
            self.wrapped_account_key.as_deref(),
        ) {
            (1, None, None) => Ok(None),
            (2, Some(id), Some(wrapped)) if self.master_kdf.is_some() => {
                Ok(Some(KnownAccountKey { id, wrapped }))
            }
            _ => Err(bad()),
        }
    }

    /// 作り直しの途中なら、保留の Account Key の ID と包んだもの。欄の組が合わない（片方だけ、版 1 に
    /// ある、今の ID と同じ）ときはエラー。
    pub fn pending_account_key(&self) -> anyhow::Result<Option<KnownAccountKey<'_>>> {
        let current = self.account_key()?;
        match (
            self.pending_account_key_id.as_deref(),
            self.pending_wrapped_account_key.as_deref(),
        ) {
            (None, None) => Ok(None),
            (Some(id), Some(wrapped)) if current.is_some_and(|c| c.id != id) => {
                Ok(Some(KnownAccountKey { id, wrapped }))
            }
            _ => Err(anyhow::anyhow!(
                "account.json の世代 {} の保留のアカウントの鍵の控えが不正です。`serk login` をやり直してください",
                self.generation
            )),
        }
    }

    /// この世代で Vault Key を包む Account Key の ID（今と保留）。消えた保留の鍵の控え
    /// （`retired_account_keys`）は含めない（オフラインで手元のキャッシュを開くためだけに使い、同期で
    /// 受け取る Vault には当てない）。
    pub fn account_key_ids(&self) -> impl Iterator<Item = &str> {
        self.account_key_id
            .as_deref()
            .into_iter()
            .chain(self.pending_account_key_id.as_deref())
    }
}

/// 切り替えの候補。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfCandidate {
    /// 切り替えを送ったときの世代（コミットされれば、新しい世代はこれに 1 を足したもの）。
    pub expected_generation: i64,
    pub master_kdf: MasterKdfDto,
    /// 鍵の階層の版 2（版 2 への切り替え・版 2 のパスワードの変更と第 2 段の切り替え）：候補の Master Key で
    /// 包んだ Account Key の ID。応答が届かなくても、オフラインで候補の Master Key から Account Key を開く。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_key_id: Option<String>,
    /// 候補の Master Key で包んだ Account Key。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wrapped_account_key: Option<String>,
}

impl KdfCandidate {
    /// 版 1 の候補（Account Key を包まない）。
    pub fn v1(expected_generation: i64, master_kdf: MasterKdfDto) -> Self {
        Self {
            expected_generation,
            master_kdf,
            account_key_id: None,
            wrapped_account_key: None,
        }
    }

    /// 版 2 の候補（`account_key` は候補の Master Key で包んだ Account Key）。
    pub fn with_account_key(mut self, account_key: Option<&crate::api::AccountKeyRewrap>) -> Self {
        if let Some(a) = account_key {
            self.account_key_id = Some(a.account_key_id.clone());
            self.wrapped_account_key = Some(a.wrapped_account_key.clone());
        }
        self
    }

    /// 候補の Account Key の控え。
    pub fn account_key(&self) -> Option<KnownAccountKey<'_>> {
        Some(KnownAccountKey {
            id: self.account_key_id.as_deref()?,
            wrapped: self.wrapped_account_key.as_deref()?,
        })
    }
}

impl Account {
    /// サーバの origin とアカウントの ID の組。ID を控えていなければ `None`。
    pub fn server_account(&self) -> Option<ServerAccount> {
        ServerAccount::from_server(&self.server, self.account_id.as_deref()?).ok()
    }

    /// アカウントの ID を控え、預けた鍵の控えがそのアカウントのものかを確かめ直す。
    pub fn set_account_id(&mut self, id: String) {
        self.account_id = Some(id);
        self.check_stored_scopes();
    }

    /// 預けた鍵の控えが、今のサーバとアカウントのものかを確かめる。
    fn check_stored_scopes(&mut self) {
        let account = self.server_account();
        let slot = account.as_ref().map(ServerAccount::slot);
        for stored in self.agent.iter_mut().flat_map(|a| a.stored.values_mut()) {
            stored.in_scope = slot.is_some() && stored.scope.as_deref() == slot;
        }
    }

    /// 捨てた Account Key の ID に足す（[`MAX_DISCARDED_ACCOUNT_KEYS`] を超えるならエラー）。
    pub fn discard_account_key(&mut self, id: &str) -> anyhow::Result<()> {
        if self.discarded_account_key_ids.contains(id) {
            return Ok(());
        }
        anyhow::ensure!(
            self.discarded_account_key_ids.len() < MAX_DISCARDED_ACCOUNT_KEYS,
            "破棄したアカウントの鍵の控えが上限（{MAX_DISCARDED_ACCOUNT_KEYS} 個）に達しました。`serk purge` のあと `serk login` し直してください"
        );
        self.discarded_account_key_ids.insert(id.to_owned());
        Ok(())
    }

    /// 第 2 段の世代を、新しい順に返す。`kdf_known` が空なら v1（世代 0）だけ。
    pub fn known_generations(&self) -> Vec<KnownMasterKdf> {
        let mut known = self.kdf_known.clone();
        if known.is_empty() {
            known.push(KnownMasterKdf::v1(0, None));
        }
        known.sort_by_key(|a| std::cmp::Reverse(a.generation));
        known.dedup_by_key(|k| k.generation);
        known
    }

    /// 最も新しい、サーバがコミットした世代。
    pub fn newest_known(&self) -> KnownMasterKdf {
        self.known_generations().swap_remove(0)
    }

    /// ログアウトしていれば、解錠や復号の前に止める。
    pub fn ensure_logged_in(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.logged_out,
            "ログアウトしています。`serk login` でログインし直してください"
        );
        Ok(())
    }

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
    /// 鍵の世代（ADR 0013）。世代の無かったころのキャッシュは 0 になり、鍵を取り出せない
    /// （古い形式は移行しない）。
    #[serde(default)]
    pub key_epoch: i64,
    pub version: i64,
    pub sync_cursor: i64,
    /// 鍵の階層の版 2：Vault Key をラップした Account Key の ID（ADR 0019 の 1）。作り直しのあいだは、
    /// 今か保留の Account Key のどちらでラップしたかを、この ID で選ぶ。版 1 なら `None`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_key_id: Option<String>,
    #[serde(flatten)]
    pub wrapping: VaultWrapping,
    #[serde(skip)]
    pub(crate) account_encryption: Option<std::sync::Arc<AccountEncryptionState>>,
    #[serde(skip)]
    pub(crate) creator_registry: Option<std::sync::Arc<serk_core::creator::CreatorRegistry>>,
}

/// Vault Key の公開鍵ラップの識別情報。従来のサーバとキャッシュにはこの欄が無い。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultWrapping {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_wrap_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_key_generation: Option<u64>,
}

impl VaultWrapping {
    pub fn is_symmetric(&self) -> bool {
        matches!(self.key_wrap_kind.as_deref(), None | Some("symmetric"))
            && self.recipient_key_id.is_none()
            && self.recipient_key_generation.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEncryptionState {
    pub account_id: String,
    pub last_generation: u64,
    pub key: Option<AccountEncryptionKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEncryptionKey {
    pub account_key_id: String,
    pub key_id: String,
    pub generation: u64,
    pub public_key: String,
    pub wrapped_private_key: String,
    pub public_key_mac: String,
}

impl AccountEncryptionState {
    pub fn recipient_for(&self, vault: &CachedVault) -> Option<&AccountEncryptionKey> {
        let key = self.key.as_ref()?;
        (vault.wrapping.key_wrap_kind.as_deref() == Some("hpke")
            && vault.account_key_id.as_deref() == Some(key.account_key_id.as_str())
            && vault.wrapping.recipient_key_id.as_deref() == Some(key.key_id.as_str())
            && key.generation > 0
            && vault.wrapping.recipient_key_generation == Some(key.generation)
            && self.last_generation == key.generation)
            .then_some(key)
    }
}

/// キャッシュしたアイテム（暗号文のまま）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedItem {
    pub id: String,
    pub vault_id: String,
    pub encrypted_payload: String,
    pub version: i64,
    /// 中身の版番号（AAD に入っている番号）。版番号の無かったころのキャッシュは 0 になり、
    /// 復号できない（古い形式は移行しない）。
    #[serde(default)]
    pub revision: i64,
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
    /// 公開鍵レコードは Vault・カーソルと同じファイルに保存する。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_encryption: Option<AccountEncryptionState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator_registry: Option<serk_core::creator::CreatorRegistry>,
    pub vaults: BTreeMap<String, CachedVault>,
    /// Vault の ID ごとのアイテム。
    pub items: BTreeMap<String, BTreeMap<String, CachedItem>>,
}

/// サーバから受け取ってよい ID（Vault・アイテムなど）の形か。サーバが作成のときに受け付ける形と同じ
/// （1〜128 文字の英数字・`-`・`_`。`-` で始まるものを含む）。
pub(crate) fn is_server_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

impl Cache {
    fn has_valid_ids(&self) -> bool {
        self.vaults.iter().all(|(id, vault)| {
            is_server_id(id)
                && *id == vault.id
                && vault.account_key_id.as_deref().is_none_or(is_server_id)
        }) && self.items.iter().all(|(vault, items)| {
            is_server_id(vault)
                && items
                    .iter()
                    .all(|(id, item)| is_server_id(id) && *id == item.id && *vault == item.vault_id)
        })
    }
}

/// 画面に出す名前から、端末の表示を書き換えられる制御文字を除く。
pub(crate) fn printable(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).collect()
}

/// AAD の検証を通ったアイテムの版番号（復号できた、または自分が書いた）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub vault_id: String,
    pub item_id: String,
    /// 中身の版番号（`revision`）。
    pub revision: i64,
    /// そのときのアイテムの `version`（同期の変更番号）。
    pub seq: i64,
}

/// 確認済みの版番号の 1 件。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Known {
    /// AAD の検証を通った版番号の最大値。
    pub revision: i64,
    /// その版番号を確認したときの `version`（同期の変更番号）の最大値。これより前の削除の記録では
    /// 基準を消さない（完全削除して作り直したあとの版番号を、作り直す前の削除の記録で消さないため）。
    pub seq: i64,
}

/// AAD の検証を通った Vault の鍵の世代（ラップ済み鍵を取り出せた）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVault {
    pub vault_id: String,
    pub key_epoch: i64,
    /// そのときの Vault の `version`。
    pub seq: i64,
}

/// `known-revisions.json`：巻き戻しを比べる基準（ADR 0006 の 2.1）。
///
/// キャッシュ（`cache.json`）とは別に持つ。410 の全件再同期とログインし直しでは消さない。
/// AAD の検証を通った版番号（復号できたもの・自分が書いたもの）だけで進め、サーバが申告した
/// だけの版番号では進めない。消すのは、確認したあとの削除の記録を当てたときだけ。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownRevisions {
    /// Vault の ID → アイテムの ID。
    pub items: BTreeMap<String, BTreeMap<String, Known>>,
    /// Vault の ID → 確認済みの鍵の世代（`revision` に鍵の世代を入れる。ADR 0013）。
    #[serde(default)]
    pub vaults: BTreeMap<String, Known>,
}

impl KnownRevisions {
    pub fn get(&self, vault_id: &str, item_id: &str) -> Option<Known> {
        self.items.get(vault_id)?.get(item_id).copied()
    }

    pub fn note(&mut self, v: &Verified) {
        let known = self
            .items
            .entry(v.vault_id.clone())
            .or_default()
            .entry(v.item_id.clone())
            .or_insert(Known {
                revision: v.revision,
                seq: v.seq,
            });
        known.revision = known.revision.max(v.revision);
        known.seq = known.seq.max(v.seq);
    }

    pub fn vault_epoch(&self, vault_id: &str) -> Option<Known> {
        self.vaults.get(vault_id).copied()
    }

    pub fn note_vault(&mut self, v: &VerifiedVault) {
        let known = self.vaults.entry(v.vault_id.clone()).or_insert(Known {
            revision: v.key_epoch,
            seq: v.seq,
        });
        known.revision = known.revision.max(v.key_epoch);
        known.seq = known.seq.max(v.seq);
    }

    /// 削除の記録（`change_seq`）を当てる。`item_id` が無ければ Vault ごと。確認したのが
    /// 削除より前のものだけを消す。
    pub fn forget(&mut self, vault_id: &str, item_id: Option<&str>, change_seq: i64) {
        if item_id.is_none()
            && self
                .vaults
                .get(vault_id)
                .is_some_and(|k| k.seq < change_seq)
        {
            self.vaults.remove(vault_id);
        }
        let Some(items) = self.items.get_mut(vault_id) else {
            return;
        };
        match item_id {
            None => items.retain(|_, k| k.seq >= change_seq),
            Some(id) => {
                if items.get(id).is_some_and(|k| k.seq < change_seq) {
                    items.remove(id);
                }
            }
        }
        if items.is_empty() {
            self.items.remove(vault_id);
        }
    }
}

impl Cache {
    pub(crate) fn attach_account_encryption(&mut self) {
        let record = self.account_encryption.clone().map(std::sync::Arc::new);
        let creator_registry = self.creator_registry.clone().map(std::sync::Arc::new);
        for vault in self.vaults.values_mut() {
            if vault.wrapping.is_symmetric() {
                vault.account_encryption = None;
                vault.creator_registry = None;
            } else {
                vault.account_encryption = record.clone();
                vault.creator_registry = creator_registry.clone();
            }
        }
    }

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

    /// 削除の記録を当てる（`item_id` が無ければ Vault ごと）。
    pub fn remove(&mut self, vault_id: &str, item_id: Option<&str>) {
        match item_id {
            None => {
                self.vaults.remove(vault_id);
                self.items.remove(vault_id);
            }
            Some(item_id) => {
                if let Some(items) = self.items.get_mut(vault_id) {
                    items.remove(item_id);
                }
            }
        }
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
            revision: 2,
            created_at: 1,
            updated_at: 2,
            deleted_at: None,
        });
        home.save_cache(&cache).unwrap();
        assert_eq!(home.load_cache().unwrap(), cache);
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(home.dir()), 0o700);
        assert_eq!(mode(&home.dir().join("cache.json")), 0o600);

        assert_eq!(home.purge(), (vec!["cache.json"], vec![]));
        assert!(!home.dir().exists());
    }

    /// `serk purge` は、ほかのプロセスが `account.json` のロックを持つあいだは、それを消さない（#383）。
    #[cfg(target_os = "linux")]
    #[test]
    fn purge_waits_for_the_account_lock() {
        let dir = crate::testing::TempDir::new();
        let home = Home::new(dir.path().join("home"));
        home.ensure_dir().unwrap();
        let guard = home.lock(ACCOUNT_LOCK).unwrap();
        home.write(ACCOUNT, &"kept").unwrap();
        std::thread::scope(|scope| {
            let purge = scope.spawn(|| home.purge());
            std::thread::sleep(std::time::Duration::from_millis(300));
            let kept = home.path(ACCOUNT).exists() && home.path(ACCOUNT_LOCK).exists();
            drop(guard);
            let (_, failed) = purge.join().unwrap();
            assert!(kept, "ロックを待たずに消した");
            assert_eq!(failed, [""; 0]);
        });
        assert!(!home.path(ACCOUNT).exists());
    }

    /// ロックを待つあいだにファイルが消されて作り直されたら、今のファイルのロックを取り直す。
    #[cfg(target_os = "linux")]
    #[test]
    fn a_lock_taken_after_a_purge_is_the_current_one() {
        let dir = crate::testing::TempDir::new();
        let home = Home::new(dir.path().join("home"));
        let guard = home.lock(ACCOUNT_LOCK).unwrap();
        std::thread::scope(|scope| {
            let waiter = scope.spawn(|| {
                let _guard = home.lock(ACCOUNT_LOCK).unwrap();
                // 今のファイルのロックを持っていれば、別に開いても取れない
                home.lock_within(ACCOUNT_LOCK, std::time::Duration::ZERO)
                    .unwrap()
                    .is_none()
            });
            std::thread::sleep(std::time::Duration::from_millis(300));
            home.remove(ACCOUNT_LOCK).unwrap();
            drop(guard);
            assert!(waiter.join().unwrap());
        });
    }

    #[test]
    fn purge_removes_corrupt_files_too() {
        let tmp = TempDir::new();
        let home = Home::new(tmp.path().join("serk"));
        home.ensure_dir().unwrap();
        for name in ["account.json", "session.json", "cache.json"] {
            std::fs::write(home.dir().join(name), "{broken").unwrap();
        }
        assert!(home.load_account().is_err());
        assert!(home.load_session().is_err());
        let (removed, failed) = home.purge();
        assert_eq!(removed.len(), 3, "{failed:?}");
        assert!(!home.dir().exists());
    }

    #[test]
    fn stale_vaults_detects_new_recreated_and_changed() {
        let v = |id: &str, generation, version| CachedVault {
            id: id.into(),
            encrypted_metadata: String::new(),
            wrapped_key: String::new(),
            generation,
            key_epoch: 1,
            version,
            sync_cursor: version,
            account_key_id: None,
            wrapping: Default::default(),
            account_encryption: None,
            creator_registry: None,
        };
        let mut cache = Cache::default();
        for x in [
            v("same", 1, 2),
            v("new", 3, 3),
            v("recreated", 9, 9),
            v("renamed", 4, 7),
        ] {
            cache.vaults.insert(x.id.clone(), x);
        }
        let mut cfg = AgentConfig::default();
        for (id, generation, version) in [("same", 1, 2), ("recreated", 4, 4), ("renamed", 4, 5)] {
            cfg.stored.insert(
                id.into(),
                StoredVault {
                    generation,
                    key_epoch: 1,
                    version,
                    metadata: None,
                    metadata_unverified: false,
                    web_deposited: false,
                    public_wrap: None,
                    creator_checkpoint: None,
                    scope: None,
                    in_scope: true,
                },
            );
        }
        let mut stale = cfg.stale_vaults(&cache);
        stale.sort_unstable();
        assert_eq!(stale, ["new", "recreated", "renamed"]);
        assert!(cfg.unregistered_vaults(&cache).is_empty());

        // サービスでは、控えの無い Vault だけを除く。
        cfg.sealed_by_service = true;
        let mut stale = cfg.stale_vaults(&cache);
        stale.sort_unstable();
        assert_eq!(stale, ["recreated", "renamed"]);
        assert_eq!(cfg.unregistered_vaults(&cache), ["new"]);

        // 利用者がすべての登録を解除した。
        let mut emptied = cfg.clone();
        for id in ["same", "recreated", "renamed"] {
            emptied.unregister(id);
        }
        assert!(emptied.stale_vaults(&cache).is_empty());
        assert_eq!(emptied.unregistered_vaults(&cache).len(), 4);

        // 控えが 1 つも無ければ、最初の登録としてすべて数える。
        cfg.stored.clear();
        assert_eq!(cfg.stale_vaults(&cache).len(), 4);
        assert!(cfg.unregistered_vaults(&cache).is_empty());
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
