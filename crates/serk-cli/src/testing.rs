//! テスト用のモックと一時ディレクトリ。

pub mod service;

use std::cell::Cell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use zeroize::Zeroizing;

use crate::resolver::{ResolveError, SecretResolver};
use crate::uri::SecretRef;

#[derive(Default)]
pub struct MockResolver {
    values: HashMap<String, String>,
    pub resolved: Cell<usize>,
}

impl MockResolver {
    pub fn new(values: &[(&str, &str)]) -> Self {
        Self {
            values: values
                .iter()
                .map(|(r, v)| ((*r).to_owned(), (*v).to_owned()))
                .collect(),
            resolved: Cell::new(0),
        }
    }
}

impl SecretResolver for MockResolver {
    fn resolve(&self, reference: &SecretRef) -> Result<Option<Zeroizing<String>>, ResolveError> {
        self.resolved.set(self.resolved.get() + 1);
        Ok(self
            .values
            .get(&reference.to_string())
            .map(|v| Zeroizing::new(v.clone())))
    }

    fn exists(&self, reference: &SecretRef) -> Result<bool, ResolveError> {
        Ok(self.values.contains_key(&reference.to_string()))
    }
}

pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "serk-cli-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.0.join(name)).unwrap()
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// 通しのテストの土台：実際のサーバ、台本どおりに答える端末、エージェントの代わりのブリッジ
// ---------------------------------------------------------------------------

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serk_core::{ItemPayload, MasterKey, SecretKey};

use crate::agent::Caller;
use crate::api::Client;
use crate::prompt::{PromptError, Prompter};
use crate::session::Ctx;
use crate::state::{Account, AgentConfig, Home, KdfDto, Mode};

/// テストの中で動かす `serk-server`（インメモリ DB、Argon2id は最小のコスト）。
pub struct TestServer {
    pub url: String,
    pool: sqlx::SqlitePool,
    rt: tokio::runtime::Runtime,
}

impl TestServer {
    pub fn start() -> Self {
        Self::start_with(serk_server::config::Settings::for_tests())
    }

    /// 設定を変えたサーバを起動する（登録を閉じたサーバなど）。
    pub fn start_with(settings: serk_server::config::Settings) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (url, pool) = rt.block_on(async {
            let pool = serk_server::db::connect_in_memory().await.unwrap();
            let state = serk_server::AppState::new(pool.clone(), settings)
                .await
                .unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(listener, serk_server::router(state))
                    .await
                    .unwrap();
            });
            (format!("http://{addr}"), pool)
        });
        Self { url, pool, rt }
    }

    /// 同じ DB で、設定を変えたサーバを起動し直す（管理者が `SERK_KDF_TARGET` を上げて起動し直した）。
    /// 前のサーバは古いプロセスとして残る。`url` は新しいサーバを指す。
    pub fn restart_with(&mut self, settings: serk_server::config::Settings) {
        self.restart(settings, false);
    }

    pub fn restart_with_local_webauthn(&mut self, settings: serk_server::config::Settings) {
        self.restart(settings, true);
    }

    fn restart(&mut self, mut settings: serk_server::config::Settings, local_webauthn: bool) {
        let pool = self.pool.clone();
        self.url = self.rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            if local_webauthn {
                settings.webauthn.as_mut().unwrap().origin =
                    format!("http://localhost:{}", addr.port()).parse().unwrap();
            }
            let state = serk_server::AppState::new(pool, settings).await.unwrap();
            tokio::spawn(async move {
                axum::serve(listener, serk_server::router(state))
                    .await
                    .unwrap();
            });
            format!("http://{addr}")
        });
    }

    /// サーバの DB を触る入口（複製して、ほかのクロージャに持たせられる）。
    pub fn db(&self) -> ServerDb {
        ServerDb {
            pool: self.pool.clone(),
            handle: self.rt.handle().clone(),
        }
    }

    /// 招待コードを発行する（管理者の `serk-server invite create`）。表示の形のコードを返す。
    pub fn invite(&self, email: Option<&str>) -> String {
        self.rt.block_on(async {
            let (_, code) = serk_server::api::invites::create(
                &self.pool,
                email,
                std::time::Duration::from_secs(3600),
            )
            .await
            .unwrap();
            code.as_str().to_owned()
        })
    }

    /// サーバの DB から 1 つの整数を読む。
    pub fn scalar(&self, sql: &str) -> i64 {
        self.rt.block_on(async {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql))
                .fetch_one(&self.pool)
                .await
                .unwrap()
        })
    }

    /// サーバの DB に SQL を直接流す（悪意のあるサーバを真似るテスト用）。
    pub fn exec(&self, sql: &str, binds: &[&str]) {
        self.rt.block_on(async {
            let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
            for b in binds {
                q = q.bind(*b);
            }
            q.execute(&self.pool).await.unwrap();
        });
    }
}

/// テストのサーバの DB（[`TestServer::db`]）。
#[derive(Clone)]
pub struct ServerDb {
    pool: sqlx::SqlitePool,
    handle: tokio::runtime::Handle,
}

impl ServerDb {
    pub fn scalar(&self, sql: &str) -> i64 {
        self.handle.block_on(async {
            sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(sql.to_owned()))
                .fetch_one(&self.pool)
                .await
                .unwrap()
        })
    }

    pub fn exec(&self, sql: &str) {
        self.handle.block_on(async {
            // テストが渡す固定の SQL だけを流す。
            sqlx::query(sqlx::AssertSqlSafe(sql.to_owned()))
                .execute(&self.pool)
                .await
                .unwrap();
        });
    }
}

/// 台本どおりに答える端末。
#[derive(Default)]
pub struct Scripted {
    answers: RefCell<VecDeque<String>>,
    pub asked: RefCell<Vec<String>>,
    pub shown: RefCell<Vec<String>>,
    pub fail_show: bool,
    /// 表示した Secret Key を、次の入力の答えにする（控えた Secret Key の確かめを通す）。
    pub echo_shown_secret_key: std::cell::Cell<bool>,
}

impl Scripted {
    pub fn new(answers: &[&str]) -> Rc<Self> {
        Rc::new(Self {
            answers: RefCell::new(answers.iter().map(|a| (*a).to_owned()).collect()),
            ..Self::default()
        })
    }
}

impl Prompter for Rc<Scripted> {
    fn hidden(&self, prompt: &str) -> Result<zeroize::Zeroizing<String>, PromptError> {
        self.asked.borrow_mut().push(prompt.to_owned());
        self.answers
            .borrow_mut()
            .pop_front()
            .map(zeroize::Zeroizing::new)
            .ok_or(PromptError::Cancelled)
    }

    fn visible(&self, prompt: &str) -> Result<String, PromptError> {
        self.asked.borrow_mut().push(prompt.to_owned());
        self.answers
            .borrow_mut()
            .pop_front()
            .ok_or(PromptError::Cancelled)
    }

    fn show_secret(&self, text: &str) -> Result<(), PromptError> {
        if self.fail_show {
            return Err(PromptError::NoTty);
        }
        self.shown.borrow_mut().push(text.to_owned());
        if self.echo_shown_secret_key.get() {
            if let Some(sk) = text.lines().map(str::trim).rfind(|l| !l.is_empty()) {
                self.answers.borrow_mut().push_front(sk.to_owned());
            }
        }
        Ok(())
    }
}

/// 版 1 の世代 0 の Master Key でラップした、という印（Vault の作成とローテーションの開始）。
pub const V1_GEN0: crate::api::WrapBinding = crate::api::WrapBinding::Master { generation: 0 };

/// 版 1 の世代 0 の Master Key を、Vault Key を包む鍵として使う。
pub fn v1_wrap(master: &MasterKey) -> crate::masterkdf::WrapKey<'_> {
    crate::masterkdf::WrapKey::Master {
        generation: 0,
        key: master,
    }
}

pub const PASSWORD: &str = "correct horse battery";
pub const EMAIL: &str = "dev@example.com";

/// サーバに登録してログインした状態の端末。KDF はテスト用の最小のコスト。
pub struct Fixture {
    pub server: TestServer,
    pub dir: TempDir,
    pub home: Home,
    pub sk: SecretKey,
    pub master: MasterKey,
    pub account: Account,
}

impl Fixture {
    pub fn new(mode: Mode) -> Self {
        let server = TestServer::start();
        let dir = TempDir::new();
        let home = Home::new(dir.path().join("home"));
        home.ensure_dir().unwrap();
        let sk = SecretKey::generate().unwrap();
        let mut salt = vec![0u8; 16];
        getrandom::getrandom(&mut salt).unwrap();
        let params = serk_core::KdfParams {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
            salt,
        };
        let kdf = KdfDto {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
            salt: URL_SAFE_NO_PAD.encode(&params.salt),
        };
        let derived = serk_core::derive_keys(PASSWORD.as_bytes(), &sk, &params).unwrap();
        let auth = URL_SAFE_NO_PAD.encode(derived.auth_key.as_bytes());
        let client = Client::new(&server.url);
        client.register(EMAIL, &kdf, None, &auth, None).unwrap();
        let crate::api::LoginOutcome::Signed(session) = client.login(EMAIL, &auth, "test").unwrap()
        else {
            panic!("パスキーの無いアカウントのログインで 202 が返った");
        };
        home.save_session(&session).unwrap();
        let account_id = crate::api::Authed::new(&client, session)
            .account()
            .unwrap()
            .account_id;
        let account = Account {
            tag: Account::tag_for(&server.url, EMAIL, home.dir()),
            server: server.url.clone(),
            email: EMAIL.into(),
            kdf,
            device_name: "test".into(),
            mode,
            agent: None,
            logged_out: false,
            approval_login: false,
            kdf_known: Vec::new(),
            kdf_candidate: None,
            policy_marks: None,
            account_id: Some(account_id),
            finalizing_account_key_id: None,
            discarded_account_key_ids: Default::default(),
            recovery_notified: Default::default(),
        };
        home.save_account(&account).unwrap();
        home.save_cache(&crate::state::Cache::default()).unwrap();
        Self {
            server,
            dir,
            home,
            sk,
            master: derived.master_key,
            account,
        }
    }

    pub fn ctx(&self, prompter: Rc<Scripted>) -> Ctx {
        Ctx {
            home: self.home.clone(),
            caller: Caller::default(),
            no_sync: false,
            prompter: Box::new(prompter),
        }
    }

    pub fn reload(&mut self) {
        self.account = self.home.account().unwrap();
    }

    /// Master Key で Vault を作る（サーバに直接）。ID を返す。
    pub fn create_vault(&self, name: &str) -> String {
        let id = format!("v{}", rand_hex());
        let vk = serk_core::generate_vault_key().unwrap();
        let wrapped = serk_core::wrap_vault_key(&self.master, &id, 1, &vk).unwrap();
        let meta = serk_core::encrypt_vault_metadata(
            &vk,
            &id,
            &serk_core::VaultMetadata {
                name: name.into(),
                description: String::new(),
                sensitive: false,
                extra: Default::default(),
            },
        )
        .unwrap();
        crate::session::with_api(&self.home, &self.account, |api| {
            api.create_vault(&id, &meta.to_string(), &wrapped.to_string(), &V1_GEN0)
        })
        .unwrap();
        crate::session::sync_now(&self.home, &self.account).unwrap();
        id
    }

    /// Master Key でアイテムを作る（サーバに直接）。ID と中身を返す。
    pub fn create_item(&self, vault_id: &str, title: &str) -> (String, ItemPayload) {
        self.create_item_with_fields(
            vault_id,
            title,
            vec![serk_core::Field {
                name: "token".into(),
                value: format!("{title}-token"),
                field_type: serk_core::FieldType::Hidden,
                protected: false,
                extra: Default::default(),
            }],
        )
    }

    /// 既定のセクションに `fields` を持つアイテムを作る。
    pub fn create_item_with_fields(
        &self,
        vault_id: &str,
        title: &str,
        fields: Vec<serk_core::Field>,
    ) -> (String, ItemPayload) {
        let cache = self.home.load_cache().unwrap();
        let v = cache.vaults[vault_id].clone();
        let vk = crate::keys::unwrap_vault_key_unchecked(&self.master, &v).unwrap();
        let id = format!("i{}", rand_hex());
        let mut payload = ItemPayload::new("secret_bundle", title);
        payload.sections.push(serk_core::Section {
            name: String::new(),
            fields,
            extra: Default::default(),
        });
        let env = serk_core::encrypt_item(&vk, vault_id, &id, 1, &payload).unwrap();
        crate::session::with_api(&self.home, &self.account, |api| {
            api.create_item(vault_id, &id, &env.to_string(), v.generation, v.key_epoch)
        })
        .unwrap();
        crate::session::sync_now(&self.home, &self.account).unwrap();
        (id, payload)
    }

    /// 管理者が第 2 段の目標（`SERK_KDF_TARGET`）を `target` にして、サーバを起動し直した。
    /// 端末の `account.json` のサーバの URL を、新しいサーバに向け直す。
    pub fn raise_target(&mut self, target: serk_server::config::Argon2Cost) {
        let mut settings = serk_server::config::Settings::for_tests();
        settings.kdf_target = Some(target);
        self.restart_server_with(settings);
    }

    /// 同じ DB で、設定を変えたサーバを起動し直す。端末の `account.json` のサーバの URL を、
    /// 新しいサーバに向け直す。
    pub fn restart_server_with(&mut self, settings: serk_server::config::Settings) {
        self.server.restart_with(settings);
        self.follow_server();
    }

    /// テストのサーバは、起動し直すと URL が変わる。本物では変わらないので、預けた鍵の控えも新しい URL の
    /// ものにする。
    fn follow_server(&mut self) {
        let mut account = self.home.account().unwrap();
        let before = account.server_account();
        account.server = self.server.url.clone();
        let now = account.server_account();
        for stored in account.agent.iter_mut().flat_map(|a| a.stored.values_mut()) {
            if stored.scope.as_deref() == before.as_ref().map(|a| a.slot()) {
                stored.scope = now.as_ref().map(|a| a.slot().to_owned());
            }
        }
        self.home.save_account(&account).unwrap();
        self.reload();
    }

    /// 管理者が版 2 への切り替え（`SERK_KEY_HIERARCHY_V2`）を有効にし、第 2 段の目標を `target` にして
    /// サーバを起動し直した。端末の `account.json` のサーバの URL を、新しいサーバに向け直す。
    pub fn enable_key_hierarchy_v2(&mut self, target: serk_server::config::Argon2Cost) {
        let mut settings = serk_server::config::Settings::for_tests();
        settings.kdf_target = Some(target);
        settings.key_hierarchy_v2 = true;
        self.server.restart_with(settings);
        self.follow_server();
    }

    /// サーバの `POST /account/key-hierarchy` を直接呼んで、版 1（世代 0）のアカウントを版 2 にする
    /// （ほかのクライアントが切り替えた、の代わり。CLI からの切り替えは ADR 0017 の段取り 5）。
    ///
    /// 第 2 段は `target` のコストで新しく入れる。全 Vault の Vault Key を v1 の Master Key で開き、
    /// 新しい Account Key でラップし直して送る。
    pub fn switch_to_v2(&self, target: serk_server::config::Argon2Cost) -> V2Keys {
        let cache = self.server_state();
        let first = serk_core::derive_first_stage(
            PASSWORD.as_bytes(),
            &self.sk,
            &self.home.account().unwrap().kdf_params().unwrap(),
        )
        .unwrap();
        let params = serk_core::MasterKdfParams::generate(serk_core::KdfCost {
            memory_kib: target.memory_kib,
            iterations: target.iterations,
            parallelism: target.parallelism,
        })
        .unwrap();
        let master = first.master_key_v2(&params).unwrap();
        let account_key = serk_core::generate_account_key().unwrap();
        let account_key_id = serk_core::generate_key_id().unwrap();
        let wrapped =
            serk_core::wrap_account_key_with_master(&master, &account_key_id, &account_key)
                .unwrap();
        let vaults: Vec<crate::api::VaultRewrap> = cache
            .vaults
            .values()
            .map(|v| {
                let vk = crate::keys::unwrap_vault_key_unchecked(&self.master, v).unwrap();
                let epoch = u64::try_from(v.key_epoch).unwrap();
                crate::api::VaultRewrap {
                    vault_id: v.id.clone(),
                    generation: v.generation,
                    version: v.version,
                    key_epoch: v.key_epoch,
                    wrapped_key: serk_core::wrap_vault_key_with_account_key(
                        &account_key,
                        &v.id,
                        epoch,
                        &vk,
                    )
                    .unwrap()
                    .to_string(),
                }
            })
            .collect();
        let dto = crate::masterkdf::dto_of(&params);
        let body = serde_json::json!({
            "expected_generation": 0,
            "master_kdf": dto,
            "account_key_id": account_key_id,
            "wrapped_account_key": wrapped.to_string(),
            "vaults": vaults,
        });
        let generation =
            crate::session::with_api(&self.home, &self.home.account().unwrap(), |api| {
                api.switch_key_hierarchy_json(&body)
            })
            .unwrap();
        assert_eq!(generation, 1);
        V2Keys {
            account_key_id,
            account_key,
            master,
            master_kdf: dto,
        }
    }

    /// Secret Key を、入力するときの文字列で。
    pub fn sk_text(&self) -> String {
        crate::secret_key::format(&self.sk).to_string()
    }

    /// v1（世代 0）の Master Key だけの組。
    pub fn masters(&self) -> crate::masterkdf::Masters {
        crate::masterkdf::Masters::single(0, self.master.clone())
    }

    /// Linux の鍵束に Master Key と Secret Key を置く（解錠した状態）。
    pub fn unlock_keyring(&self) {
        crate::session::keyring_unlock(
            &self.home,
            &self.account,
            &crate::masterkdf::Masters::single(0, self.master.clone()),
            &self.sk,
            300,
        )
        .unwrap();
    }

    /// 方式をエージェントに変え、代わりのブリッジを使う。
    pub fn use_fake_agent(&mut self) -> FakeAgent {
        let fake = FakeAgent::new(self.dir.path());
        self.account.mode = Mode::Agent;
        let cache = self.home.load_cache().unwrap();
        let owner = self.account.server_account().unwrap();
        self.account.agent = Some(AgentConfig {
            bridge: fake.script.clone(),
            pipe: None,
            user_mode_keys: true,
            sealed_secret_key: Some("sealed".into()),
            sealed_vault_names: None,
            sealed_by_service: false,
            sealed_marks: true,
            unregistered_all: false,
            stored: cache
                .vaults
                .values()
                .map(|v| (v.id.clone(), crate::state::StoredVault::of(v, &owner)))
                .collect(),
        });
        self.home.save_account(&self.account).unwrap();
        fake.set_plaintext(crate::keys::SEALED_SECRET_KEY, self.sk.as_bytes());
        fake
    }

    /// サーバの今の状態（同期したキャッシュ）。
    pub fn server_state(&self) -> crate::state::Cache {
        crate::session::sync_now(&self.home, &self.home.account().unwrap())
            .unwrap()
            .0
    }
}

/// [`Fixture::switch_to_v2`] で作った鍵（テストで暗号文を確かめるため）。
pub struct V2Keys {
    pub account_key_id: String,
    pub account_key: serk_core::AccountKey,
    /// 切り替えで入れた第 2 段（世代 1）の Master Key。
    pub master: MasterKey,
    pub master_kdf: crate::state::MasterKdfDto,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = crate::keyring::remove_account(&self.home, &self.account.tag);
    }
}

fn rand_hex() -> String {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// エージェントの代わりのブリッジ。鍵の ID・種別・モードは確かめないので、それらが関わるテストでは
/// [`service::ServiceAgent`] を使う。要求の `cmd` を `log` に書き、決まった応答を返す。
///
/// - `decrypt`：`pt-<item_id>` のファイル（base64）を平文として返す。無ければ `not_found`
/// - `store_key`：本物と同じく、`:w:`・`:c:` の `key_id` を `bad_request` で断る
/// - `authorize`：`deny` のファイルがあれば `denied`
/// - `encrypt`：エンベロープの代わりに `sealed` を返す
/// - `forget_keys`：`key_prefix` か `key_ids` をログに書き、その時点の `account.json` を `account-at-forget.json` に写し、
///   2 件消したと返す。`old` のファイルがあれば、
///   古いエージェントと同じく `unknown command` で断る
/// - `down` のファイルがあれば、何も読まずに終了コード 3（エージェントが動いていない）で終わる。
///   `down-svc`・`down-user` は、`--service` で起動されたとき・されなかったときだけ
/// - `err-<svc|user>-<cmd>` のファイルがあれば、その中身をエラーのコードにして断る（[`FakeAgent::fail`]）
/// - `ping`：`--service` で起動され、`not-enrolled` のファイルがあれば `enrolled: false`
/// - `status`：`key_count` に、同じモードで受けて成功させた `store_key` の数（`stored-<mode>`）、`policy_version` に `policy-version` の中身（無ければ 0）、
///   `policy_present` に `policy-present` の中身（無ければ `false`）
/// - そのほか：`{"locked":false}`
pub struct FakeAgent {
    pub dir: PathBuf,
    pub script: PathBuf,
}

impl FakeAgent {
    pub fn new(base: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = base.join("fake-agent");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("bridge.sh");
        let d = dir.display();
        std::fs::write(
            &script,
            format!(
                r#"#!/bin/sh
[ -n "$FAKE_BRIDGE_PROBE" ] && exit 0
# --service で起動されたらサービス（svc）、そうでなければ user モード（user）として振る舞う
mode=user; [ "$1" = --service ] && mode=svc
{{ [ -f '{d}/down' ] || [ -f "{d}/down-$mode" ]; }} && exit 3
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/^{{"v":[12],"id":\([0-9]*\).*/\1/p')
  cmd=$(printf '%s' "$line" | sed -n 's/^{{"v":[12],"id":[0-9]*,"cmd":"\([a-z_]*\)".*/\1/p')
  item=$(printf '%s' "$line" | sed -n 's/.*"item_id":"\([^"]*\)".*/\1/p')
  prefix=$(printf '%s' "$line" | sed -n 's/.*"key_prefix":"\([^"]*\)".*/\1/p')
  ids=$(printf '%s' "$line" | sed -n 's/.*"key_ids":\["\([^"]*\)".*/\1/p')
  # 要求に入っている項目の名前（値は見ない）。
  keys=$(printf '%s' "$line" | grep -o '"[a-z_]*":' | tr -d '":' | sort -u | tr '\n' ' ')
  allowed_only() {{
    for k in $keys; do
      case " $1 " in *" $k "*) ;; *) return 1 ;; esac
    done
    return 0
  }}
  has_key() {{
    case " $keys " in *" $1 "*) return 0 ;; *) return 1 ;; esac
  }}
  echo "$cmd $item$prefix$ids" >> '{d}/log'
  key=$(printf '%s' "$line" | sed -n 's/.*"key_id":"\([^"]*\)".*/\1/p')
  [ -n "$key" ] && echo "$cmd $key" >> '{d}/keylog'
  [ -n "$ids" ] && echo "$cmd $ids" >> '{d}/keylog'
  echo "$mode $cmd $key" >> '{d}/modelog'
  # ロックのあとの解錠だけを断る（Windows Hello の承認を取りやめた、の代わり）
  [ "$cmd" = lock ] && [ -f '{d}/deny-after-lock' ] && printf denied > "{d}/err-$mode-unlock"
  if [ -f "{d}/err-$mode-$cmd" ]; then
    printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"%s","message":"x"}}}}\n' "$id" "$(cat "{d}/err-$mode-$cmd")"
    continue
  fi
  # 本物と同じく、WebUI から預けた鍵（:w:）と Windows Hello で作った鍵（:c:）は store_key で預からない
  if [ "$cmd" = store_key ]; then
    case "$key" in *:w:*|*:c:*)
      printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: deposited keys cannot be stored with store_key"}}}}\n' "$id"
      continue ;;
    esac
    echo "$key" >> "{d}/stored-$mode"
  fi
  # ポリシーが未承認なら、鍵の保存と封印のたびに Windows Hello の承認が出る（エージェントの安全側の動き）。
  if [ -f '{d}/untrusted' ]; then
    case "$cmd" in store_key|encrypt) echo "$cmd $key" >> '{d}/hello' ;; esac
  fi
  [ "$cmd" = unlock ] && : > "{d}/unlocked-$mode"
  [ "$cmd" = lock ] && rm -f "{d}/unlocked-$mode"
  case "$cmd" in
    ping)
      if [ -f '{d}/vault-edit-envelope' ] && [ ! -f '{d}/old' ]; then
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"vault_metadata":true,"encrypt_checks_current_metadata":true,"scoped_key_ids":true,"batch_query":true}}}}\n' "$id"
      elif [ "$mode" = svc ] && [ -f '{d}/not-enrolled' ]; then
        printf '{{"v":2,"id":%s,"ok":true,"result":{{"enrolled":false}}}}\n' "$id"
      else
        checks=true; [ ! -f '{d}/old' ] || checks=false
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"locked":false,"encrypt_checks_current_metadata":%s,"scoped_key_ids":%s,"batch_query":%s}}}}\n' "$id" "$checks" "$checks" "$checks"
      fi ;;
    status)
      n=0; [ -f "{d}/stored-$mode" ] && n=$(wc -l < "{d}/stored-$mode")
      pv=0; [ -f '{d}/policy-version' ] && pv=$(cat '{d}/policy-version')
      pp=false; [ -f '{d}/policy-present' ] && pp=$(cat '{d}/policy-present')
      unrestored=0; [ ! -f '{d}/unrestored' ] || unrestored=1
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"locked":false,"key_count":%s,"policy_version":%s,"policy_present":%s,"unrestored_keys":%s}}}}\n' "$id" "$n" "$pv" "$pp" "$unrestored" ;;
    check_keys)
      available=true
      for missing in '{d}'/missing-*; do
        [ -f "$missing" ] || continue
        key_to_check=${{missing##*/missing-}}
        case "$line" in *"\"$key_to_check\""*) available=false ;; esac
      done
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"available":%s}}}}\n' "$id" "$available" ;;
    unlock)
      if [ -f '{d}/already-unlocked' ]; then
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"already_unlocked":true}}}}\n' "$id"
      elif [ -f '{d}/unrestored' ]; then
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"unrestored_keys":1}}}}\n' "$id"
      elif [ -f '{d}/untrusted' ]; then
        upcoming=true; [ -f '{d}/old-policy' ] && upcoming=false
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"locked":false,"policy_trusted":false,"policy_summary_upcoming":%s}}}}\n' "$id" "$upcoming"
      else
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"locked":false}}}}\n' "$id"
      fi ;;
    approve_policy)
      printf '%s\n' "$line" > '{d}/policy-req'
      echo "approve_policy" >> '{d}/hello'
      if [ -f '{d}/lock-on-policy' ]; then
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"locked","message":"locked"}}}}\n' "$id"
      elif [ -f '{d}/deny-policy' ]; then
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"denied","message":"denied"}}}}\n' "$id"
      else
        rm -f '{d}/untrusted'
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"policy_trusted":true,"already":false}}}}\n' "$id"
      fi ;;
    forget_keys)
      cp '{d}/../home/account.json' '{d}/account-at-forget.json' 2>/dev/null
      if [ -f '{d}/old' ]; then
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: unknown command"}}}}\n' "$id"
      else
        locked=true; [ ! -f "{d}/unlocked-$mode" ] || locked=false
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"forgotten":2,"forgotten_from_disk":2,"was_locked":%s,"via":"x"}}}}\n' "$id" "$locked"
      fi ;;
    authorize)
      if [ -f '{d}/deny' ]; then
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"denied","message":"denied"}}}}\n' "$id"
      else
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"allowed":true}}}}\n' "$id"
      fi ;;
    decrypt)
      if [ -f "{d}/pt-$item" ]; then
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"plaintext":"%s"}}}}\n' "$id" "$(cat "{d}/pt-$item")"
      else
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"not_found","message":"x"}}}}\n' "$id"
      fi ;;
    encrypt)
      envelope=sealed
      [ ! -f '{d}/envelope' ] || envelope=$(cat '{d}/envelope')
      if [ -f '{d}/vault-edit-envelope' ]; then
        plaintext=$(printf '%s' "$line" | sed -n 's/.*"plaintext":"\([^"]*\)".*/\1/p')
        if [ "$item" = vault-names ]; then
          if [ -f '{d}/deny-vault-names' ]; then
            printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"denied","message":"denied"}}}}\n' "$id"
            continue
          fi
          printf '%s' "$plaintext" > '{d}/pt-vault-names'
        elif [ -z "$item" ]; then
          printf '%s' "$plaintext" > '{d}/vault-edit-plaintext'
          envelope=$(cat '{d}/vault-edit-envelope')
        fi
      fi
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"envelope":"%s"}}}}\n' "$id" "$envelope" ;;
    set_policy_from_marks)
      printf '%s\n' "$line" > '{d}/mark-policy-req'
      if [ -f '{d}/old' ]; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: unknown command"}}}}\n' "$id"
      else
        printf '%s\n' "$line" >> '{d}/mark-policy-requests'
        prev=$(wc -l < '{d}/mark-policy-requests')
        if [ -f '{d}/skip-mark-version-at' ] && [ "$prev" = "$(cat '{d}/skip-mark-version-at')" ]; then
          prev=$((prev + 1))
        fi
        inherited='[]'
        [ -f '{d}/inherited-mark-policy-vaults' ] && inherited=$(cat '{d}/inherited-mark-policy-vaults')
        printf '{{"v":2,"id":%s,"ok":true,"result":{{"applied":true,"previous_policy_version":%s,"policy_version":%s,"inherited_vaults":%s}}}}\n' "$id" "$prev" "$((prev + 1))" "$inherited"
      fi ;;
    set_extension_vaults)
      printf '%s\n' "$line" > '{d}/extension-vaults-req'
      if [ -f '{d}/old' ]; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: unknown command"}}}}\n' "$id"
      else
        n=0; [ -f '{d}/extension-vaults-count' ] && n=$(cat '{d}/extension-vaults-count')
        n=$((n + 1)); printf '%s' "$n" > '{d}/extension-vaults-count'
        printf '{{"v":2,"id":%s,"ok":true,"result":{{"applied":true,"previous_policy_version":%s,"policy_version":%s}}}}\n' "$id" "$n" "$((n + 1))"
      fi ;;
    set_policy)
      printf '%s\n' "$line" > '{d}/set-policy-req'
      printf '{{"v":2,"id":%s,"ok":true,"result":{{"applied":true,"policy_version":2}}}}\n' "$id" ;;
    local_pair_begin)
      printf '%s\n' "$line" > '{d}/pair-begin-req'
      if ! has_key transfer_origin || ! has_key transfer_account_id || ! has_key transfer_account_tag || ! allowed_only "v id cmd declared_caller intent grant_secs pid command transfer_origin transfer_account_id transfer_account_tag replace_web_pairing"; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid pairing fields"}}}}\n' "$id"
        continue
      fi
      if [ -f '{d}/pair-error' ]; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"%s"}}}}\n' "$id" "$(cat '{d}/pair-error')"
      elif [ -f '{d}/old' ]; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: unknown command"}}}}\n' "$id"
      else
        printf '{{"v":2,"id":%s,"ok":true,"result":{{"request_id":"AAAAAAAAAAAAAAAAAAAAAA","service_public":"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB","expires_at_ms":%s}}}}\n' "$id" "$(( $(date +%s) * 1000 + 300000 ))"
      fi ;;
    local_pair_status)
      if ! has_key pair_request_id || ! allowed_only "v id cmd declared_caller intent grant_secs pid command pair_request_id"; then
        printf '{{"v":2,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid pairing fields"}}}}\n' "$id"
        continue
      fi
      n=0; [ -f '{d}/pair-status-count' ] && n=$(cat '{d}/pair-status-count')
      n=$((n + 1)); printf '%s' "$n" > '{d}/pair-status-count'
      status=paired
      if [ -f '{d}/pair-gone' ]; then
        status=gone
      elif [ -f '{d}/pair-pending' ] && [ "$n" -le "$(cat '{d}/pair-pending')" ]; then
        status=pending
      fi
      printf '{{"v":2,"id":%s,"ok":true,"result":{{"status":"%s"}}}}\n' "$id" "$status" ;;
    pair_cancel|pair_commit|pair_reveal)
      printf '{{"v":2,"id":%s,"ok":true,"result":{{"cancelled":true}}}}\n' "$id" ;;
    batch_begin)
      count=$(printf '%s' "$line" | sed -n 's/.*"item_count":\([0-9]*\).*/\1/p')
      printf '%s' "$count" > '{d}/batch-count'
      : > '{d}/batch-received'
      : > '{d}/batch-meta'
      bt_mode=$(printf '%s' "$line" | sed -n 's/.*"batch_mode":"\([^"]*\)".*/\1/p')
      printf '%s' "$bt_mode" > '{d}/batch-mode'
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"batch_id":"00000000000000000000000000000000","item_count":%s,"expires_in_secs":120}}}}\n' "$id" "$count" ;;
    batch_manifest)
      count=$(cat '{d}/batch-count' 2>/dev/null || echo 0)
      received=0; [ -f '{d}/batch-received' ] && received=$(cat '{d}/batch-received')
      added=$(printf '%s' "$line" | grep -o '"sha256":"' | wc -l)
      received=$((received + added))
      printf '%s' "$received" > '{d}/batch-received'
      if [ "$received" -ge "$count" ]; then ready=true; else ready=false; fi
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"received":%s,"expected":%s,"ready":%s}}}}\n' "$id" "$received" "$count" "$ready" ;;
    batch_approve)
      if [ -f '{d}/old' ]; then
        printf '{{"v":1,"id":%s,"ok":false,"error":{{"code":"bad_request","message":"invalid request: unknown command"}}}}\n' "$id"
      else
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"status":"approved","via":"session"}}}}\n' "$id"
      fi ;;
    batch_chunks)
      for iid in $(printf '%s' "$line" | grep -o '"item_id":"[^"]*"' | cut -d'"' -f4); do
        title=''; kind=''
        if [ -f "{d}/pt-$iid" ]; then
          plain=$(base64 -d "{d}/pt-$iid" 2>/dev/null)
          title=$(printf '%s' "$plain" | sed -n 's/.*"title":"\([^"]*\)".*/\1/p')
          kind=$(printf '%s' "$plain" | sed -n 's/.*"kind":"\([^"]*\)".*/\1/p')
        fi
        printf '{{"item_id":"%s","title":"%s","kind":"%s","tags":[]}}\n' "$iid" "$title" "$kind" >> '{d}/batch-meta'
      done
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"status":"ready","total":0}}}}\n' "$id" ;;
    batch_result)
      bt_mode=$(cat '{d}/batch-mode' 2>/dev/null)
      if [ "$bt_mode" = list_metadata ]; then
        items=$(paste -sd, '{d}/batch-meta' 2>/dev/null)
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"done":true,"offset":0,"items":[%s]}}}}\n' "$id" "$items"
      else
        printf '{{"v":1,"id":%s,"ok":true,"result":{{"done":true,"offset":0,"status":"not_found"}}}}\n' "$id"
      fi ;;
    batch_abort)
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"aborted":true}}}}\n' "$id" ;;
    *)
      printf '{{"v":1,"id":%s,"ok":true,"result":{{"locked":false}}}}\n' "$id" ;;
  esac
done
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fake = Self { dir, script };
        fake.wait_executable();
        fake
    }

    /// スクリプトを書き換えたら呼ぶ。並列のほかのテストが fork したとき、書き込み中のファイルの fd が
    /// 子に一瞬残り、実行が ETXTBSY（Text file busy）になることがある。1 回実行できれば残りは無いので、
    /// 実行できるまで試す（`agent.rs` のテストのブリッジと同じ手当て）。
    pub fn wait_executable(&self) {
        wait_executable(&self.script);
    }

    pub fn set_plaintext(&self, item_id: &str, plaintext: &[u8]) {
        std::fs::write(
            self.dir.join(format!("pt-{item_id}")),
            STANDARD.encode(plaintext),
        )
        .unwrap();
    }

    pub fn set_item(&self, item_id: &str, payload: &ItemPayload) {
        self.set_plaintext(item_id, &serde_json::to_vec(payload).unwrap());
    }

    pub fn set_envelope(&self, envelope: &str) {
        std::fs::write(self.dir.join("envelope"), envelope).unwrap();
    }

    /// 印のファイル（`deny`・`old`・`down`）を置く・消す。
    pub fn flag(&self, name: &str, on: bool) {
        let p = self.dir.join(name);
        if on {
            std::fs::write(p, "").unwrap();
        } else {
            let _ = std::fs::remove_file(p);
        }
    }

    pub fn deny(&self, deny: bool) {
        self.flag("deny", deny);
    }

    /// 指定したモード（`user`／`svc`）の `cmd` に、エラーコードを返させる。
    pub fn fail_with(&self, mode: &str, cmd: &str, code: &str) {
        std::fs::write(self.dir.join(format!("err-{mode}-{cmd}")), code).unwrap();
    }

    /// 受けた要求（`cmd item_id`）。
    /// 要求ごとの `key_id`（`<cmd> <key_id>`）。
    pub fn key_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("keylog"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("log"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Windows Hello の承認が出た要求（ポリシーの承認と、未承認のあいだの鍵の保存・封印）。
    pub fn hello_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("hello"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// 受けた要求（`<svc|user> <cmd> <key_id>`）。`svc` は `--service` で起動されたブリッジへの要求。
    pub fn mode_log(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.join("modelog"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim_end().to_owned())
            .collect()
    }

    /// `mode`（`svc`・`user`）への `cmd` の要求に、`code` のエラーを返させる（`None` で戻す）。
    pub fn fail(&self, mode: &str, cmd: &str, code: Option<&str>) {
        let p = self.dir.join(format!("err-{mode}-{cmd}"));
        match code {
            Some(code) => std::fs::write(p, code).unwrap(),
            None => {
                let _ = std::fs::remove_file(p);
            }
        }
    }

    pub fn clear_log(&self) {
        let _ = std::fs::remove_file(self.dir.join("log"));
    }
}

fn wait_executable(script: &Path) {
    for _ in 0..200 {
        match std::process::Command::new(script)
            .env("FAKE_BRIDGE_PROBE", "1")
            .status()
        {
            Ok(_) => return,
            Err(e) if e.raw_os_error() == Some(26) => {
                std::thread::sleep(std::time::Duration::from_millis(5))
            }
            Err(e) => panic!("{e}"),
        }
    }
    panic!("偽のエージェントのスクリプトを実行できません（ETXTBSY が続いた）");
}
