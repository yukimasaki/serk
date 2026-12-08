//! 1 行のリクエストを処理する層（OS に依存しない）。
//!
//! Windows Hello・DPAPI・ディスクへの読み書きは [`Platform`] の向こうに置く。
//! Windows では `win::WinPlatform` を、テストではモックを渡す。
//!
//! 承認ダイアログは時間がかかるので、状態（[`AgentCore`]）のロックを外してから出す。
//! ダイアログは同時に 1 つだけにする（解錠も同じ）。ほかの接続の `ping`・`status`・`lock` は
//! ダイアログのあいだも止まらない。

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::engine::{AccessRequest, AgentCore, Allowed, Decision, EngineError, StoredKey};
use crate::policy::PolicyConfig;
use crate::protocol::{
    Command, DeclaredCaller, ErrorCode, MAX_KEY_MATERIAL_LEN, Operation, PROTOCOL_VERSION, Request,
    Response, SecretString, is_valid_id, parse_request,
};
use crate::sealed::{SealedFile, UnlockKey, unseal};

/// OS ごとの処理の失敗。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    pub code: ErrorCode,
    pub message: String,
}

impl PlatformError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// 承認ダイアログの結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Approval {
    Approved,
    /// 取り消された・本人確認に失敗した。理由は短い分類（`canceled` など）。
    Denied(String),
}

/// OS ごとの処理。
pub trait Platform: Send + Sync {
    /// Windows Hello で本人確認し、ローカルのアンロック鍵を取り出す（初回は作って保護する）。
    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError>;
    /// 承認ダイアログを出す。
    fn approve(&self, message: &str) -> Result<Approval, PlatformError>;
    /// 封印した鍵のファイルを読む。無ければ `None`。
    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError>;
    /// 封印した鍵のファイルを書く（置き換える）。
    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError>;
}

/// 接続の情報（Windows 側で確かめたもの）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionInfo {
    /// パイプの相手の PID。WSL から使うときはブリッジの PID で、WSL 側の要求元ではない。
    pub pipe_client_pid: u32,
}

/// 応答を返したあとにすること。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    Continue,
    /// 応答を書いたらエージェントを終了する。
    Shutdown,
}

type Clock = Box<dyn Fn() -> Instant + Send + Sync>;

/// リクエストの処理。接続ごとのスレッドから共有して使う。
pub struct Service<P> {
    core: Mutex<AgentCore>,
    prompt_lock: Mutex<()>,
    platform: P,
    clock: Clock,
    agent_pid: u32,
}

fn lock_ignoring_poison<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn engine_err(id: Option<u64>, e: &EngineError) -> Response {
    let code = match e {
        EngineError::Locked => ErrorCode::Locked,
        EngineError::NotFound => ErrorCode::NotFound,
        EngineError::VaultMismatch => ErrorCode::BadRequest,
        EngineError::Seal(_) => ErrorCode::Internal,
    };
    Response::err(id, code, e.to_string())
}

fn platform_err(id: Option<u64>, e: PlatformError) -> Response {
    Response::err(id, e.code, e.message)
}

fn allowed_json(a: &Allowed) -> Value {
    json!({
        "allowed": true,
        "via": a.via.as_str(),
        "grant_expires_in_secs": a.grant_expires_in.map(|d| d.as_secs()),
    })
}

impl<P: Platform> Service<P> {
    pub fn new(config: PolicyConfig, platform: P) -> Self {
        Self::with_clock(config, platform, Box::new(Instant::now))
    }

    /// 時刻の取り方を差し替える（テスト用）。
    pub fn with_clock(config: PolicyConfig, platform: P, clock: Clock) -> Self {
        Self {
            core: Mutex::new(AgentCore::new(config)),
            prompt_lock: Mutex::new(()),
            platform,
            clock,
            agent_pid: std::process::id(),
        }
    }

    fn now(&self) -> Instant {
        (self.clock)()
    }

    fn core(&self) -> MutexGuard<'_, AgentCore> {
        lock_ignoring_poison(&self.core)
    }

    /// 期限を過ぎていればロックしてゼロ化する。定期的に呼ぶ。いまロックしたなら真。
    pub fn tick(&self) -> bool {
        let now = self.now();
        self.core().tick(now)
    }

    /// ロックしてゼロ化する（終了時など）。
    pub fn wipe(&self) {
        self.core().lock();
    }

    /// 1 行（改行を含まない）を解釈して処理する。
    pub fn handle_line(&self, line: &[u8], conn: &ConnectionInfo) -> (Response, Control) {
        match parse_request(line) {
            Ok(req) => self.handle(req, conn),
            Err(resp) => (resp, Control::Continue),
        }
    }

    /// 解釈済みのリクエストを処理する。
    pub fn handle(&self, req: Request, conn: &ConnectionInfo) -> (Response, Control) {
        let id = req.id;
        let resp = match req.command {
            Command::Ping => Response::ok(
                id,
                json!({
                    "pong": true,
                    "protocol_version": PROTOCOL_VERSION,
                    "agent_version": env!("CARGO_PKG_VERSION"),
                    "agent_pid": self.agent_pid,
                    // パイプの相手（WSL から使うときは Windows 側のブリッジ）の PID。
                    // WSL 側で要求を出したプロセスの PID ではない
                    "pipe_client_pid": conn.pipe_client_pid,
                }),
            ),
            Command::Status => self.status(id),
            Command::Unlock => self.unlock(id),
            Command::Lock => {
                let was = self.core().lock();
                Response::ok(id, json!({"locked": true, "was_unlocked": was}))
            }
            Command::Authorize {
                vault_id,
                item_id,
                operation,
                declared_caller,
                intent,
                grant_secs,
            } => {
                let req = AccessRequest {
                    vault_id,
                    item_id,
                    key_id: None,
                    operation,
                    declared_caller,
                    intent,
                    grant_secs,
                    pipe_client_pid: conn.pipe_client_pid,
                };
                match self.authorize(id, &req) {
                    Ok(a) => Response::ok(id, allowed_json(&a)),
                    Err(resp) => resp,
                }
            }
            Command::StoreKey {
                key_id,
                vault_id,
                material,
                persist,
                declared_caller,
                intent,
                grant_secs,
            } => self.store_key(
                id,
                conn,
                StoreArgs {
                    key_id,
                    vault_id,
                    material,
                    persist,
                    declared_caller,
                    intent,
                    grant_secs,
                },
            ),
            Command::GetKey {
                key_id,
                item_id,
                declared_caller,
                intent,
                grant_secs,
            } => self.get_key(
                id,
                conn,
                GetArgs {
                    key_id,
                    item_id,
                    declared_caller,
                    intent,
                    grant_secs,
                },
            ),
            Command::Shutdown => {
                self.wipe();
                return (
                    Response::ok(
                        id,
                        json!({"shutting_down": true, "agent_pid": self.agent_pid}),
                    ),
                    Control::Shutdown,
                );
            }
        };
        (resp, Control::Continue)
    }

    fn status(&self, id: Option<u64>) -> Response {
        let now = self.now();
        let mut core = self.core();
        let method = core.config().unlock_method.as_str();
        let s = core.status(now);
        Response::ok(
            id,
            json!({
                "locked": s.locked,
                "expires_in_secs": s.expires_in.map(|d| d.as_secs()),
                "unlock_timeout_secs": s.unlock_timeout.as_secs(),
                "unlock_method": method,
                "key_count": s.key_count,
                "grants": s.grants.iter().map(|(v, op, d)| json!({
                    "vault_id": v,
                    "operation": op,
                    "expires_in_secs": d.as_secs(),
                })).collect::<Vec<_>>(),
            }),
        )
    }

    fn unlock(&self, id: Option<u64>) -> Response {
        let already = |core: &mut AgentCore, now| {
            core.status(now)
                .expires_in
                .map(|d| Response::ok(
                    id,
                    json!({"unlocked": true, "already_unlocked": true, "expires_in_secs": d.as_secs()}),
                ))
        };
        if let Some(r) = already(&mut self.core(), self.now()) {
            return r;
        }
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        // ダイアログの順番を待つあいだに、別の接続が解錠したかもしれない
        if let Some(r) = already(&mut self.core(), self.now()) {
            return r;
        }
        let luk = match self.platform.obtain_unlock_key() {
            Ok(k) => k,
            Err(e) => return platform_err(id, e),
        };
        let sealed = match self.platform.load_sealed() {
            Ok(f) => f.unwrap_or_default(),
            Err(e) => return platform_err(id, e),
        };
        let mut keys = BTreeMap::new();
        let mut skipped = 0usize;
        for (key_id, entry) in &sealed.keys {
            match unseal(&luk, key_id, entry) {
                Ok(material) if is_valid_id(key_id) && is_valid_id(&entry.vault_id) => {
                    keys.insert(
                        key_id.clone(),
                        StoredKey {
                            vault_id: entry.vault_id.clone(),
                            material,
                            persist: true,
                        },
                    );
                }
                _ => skipped += 1,
            }
        }
        let restored = keys.len();
        let expires_in = self.core().unlock(self.now(), luk, keys);
        Response::ok(
            id,
            json!({
                "unlocked": true,
                "already_unlocked": false,
                "expires_in_secs": expires_in.as_secs(),
                "restored_keys": restored,
                "skipped_keys": skipped,
            }),
        )
    }

    /// ポリシーに従って許可を決める。必要なら承認ダイアログを出す。
    fn authorize(&self, id: Option<u64>, req: &AccessRequest) -> Result<Allowed, Response> {
        let locked = || Response::err(id, ErrorCode::Locked, EngineError::Locked.to_string());
        let decide = || self.core().evaluate(self.now(), req);
        match decide() {
            Decision::Allowed(a) => return Ok(a),
            Decision::Locked => return Err(locked()),
            Decision::NeedsPrompt(_) => {}
        }
        let _prompt = lock_ignoring_poison(&self.prompt_lock);
        // ダイアログの順番を待つあいだに、別の承認でグラントができたかもしれないので、決め直す
        let pending = match decide() {
            Decision::Allowed(a) => return Ok(a),
            Decision::Locked => return Err(locked()),
            Decision::NeedsPrompt(p) => p,
        };
        match self.platform.approve(&pending.message) {
            Ok(Approval::Approved) => self
                .core()
                .complete_prompt(self.now(), req, &pending)
                .map_err(|e| engine_err(id, &e)),
            Ok(Approval::Denied(reason)) => Err(Response::err(
                id,
                ErrorCode::Denied,
                format!("承認されませんでした（{reason}）"),
            )),
            Err(e) => Err(platform_err(id, e)),
        }
    }

    fn store_key(&self, id: Option<u64>, conn: &ConnectionInfo, a: StoreArgs) -> Response {
        let material = match decode_material(a.material.expose()) {
            Some(m) => m,
            None => {
                return Response::err(
                    id,
                    ErrorCode::BadRequest,
                    format!(
                        "invalid request: material must be base64 of 1-{MAX_KEY_MATERIAL_LEN} bytes"
                    ),
                );
            }
        };
        drop(a.material);
        // 別の Vault の鍵を上書きさせない（承認を求める前に断る）
        match self.core().key_vault(self.now(), &a.key_id) {
            Ok(v) if v != a.vault_id => return engine_err(id, &EngineError::VaultMismatch),
            Ok(_) | Err(EngineError::NotFound) => {}
            Err(e) => return engine_err(id, &e),
        }
        let req = AccessRequest {
            vault_id: a.vault_id,
            item_id: None,
            key_id: Some(a.key_id),
            operation: Operation::Write,
            declared_caller: a.declared_caller,
            intent: a.intent,
            grant_secs: a.grant_secs,
            pipe_client_pid: conn.pipe_client_pid,
        };
        let allowed = match self.authorize(id, &req) {
            Ok(a) => a,
            Err(resp) => return resp,
        };
        let key_id = req.key_id.unwrap_or_default();
        let mut core = self.core();
        let snapshot = match core.store_key(self.now(), &key_id, &req.vault_id, material, a.persist)
        {
            Ok(s) => s,
            Err(e) => return engine_err(id, &e),
        };
        // ディスクへの書き出しは状態のロックを持ったまま行い、書く順番を入れ替えない
        if let Some(file) = snapshot {
            if let Err(e) = self.platform.save_sealed(&file) {
                return Response::err(
                    id,
                    e.code,
                    format!(
                        "鍵はメモリに預かりましたが、ディスクへの保存に失敗しました: {}",
                        e.message
                    ),
                );
            }
        }
        Response::ok(
            id,
            json!({
                "stored": true,
                "key_id": key_id,
                "vault_id": req.vault_id,
                "persisted": a.persist,
                "via": allowed.via.as_str(),
                "grant_expires_in_secs": allowed.grant_expires_in.map(|d| d.as_secs()),
            }),
        )
    }

    fn get_key(&self, id: Option<u64>, conn: &ConnectionInfo, a: GetArgs) -> Response {
        let vault_id = match self.core().key_vault(self.now(), &a.key_id) {
            Ok(v) => v,
            Err(e) => return engine_err(id, &e),
        };
        let req = AccessRequest {
            vault_id,
            item_id: a.item_id,
            key_id: Some(a.key_id),
            operation: Operation::Read,
            declared_caller: a.declared_caller,
            intent: a.intent,
            grant_secs: a.grant_secs,
            pipe_client_pid: conn.pipe_client_pid,
        };
        if let Err(resp) = self.authorize(id, &req) {
            return resp;
        }
        let key_id = req.key_id.unwrap_or_default();
        match self.core().get_key(self.now(), &key_id) {
            Ok(k) => Response::key(id, k),
            Err(e) => engine_err(id, &e),
        }
    }
}

struct StoreArgs {
    key_id: String,
    vault_id: String,
    material: SecretString,
    persist: bool,
    declared_caller: Option<DeclaredCaller>,
    intent: Option<String>,
    grant_secs: Option<u64>,
}

struct GetArgs {
    key_id: String,
    item_id: Option<String>,
    declared_caller: Option<DeclaredCaller>,
    intent: Option<String>,
    grant_secs: Option<u64>,
}

/// base64 を、再確保しないバッファに解く。長さが範囲外なら `None`。
fn decode_material(b64: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(b64.len()));
    B64.decode_vec(b64, &mut out).ok()?;
    (!out.is_empty() && out.len() <= MAX_KEY_MATERIAL_LEN).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::VaultPolicy;
    use crate::protocol::{Payload, too_long_response};
    use crate::sealed::generate_unlock_key;
    use std::sync::Arc;
    use std::time::Duration;

    #[derive(Default)]
    struct MockState {
        approvals: Vec<Approval>,
        prompts: Vec<String>,
        unlock_calls: usize,
        sealed: Option<SealedFile>,
        saves: usize,
    }

    #[derive(Clone)]
    struct Mock {
        luk: UnlockKey,
        state: Arc<Mutex<MockState>>,
    }

    impl Mock {
        fn new() -> Self {
            Self {
                luk: generate_unlock_key().unwrap(),
                state: Arc::new(Mutex::new(MockState::default())),
            }
        }
        fn st(&self) -> MutexGuard<'_, MockState> {
            self.state.lock().unwrap()
        }
    }

    impl Platform for Mock {
        fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
            self.st().unlock_calls += 1;
            Ok(self.luk.clone())
        }
        fn approve(&self, message: &str) -> Result<Approval, PlatformError> {
            let mut st = self.st();
            st.prompts.push(message.to_string());
            if st.approvals.is_empty() {
                Ok(Approval::Denied("canceled".into()))
            } else {
                Ok(st.approvals.remove(0))
            }
        }
        fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError> {
            Ok(self.st().sealed.clone())
        }
        fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError> {
            let mut st = self.st();
            st.sealed = Some(file.clone());
            st.saves += 1;
            Ok(())
        }
    }

    struct Fixture {
        svc: Service<Mock>,
        mock: Mock,
        now: Arc<Mutex<Instant>>,
    }

    impl Fixture {
        fn new() -> Self {
            let mut cfg = PolicyConfig {
                unlock_timeout: Duration::from_secs(900),
                max_grant: Duration::from_secs(300),
                ..PolicyConfig::default()
            };
            cfg.vaults.insert(
                "prod".into(),
                VaultPolicy {
                    require_prompt_every_time: true,
                    display_name: Some("本番".into()),
                },
            );
            let mock = Mock::new();
            let now = Arc::new(Mutex::new(Instant::now()));
            let n = now.clone();
            let svc = Service::with_clock(cfg, mock.clone(), Box::new(move || *n.lock().unwrap()));
            Self { svc, mock, now }
        }

        fn advance(&self, secs: u64) {
            *self.now.lock().unwrap() += Duration::from_secs(secs);
        }

        fn send(&self, line: &str) -> (Value, Control) {
            let (resp, ctl) = self.svc.handle_line(
                line.as_bytes(),
                &ConnectionInfo {
                    pipe_client_pid: 555,
                },
            );
            (serde_json::from_slice(&resp.to_line()).unwrap(), ctl)
        }

        fn call(&self, line: &str) -> Value {
            self.send(line).0
        }
    }

    fn code(v: &Value) -> &str {
        v["error"]["code"].as_str().unwrap_or("")
    }

    #[test]
    fn ping_reports_pipe_client_pid() {
        let f = Fixture::new();
        let v = f.call(r#"{"v":1,"id":1,"cmd":"ping"}"#);
        assert_eq!(v["id"], 1);
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["pipe_client_pid"], 555);
        assert_eq!(v["result"]["protocol_version"], 1);
    }

    #[test]
    fn bad_lines_get_errors_and_service_continues() {
        let f = Fixture::new();
        assert_eq!(code(&f.call("{")), "bad_request");
        assert_eq!(code(&f.call(r#"{"cmd":"ping"}"#)), "unsupported_version");
        let too_long: Value = serde_json::from_slice(&too_long_response().to_line()).unwrap();
        assert_eq!(code(&too_long), "bad_request");
        assert_eq!(f.call(r#"{"v":1,"cmd":"ping"}"#)["ok"], true);
    }

    #[test]
    fn locked_until_unlock_then_unlock_is_idempotent() {
        let f = Fixture::new();
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read"}"#)),
            "locked"
        );
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"get_key","key_id":"k"}"#)),
            "locked"
        );
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["already_unlocked"], false);
        assert_eq!(v["result"]["expires_in_secs"], 900);
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["already_unlocked"], true);
        assert_eq!(f.mock.st().unlock_calls, 1);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"dev","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "session");
    }

    #[test]
    fn timeout_locks_via_tick() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.call(r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"AQID"}"#);
        f.advance(899);
        assert!(!f.svc.tick());
        f.advance(1);
        assert!(f.svc.tick());
        let s = f.call(r#"{"v":1,"cmd":"status"}"#);
        assert_eq!(s["result"]["locked"], true);
        assert_eq!(s["result"]["key_count"], 0);
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"get_key","key_id":"k"}"#)),
            "locked"
        );
    }

    #[test]
    fn persisted_keys_survive_lock_and_unlock() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let v = f.call(
            r#"{"v":1,"cmd":"store_key","key_id":"dev-key","vault_id":"dev","material":"c2VjcmV0","persist":true}"#,
        );
        assert_eq!(v["result"]["persisted"], true);
        assert_eq!(f.mock.st().saves, 1);
        let on_disk = serde_json::to_string(&f.mock.st().sealed).unwrap();
        assert!(!on_disk.contains("c2VjcmV0"));

        assert_eq!(
            f.call(r#"{"v":1,"cmd":"lock"}"#)["result"]["was_unlocked"],
            true
        );
        let v = f.call(r#"{"v":1,"cmd":"unlock"}"#);
        assert_eq!(v["result"]["restored_keys"], 1);
        let v = f.call(r#"{"v":1,"id":9,"cmd":"get_key","key_id":"dev-key"}"#);
        assert_eq!(v["id"], 9);
        assert_eq!(v["result"]["material"], "c2VjcmV0");
        assert_eq!(v["result"]["vault_id"], "dev");
        assert!(f.mock.st().prompts.is_empty());
    }

    #[test]
    fn sensitive_vault_prompts_each_time_with_context() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.mock.st().approvals.push(Approval::Approved);
        let v = f.call(
            r#"{"v":1,"cmd":"store_key","key_id":"prod-key","vault_id":"prod","material":"AQID","intent":"初期設定"}"#,
        );
        assert_eq!(v["result"]["via"], "prompt");

        // 取り消されたら denied
        let v = f.call(
            r#"{"v":1,"cmd":"get_key","key_id":"prod-key","declared_caller":{"pid":31,"command":"serk read"},"intent":"deploy"}"#,
        );
        assert_eq!(code(&v), "denied");
        assert!(v.to_string().find("AQID").is_none());
        let prompts = f.mock.st().prompts.clone();
        assert_eq!(prompts.len(), 2);
        assert!(prompts[0].contains("操作: 書き込み"));
        assert!(prompts[0].contains("不明（申告なし）"));
        assert!(prompts[1].contains("Vault: 本番（prod）"));
        assert!(prompts[1].contains("鍵: prod-key"));
        assert!(prompts[1].contains("pid 31 / serk read"));
        assert!(prompts[1].contains("理由（申告）: deploy"));
        assert!(prompts[1].contains("接続元（Windows 側で確認）: pid 555"));

        // 承認されたら取り出せるが、今回のみなので次はまた聞く
        f.mock.st().approvals.push(Approval::Approved);
        let v = f.call(r#"{"v":1,"cmd":"get_key","key_id":"prod-key"}"#);
        assert_eq!(v["result"]["material"], "AQID");
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"get_key","key_id":"prod-key"}"#)),
            "denied"
        );
        assert_eq!(f.mock.st().prompts.len(), 4);
    }

    #[test]
    fn timed_grant_skips_prompts_until_expiry() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.mock.st().approvals.push(Approval::Approved);
        let v = f.call(
            r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read","grant_secs":120}"#,
        );
        assert_eq!(v["result"]["via"], "prompt");
        assert_eq!(v["result"]["grant_expires_in_secs"], 120);
        assert!(f.mock.st().prompts[0].contains("2 分間"));
        f.advance(60);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(v["result"]["via"], "grant");
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["grants"][0]["vault_id"],
            "prod"
        );
        f.advance(60);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(code(&v), "denied");
        // ロックでグラントも消える
        f.mock.st().approvals.push(Approval::Approved);
        f.call(
            r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read","grant_secs":120}"#,
        );
        f.call(r#"{"v":1,"cmd":"lock"}"#);
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let v = f.call(r#"{"v":1,"cmd":"authorize","vault_id":"prod","operation":"read"}"#);
        assert_eq!(code(&v), "denied");
    }

    #[test]
    fn store_key_validation() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        for bad in ["!!!", "===="] {
            let line = format!(
                r#"{{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"{bad}"}}"#
            );
            assert_eq!(code(&f.call(&line)), "bad_request");
        }
        let too_big = B64.encode(vec![0u8; MAX_KEY_MATERIAL_LEN + 1]);
        let line = format!(
            r#"{{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"{too_big}"}}"#
        );
        assert_eq!(code(&f.call(&line)), "bad_request");
        f.call(r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"AQ=="}"#);
        // 別の Vault の鍵として上書きさせない（承認ダイアログも出さない）
        let v =
            f.call(r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"prod","material":"AQ=="}"#);
        assert_eq!(code(&v), "bad_request");
        assert!(f.mock.st().prompts.is_empty());
        assert_eq!(
            code(&f.call(r#"{"v":1,"cmd":"get_key","key_id":"none"}"#)),
            "not_found"
        );
    }

    #[test]
    fn shutdown_wipes_and_stops() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        let (v, ctl) = f.send(r#"{"v":1,"cmd":"shutdown"}"#);
        assert_eq!(v["result"]["shutting_down"], true);
        assert_eq!(ctl, Control::Shutdown);
        assert_eq!(
            f.call(r#"{"v":1,"cmd":"status"}"#)["result"]["locked"],
            true
        );
    }

    #[test]
    fn key_payload_response_is_not_json_value() {
        let f = Fixture::new();
        f.call(r#"{"v":1,"cmd":"unlock"}"#);
        f.call(r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"dev","material":"AQ=="}"#);
        let (resp, _) = f.svc.handle_line(
            br#"{"v":1,"cmd":"get_key","key_id":"k"}"#,
            &ConnectionInfo { pipe_client_pid: 1 },
        );
        assert!(matches!(resp.body, Ok(Payload::Key(_))));
    }
}
