//! 本物の [`Service`] を Windows の外で動かす、テスト専用の部品（feature `test-support`）。
//!
//! 置き換えるのは、保存先（メモリ。[`Mock`]）と、Windows Hello の承認（自動で通す）だけ。要求の解釈・承認の要求と
//! 署名の検証・鍵と記録の扱いは、製品と同じコードを通る。拡張からの要求はホスト（[`crate::native_host`]）の
//! 解釈と写しを、サービスモードの承認は承認ヘルパーの検査（[`crate::approver`]）を通す。
//!
//! パイプとネイティブメッセージングの、1 行・1 通の大きさの上限と、照会の失敗による切断は再現しない。
//!
//! 承認を自動で通すので、配布物に入れてはならない。`lib.rs` が、Windows 向けと release のビルドを止める。

use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use serk_core::vault_creation::CreatorSetup;

use super::mock::Mock;
use super::*;
use crate::approval::testing::key;
use crate::approver::{HelperOutcome, challenge_in_reply, check_request, reply_with_outcome};
use crate::native_host::{
    AgentStatus, ExtensionRequest, StatusTracker, agent_line, error_message, parse_request,
    request_id, resend_with_proof, to_extension,
};
use crate::sealed::policy_mac;

/// 実行ファイルに残し、配布物に入っていないことを CI で探す（`.github/check-test-support.py`）。
const MARKER: &str = "serk-test-support: approvals are automatic";
const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";
/// 署名の鍵を持つサービスの ID（署名鍵の一覧に載せる値）。
pub const SERVICE_ID: &str = super::mock::SERVICE_ID;
/// [`Harness::cli`] と拡張のホストの、パイプの相手の PID。
const CLI_PID: u32 = 7;
const HOST_PID: u32 = 8;

/// 失敗させる保存。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// 封印した鍵（`keys.json`）。
    Keys,
    /// 鍵の記録（`key-records.json`）。
    Records,
}

/// メモリの上の常駐エージェント 1 つ。スレッドのあいだで共有して使える。
pub struct Harness {
    svc: Service<Mock>,
    mock: Mock,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    tracker: StatusTracker,
    approvals: Vec<Value>,
    log: Vec<String>,
    refused: Option<String>,
    next_id: u64,
}

impl Harness {
    /// サービスモード（ADR 0011）。承認の鍵は登録済み、ポリシーは無い。
    pub fn service() -> Result<Self, String> {
        eprintln!("{MARKER}");
        let mock = Mock::new();
        let svc = Service::new(PolicyConfig::default(), None, mock.clone()).into_signed(
            key().public(),
            SID.to_owned(),
            0,
            false,
        )?;
        Ok(Self::with(svc, mock))
    }

    /// user モード（プロトコル v1）。承認済みの空のポリシーがある。
    pub fn user() -> Self {
        eprintln!("{MARKER}");
        let mock = Mock::new();
        let policy = br#"{"vaults":{}}"#.to_vec();
        {
            let mut st = mock.st();
            st.approve_all = true;
            st.policy_mac = Some(encode_policy_mac(&policy_mac(&mock.luk, Some(&policy))));
        }
        let svc = Service::new(PolicyConfig::default(), Some(policy), mock.clone());
        Self::with(svc, mock)
    }

    fn with(svc: Service<Mock>, mock: Mock) -> Self {
        Self {
            svc,
            mock,
            state: Mutex::default(),
        }
    }

    // ---- 要求 ----

    /// ブリッジに 1 行を渡し、応答の 1 行（改行つき）を受け取る。`pid` はパイプの相手の PID。
    ///
    /// ブリッジと同じく、承認の要求には承認ヘルパーの署名を添えて返す。署名を付けて送り直すのは呼び出し側。
    pub fn bridge(&self, line: &[u8], pid: u32) -> Vec<u8> {
        let reply = self.send(line, pid);
        match challenge_in_reply(&reply) {
            Some(challenge) => {
                let outcome = self.approve(&challenge.request);
                reply_with_outcome(&challenge, outcome).to_vec()
            }
            None => reply,
        }
    }

    /// 1 行を送る。承認を求められたら、署名を付けて送り直した応答を返す。
    pub fn request(&self, line: &[u8], pid: u32) -> Vec<u8> {
        let reply = self.bridge(line, pid);
        match resend_with_proof(line, &reply) {
            Some(resend) => self.send(&resend, pid),
            None => reply,
        }
    }

    /// CLI からの 1 つの要求を処理する（承認まで済ませる）。
    pub fn cli(&self, request: &Value) -> Value {
        parse(&self.request(request.to_string().as_bytes(), CLI_PID))
    }

    /// 拡張がホストにつないだ（状態を最初から知らせ直す）。
    pub fn connect_host(&self) -> Vec<Value> {
        self.state().tracker = StatusTracker::default();
        self.poll_host()
    }

    /// ホストの定期の照会。変わっていれば、拡張への知らせを返す。
    pub fn poll_host(&self) -> Vec<Value> {
        let line = agent_line(&ExtensionRequest::Status, self.next_id());
        let reply = self.request(&line, HOST_PID);
        AgentStatus::from_reply(&reply)
            .and_then(|status| self.state().tracker.observe(status))
            .into_iter()
            .collect()
    }

    /// 拡張からの 1 つのメッセージを処理し、拡張へ送るメッセージを返す。
    pub fn host(&self, message: &Value) -> Vec<Value> {
        let body = message.to_string();
        let (id, request) = match parse_request(body.as_bytes()) {
            Ok(parsed) => parsed,
            Err(m) => {
                let id = request_id(body.as_bytes());
                return vec![error_message(id, "bad_request", &m)];
            }
        };
        let reply = self.request(&agent_line(&request, self.next_id()), HOST_PID);
        let mut out = vec![to_extension(id, &reply)];
        out.extend(self.poll_host());
        out
    }

    /// ロックする（サービスの終了・ログオフと同じ。保留中の承認も捨てる）。解錠の期限切れの代わりには使えない。
    pub fn lock(&self) {
        self.svc.wipe();
    }

    // ---- 起きたことを見る ----

    /// 前に呼んでから自動で通した、サービスモードの承認の画面（`heading`・`body`）。
    pub fn take_approvals(&self) -> Vec<Value> {
        std::mem::take(&mut self.state().approvals)
    }

    /// 受けた要求。`<cmd> <key_id>`（`key_ids` なら最初の 1 つ、無ければ `<cmd>` だけ）の形で、署名を付けた
    /// 送り直しは先頭に `approved ` が付く。
    pub fn log(&self) -> Vec<String> {
        self.state().log.clone()
    }

    /// 封印して保存してある鍵の ID。
    pub fn key_ids(&self) -> Vec<String> {
        let st = self.mock.st();
        st.sealed
            .iter()
            .flat_map(|file| file.keys.keys().cloned())
            .collect()
    }

    // ---- 状態を用意する ----

    /// このサービスの署名の鍵を作り（あればそのまま使い）、署名鍵の一覧に載せる鍵の ID と公開鍵を返す。
    pub fn creator_signer(&self, account_id: &str) -> Result<(String, String), PlatformError> {
        self.mock
            .creator_enrollment(account_id, &[0; 32], true)
            .map(|enrolled| (enrolled.signer_id, enrolled.public_key))
    }

    /// 受取先の登録（`serk account register-vault-creator`）を、今のペアリングで済ませた状態にする。
    /// ペアリングが無ければ、それも済ませる。
    pub fn install_creator_setup(&self, setup: &CreatorSetup) -> Result<(), PlatformError> {
        let invalid = |_| PlatformError::new(ErrorCode::BadRequest, "登録の形が違います");
        let (origin, account_id) = (&setup.scope.origin, &setup.scope.account_id);
        let scope = serk_core::local_transfer::pairing_slot(origin, account_id).map_err(invalid)?;
        let slot = format!("{scope}-{}", setup.account_tag);
        let pairing = match self.mock.load_web_pairing(&slot)? {
            Some(pairing) => pairing,
            None => {
                let pairing = serk_core::local_transfer::PairingKey::generate().map_err(invalid)?;
                self.mock.save_web_pairing(&slot, &pairing)?;
                pairing
            }
        };
        let id = pairing.service_id(origin, account_id).map_err(invalid)?;
        let number = self.mock.load_pairing_numbers()?.current(&scope);
        self.svc.save_registration(setup, id.clone(), number)?;
        self.svc.save_creator_checkpoint_with_source(
            &setup.scope,
            &setup.checkpoint,
            &id,
            number,
            None,
        )
    }

    /// 利用者が承認したポリシーを、版 `version` で適用した状態にする（サービスモード）。
    pub fn install_policy(&self, version: u64, body: &[u8]) -> Result<(), String> {
        let signed = self.svc.signed().ok_or("サービスモードではありません")?;
        let config = PolicyConfig::from_json(body).map_err(|e| e.to_string())?;
        // 製品と同じ処理を通す（前のポリシーで作った承認の要求も捨てる）
        let mut current = lock_ignoring_poison(&signed.policy_version);
        let mut core = self.svc.core();
        self.svc
            .commit_policy(signed, &mut current, &mut core, version, body, config)
            .map_err(|e| e.message)
    }

    /// 保存されているポリシーの本文。
    pub fn policy(&self) -> Option<Vec<u8>> {
        self.mock.st().policy.as_ref().map(|(_, body)| body.clone())
    }

    /// 鍵を 1 つ失った状態にする。保存した鍵から消してロックするので、次の解錠から無くなる。あったら真。
    pub fn remove_key(&self, key_id: &str) -> bool {
        let removed = self
            .mock
            .st()
            .sealed
            .as_mut()
            .is_some_and(|file| file.keys.remove(key_id).is_some());
        self.lock();
        removed
    }

    /// 封印した鍵を 1 つ壊してロックする（次の解錠で復元できなくなる）。あったら真。
    pub fn corrupt_key(&self, key_id: &str) -> bool {
        let found = self
            .mock
            .st()
            .sealed
            .as_mut()
            .and_then(|file| file.keys.get_mut(key_id))
            .map(|entry| entry.ciphertext = B64.encode([0; 48]))
            .is_some();
        self.lock();
        found
    }

    /// 預けた鍵と記録の `key_id` を替えて、ロックする（前の版が付けた ID で預けた状態にする）。
    /// 鍵が無ければ `false`。
    pub fn rename_key(&self, from: &str, to: &str) -> bool {
        let found = self.mock.rename_key(from, to);
        self.lock();
        found
    }

    /// 控えた Vault の名前を消す（名前を控える前の版から更新した直後の代わり）。
    pub fn remove_vault_names(&self) {
        self.mock.st().vault_names = Default::default();
        self.svc.core().set_names(Default::default());
    }

    /// 記録のファイルだけを消す（記録を作る前の版で預けた鍵と同じ状態にする）。
    pub fn remove_key_records(&self) {
        self.mock.st().key_records = None;
    }

    /// `prefix`（[`Self::log`] の形）で始まる要求を断る。`None` で戻す。
    pub fn refuse(&self, prefix: Option<&str>) {
        self.state().refused = prefix.map(str::to_owned);
    }

    /// 保存を失敗させる。`false` で戻す。
    pub fn fail_saves(&self, store: Store, fail: bool) {
        let mut st = self.mock.st();
        match store {
            Store::Keys => st.fail_save = fail,
            Store::Records => st.fail_records_save = fail,
        }
    }

    // ---- 中の処理 ----

    fn state(&self) -> MutexGuard<'_, State> {
        lock_ignoring_poison(&self.state)
    }

    fn next_id(&self) -> u64 {
        let mut state = self.state();
        state.next_id += 1;
        state.next_id
    }

    /// 承認ヘルパーと同じ検査をして署名する。
    fn approve(&self, request: &crate::approver::HelperRequest) -> Result<HelperOutcome, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let checked = check_request(request, SID, now)?;
        let (choice, message) = checked
            .choice_and_message(false)
            .ok_or("署名する範囲を作れません")?;
        self.state()
            .approvals
            .push(json!({"heading": checked.text.heading, "body": checked.text.body().as_str()}));
        Ok(HelperOutcome::Approved {
            choice,
            signature: B64.encode(key().sign(&message)),
        })
    }

    fn send(&self, line: &[u8], pid: u32) -> Vec<u8> {
        let request = parse(line);
        let key = request["key_id"]
            .as_str()
            .or_else(|| request["key_ids"][0].as_str())
            .unwrap_or_default();
        let entry = format!("{} {key}", request["cmd"].as_str().unwrap_or_default());
        let entry = entry.trim_end();
        {
            let mut state = self.state();
            let approved = if request.get("approval").is_some() {
                "approved "
            } else {
                ""
            };
            state.log.push(format!("{approved}{entry}"));
            if state
                .refused
                .as_deref()
                .is_some_and(|p| entry.starts_with(p))
            {
                let mut reply = json!({
                    "v": request["v"], "id": request["id"], "ok": false,
                    "error": {"code": "internal", "message": "refused by the test"},
                })
                .to_string()
                .into_bytes();
                reply.push(b'\n');
                return reply;
            }
        }
        let (response, _) = self.svc.handle_line(
            line,
            &ConnectionInfo {
                pipe_client_pid: pid,
            },
        );
        response
            .to_line_version(self.svc.protocol_version())
            .to_vec()
    }
}

/// 解釈できない行は `null` にする（サービスは、そのまま受け取って断る）。
fn parse(line: &[u8]) -> Value {
    serde_json::from_slice(line).unwrap_or(Value::Null)
}
