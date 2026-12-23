//! 本物の常駐エージェントの要求の処理（`serk_win_agent::service::Service`）につなぐ、テスト用のブリッジ。
//!
//! 鍵の ID・種別・モード・承認の条件は、本物のコードが判定する。代わりを置くのは、OS に依存する層
//! （封印のファイルなど）と、承認ヘルパーの署名だけ。Named Pipe の代わりに FIFO を使う。

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serk_core::creator::{CreatorRegistryPin, CreatorSigningKey};
use serk_core::local_transfer::{Offer, PairingKey, Scope};
use serk_core::vault_creation::{CreatorServiceAccount, CreatorSetup};
use serk_win_agent::approval::{ApprovalKey, CHOICE_ONCE, request_format, signed_message_for};
use serk_win_agent::approver::{HelperOutcome, challenge_in_reply, reply_with_outcome};
use serk_win_agent::engine::PromptText;
use serk_win_agent::key_records::SealedRecords;
use serk_win_agent::pairing_numbers::PairingNumbers;
use serk_win_agent::policy::PolicyConfig;
use serk_win_agent::protocol::ErrorCode;
use serk_win_agent::sealed::{SealedFile, UnlockKey, generate_unlock_key};
use serk_win_agent::service::{Approval, ConnectionInfo, Platform, PlatformError, Service};

use crate::agent::{AgentMode, test_mode};

/// テストの署名の鍵を登録したサービスの ID。
pub const SERVICE_ID: &str = "0123456789abcdef0123456789abcdef";

/// 承認ヘルパーの代わりに署名する鍵（テストのあいだ使い回す）。
struct HelloKey(rsa::PrivateKey);

struct OsRng;

impl rsa::rand_core::TryRng for OsRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::getrandom(dst).unwrap();
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for OsRng {}

impl HelloKey {
    fn get() -> &'static Self {
        static KEY: OnceLock<HelloKey> = OnceLock::new();
        KEY.get_or_init(|| Self(rsa::PrivateKey::new(&mut OsRng, 2048).unwrap()))
    }

    fn public(&self) -> ApprovalKey {
        use rsa::pkcs8::EncodePublicKey as _;
        let der = self.0.to_public_key().to_public_key_der().unwrap();
        ApprovalKey::from_spki_der(der.as_bytes()).unwrap()
    }

    fn sign(&self, request: &str) -> String {
        use rsa::signature::{SignatureEncoding as _, Signer as _};
        let format = request_format(request.as_bytes()).unwrap();
        let message = signed_message_for(format, request.as_bytes(), CHOICE_ONCE).unwrap();
        let key = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::new(self.0.clone());
        STANDARD.encode(key.sign(&message).to_vec())
    }
}

#[derive(Default)]
pub struct DiskState {
    creators: BTreeMap<String, CreatorSigningKey>,
    pub creator_setups: Vec<CreatorSetup>,
    checkpoints: BTreeMap<(String, String, String), CreatorRegistryPin>,
    sealed: Option<SealedFile>,
    records: Option<SealedRecords>,
    numbers: PairingNumbers,
    pairings: BTreeMap<String, PairingKey>,
    policy_mac: Option<Vec<u8>>,
}

/// OS に依存する層の代わり（メモリに置く）。
#[derive(Clone)]
pub struct Disk {
    unlock_key: UnlockKey,
    state: Arc<Mutex<DiskState>>,
}

impl Disk {
    fn new() -> Self {
        Self {
            unlock_key: generate_unlock_key().unwrap(),
            state: Arc::default(),
        }
    }

    pub fn state(&self) -> MutexGuard<'_, DiskState> {
        self.state.lock().unwrap()
    }

    /// このサービスの署名の鍵を作り、署名鍵の一覧に載せる値を返す。
    pub fn new_creator(&self, account_id: &str) -> (String, String) {
        let key = CreatorSigningKey::generate().unwrap();
        let public = (key.signer_id(), key.public_key());
        self.state().creators.insert(account_id.to_owned(), key);
        public
    }

    /// 封印して保存してある鍵の ID。
    pub fn key_ids(&self) -> Vec<String> {
        self.state()
            .sealed
            .as_ref()
            .map(|file| file.keys.keys().cloned().collect())
            .unwrap_or_default()
    }
}

fn checkpoint_id(scope: &Scope) -> (String, String, String) {
    (
        scope.origin.clone(),
        scope.account_id.clone(),
        scope.account_key_id.clone(),
    )
}

impl Platform for Disk {
    fn save_policy(&self, _version: u64, _body: &[u8]) -> Result<(), PlatformError> {
        Ok(())
    }

    fn obtain_unlock_key(&self) -> Result<UnlockKey, PlatformError> {
        Ok(self.unlock_key.clone())
    }

    fn creator_signing_key(
        &self,
        account_id: &str,
    ) -> Result<(CreatorSigningKey, String), PlatformError> {
        let state = self.state();
        let key = state
            .creators
            .get(account_id)
            .ok_or_else(|| PlatformError::new(ErrorCode::NotFound, "署名鍵がありません"))?;
        Ok((
            CreatorSigningKey::from_slice(key.seed()).unwrap(),
            SERVICE_ID.into(),
        ))
    }

    fn load_creator_setup(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<CreatorSetup>, PlatformError> {
        Ok(self
            .state()
            .creator_setups
            .iter()
            .find(|setup| setup.service_account() == *account)
            .cloned())
    }

    fn load_creator_checkpoint(
        &self,
        scope: &Scope,
    ) -> Result<Option<CreatorRegistryPin>, PlatformError> {
        Ok(self.state().checkpoints.get(&checkpoint_id(scope)).cloned())
    }

    fn save_creator_checkpoint(
        &self,
        scope: &Scope,
        pin: &CreatorRegistryPin,
    ) -> Result<(), PlatformError> {
        self.state()
            .checkpoints
            .insert(checkpoint_id(scope), pin.clone());
        Ok(())
    }

    fn approve(&self, _: &PromptText) -> Result<Approval, PlatformError> {
        Ok(Approval::Approved { timed: false })
    }

    fn load_sealed(&self) -> Result<Option<SealedFile>, PlatformError> {
        Ok(self.state().sealed.clone())
    }

    fn save_sealed(&self, file: &SealedFile) -> Result<(), PlatformError> {
        self.state().sealed = Some(file.clone());
        Ok(())
    }

    fn load_key_records(&self) -> Result<Option<SealedRecords>, PlatformError> {
        Ok(self.state().records.clone())
    }

    fn save_key_records(&self, records: &SealedRecords) -> Result<(), PlatformError> {
        self.state().records = Some(records.clone());
        Ok(())
    }

    fn load_policy_mac(&self) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(self.state().policy_mac.clone())
    }

    fn save_policy_mac(&self, file: &[u8]) -> Result<(), PlatformError> {
        self.state().policy_mac = Some(file.to_vec());
        Ok(())
    }

    fn load_web_pairing(&self, slot: &str) -> Result<Option<PairingKey>, PlatformError> {
        Ok(self
            .state()
            .pairings
            .get(slot)
            .map(|key| PairingKey::from_slice(key.as_bytes()).unwrap()))
    }

    fn save_web_pairing(&self, slot: &str, key: &PairingKey) -> Result<(), PlatformError> {
        let key = PairingKey::from_slice(key.as_bytes()).unwrap();
        self.state().pairings.insert(slot.to_owned(), key);
        Ok(())
    }

    fn load_pairing_numbers(&self) -> Result<PairingNumbers, PlatformError> {
        Ok(self.state().numbers.clone())
    }

    fn save_pairing_numbers(&self, numbers: &PairingNumbers) -> Result<(), PlatformError> {
        self.state().numbers = numbers.clone();
        Ok(())
    }

    fn list_web_pairing_slots(&self, scope: &str) -> Result<Vec<String>, PlatformError> {
        let prefix = format!("{scope}-");
        Ok(self
            .state()
            .pairings
            .keys()
            .filter(|slot| slot.starts_with(&prefix))
            .cloned()
            .collect())
    }
}

/// 要求のうち、`<svc|user> <cmd> <key_id>` が 1 つ目の文字列で始まるものを、2 つ目のコードで断る。
type Refusals = Arc<Mutex<Option<(String, &'static str)>>>;

/// 決めた要求を受けたときに、処理する前に 1 回だけ呼ぶ（ほかのプロセスの割り込みの代わり）。
type Hook = (String, Box<dyn FnOnce() + Send>);

#[derive(Clone)]
struct Endpoint {
    service: Arc<Service<Disk>>,
    user: Arc<Service<Disk>>,
    log: Arc<Mutex<Vec<String>>>,
    approvals: Arc<Mutex<Vec<String>>>,
    refusals: Refusals,
    hook: Arc<Mutex<Option<Hook>>>,
    offer: Arc<Mutex<Option<Offer>>>,
}

/// サービス（`--service`）と user モードのエージェントの両方が動いている Windows の代わり。
pub struct ServiceAgent {
    pub script: PathBuf,
    /// サービスのデータ。
    pub disk: Disk,
    /// user モードのエージェントのデータ。
    pub user_disk: Disk,
    control: PathBuf,
    endpoint: Endpoint,
}

impl ServiceAgent {
    pub fn new(base: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = base.join("service-agent");
        std::fs::create_dir_all(&dir).unwrap();
        let control = dir.join("control");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&control)
                .status()
                .unwrap()
                .success()
        );
        let script = dir.join("bridge.sh");
        let d = dir.display();
        std::fs::write(
            &script,
            format!(
                r#"#!/bin/sh
[ -n "$FAKE_BRIDGE_PROBE" ] && exit 0
mode=user; [ "$1" = --service ] && mode=svc
mkfifo "{d}/$$.in" "{d}/$$.out" || exit 1
echo "$$ $mode" > '{d}/control'
cat "{d}/$$.out" &
cat > "{d}/$$.in"
wait
rm -f "{d}/$$.in" "{d}/$$.out"
"#
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        super::wait_executable(&script);

        let disk = Disk::new();
        let user_disk = Disk::new();
        let user_policy = br#"{"vaults":{}}"#.to_vec();
        user_disk.state().policy_mac = Some(serk_win_agent::sealed::encode_policy_mac(
            &serk_win_agent::sealed::policy_mac(&user_disk.unlock_key, Some(&user_policy)),
        ));
        let service = Service::new(PolicyConfig::default(), None, disk.clone())
            .into_signed(
                HelloKey::get().public(),
                "S-1-5-21-1111111111-2222222222-3333333333-1001".into(),
                0,
                false,
            )
            .unwrap();
        let endpoint = Endpoint {
            service: Arc::new(service),
            user: Arc::new(Service::new(
                PolicyConfig::default(),
                Some(user_policy),
                user_disk.clone(),
            )),
            log: Arc::default(),
            approvals: Arc::default(),
            refusals: Arc::default(),
            hook: Arc::default(),
            offer: Arc::default(),
        };
        // 読み書きで開き、ブリッジが 1 つも無いあいだも FIFO を閉じない。
        let listener = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&control)
            .unwrap();
        let accept = endpoint.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(listener).lines() {
                let line = line.unwrap();
                let Some((pid, mode)) = line.split_once(' ') else {
                    return;
                };
                let (pid, service) = (pid.to_owned(), mode == "svc");
                let (dir, endpoint) = (dir.clone(), accept.clone());
                std::thread::spawn(move || endpoint.serve(&dir, &pid, service));
            }
        });
        Self {
            script,
            disk,
            user_disk,
            control,
            endpoint,
        }
    }

    /// このスレッドの CLI を、サービスが登録された端末として動かす。
    pub fn use_service(&self) {
        test_mode::set(AgentMode::Service {
            bridge: self.script.clone(),
        });
    }

    /// このスレッドの CLI を、サービスの無い端末として動かす。
    pub fn use_user_mode(&self) {
        test_mode::set(AgentMode::User);
    }

    /// `<svc|user> <cmd> <key_id>` の形で受けた要求（承認のあとの送り直しは数えない）。
    pub fn log(&self) -> Vec<String> {
        self.endpoint.log.lock().unwrap().clone()
    }

    /// 前に呼んでからあとに、Windows Hello で承認した要求の `cmd`。
    pub fn take_approvals(&self) -> Vec<String> {
        std::mem::take(&mut *self.endpoint.approvals.lock().unwrap())
    }

    /// `prefix`（[`Self::log`] の形）で始まる要求を断る。`None` で戻す。
    pub fn refuse(&self, prefix: Option<String>) {
        *self.endpoint.refusals.lock().unwrap() = prefix.map(|prefix| (prefix, "internal"));
    }

    /// サービスが、`cmd` の要求に「この Windows ユーザーは登録されていない」と答える。
    pub fn unenroll_at(&self, cmd: &str) {
        *self.endpoint.refusals.lock().unwrap() = Some((format!("svc {cmd}"), "not_enrolled"));
    }

    /// `prefix`（[`Self::log`] の形）で始まる次の要求を処理する前に、`run` を呼ぶ。
    pub fn before(&self, prefix: String, run: impl FnOnce() + Send + 'static) {
        *self.endpoint.hook.lock().unwrap() = Some((prefix, Box::new(run)));
    }

    /// [`Self::before`] で決めた処理を、もう呼んだか。
    pub fn interrupted(&self) -> bool {
        self.endpoint.hook.lock().unwrap().is_none()
    }

    /// 最後に始めた Vault の預託の要求を取り出す（WebUI が URL から受け取る、の代わり）。
    pub fn offers(&self) -> Arc<Mutex<Option<Offer>>> {
        self.endpoint.offer.clone()
    }

    /// サービスをロックする（解錠の期限が切れた、の代わり）。
    pub fn lock(&self) {
        self.endpoint.service.wipe();
    }
}

impl Drop for ServiceAgent {
    fn drop(&mut self) {
        test_mode::set(AgentMode::User);
        // 区切りの無い行で、待ち受けを終える。
        if let Ok(mut control) = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.control)
        {
            let _ = control.write_all(b"stop\n");
        }
    }
}

impl Endpoint {
    fn serve(&self, dir: &Path, pid: &str, service: bool) {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .open(dir.join(format!("{pid}.out")))
            .unwrap();
        let input = std::fs::File::open(dir.join(format!("{pid}.in"))).unwrap();
        let conn = ConnectionInfo {
            pipe_client_pid: pid.parse().unwrap(),
        };
        for line in BufReader::new(input).split(b'\n') {
            let reply = self.reply(&line.unwrap(), service, &conn);
            if out.write_all(&reply).is_err() {
                return;
            }
        }
    }

    fn reply(&self, line: &[u8], service: bool, conn: &ConnectionInfo) -> Vec<u8> {
        let request: serde_json::Value = serde_json::from_slice(line).unwrap();
        let text = |name: &str| request[name].as_str().unwrap_or_default();
        let key = match text("key_id") {
            "" => request["key_ids"][0].as_str().unwrap_or_default(),
            key => key,
        };
        let (agent, mode) = if service {
            (&self.service, "svc")
        } else {
            (&self.user, "user")
        };
        let entry = format!("{mode} {} {key}", text("cmd"))
            .trim_end()
            .to_owned();
        if request.get("approval").is_none() {
            self.log.lock().unwrap().push(entry.clone());
        } else {
            self.approvals.lock().unwrap().push(text("cmd").to_owned());
        }
        let hook = self
            .hook
            .lock()
            .unwrap()
            .take_if(|(prefix, _)| entry.starts_with(prefix.as_str()));
        if let Some((_, run)) = hook {
            run();
        }
        let refused = self
            .refusals
            .lock()
            .unwrap()
            .as_ref()
            .filter(|(prefix, _)| entry.starts_with(prefix.as_str()))
            .map(|(_, code)| *code);
        if let Some(code) = refused {
            let mut line = serde_json::to_vec(&serde_json::json!({
                "v": request["v"], "id": request["id"], "ok": false,
                "error": {"code": code, "message": "refused by the test"},
            }))
            .unwrap();
            line.push(b'\n');
            return line;
        }
        let (response, _) = agent.handle_line(line, conn);
        let line = response.to_line_version(agent.protocol_version()).to_vec();
        if text("cmd") == "local_vault_deposit_begin" {
            let reply: serde_json::Value = serde_json::from_slice(&line).unwrap();
            if let Ok(offer) = serde_json::from_value(reply["result"]["offer"].clone()) {
                *self.offer.lock().unwrap() = Some(offer);
            }
        }
        // ブリッジと承認ヘルパーと同じく、承認の要求に署名を添えて返す。
        match challenge_in_reply(&line) {
            Some(challenge) => {
                let signature = HelloKey::get().sign(&challenge.request.request);
                let choice = CHOICE_ONCE.to_owned();
                reply_with_outcome(
                    &challenge,
                    Ok(HelperOutcome::Approved { choice, signature }),
                )
                .to_vec()
            }
            None => line,
        }
    }
}
