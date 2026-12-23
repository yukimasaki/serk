//! 本物の常駐エージェント（[`Harness`]）につなぐ、テスト用のブリッジ。
//!
//! 鍵の ID・種別・モード・承認の条件は、本物のコードが判定する。ここで置き換えるのは Named Pipe だけで、
//! 代わりに FIFO を使う。サービスと user モードのエージェントを 1 つずつ動かす。

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serk_core::local_transfer::Offer;
use serk_win_agent::service::test_support::Harness;
pub use serk_win_agent::service::test_support::SERVICE_ID;

use crate::agent::{AgentMode, test_mode};

/// 要求のうち、`<svc|user> <cmd> <key_id>` が 1 つ目の文字列で始まるものを、2 つ目のコードで断る。3 つ目が
/// 真なら、1 回だけ断る。
type Refusals = Arc<Mutex<Option<(String, &'static str, bool)>>>;

/// 決めた要求を受けたときに、処理する前に 1 回だけ呼ぶ（ほかのプロセスの割り込みの代わり）。
type Hook = (
    String,
    Box<dyn Fn() -> bool + Send>,
    Box<dyn FnOnce() + Send>,
);

#[derive(Clone)]
struct Endpoint {
    service: Arc<Harness>,
    user: Arc<Harness>,
    log: Arc<Mutex<Vec<String>>>,
    approvals: Arc<Mutex<Vec<String>>>,
    refusals: Refusals,
    hook: Arc<Mutex<Option<Hook>>>,
    offer: Arc<Mutex<Option<Offer>>>,
    hidden: Arc<Mutex<Option<String>>>,
}

/// サービス（`--service`）と user モードのエージェントの両方が動いている Windows の代わり。
pub struct ServiceAgent {
    pub script: PathBuf,
    pub service: Arc<Harness>,
    pub user: Arc<Harness>,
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

        let service = Arc::new(Harness::service().unwrap());
        let user = Arc::new(Harness::user());
        let endpoint = Endpoint {
            service: service.clone(),
            user: user.clone(),
            log: Arc::default(),
            approvals: Arc::default(),
            refusals: Arc::default(),
            hook: Arc::default(),
            offer: Arc::default(),
            hidden: Arc::default(),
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
            service,
            user,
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
        *self.endpoint.refusals.lock().unwrap() = prefix.map(|prefix| (prefix, "internal", false));
    }

    /// [`Self::refuse`] の、次の 1 回だけ断る版。
    pub fn refuse_once(&self, prefix: String) {
        *self.endpoint.refusals.lock().unwrap() = Some((prefix, "internal", true));
    }

    /// `ping` の応答から、対応の印 `capability` を外す（古いエージェントの代わり）。
    pub fn hide_capability(&self, capability: &str) {
        *self.endpoint.hidden.lock().unwrap() = Some(capability.to_owned());
    }

    /// サービスが、`cmd` の要求に「この Windows ユーザーは登録されていない」と答える。
    pub fn unenroll_at(&self, cmd: &str) {
        *self.endpoint.refusals.lock().unwrap() =
            Some((format!("svc {cmd}"), "not_enrolled", false));
    }

    /// `prefix`（[`Self::log`] の形）で始まる次の要求を処理する前に、`run` を呼ぶ。
    pub fn before(&self, prefix: String, run: impl FnOnce() + Send + 'static) {
        self.before_when(prefix, || true, run);
    }

    /// [`Self::before`] の、`ready` が真になってからの最初の要求で呼ぶ版。
    pub fn before_when(
        &self,
        prefix: String,
        ready: impl Fn() -> bool + Send + 'static,
        run: impl FnOnce() + Send + 'static,
    ) {
        *self.endpoint.hook.lock().unwrap() = Some((prefix, Box::new(ready), Box::new(run)));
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
        self.service.lock();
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
        let peer = pid.parse().unwrap();
        for line in BufReader::new(input).split(b'\n') {
            let reply = self.reply(&line.unwrap(), service, peer);
            if out.write_all(&reply).is_err() {
                return;
            }
        }
    }

    fn reply(&self, line: &[u8], service: bool, peer: u32) -> Vec<u8> {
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
            .take_if(|(prefix, ready, _)| entry.starts_with(prefix.as_str()) && ready());
        if let Some((_, _, run)) = hook {
            run();
        }
        let refused = {
            let mut refusals = self.refusals.lock().unwrap();
            let matched = refusals
                .as_ref()
                .filter(|(prefix, ..)| entry.starts_with(prefix.as_str()))
                .map(|(_, code, once)| (*code, *once));
            if let Some((_, true)) = matched {
                *refusals = None;
            }
            matched.map(|(code, _)| code)
        };
        if let Some(code) = refused {
            let mut line = serde_json::to_vec(&serde_json::json!({
                "v": request["v"], "id": request["id"], "ok": false,
                "error": {"code": code, "message": "refused by the test"},
            }))
            .unwrap();
            line.push(b'\n');
            return line;
        }
        let mut reply = agent.bridge(line, peer);
        if let Some(name) = self.hidden.lock().unwrap().as_ref() {
            if text("cmd") == "ping" {
                let mut pong: serde_json::Value = serde_json::from_slice(&reply).unwrap();
                assert!(
                    pong["result"]
                        .as_object_mut()
                        .unwrap()
                        .remove(name)
                        .is_some(),
                    "{pong}"
                );
                reply = serde_json::to_vec(&pong).unwrap();
                reply.push(b'\n');
            }
        }
        if text("cmd") == "local_vault_deposit_begin" {
            let reply: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            if let Ok(offer) = serde_json::from_value(reply["result"]["offer"].clone()) {
                *self.offer.lock().unwrap() = Some(offer);
            }
        }
        reply
    }
}
