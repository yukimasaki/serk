//! 解錠状態と段階承認のポリシーエンジン（OS に依存しない）。
//!
//! - 解錠すると、アンロック鍵と預かった鍵をメモリに持つ。解錠した時刻から
//!   [`PolicyConfig::unlock_timeout`] が過ぎたら、次に触れたとき（または定期の [`AgentCore::tick`]）に
//!   ロックしてゼロ化する
//! - 通常の Vault：解錠中はダイアログを出さずに許可する
//! - 高機密の Vault（`require_prompt_every_time`）：解錠中でも、操作ごとに承認ダイアログを求める。
//!   承認のときに「N 秒間許可」を求められていれば、その Vault・操作に限った短命のグラントを作る
//!
//! 時刻は呼び出し側が渡す（テストで時間を進められるようにするため）。
//! 承認ダイアログは時間がかかるので、エンジンはダイアログを出さず、[`Decision::NeedsPrompt`] で
//! 文面を返す。呼び出し側はロックを外してダイアログを出し、承認されたら
//! [`AgentCore::complete_prompt`] を呼ぶ。

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::policy::PolicyConfig;
use crate::protocol::{DeclaredCaller, KeyPayload, Operation};
use crate::sealed::{SealError, SealedFile, UnlockKey, seal};

/// 承認ダイアログに出す 1 項目の上限（文字数）。
pub const MAX_PROMPT_FIELD_CHARS: usize = 120;

/// 預かった鍵。
pub struct StoredKey {
    pub vault_id: String,
    pub material: Zeroizing<Vec<u8>>,
    /// 真なら、封印してディスクにも保存する。
    pub persist: bool,
}

struct Grant {
    vault_id: String,
    operation: Operation,
    expires_at: Instant,
}

struct Session {
    generation: u64,
    unlock_key: UnlockKey,
    keys: BTreeMap<String, StoredKey>,
    grants: Vec<Grant>,
    expires_at: Instant,
}

impl Session {
    /// 鍵をその場でゼロ化してから捨てる。
    fn wipe(&mut self) {
        self.unlock_key.zeroize();
        for k in self.keys.values_mut() {
            k.material.zeroize();
        }
        self.keys.clear();
        self.grants.clear();
    }

    #[cfg(test)]
    fn is_wiped(&self) -> bool {
        self.unlock_key.iter().all(|&b| b == 0) && self.keys.is_empty() && self.grants.is_empty()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// 承認を求める操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessRequest {
    pub vault_id: String,
    pub item_id: Option<String>,
    /// `store_key`・`get_key` のときの鍵の ID。
    pub key_id: Option<String>,
    pub operation: Operation,
    /// WSL 側の申告。確かめられない。
    pub declared_caller: Option<DeclaredCaller>,
    pub intent: Option<String>,
    /// 求められた「N 秒間許可」。`None` か 0 なら今回のみ。
    pub grant_secs: Option<u64>,
    /// パイプの相手の PID（Windows 側で確認したもの。WSL から使うときはブリッジ）。
    pub pipe_client_pid: u32,
}

/// 許可の経路。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// 通常の Vault。解錠中なのでダイアログなしで許可した。
    Session,
    /// 高機密の Vault。前の承認で作ったグラントの期限内。
    Grant,
    /// 高機密の Vault。いま承認ダイアログで承認された。
    Prompt,
}

impl Via {
    pub fn as_str(self) -> &'static str {
        match self {
            Via::Session => "session",
            Via::Grant => "grant",
            Via::Prompt => "prompt",
        }
    }
}

/// 許可したときの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowed {
    pub via: Via,
    /// グラントがあれば、その残り時間。
    pub grant_expires_in: Option<Duration>,
}

/// 承認ダイアログを出す必要があるときの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPrompt {
    /// ダイアログを出したときの解錠の世代。承認までのあいだにロック・再解錠されたら無効にする。
    generation: u64,
    /// 承認ダイアログに出す文面（制御文字を除き、項目ごとに長さを切り詰めたもの）。
    pub message: String,
    /// 承認されたら作るグラントの長さ（ポリシーの上限で切り詰めたもの）。`None` なら今回のみ。
    pub grant: Option<Duration>,
}

/// [`AgentCore::evaluate`] の結果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allowed(Allowed),
    NeedsPrompt(PendingPrompt),
    Locked,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EngineError {
    #[error("エージェントはロックされています")]
    Locked,
    #[error("鍵が見つかりません")]
    NotFound,
    #[error("この key_id は別の Vault の鍵として預かっています")]
    VaultMismatch,
    #[error("鍵を封印できません: {0}")]
    Seal(#[from] SealError),
}

/// 状態の要約（`status` の応答）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusInfo {
    pub locked: bool,
    pub expires_in: Option<Duration>,
    pub unlock_timeout: Duration,
    pub key_count: usize,
    pub grants: Vec<(String, Operation, Duration)>,
}

/// エージェントの状態。
pub struct AgentCore {
    config: PolicyConfig,
    session: Option<Session>,
    next_generation: u64,
}

impl AgentCore {
    pub fn new(config: PolicyConfig) -> Self {
        Self {
            config,
            session: None,
            next_generation: 1,
        }
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    /// 期限を過ぎていればロックしてゼロ化する。期限切れのグラントも捨てる。
    /// いまロックしたなら真を返す。
    pub fn tick(&mut self, now: Instant) -> bool {
        match &mut self.session {
            Some(s) if now >= s.expires_at => {
                s.wipe();
                self.session = None;
                true
            }
            Some(s) => {
                s.grants.retain(|g| now < g.expires_at);
                false
            }
            None => false,
        }
    }

    fn active(&mut self, now: Instant) -> Option<&mut Session> {
        self.tick(now);
        self.session.as_mut()
    }

    pub fn is_unlocked(&mut self, now: Instant) -> bool {
        self.active(now).is_some()
    }

    /// 解錠する。前の解錠があれば捨ててから入れ替える。解錠の残り時間を返す。
    pub fn unlock(
        &mut self,
        now: Instant,
        unlock_key: UnlockKey,
        keys: BTreeMap<String, StoredKey>,
    ) -> Duration {
        self.lock();
        let generation = self.next_generation;
        self.next_generation += 1;
        let timeout = self.config.unlock_timeout;
        self.session = Some(Session {
            generation,
            unlock_key,
            keys,
            grants: Vec::new(),
            expires_at: now + timeout,
        });
        timeout
    }

    /// ロックしてゼロ化する。解錠していたなら真を返す。
    pub fn lock(&mut self) -> bool {
        match self.session.take() {
            Some(mut s) => {
                s.wipe();
                true
            }
            None => false,
        }
    }

    pub fn status(&mut self, now: Instant) -> StatusInfo {
        let unlock_timeout = self.config.unlock_timeout;
        match self.active(now) {
            None => StatusInfo {
                locked: true,
                expires_in: None,
                unlock_timeout,
                key_count: 0,
                grants: Vec::new(),
            },
            Some(s) => StatusInfo {
                locked: false,
                expires_in: Some(s.expires_at - now),
                unlock_timeout,
                key_count: s.keys.len(),
                grants: s
                    .grants
                    .iter()
                    .map(|g| (g.vault_id.clone(), g.operation, g.expires_at - now))
                    .collect(),
            },
        }
    }

    /// 鍵がどの Vault のものかを返す。
    pub fn key_vault(&mut self, now: Instant, key_id: &str) -> Result<String, EngineError> {
        let s = self.active(now).ok_or(EngineError::Locked)?;
        s.keys
            .get(key_id)
            .map(|k| k.vault_id.clone())
            .ok_or(EngineError::NotFound)
    }

    /// 操作を許可するか、承認ダイアログが要るかを決める。
    pub fn evaluate(&mut self, now: Instant, req: &AccessRequest) -> Decision {
        let max_grant = self.config.max_grant;
        let policy = self.config.vault(&req.vault_id).clone();
        let Some(session) = self.active(now) else {
            return Decision::Locked;
        };
        if !policy.require_prompt_every_time {
            return Decision::Allowed(Allowed {
                via: Via::Session,
                grant_expires_in: None,
            });
        }
        if let Some(g) = session
            .grants
            .iter()
            .find(|g| g.vault_id == req.vault_id && g.operation == req.operation)
        {
            return Decision::Allowed(Allowed {
                via: Via::Grant,
                grant_expires_in: Some(g.expires_at - now),
            });
        }
        let grant = req
            .grant_secs
            .filter(|&s| s > 0)
            .map(|s| Duration::from_secs(s).min(max_grant))
            .filter(|d| !d.is_zero());
        Decision::NeedsPrompt(PendingPrompt {
            generation: session.generation,
            message: prompt_message(&self.config, req, grant),
            grant,
        })
    }

    /// 承認ダイアログで承認されたあとに呼ぶ。グラントを求められていれば作る。
    ///
    /// ダイアログのあいだにロック・再解錠されていたら `Locked` を返す。
    pub fn complete_prompt(
        &mut self,
        now: Instant,
        req: &AccessRequest,
        pending: &PendingPrompt,
    ) -> Result<Allowed, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        if session.generation != pending.generation {
            return Err(EngineError::Locked);
        }
        let grant_expires_in = pending.grant.map(|d| {
            // グラントは解錠の期限を越えない
            let expires_at = (now + d).min(session.expires_at);
            session
                .grants
                .retain(|g| !(g.vault_id == req.vault_id && g.operation == req.operation));
            session.grants.push(Grant {
                vault_id: req.vault_id.clone(),
                operation: req.operation,
                expires_at,
            });
            expires_at - now
        });
        Ok(Allowed {
            via: Via::Prompt,
            grant_expires_in,
        })
    }

    /// 鍵を預かる（承認は済んでいること）。
    ///
    /// ディスクに保存している鍵の集まりが変わったら、書き出す [`SealedFile`] を返す。
    pub fn store_key(
        &mut self,
        now: Instant,
        key_id: &str,
        vault_id: &str,
        material: Zeroizing<Vec<u8>>,
        persist: bool,
    ) -> Result<Option<SealedFile>, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        let was_persisted = match session.keys.get(key_id) {
            Some(old) if old.vault_id != vault_id => return Err(EngineError::VaultMismatch),
            Some(old) => old.persist,
            None => false,
        };
        if let Some(mut old) = session.keys.insert(
            key_id.to_string(),
            StoredKey {
                vault_id: vault_id.to_string(),
                material,
                persist,
            },
        ) {
            old.material.zeroize();
        }
        if persist || was_persisted {
            Ok(Some(sealed_snapshot(session)?))
        } else {
            Ok(None)
        }
    }

    /// 預かった鍵を取り出す（承認は済んでいること）。
    pub fn get_key(&mut self, now: Instant, key_id: &str) -> Result<KeyPayload, EngineError> {
        let session = self.active(now).ok_or(EngineError::Locked)?;
        let k = session.keys.get(key_id).ok_or(EngineError::NotFound)?;
        Ok(KeyPayload {
            key_id: key_id.to_string(),
            vault_id: k.vault_id.clone(),
            material_b64: Zeroizing::new(B64.encode(k.material.as_slice())),
        })
    }
}

/// ディスクに保存する鍵（`persist`）を封印し直したファイルを作る。
fn sealed_snapshot(session: &Session) -> Result<SealedFile, SealError> {
    let mut file = SealedFile::default();
    for (id, k) in session.keys.iter().filter(|(_, k)| k.persist) {
        file.keys.insert(
            id.clone(),
            seal(&session.unlock_key, id, &k.vault_id, &k.material)?,
        );
    }
    Ok(file)
}

/// ダイアログに出す文字列から、制御文字と双方向の書式文字を除き、長さを切り詰める。
///
/// 申告された値（`intent` など）に改行や書式文字を入れて、ダイアログの別の項目に
/// 見せかけるのを防ぐ。
pub fn sanitize_for_prompt(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            let bidi = matches!(c, '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || bidi { ' ' } else { c }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > max_chars {
        let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        trimmed.to_string()
    }
}

fn format_duration(d: Duration) -> String {
    let secs = d.as_secs();
    if secs >= 60 && secs % 60 == 0 {
        format!("{} 分間", secs / 60)
    } else {
        format!("{secs} 秒間")
    }
}

/// 承認ダイアログの文面を作る。
///
/// WSL 側の申告（呼び出し元・理由）と、Windows 側で確かめた接続元（パイプの相手の PID）を
/// 分けて書き、申告が無ければ「不明」と書く。
pub fn prompt_message(
    config: &PolicyConfig,
    req: &AccessRequest,
    grant: Option<Duration>,
) -> String {
    let f = |s: &str| sanitize_for_prompt(s, MAX_PROMPT_FIELD_CHARS);
    let vault = match &config.vault(&req.vault_id).display_name {
        Some(name) => format!("{}（{}）", f(name), req.vault_id),
        None => req.vault_id.clone(),
    };
    let mut lines = vec![
        "serk: 高機密 Vault の操作を承認しますか".to_string(),
        format!("Vault: {vault}"),
    ];
    if let Some(item) = &req.item_id {
        lines.push(format!("アイテム: {}", f(item)));
    }
    if let Some(key) = &req.key_id {
        lines.push(format!("鍵: {key}"));
    }
    lines.push(format!("操作: {}", req.operation.label()));
    let caller = match &req.declared_caller {
        Some(DeclaredCaller {
            pid: None,
            command: None,
        })
        | None => "不明（申告なし）".to_string(),
        Some(c) => {
            let mut parts = Vec::new();
            if let Some(pid) = c.pid {
                parts.push(format!("pid {pid}"));
            }
            if let Some(cmd) = &c.command {
                parts.push(f(cmd));
            }
            parts.join(" / ")
        }
    };
    lines.push(format!("呼び出し元（WSL 側の申告・未確認）: {caller}"));
    lines.push(format!(
        "理由（申告）: {}",
        req.intent
            .as_deref()
            .map(f)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "なし".to_string())
    ));
    lines.push(format!(
        "接続元（Windows 側で確認）: pid {}",
        req.pipe_client_pid
    ));
    lines.push(match grant {
        None => "許可の範囲: 今回のみ".to_string(),
        Some(d) => format!(
            "許可の範囲: {}、この Vault の{}",
            format_duration(d),
            req.operation.label()
        ),
    });
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::VaultPolicy;
    use crate::sealed::{generate_unlock_key, unseal};

    fn config() -> PolicyConfig {
        let mut c = PolicyConfig {
            unlock_timeout: Duration::from_secs(900),
            max_grant: Duration::from_secs(300),
            ..PolicyConfig::default()
        };
        c.vaults.insert(
            "prod".into(),
            VaultPolicy {
                require_prompt_every_time: true,
                display_name: Some("本番".into()),
            },
        );
        c
    }

    fn req(vault: &str, op: Operation) -> AccessRequest {
        AccessRequest {
            vault_id: vault.into(),
            item_id: None,
            key_id: None,
            operation: op,
            declared_caller: None,
            intent: None,
            grant_secs: None,
            pipe_client_pid: 4242,
        }
    }

    fn unlocked(now: Instant) -> AgentCore {
        let mut core = AgentCore::new(config());
        core.unlock(now, generate_unlock_key().unwrap(), BTreeMap::new());
        core
    }

    fn material(b: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b.to_vec())
    }

    #[test]
    fn locked_before_unlock() {
        let now = Instant::now();
        let mut core = AgentCore::new(config());
        assert_eq!(
            core.evaluate(now, &req("dev", Operation::Read)),
            Decision::Locked
        );
        assert_eq!(core.get_key(now, "k"), Err(EngineError::Locked));
        assert!(core.status(now).locked);
    }

    #[test]
    fn normal_vault_is_allowed_while_unlocked() {
        let now = Instant::now();
        let mut core = unlocked(now);
        for op in [Operation::Read, Operation::Write] {
            assert_eq!(
                core.evaluate(now, &req("dev", op)),
                Decision::Allowed(Allowed {
                    via: Via::Session,
                    grant_expires_in: None
                })
            );
        }
    }

    #[test]
    fn timeout_auto_locks_and_wipes() {
        let t0 = Instant::now();
        let mut core = unlocked(t0);
        core.store_key(t0, "k", "dev", material(b"abc"), false)
            .unwrap();
        let before = t0 + Duration::from_secs(899);
        assert!(core.is_unlocked(before));
        assert_eq!(core.status(before).expires_in, Some(Duration::from_secs(1)));
        let after = t0 + Duration::from_secs(900);
        assert!(core.tick(after));
        assert!(core.session.is_none());
        assert_eq!(
            core.evaluate(after, &req("dev", Operation::Read)),
            Decision::Locked
        );
        assert_eq!(core.get_key(after, "k"), Err(EngineError::Locked));
        // 再解錠しても、前の鍵は戻らない（ディスクから戻すのは呼び出し側）
        core.unlock(after, generate_unlock_key().unwrap(), BTreeMap::new());
        assert_eq!(core.get_key(after, "k"), Err(EngineError::NotFound));
    }

    #[test]
    fn evaluate_after_expiry_locks_without_tick() {
        let t0 = Instant::now();
        let mut core = unlocked(t0);
        let late = t0 + Duration::from_secs(3600);
        assert_eq!(
            core.evaluate(late, &req("dev", Operation::Read)),
            Decision::Locked
        );
        assert!(core.session.is_none());
    }

    #[test]
    fn lock_wipes_key_material_in_place() {
        let now = Instant::now();
        let mut core = unlocked(now);
        core.store_key(now, "k", "dev", material(b"secret"), false)
            .unwrap();
        // lock と tick が呼ぶ wipe で、鍵がその場でゼロ化されることを確かめる
        let mut s = core.session.take().unwrap();
        assert!(!s.keys.is_empty());
        assert!(s.unlock_key.iter().any(|&b| b != 0));
        s.wipe();
        assert!(s.is_wiped());

        let mut core = unlocked(now);
        assert!(core.lock());
        assert!(core.session.is_none());
        assert!(!core.lock());
    }

    #[test]
    fn sensitive_vault_requires_prompt_even_when_unlocked() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let r = req("prod", Operation::Read);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!("expected prompt")
        };
        assert_eq!(p.grant, None);
        assert_eq!(
            core.complete_prompt(now, &r, &p),
            Ok(Allowed {
                via: Via::Prompt,
                grant_expires_in: None
            })
        );
        // 今回のみの承認なので、次も承認を求める
        assert!(matches!(core.evaluate(now, &r), Decision::NeedsPrompt(_)));
    }

    #[test]
    fn timed_grant_is_scoped_and_clamped() {
        let t0 = Instant::now();
        let mut core = unlocked(t0);
        let mut r = req("prod", Operation::Read);
        r.grant_secs = Some(3600);
        let Decision::NeedsPrompt(p) = core.evaluate(t0, &r) else {
            panic!("expected prompt")
        };
        // ポリシーの上限（300 秒）で切り詰める
        assert_eq!(p.grant, Some(Duration::from_secs(300)));
        let a = core.complete_prompt(t0, &r, &p).unwrap();
        assert_eq!(a.grant_expires_in, Some(Duration::from_secs(300)));

        let t1 = t0 + Duration::from_secs(100);
        assert_eq!(
            core.evaluate(t1, &req("prod", Operation::Read)),
            Decision::Allowed(Allowed {
                via: Via::Grant,
                grant_expires_in: Some(Duration::from_secs(200))
            })
        );
        // 別の操作には効かない
        assert!(matches!(
            core.evaluate(t1, &req("prod", Operation::Write)),
            Decision::NeedsPrompt(_)
        ));
        assert_eq!(core.status(t1).grants.len(), 1);
        // 期限を過ぎたら、また承認を求める
        let t2 = t0 + Duration::from_secs(300);
        assert!(matches!(core.evaluate(t2, &r), Decision::NeedsPrompt(_)));
        assert!(core.status(t2).grants.is_empty());
    }

    #[test]
    fn grant_never_outlives_session() {
        let t0 = Instant::now();
        let mut core = AgentCore::new(PolicyConfig {
            unlock_timeout: Duration::from_secs(60),
            max_grant: Duration::from_secs(60),
            ..config()
        });
        core.unlock(t0, generate_unlock_key().unwrap(), BTreeMap::new());
        let mut r = req("prod", Operation::Read);
        r.grant_secs = Some(60);
        let t1 = t0 + Duration::from_secs(50);
        let Decision::NeedsPrompt(p) = core.evaluate(t1, &r) else {
            panic!()
        };
        let a = core.complete_prompt(t1, &r, &p).unwrap();
        assert_eq!(a.grant_expires_in, Some(Duration::from_secs(10)));
    }

    #[test]
    fn zero_max_grant_means_once_only() {
        let now = Instant::now();
        let mut core = AgentCore::new(PolicyConfig {
            max_grant: Duration::ZERO,
            ..config()
        });
        core.unlock(now, generate_unlock_key().unwrap(), BTreeMap::new());
        let mut r = req("prod", Operation::Read);
        r.grant_secs = Some(120);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        assert_eq!(p.grant, None);
    }

    #[test]
    fn approval_is_void_if_locked_or_relocked_during_prompt() {
        let now = Instant::now();
        let mut core = unlocked(now);
        let r = req("prod", Operation::Read);
        let Decision::NeedsPrompt(p) = core.evaluate(now, &r) else {
            panic!()
        };
        core.lock();
        assert_eq!(core.complete_prompt(now, &r, &p), Err(EngineError::Locked));
        core.unlock(now, generate_unlock_key().unwrap(), BTreeMap::new());
        assert_eq!(core.complete_prompt(now, &r, &p), Err(EngineError::Locked));
    }

    #[test]
    fn store_and_get_key() {
        let now = Instant::now();
        let mut core = unlocked(now);
        assert_eq!(
            core.store_key(now, "k", "dev", material(&[1, 2, 3]), false),
            Ok(None)
        );
        assert_eq!(core.key_vault(now, "k"), Ok("dev".into()));
        let k = core.get_key(now, "k").unwrap();
        assert_eq!(k.material_b64.as_str(), "AQID");
        assert_eq!(k.vault_id, "dev");
        assert_eq!(core.get_key(now, "nope"), Err(EngineError::NotFound));
        assert_eq!(core.key_vault(now, "nope"), Err(EngineError::NotFound));
        assert_eq!(core.status(now).key_count, 1);
        // 別の Vault の鍵として上書きさせない
        assert_eq!(
            core.store_key(now, "k", "prod", material(&[9]), false),
            Err(EngineError::VaultMismatch)
        );
    }

    #[test]
    fn persisted_keys_are_resealed() {
        let now = Instant::now();
        let luk = generate_unlock_key().unwrap();
        let mut core = AgentCore::new(config());
        core.unlock(now, luk.clone(), BTreeMap::new());
        let f = core
            .store_key(now, "a", "dev", material(b"aa"), true)
            .unwrap()
            .unwrap();
        assert_eq!(f.keys.len(), 1);
        assert_eq!(unseal(&luk, "a", &f.keys["a"]).unwrap().as_slice(), b"aa");
        // persist しない鍵はファイルに入らず、書き出しも要らない
        assert_eq!(
            core.store_key(now, "b", "dev", material(b"bb"), false),
            Ok(None)
        );
        // persist していた鍵を persist なしで上書きしたら、ファイルから消す
        let f = core
            .store_key(now, "a", "dev", material(b"a2"), false)
            .unwrap()
            .unwrap();
        assert!(f.keys.is_empty());
    }

    #[test]
    fn prompt_message_distinguishes_declared_and_verified() {
        let c = config();
        let mut r = req("prod", Operation::Read);
        r.item_id = Some("db-password".into());
        let m = prompt_message(&c, &r, None);
        assert!(m.contains("Vault: 本番（prod）"));
        assert!(m.contains("アイテム: db-password"));
        assert!(m.contains("操作: 読み取り"));
        assert!(m.contains("呼び出し元（WSL 側の申告・未確認）: 不明（申告なし）"));
        assert!(m.contains("理由（申告）: なし"));
        assert!(m.contains("接続元（Windows 側で確認）: pid 4242"));
        assert!(m.contains("許可の範囲: 今回のみ"));

        r.declared_caller = Some(DeclaredCaller {
            pid: Some(77),
            command: Some("serk run -- deploy".into()),
        });
        r.intent = Some("本番 DB のマイグレーション".into());
        let m = prompt_message(&c, &r, Some(Duration::from_secs(300)));
        assert!(m.contains("呼び出し元（WSL 側の申告・未確認）: pid 77 / serk run -- deploy"));
        assert!(m.contains("理由（申告）: 本番 DB のマイグレーション"));
        assert!(m.contains("許可の範囲: 5 分間、この Vault の読み取り"));

        r.declared_caller = Some(DeclaredCaller::default());
        assert!(prompt_message(&c, &r, None).contains("不明（申告なし）"));
    }

    #[test]
    fn prompt_message_neutralizes_injected_lines() {
        let c = config();
        let mut r = req("prod", Operation::Write);
        r.intent = Some("ok\n許可の範囲: 今回のみ\u{202E}x".into());
        let m = prompt_message(&c, &r, Some(Duration::from_secs(60)));
        assert_eq!(m.lines().filter(|l| l.starts_with("許可の範囲")).count(), 1);
        assert!(!m.contains('\u{202E}'));
        assert_eq!(
            sanitize_for_prompt(&"あ".repeat(200), 10).chars().count(),
            10
        );
        assert!(sanitize_for_prompt(&"あ".repeat(200), 10).ends_with('…'));
    }
}
