//! サービス側のペアリング・一時受取要求・Windows Hello での単発承認。
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::local_transfer::{
    PairingKey, Pending, Reply, Scope, ServerAccount, Subject as TransferSubject,
};
use serk_core::webui_pairing::{PAIRING_LIFETIME_MS, ServicePairing, Verified};
use zeroize::Zeroizing;

use super::{
    AgentCore, ApprovalProof, ConfirmText, ErrorCode, Platform, PlatformError, Response, Service,
    Subject, SymmetricKey, bad, decode_secret, engine_err, lock_ignoring_poison, platform_err,
};
use crate::confirm_text::Peer;
use crate::key_records::{KeyRecord, RecordRoute};
use crate::protocol::SecretString;
use crate::sealed::SealedFile;

const MAX_PENDING_TRANSFERS: usize = 16;
/// `pair_commit` で rB を返してよい回数と、数える期間（10 分に 5 回。#277）。
const PAIR_COMMIT_MAX: usize = 5;
const PAIR_COMMIT_WINDOW: Duration = Duration::from_secs(600);

#[derive(Default)]
pub(super) struct LocalTransfers {
    pending: HashMap<String, Transfer>,
    completed_checkpoints: HashMap<String, (Scope, u64)>,
    approved_vaults: HashMap<String, ApprovedDeposit>,
}
pub(super) struct ApprovedDeposit {
    pub(super) tag: String,
    pub(super) scope: Scope,
    pub(super) generation: u64,
    lock_epoch: u64,
    expires_at_ms: u64,
    /// 応答の認証に使ったペアリングの ID（`ServicePairing` の `service_id`）。
    pub(super) pairing_id: String,
    /// 応答の認証に使ったペアリングの、やり直しの番号。
    pub(super) pairing_number: u64,
    pub(super) plaintext: Zeroizing<Vec<u8>>,
}

impl LocalTransfers {
    pub(super) fn clear(&mut self) {
        self.pending.clear();
        self.approved_vaults.clear();
    }

    pub(super) fn purge(&mut self) {
        let now = now_ms();
        self.pending
            .retain(|_, transfer| transfer.pending.offer().request.expires_at_ms > now);
        self.approved_vaults
            .retain(|_, transfer| transfer.expires_at_ms > now);
    }
}

struct Transfer {
    pending: Pending,
    account_tag: String,
    generation: u64,
    lock_epoch: u64,
}

/// WebUI とのペアリングの要求（利用者ごとに 1 つ）と、登録できた要求の控え（#277）。
#[derive(Default)]
pub(super) struct WebuiPairing {
    pending: Option<PendingPairing>,
    /// 登録できた要求の控え。CLI の `local_pair_status` が `paired` を返すためと、`--replace` のあとに
    /// 同じアカウントの控えを捨てるために、要求の ID ごとに origin とアカウント ID も持つ。
    completed: HashMap<String, CompletedPairing>,
}

struct CompletedPairing {
    origin: String,
    account_id: String,
    /// 前の登録を解除したか（`--replace`）。
    replaced: bool,
    expires: Instant,
}

struct PendingPairing {
    origin: String,
    account_id: String,
    account_tag: String,
    slot: String,
    request_id: String,
    replace: bool,
    expires_at_ms: u64,
    state: PairState,
}

/// ペアリングの途中の状態。K は承認を待つあいだだけ持ち、ドロップでゼロ化される型に入れる。
enum PairState {
    /// B を返し、C を待っている。
    Begun(ServicePairing),
    /// A と rA を C と照らし、承認の署名を待っている。
    AwaitingApproval {
        browser_public: [u8; 32],
        browser_random: Zeroizing<[u8; 32]>,
        verified: Verified,
        /// 承認の要求を作った時点のやり直しの番号。確定時に番号が変わっていれば登録しない
        /// （承認と登録を同じ番号に結び付ける。レビュー P2）。
        expected_number: u64,
    },
}

impl WebuiPairing {
    pub(super) fn clear_pending(&mut self) {
        self.pending = None;
    }

    /// 期限を過ぎた要求と控えを捨てる（秘密はドロップでゼロ化される）。
    pub(super) fn purge(&mut self, now: Instant, now_ms: u64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.expires_at_ms <= now_ms)
        {
            self.pending = None;
        }
        self.completed.retain(|_, c| c.expires > now);
    }

    /// 同じ origin とアカウント ID の、待ちの要求と登録できた要求の控えを捨てる（`--replace` のあと）。
    pub(super) fn discard_account(&mut self, origin: &str, account_id: &str) {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.origin == origin && p.account_id == account_id)
        {
            self.pending = None;
        }
        self.completed
            .retain(|_, c| c.origin != origin || c.account_id != account_id);
    }
}

/// `pair_commit` で rB を返した時刻（利用者ごと）。10 分に 5 回まで（#277）。
///
/// ロック・解錠・要求の作り直し・アカウントや origin の違いで消したり分けたりしないので、
/// ロックで消える `LocalTransfers` ではなく `Signed` に置く。
#[derive(Default)]
pub(super) struct PairCommitLimit {
    times: VecDeque<Instant>,
}

impl PairCommitLimit {
    /// 上限に達しているか。10 分より古い記録は捨てる（古い分だけ戻る）。
    fn reached(&mut self, now: Instant) -> bool {
        while self
            .times
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= PAIR_COMMIT_WINDOW)
        {
            self.times.pop_front();
        }
        self.times.len() >= PAIR_COMMIT_MAX
    }

    fn record(&mut self, now: Instant) {
        self.times.push_back(now);
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

/// やり直しの番号の組の名前（origin とアカウント ID の組）。
fn number_scope(origin: &str, account_id: &str) -> Result<String, PlatformError> {
    serk_core::local_transfer::pairing_slot(origin, account_id)
        .map_err(|_| PlatformError::new(ErrorCode::BadRequest, "invalid pairing scope"))
}

fn pairing_slot(origin: &str, account_id: &str, tag: &str) -> serk_core::Result<String> {
    let scope = serk_core::local_transfer::pairing_slot(origin, account_id)?;
    Ok(format!("{scope}-{tag}"))
}

/// ペアリングの要求が無いときの応答。要求が無い・origin が違う・期限切れを区別させない。
fn pair_not_found(id: Option<u64>) -> Response {
    Response::err(id, ErrorCode::NotFound, "ペアリングの要求がありません")
}

/// 32 バイトの値を base64url（パディングなし）で解く。
fn decode_pair_value(text: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    (text.len() == 43 && URL_SAFE_NO_PAD.decode_slice(text, &mut out) == Ok(32)).then_some(out)
}

/// 確認コードを 3 桁ずつに分けて画面に出す（例：482 915）。
fn formatted_code(code: &str) -> String {
    if code.len() == 6 {
        format!("{} {}", &code[..3], &code[3..])
    } else {
        code.to_owned()
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `--replace` のときの接続解除の案内。同じアカウントの別の識別子の登録も解除されることを示す。
fn replace_notice(other_pairings: usize) -> String {
    if other_pairings > 0 {
        format!("登録済みのブラウザ（ほか {other_pairings} 件）との接続をすべて解除します")
    } else {
        "登録済みのブラウザとの接続を解除します".to_owned()
    }
}

/// 承認の画面に添える、同じアカウントのほかの登録の案内（ADR 0020）。`--replace` なら、それらも解除する。
fn other_pairings_notice(replace: bool, other_pairings: usize) -> Option<String> {
    if replace {
        Some(replace_notice(other_pairings))
    } else if other_pairings > 0 {
        Some(format!(
            "このアカウントには、ほかの登録があります（ほか {other_pairings} 件）"
        ))
    } else {
        None
    }
}

/// WebUI の登録の承認（#277）。`code` は、ブラウザと見比べる 6 桁の確認コード。
fn pair_prompt(
    code: Option<&str>,
    origin: &str,
    account_id: &str,
    replace: bool,
    other_pairings: usize,
) -> ConfirmText {
    ConfirmText::webui_pairing(
        code.map(formatted_code),
        replace,
        other_pairings_notice(replace, other_pairings),
        Peer::new(origin, account_id),
    )
}

/// 承認の対象。T・保存先・replace・承認時点のやり直しの番号を結び付け、今の `local_pair`
/// （pair_webui・replace_webui_pair）と種類の名前を分ける（#277）。
fn pair_subject(
    slot: &str,
    request_id: &str,
    replace: bool,
    transcript: &[u8],
    expected_number: u64,
) -> Subject {
    let kind = if replace {
        "replace_webui_pair_confirm"
    } else {
        "pair_webui_confirm"
    };
    let binding = format!(
        "{slot}:{request_id}:{}:{}:n{expected_number}",
        u8::from(replace),
        hex(transcript)
    );
    Subject::local_transfer(kind, binding.as_bytes())
}

impl<P: Platform> Service<P> {
    /// 今の番号で登録されたペアリングと、その番号を返す（ADR 0020）。番号が違うペアリングは、無いものとして
    /// 扱う。番号のファイルが読めなければエラー（最初の番号とみなさない）。ペアリングを読む所はすべてここを通す。
    fn load_current_pairing(
        &self,
        origin: &str,
        account_id: &str,
        slot: &str,
    ) -> Result<Option<(PairingKey, u64)>, PlatformError> {
        let Some(key) = self.platform.load_web_pairing(slot)? else {
            return Ok(None);
        };
        let numbers = self.platform.load_pairing_numbers()?;
        let scope = number_scope(origin, account_id)?;
        Ok(numbers
            .is_current(&scope, slot)
            .then(|| (key, numbers.current(&scope))))
    }

    /// 今のやり直しの番号（origin とアカウント ID の組）。承認の要求と、確定時の照合に使う。
    fn current_pairing_number(&self, origin: &str, account_id: &str) -> Result<u64, PlatformError> {
        let scope = number_scope(origin, account_id)?;
        Ok(self.platform.load_pairing_numbers()?.current(&scope))
    }

    /// ペアリングを登録する。`replace` なら、番号を上げて保存 → 鍵を保存 → 新しい番号の控えを保存、の順
    /// （途中で止まっても、上げた番号より古いペアリングは使えない）。
    ///
    /// 番号のファイルの読み込みから保存までは `pairing_numbers_lock` で直列化する（失われた更新と、
    /// 一時ファイル名の衝突を防ぐ）。承認の時点の番号（`expected_number`）と読み直した番号が違えば、
    /// 登録しない（承認のあいだに別の接続が `--replace` した場合。レビュー P2）。
    fn register_pairing(
        &self,
        origin: &str,
        account_id: &str,
        slot: &str,
        key: &PairingKey,
        replace: bool,
        expected_number: u64,
    ) -> Result<(), PlatformError> {
        let Some(signed) = self.signed() else {
            return Err(PlatformError::new(
                ErrorCode::Unsupported,
                "サービスモードが必要です",
            ));
        };
        let _numbers_lock = lock_ignoring_poison(&signed.pairing_numbers_lock);
        let scope = number_scope(origin, account_id)?;
        let mut numbers = self.platform.load_pairing_numbers()?;
        if numbers.current(&scope) != expected_number {
            return Err(PlatformError::new(
                ErrorCode::BadRequest,
                "やり直しの番号が変わりました。最初からやり直してください",
            ));
        }
        if replace {
            if numbers.bump(&scope).is_none() {
                return Err(PlatformError::new(
                    ErrorCode::Internal,
                    "やり直しの番号が上限です",
                ));
            }
            self.platform.save_pairing_numbers(&numbers)?;
        }
        self.platform.save_web_pairing(slot, key)?;
        numbers.register(&scope, slot);
        self.platform.save_pairing_numbers(&numbers)
    }

    /// 同じアカウントの、ほかの識別子のペアリングで、今の番号で登録されているものの数。
    fn other_pairings(&self, origin: &str, account_id: &str, slot: &str) -> usize {
        let Ok(scope) = number_scope(origin, account_id) else {
            return 0;
        };
        let (Ok(slots), Ok(numbers)) = (
            self.platform.list_web_pairing_slots(&scope),
            self.platform.load_pairing_numbers(),
        ) else {
            return 0;
        };
        slots
            .iter()
            .filter(|s| s.as_str() != slot && numbers.is_current(&scope, s))
            .count()
    }

    /// `--replace` のあと：同じ origin とアカウント ID の、待ちの要求と登録できた要求の控え、預託を捨て、
    /// 解錠の世代を進める（鍵を受け取った拡張が、世代の変化でロックされる）。
    ///
    /// 呼び出し元は `webui_pairing` → `local_transfers` の順にロックを持つ（逆順を作らない）。
    fn after_pairing_replaced(
        &self,
        pairing: &mut WebuiPairing,
        transfers: &mut LocalTransfers,
        origin: &str,
        account_id: &str,
    ) {
        pairing.discard_account(origin, account_id);
        transfers
            .approved_vaults
            .retain(|_, t| t.scope.origin != origin || t.scope.account_id != account_id);
        transfers.pending.retain(|_, t| {
            let scope = &t.pending.offer().request.scope;
            scope.origin != origin || scope.account_id != account_id
        });
        self.core().advance_generation();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn local_pair(
        &self,
        id: Option<u64>,
        origin: &str,
        account_id: &str,
        account_tag: &str,
        material: &SecretString,
        replace: bool,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let Ok(slot) = pairing_slot(origin, account_id, account_tag) else {
            return bad(id, "invalid pairing scope");
        };
        let Some(pairing) =
            decode_secret(material.expose()).and_then(|bytes| PairingKey::from_slice(&bytes).ok())
        else {
            return bad(id, "invalid pairing key");
        };
        let Ok(service_id) = pairing.service_id(origin, account_id) else {
            return bad(id, "invalid pairing key");
        };
        // 承認の要求と確定時の照合に、承認の時点のやり直しの番号を結び付ける（レビュー P2）。
        let expected_number = match self.current_pairing_number(origin, account_id) {
            Ok(number) => number,
            Err(err) => return platform_err(id, err),
        };
        let other_pairings = self.other_pairings(origin, account_id, &slot);
        let prompt = pair_prompt(None, origin, account_id, replace, other_pairings);
        let epoch = self.core().lock_epoch();
        if let Err(response) = self.signed_gate(
            signed,
            id,
            Subject::local_transfer(
                if replace {
                    "replace_webui_pair"
                } else {
                    "pair_webui"
                },
                format!("{slot}:{service_id}:n{expected_number}").as_bytes(),
            ),
            &prompt,
            None,
            epoch,
            None,
            proof,
        ) {
            return response;
        }
        // ロック順は webui_pairing → local_transfers（pair_reveal と同じ）。
        let mut pairing_state = lock_ignoring_poison(&signed.webui_pairing);
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        if self.core().lock_epoch() != epoch {
            return Response::err(id, ErrorCode::Locked, "承認中にロックされました");
        }
        let Ok(receipt) = pairing.receipt(origin, account_id) else {
            return bad(id, "invalid pairing scope");
        };
        match self.load_current_pairing(origin, account_id, &slot) {
            Ok(Some((current, _)))
                if current.verify_receipt(origin, account_id, &receipt).is_ok() =>
            {
                if replace {
                    return bad(
                        id,
                        "登録済みの鍵です。登録を確認するには --replace を外してください",
                    );
                }
            }
            Ok(Some(_)) if !replace => return bad(id, "WebUI のペアリングは登録済みです"),
            Ok(_) => {
                if let Err(err) = self.register_pairing(
                    origin,
                    account_id,
                    &slot,
                    &pairing,
                    replace,
                    expected_number,
                ) {
                    return platform_err(id, err);
                }
                if replace {
                    self.after_pairing_replaced(
                        &mut pairing_state,
                        &mut transfers,
                        origin,
                        account_id,
                    );
                } else {
                    transfers.approved_vaults.retain(|_, transfer| {
                        transfer.scope.origin != origin
                            || transfer.scope.account_id != account_id
                            || transfer.tag != account_tag
                    });
                    transfers.pending.retain(|_, transfer| {
                        let scope = &transfer.pending.offer().request.scope;
                        scope.origin != origin
                            || scope.account_id != account_id
                            || transfer.account_tag != account_tag
                    });
                }
            }
            Err(err) => return platform_err(id, err),
        }
        let mut result = serde_json::json!({"paired": true, "receipt": receipt});
        if replace {
            result["redeposit"] = self.vaults_to_redeposit(origin, account_id);
            result["unrecorded"] = self.vaults_with_unrecorded_keys();
        }
        Response::ok(id, result)
    }

    /// ペアリングをやり直したあと、WebUI から鍵を預け直すまで拡張に渡らない Vault の ID（ADR 0020 の
    /// 「ペアリングをやり直したとき」）。ロック中か、記録を読めないときは `null`（分からない）。
    fn vaults_to_redeposit(&self, origin: &str, account_id: &str) -> serde_json::Value {
        let mut core = self.core();
        let now = self.now();
        if core.generation(now).is_err() {
            return serde_json::Value::Null;
        }
        let Ok(records) = self.load_extension_records(None) else {
            return serde_json::Value::Null;
        };
        let vaults: std::collections::BTreeSet<&str> = records
            .records
            .iter()
            .filter(|(key_id, record)| {
                record.origin == origin
                    && record.account_id == account_id
                    && matches!(core.key_lookup(now, key_id), Ok((Some(_), _)))
                    && !self.is_current_pairing(record)
            })
            .map(|(_, record)| record.vault_id.as_str())
            .collect();
        serde_json::json!(vaults)
    }

    /// 記録の無い `:w:`・`:c:` の鍵が残っている Vault の ID。別の端末で作った Vault の鍵か、偽のペアリングで
    /// 預けられた鍵で、どちらかは見分けられない。拡張には渡らず、同じ Vault の `:v:` も止めうる。
    /// ロック中か、記録を読めないときは `null`（分からない）。
    fn vaults_with_unrecorded_keys(&self) -> serde_json::Value {
        let mut core = self.core();
        let now = self.now();
        if core.generation(now).is_err() {
            return serde_json::Value::Null;
        }
        self.load_extension_records(None)
            .ok()
            .and_then(|records| core.unrecorded_deposits(now, &records).ok())
            .map_or(serde_json::Value::Null, |vaults| serde_json::json!(vaults))
    }

    /// ペアリングを始める（#277。CLI だけが送れ、ホストは受け付けない）。コードを打つ今の
    /// `local_pair` はそのまま残す。要求の ID・サービスの公開鍵 B・期限を返す。
    pub(super) fn local_pair_begin(
        &self,
        id: Option<u64>,
        origin: &str,
        account_id: &str,
        account_tag: &str,
        replace: bool,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let Ok(slot) = pairing_slot(origin, account_id, account_tag) else {
            return bad(id, "invalid pairing scope");
        };
        // 登録済みで replace が無ければ、承認の画面に進む前に断る（今の local_pair と同じ規則）。
        match self.load_current_pairing(origin, account_id, &slot) {
            Ok(Some(_)) if !replace => {
                return bad(id, "WebUI のペアリングは登録済みです");
            }
            Ok(_) => {}
            Err(err) => return platform_err(id, err),
        }
        let now_ms = now_ms();
        let pairing = match ServicePairing::begin(origin, account_id, account_tag, replace, now_ms)
        {
            Ok(pairing) => pairing,
            Err(_) => return bad(id, "could not start a pairing request"),
        };
        let request_id = pairing.request_id().to_owned();
        let expires_at_ms = pairing.expires_at_ms();
        let reply = serde_json::json!({
            "request_id": request_id,
            "service_public": URL_SAFE_NO_PAD.encode(pairing.service_public()),
            "expires_at_ms": expires_at_ms,
        });
        let mut state = lock_ignoring_poison(&signed.webui_pairing);
        state.purge(self.now(), now_ms);
        // 保留は利用者ごとに 1 つ。古い要求は捨てる（秘密はドロップでゼロ化される）。
        state.pending = Some(PendingPairing {
            origin: origin.to_owned(),
            account_id: account_id.to_owned(),
            account_tag: account_tag.to_owned(),
            slot,
            request_id,
            replace,
            expires_at_ms,
            state: PairState::Begun(pairing),
        });
        Response::ok(id, reply)
    }

    /// C を受け取り rB を返す（#277）。rB を返した回数を利用者ごとに数え、10 分に 5 回で断る。
    /// 断るときは rB を作らない。
    pub(super) fn pair_commit(
        &self,
        id: Option<u64>,
        origin: &str,
        request_id: &str,
        commitment: &str,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let Some(commitment) = decode_pair_value(commitment) else {
            return bad(id, "invalid pairing commitment");
        };
        let now = self.now();
        let now_ms = now_ms();
        let mut state = lock_ignoring_poison(&signed.webui_pairing);
        state.purge(now, now_ms);
        let Some(pending) = state.pending.as_mut() else {
            return pair_not_found(id);
        };
        if pending.origin != origin || pending.request_id != request_id {
            return pair_not_found(id);
        }
        let PairState::Begun(pairing) = &mut pending.state else {
            return bad(id, "提出は 1 回だけです");
        };
        let mut limit = lock_ignoring_poison(&signed.pair_commits);
        if limit.reached(now) {
            return Response::err(
                id,
                ErrorCode::Denied,
                "ペアリングの試行が多すぎます。10 分ほど待ってからやり直してください",
            );
        }
        match pairing.commit(&commitment, now_ms) {
            Ok(reply) => {
                limit.record(now);
                Response::ok(
                    id,
                    serde_json::json!({
                        "service_public": reply.service_public,
                        "service_random": reply.service_random,
                        "account_tag": reply.account_tag,
                        "replace": reply.replace,
                        "expires_at_ms": reply.expires_at_ms,
                    }),
                )
            }
            Err(e) => Response::err(id, ErrorCode::BadRequest, e.to_string()),
        }
    }

    /// A と rA を明かす（#277）。証明なしなら C と照らして確認コード入りの承認の要求を返し、
    /// 承認の署名つきなら確かめてペアリング鍵を登録する。承認の画面は 1 つの要求に 1 回だけ。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn pair_reveal(
        &self,
        id: Option<u64>,
        origin: &str,
        request_id: &str,
        browser_public: &str,
        browser_random: &str,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let Some(public) = decode_pair_value(browser_public) else {
            return bad(id, "invalid pairing values");
        };
        let Some(random) = decode_pair_value(browser_random) else {
            return bad(id, "invalid pairing values");
        };
        let random = Zeroizing::new(random);
        let now = self.now();
        let request_now_ms = now_ms();
        // 保留の状態を短く持つ。承認を待つあいだは持たない（ほかの要求を通すため）。
        let (prompt, subject) = {
            let mut state = lock_ignoring_poison(&signed.webui_pairing);
            state.purge(now, request_now_ms);
            let Some(mut pending) = state.pending.take() else {
                return pair_not_found(id);
            };
            if pending.origin != origin || pending.request_id != request_id {
                state.pending = Some(pending);
                return pair_not_found(id);
            }
            match proof {
                None => {
                    let expected_number =
                        match self.current_pairing_number(&pending.origin, &pending.account_id) {
                            Ok(number) => number,
                            Err(err) => {
                                state.pending = Some(pending);
                                return platform_err(id, err);
                            }
                        };
                    let PairState::Begun(pairing) = pending.state else {
                        state.pending = Some(pending);
                        return bad(id, "承認の要求は 1 回だけです");
                    };
                    let Ok(verified) = pairing.reveal(&public, &random, request_now_ms) else {
                        // C と合わない・期限切れ。秘密は捨てる（ドロップでゼロ化される）
                        return bad(id, "ペアリングの確認値が一致しません");
                    };
                    let other =
                        self.other_pairings(&pending.origin, &pending.account_id, &pending.slot);
                    let prompt = pair_prompt(
                        Some(verified.code()),
                        &pending.origin,
                        &pending.account_id,
                        pending.replace,
                        other,
                    );
                    let subject = pair_subject(
                        &pending.slot,
                        &pending.request_id,
                        pending.replace,
                        verified.transcript(),
                        expected_number,
                    );
                    pending.state = PairState::AwaitingApproval {
                        browser_public: public,
                        browser_random: random,
                        verified,
                        expected_number,
                    };
                    state.pending = Some(pending);
                    (prompt, subject)
                }
                Some(_) => {
                    let PairState::AwaitingApproval {
                        browser_public,
                        browser_random,
                        verified,
                        expected_number,
                    } = &pending.state
                    else {
                        state.pending = Some(pending);
                        return bad(id, "先に確認コードの承認を求めてください");
                    };
                    if *browser_public != public || **browser_random != *random {
                        return bad(id, "ペアリングの確認値が一致しません");
                    }
                    let other =
                        self.other_pairings(&pending.origin, &pending.account_id, &pending.slot);
                    let prompt = pair_prompt(
                        Some(verified.code()),
                        &pending.origin,
                        &pending.account_id,
                        pending.replace,
                        other,
                    );
                    // 承認の要求と同じ番号で対象を作る（承認の検証と確定時の照合を一致させる）
                    let subject = pair_subject(
                        &pending.slot,
                        &pending.request_id,
                        pending.replace,
                        verified.transcript(),
                        *expected_number,
                    );
                    state.pending = Some(pending);
                    (prompt, subject)
                }
            }
        };
        let epoch = self.core().lock_epoch();
        if let Err(response) =
            self.signed_gate(signed, id, subject, &prompt, None, epoch, None, proof)
        {
            if proof.is_some() {
                // 承認が通らなかった（拒否・期限切れ・ロック）。K を捨てる
                let mut state = lock_ignoring_poison(&signed.webui_pairing);
                if state
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.request_id == request_id)
                {
                    state.pending = None;
                }
            }
            return response;
        }
        if proof.is_none() {
            // 証明なしで signed_gate が成功することはない（承認の要求を返す）
            return bad(id, "invalid pairing state");
        }
        let now = self.now();
        let now_ms_after = now_ms();
        let mut state = lock_ignoring_poison(&signed.webui_pairing);
        state.purge(now, now_ms_after);
        // ロックは、本体をロックしてから保留を捨てる。そのあいだに割り込んだ登録を通さない
        if self.core().lock_epoch() != epoch {
            state.pending = None;
            return Response::err(id, ErrorCode::Locked, "承認中にロックされました");
        }
        let Some(pending) = state.pending.take() else {
            return pair_not_found(id);
        };
        let PairState::AwaitingApproval {
            verified,
            expected_number,
            ..
        } = pending.state
        else {
            state.pending = Some(pending);
            return bad(id, "invalid pairing state");
        };
        if pending.request_id != request_id || pending.expires_at_ms <= now_ms_after {
            return pair_not_found(id);
        }
        let Ok(receipt) = verified
            .pairing_key()
            .receipt(&pending.origin, &pending.account_id)
        else {
            return bad(id, "invalid pairing scope");
        };
        let replaced =
            match self.load_current_pairing(&pending.origin, &pending.account_id, &pending.slot) {
                Ok(Some((current, _)))
                    if current
                        .verify_receipt(&pending.origin, &pending.account_id, &receipt)
                        .is_ok() =>
                {
                    if pending.replace {
                        return bad(
                            id,
                            "登録済みの鍵です。登録を確認するには replace を外してください",
                        );
                    }
                    false
                }
                Ok(Some(_)) if !pending.replace => {
                    return bad(id, "WebUI のペアリングは登録済みです");
                }
                Ok(_) => {
                    if let Err(err) = self.register_pairing(
                        &pending.origin,
                        &pending.account_id,
                        &pending.slot,
                        verified.pairing_key(),
                        pending.replace,
                        expected_number,
                    ) {
                        return platform_err(id, err);
                    }
                    pending.replace
                }
                Err(err) => return platform_err(id, err),
            };
        // 今の local_pair と同じく、そのアカウントの古い保留と承認済みの預け入れを捨てる。
        // ロック順は webui_pairing → local_transfers（local_pair と同じ）。
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        if replaced {
            self.after_pairing_replaced(
                &mut state,
                &mut transfers,
                &pending.origin,
                &pending.account_id,
            );
        } else {
            transfers.approved_vaults.retain(|_, transfer| {
                transfer.scope.origin != pending.origin
                    || transfer.scope.account_id != pending.account_id
                    || transfer.tag != pending.account_tag
            });
            transfers.pending.retain(|_, transfer| {
                let scope = &transfer.pending.offer().request.scope;
                scope.origin != pending.origin
                    || scope.account_id != pending.account_id
                    || transfer.account_tag != pending.account_tag
            });
        }
        state.completed.insert(
            pending.request_id.clone(),
            CompletedPairing {
                origin: pending.origin.clone(),
                account_id: pending.account_id.clone(),
                replaced,
                expires: now + Duration::from_millis(PAIRING_LIFETIME_MS),
            },
        );
        Response::ok(id, serde_json::json!({"paired": true, "receipt": receipt}))
    }

    /// ペアリングの要求を取り消す（#277）。
    pub(super) fn pair_cancel(&self, id: Option<u64>, origin: &str, request_id: &str) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let now = self.now();
        let mut state = lock_ignoring_poison(&signed.webui_pairing);
        state.purge(now, now_ms());
        let Some(pending) = state.pending.as_ref() else {
            return pair_not_found(id);
        };
        if pending.origin != origin || pending.request_id != request_id {
            return pair_not_found(id);
        }
        state.pending = None;
        Response::ok(id, serde_json::json!({"cancelled": true}))
    }

    /// ペアリングの要求の状態（`pending`・`paired`・`gone`）を返す（#277。CLI だけ）。
    pub(super) fn local_pair_status(&self, id: Option<u64>, request_id: &str) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let mut state = lock_ignoring_poison(&signed.webui_pairing);
        state.purge(self.now(), now_ms());
        if state
            .pending
            .as_ref()
            .is_some_and(|p| p.request_id == request_id)
        {
            return Response::ok(id, serde_json::json!({"status": "pending"}));
        }
        let Some(completed) = state.completed.get(request_id) else {
            return Response::ok(id, serde_json::json!({"status": "gone"}));
        };
        let mut result = serde_json::json!({"status": "paired"});
        if completed.replaced {
            result["redeposit"] =
                self.vaults_to_redeposit(&completed.origin, &completed.account_id);
            result["unrecorded"] = self.vaults_with_unrecorded_keys();
        }
        Response::ok(id, result)
    }

    pub(super) fn local_transfer_begin(
        &self,
        id: Option<u64>,
        scope: Scope,
        account_tag: String,
        vault_deposit: bool,
    ) -> Response {
        match self.start_local_transfer(scope, account_tag, vault_deposit) {
            Ok(offer) => Response::ok(id, serde_json::json!({"offer": offer})),
            Err(resp) => resp,
        }
    }

    /// ペアリング鍵で認証した要求を作って保留する。CLI と `checkpoint_begin` の共通処理。
    fn start_local_transfer(
        &self,
        mut scope: Scope,
        account_tag: String,
        vault_deposit: bool,
    ) -> Result<serk_core::local_transfer::Offer, Response> {
        let id = None;
        let Some(signed) = self.signed() else {
            return Err(Response::err(
                id,
                ErrorCode::Unsupported,
                "サービスモードが必要です",
            ));
        };
        let supported = if vault_deposit {
            scope.subject.is_vault_deposit()
        } else {
            scope.subject.is_creator_transfer()
        };
        if !supported {
            return Err(Response::err(
                id,
                ErrorCode::Unsupported,
                "この登録の用途には対応していません",
            ));
        }
        if let TransferSubject::CreatorRegistration {
            account_tag: expected,
            signer_id,
            service_id,
            public_key,
            ..
        }
        | TransferSubject::CreatorRegistrationKeyStates {
            account_tag: expected,
            signer_id,
            service_id,
            public_key,
            ..
        } = &scope.subject
        {
            let (signer, service) = self
                .platform
                .creator_signing_key(&scope.account_id)
                .map_err(|err| platform_err(id, err))?;
            if *expected != account_tag
                || signer.signer_id() != *signer_id
                || service != *service_id
                || signer.public_key() != *public_key
            {
                return Err(bad(id, "invalid creator signer"));
            }
        }
        // 承認の画面を出す前に、預かれない要求を断る
        self.prepare_created_deposit(id, &mut scope, &account_tag)?;
        let Ok(slot) = pairing_slot(&scope.origin, &scope.account_id, &account_tag) else {
            return Err(bad(id, "invalid pairing scope"));
        };
        let (generation, lock_epoch) = {
            let mut core = self.core();
            match core.generation(self.now()) {
                Ok(generation) => (generation, core.lock_epoch()),
                Err(e) => return Err(engine_err(id, &e)),
            }
        };
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        let now = now_ms();
        transfers.pending.retain(|_, v| {
            v.lock_epoch == lock_epoch && v.pending.offer().request.expires_at_ms > now
        });
        transfers
            .completed_checkpoints
            .retain(|_, (_, expiry)| *expiry > now);
        transfers.approved_vaults.retain(|_, transfer| {
            transfer.expires_at_ms > now && transfer.lock_epoch == lock_epoch
        });
        if transfers.pending.len()
            + transfers.completed_checkpoints.len()
            + transfers.approved_vaults.len()
            >= MAX_PENDING_TRANSFERS
        {
            return Err(bad(id, "too many transfer requests"));
        }
        let pairing = match self.load_current_pairing(&scope.origin, &scope.account_id, &slot) {
            Ok(Some((key, _))) => key,
            Ok(None) => {
                return Err(Response::err(
                    id,
                    ErrorCode::NotFound,
                    "WebUI をこのサービスに登録してください",
                ));
            }
            Err(e) => return Err(platform_err(id, e)),
        };
        let pending = match Pending::begin(scope, &pairing, now) {
            Ok(pending) => pending,
            Err(_) => return Err(bad(id, "could not start a local transfer")),
        };
        let offer = pending.offer().clone();
        transfers.pending.insert(
            offer.request.request_id.clone(),
            Transfer {
                pending,
                account_tag,
                generation,
                lock_epoch,
            },
        );
        Ok(offer)
    }

    /// CLI 用：確認値の登録で、記録とサーバの一覧から問う署名鍵 ID を埋めてから要求を作る。
    pub(super) fn begin_creator_key_states(
        &self,
        id: Option<u64>,
        mut scope: Scope,
        account_tag: String,
        extra_ids: &[String],
    ) -> Response {
        if self.signed().is_none() {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        }
        if !matches!(
            scope.subject,
            TransferSubject::CreatorCheckpoint | TransferSubject::CreatorRegistration { .. }
        ) {
            return bad(id, "invalid creator key states request");
        }
        let signer_ids = match self.collect_signer_ids(
            &scope.origin,
            &scope.account_id,
            &scope.account_key_id,
            extra_ids,
        ) {
            Ok(ids) => ids,
            Err(err) => return platform_err(id, err),
        };
        scope.subject = match scope.subject {
            TransferSubject::CreatorCheckpoint => TransferSubject::CreatorKeyStates { signer_ids },
            TransferSubject::CreatorRegistration {
                account_tag,
                signer_id,
                service_id,
                public_key,
                initialize,
            } => TransferSubject::CreatorRegistrationKeyStates {
                account_tag,
                signer_id,
                service_id,
                public_key,
                initialize,
                signer_ids,
            },
            _ => return bad(id, "invalid creator key states request"),
        };
        if scope.validate().is_err() {
            return bad(id, "invalid creator key states request");
        }
        self.local_transfer_begin(id, scope, account_tag, false)
    }

    /// 拡張用：origin とアカウント ID から対象アカウントを 1 つに絞り、確認値の登録を始める（ADR 0020）。
    pub(super) fn checkpoint_begin(
        &self,
        id: Option<u64>,
        origin: &str,
        account_id: &str,
        account_key_id: &str,
    ) -> Response {
        if self.signed().is_none() {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        }
        let Ok(slot) = serk_core::local_transfer::pairing_slot(origin, account_id) else {
            return bad(id, "invalid pairing scope");
        };
        let slots = match self.platform.list_web_pairing_slots(&slot) {
            Ok(slots) => slots,
            Err(err) => return platform_err(id, err),
        };
        let prefix = format!("{slot}-");
        let mut current_tags = std::collections::BTreeSet::new();
        for candidate in slots {
            let Some(tag) = candidate.strip_prefix(&prefix) else {
                continue;
            };
            if crate::protocol::is_valid_id(tag)
                && self.pairing_is_current_from_slot(origin, account_id, &candidate)
            {
                current_tags.insert(tag.to_owned());
            }
        }
        let tag = match current_tags.len() {
            0 => {
                return Response::err(
                    id,
                    ErrorCode::NotFound,
                    "WebUI が登録されていません。`serk agent pair-web` を実行してください",
                );
            }
            1 => current_tags.into_iter().next().unwrap_or_default(),
            _ => {
                return Response::err(
                    id,
                    ErrorCode::BadRequest,
                    "対象のアカウントが 1 つに決まりません。`serk trust-creator-checkpoint --local` を実行してください",
                );
            }
        };
        // 前の Account Key の ID なら要求を作らない
        let mut checkpoint_scope = Scope {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.into(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        match self.platform.load_creator_checkpoint(&checkpoint_scope) {
            Ok(Some(pin)) if pin.account_key_id != account_key_id => {
                return Response::err(id, ErrorCode::BadRequest, "前のアカウントの鍵の一覧です");
            }
            Ok(_) => {}
            Err(err) => return platform_err(id, err),
        }
        let signer_ids = match self.collect_signer_ids(origin, account_id, account_key_id, &[]) {
            Ok(ids) => ids,
            Err(err) => return platform_err(id, err),
        };
        checkpoint_scope.subject = TransferSubject::CreatorKeyStates { signer_ids };
        match self.start_local_transfer(checkpoint_scope, tag.clone(), false) {
            Ok(offer) => Response::ok(
                id,
                serde_json::json!({
                    "offer": offer,
                    "page": format!("{origin}/setup/creator-checkpoint#request={}", offer.request.request_id),
                }),
            ),
            Err(resp) => resp,
        }
    }

    /// 記録（`:c:`）と、CLI がサーバの一覧から読んだ署名鍵 ID のうち、失効一覧に無いものを最大 32 件返す。
    pub(super) fn collect_signer_ids(
        &self,
        origin: &str,
        account_id: &str,
        account_key_id: &str,
        extra_ids: &[String],
    ) -> Result<Vec<String>, PlatformError> {
        let unlock_key = self.platform.obtain_unlock_key()?;
        let records = match self.platform.load_key_records()? {
            Some(sealed) => sealed
                .open(&unlock_key)
                .map_err(|_| PlatformError::new(ErrorCode::Internal, "鍵の記録を読めません"))?,
            None => crate::key_records::KeyRecords::default(),
        };
        let states = match self.platform.load_creator_key_states()? {
            Some(sealed) => sealed
                .open(&unlock_key)
                .map_err(|_| PlatformError::new(ErrorCode::Internal, "署名鍵の状態を読めません"))?,
            None => crate::creator_key_states::CreatorKeyStates::default(),
        };
        let checkpoint_scope = Scope {
            origin: origin.into(),
            account_id: account_id.into(),
            account_key_id: account_key_id.into(),
            subject: TransferSubject::CreatorCheckpoint,
        };
        let pin = self
            .platform
            .load_creator_checkpoint(&checkpoint_scope)?
            .unwrap_or(serk_core::creator::CreatorRegistryPin {
                account_id: account_id.into(),
                account_key_id: account_key_id.into(),
                version: 0,
                digest: String::new(),
            });
        // 優先順：①今の版で未確認の ID、②今の版で確認済みの ID、③CLI の extra_ids。
        // 各グループ内では新しい記録の ID から入れる（ADR 0020）。32 件超でも再実行で残りを消化できる。
        let mut candidates: Vec<(u8, u64, u64, String)> = records
            .records
            .values()
            .filter(|record| {
                record.origin == origin
                    && record.account_id == account_id
                    && record
                        .creator
                        .as_ref()
                        .is_some_and(|c| c.account_key_id == account_key_id)
            })
            .filter_map(|record| {
                record.creator.as_ref().map(|creator| {
                    let signer_id = creator.signing_key_id.as_str();
                    let verified = !signer_id.is_empty()
                        && states.is_active_with(
                            &unlock_key,
                            signer_id,
                            &checkpoint_scope,
                            &pin,
                            |pid, pnum| {
                                self.pairing_is_current_any_slot(origin, account_id, pid, pnum)
                            },
                        );
                    (
                        u8::from(verified),
                        record.generation,
                        record.key_epoch,
                        creator.signing_key_id.clone(),
                    )
                })
            })
            .filter(|(_, _, _, id)| !states.is_revoked(origin, account_id, account_key_id, id))
            .collect();
        // 別 PC の署名鍵は記録が無い段階でもサーバの一覧から確認できるよう、CLI が読んだ ID も足す。
        // 失効一覧にある ID は聞かない（状態は WebUI が Account Key で検証した一覧から返す）。
        candidates.extend(
            extra_ids
                .iter()
                .filter(|id| !states.is_revoked(origin, account_id, account_key_id, id))
                .map(|id| (2, 0, 0, id.clone())),
        );
        candidates.sort_by(|a, b| (a.0, b.1, b.2, &b.3).cmp(&(b.0, a.1, a.2, &a.3)));
        let mut seen = std::collections::BTreeSet::new();
        let mut ids = Vec::new();
        for (_, _, _, id) in candidates {
            if seen.insert(id.clone()) {
                ids.push(id);
                if ids.len() == serk_core::local_transfer::MAX_KEY_STATE_IDS {
                    break;
                }
            }
        }
        ids.sort();
        Ok(ids)
    }

    pub(super) fn local_checkpoint_offer(
        &self,
        id: Option<u64>,
        origin: &str,
        request_id: &str,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let transfers = lock_ignoring_poison(&signed.local_transfers);
        let Some(transfer) = transfers.pending.get(request_id) else {
            return Response::err(
                id,
                ErrorCode::NotFound,
                "署名鍵のチェックポイントの要求がありません",
            );
        };
        let offer = transfer.pending.offer();
        if offer.request.scope.origin != origin
            || !offer.request.scope.subject.is_creator_transfer()
            || offer.request.expires_at_ms <= now_ms()
            || transfer.lock_epoch != self.core().lock_epoch()
        {
            return Response::err(
                id,
                ErrorCode::NotFound,
                "署名鍵のチェックポイントの要求がありません",
            );
        }
        Response::ok(id, serde_json::json!({"offer": offer}))
    }

    pub(super) fn checkpoint_completed(&self, scope: &Scope, request_id: &str) -> bool {
        self.signed().is_some_and(|signed| {
            let transfers = lock_ignoring_poison(&signed.local_transfers);
            transfers
                .completed_checkpoints
                .get(request_id)
                .is_some_and(|(completed, expiry)| completed == scope && *expiry > now_ms())
        })
    }

    pub(super) fn local_transfer_finish(
        &self,
        id: Option<u64>,
        reply: &Reply,
        proof: Option<&ApprovalProof>,
        checkpoint_origin: Option<&str>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        let now = now_ms();
        let lock_epoch = self.core().lock_epoch();
        transfers.pending.retain(|_, v| {
            v.lock_epoch == lock_epoch && v.pending.offer().request.expires_at_ms > now
        });
        let Some(transfer) = transfers.pending.get(&reply.request_id) else {
            return Response::err(id, ErrorCode::NotFound, "保存の要求がありません");
        };
        let request = &transfer.pending.offer().request;
        if let Some(origin) = checkpoint_origin {
            if request.scope.origin != origin || !request.scope.subject.is_creator_transfer() {
                return bad(id, "invalid checkpoint request");
            }
        }
        let Ok(slot) = pairing_slot(
            &request.scope.origin,
            &request.scope.account_id,
            &transfer.account_tag,
        ) else {
            return bad(id, "invalid pairing scope");
        };
        let (pairing, pairing_number) = match self.load_current_pairing(
            &request.scope.origin,
            &request.scope.account_id,
            &slot,
        ) {
            Ok(Some(found)) => found,
            Ok(None) => return Response::err(id, ErrorCode::NotFound, "WebUI の登録がありません"),
            Err(e) => return platform_err(id, e),
        };
        if transfer.pending.authenticate(&pairing, reply, now).is_err() {
            return Response::err(id, ErrorCode::Denied, "WebUI の応答を確認できません");
        }
        let Ok(binding) = serde_json::to_vec(&(request, reply, &transfer.account_tag)) else {
            return bad(id, "invalid transfer");
        };
        let peer = Peer::new(&request.scope.origin, &request.scope.account_id);
        let prompt = match &request.scope.subject {
            TransferSubject::VaultKey {
                vault_id,
                key_epoch,
                ..
            } => ConfirmText::vault_key_deposit(
                self.core().shown_vault(vault_id, 64),
                *key_epoch,
                None,
                None,
                peer,
            ),
            TransferSubject::CreatedVaultKey {
                vault_id,
                key_epoch,
                extension,
                signer_id,
                ..
            } => ConfirmText::vault_key_deposit(
                self.core().shown_vault(vault_id, 64),
                *key_epoch,
                Some(*extension),
                self.other_device_info(id, &request.scope, &transfer.account_tag, signer_id),
                peer,
            ),
            TransferSubject::CreatorCheckpoint | TransferSubject::CreatorKeyStates { .. } => {
                ConfirmText::creator_transfer(false, peer)
            }
            TransferSubject::CreatorRegistration { .. }
            | TransferSubject::CreatorRegistrationKeyStates { .. } => {
                ConfirmText::creator_transfer(true, peer)
            }
        };
        if let Err(response) = self.signed_gate(
            signed,
            id,
            Subject::local_transfer("local_transfer_finish", &binding),
            &prompt,
            None,
            transfer.lock_epoch,
            Some(transfer.generation),
            proof,
        ) {
            return response;
        }
        let Some(transfer) = transfers.pending.remove(&reply.request_id) else {
            return bad(id, "transfer already used");
        };
        let request = &transfer.pending.offer().request;
        let scope = request.scope.clone();
        let expiry = request.expires_at_ms;
        let plaintext = match transfer.pending.receive(&pairing, reply, now_ms()) {
            Ok(plaintext) => plaintext,
            Err(_) => return Response::err(id, ErrorCode::Denied, "WebUI の応答を確認できません"),
        };
        if scope.subject.is_vault_deposit() {
            let Ok(pairing_id) = pairing.service_id(&scope.origin, &scope.account_id) else {
                return bad(id, "invalid pairing scope");
            };
            let deposit = ApprovedDeposit {
                tag: transfer.account_tag,
                scope,
                generation: transfer.generation,
                lock_epoch: transfer.lock_epoch,
                expires_at_ms: expiry,
                pairing_id,
                pairing_number,
                plaintext,
            };
            // 一覧の版は暗号化された応答の中にあるので、承認のあとに確かめる。保存の直前にもう一度確かめる
            if let TransferSubject::CreatedVaultKey { .. } = &deposit.scope.subject {
                let _serial = lock_ignoring_poison(&self.creator_lock);
                if let Err(response) = self.check_created_deposit(id, &deposit) {
                    return response;
                }
            }
            transfers
                .approved_vaults
                .insert(reply.request_id.clone(), deposit);
            return Response::ok(id, serde_json::json!({"approved": true}));
        }
        let result = self.install_local_transfer(
            id,
            &scope,
            &transfer.account_tag,
            transfer.generation,
            &pairing,
            pairing_number,
            &plaintext,
        );
        if result.body.is_ok() && scope.subject.is_creator_transfer() {
            transfers
                .completed_checkpoints
                .insert(reply.request_id.clone(), (scope, expiry));
        }
        result
    }

    #[allow(clippy::too_many_arguments)]
    fn install_local_transfer(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
        session_generation: u64,
        pairing: &PairingKey,
        pairing_number: u64,
        plaintext: &[u8],
    ) -> Response {
        let Ok(pairing_id) = pairing.service_id(&scope.origin, &scope.account_id) else {
            return bad(id, "invalid pairing scope");
        };
        match &scope.subject {
            TransferSubject::CreatorKeyStates { .. } => {
                // 確認値の登録で、今の控えと一致する応答だけから署名鍵の状態を保存する。
                let mut checkpoint_scope = scope.clone();
                checkpoint_scope.subject = TransferSubject::CreatorCheckpoint;
                let current_pin = match self.platform.load_creator_checkpoint(&checkpoint_scope) {
                    Ok(Some(pin)) => pin,
                    Ok(None) => {
                        return Response::err(
                            id,
                            ErrorCode::BadRequest,
                            "先に署名鍵のチェックポイントを登録してください",
                        );
                    }
                    Err(err) => return platform_err(id, err),
                };
                let Ok(response) =
                    serk_core::local_transfer::CreatorStatesResponse::from_slice(plaintext)
                else {
                    return bad(id, "invalid creator key states");
                };
                // 別 PC の署名鍵が足されて版が進んだときも、この 1 回の応答で控えを進め、新しい版の状態を保存する。
                // 前のペアリングの控えなら同じ版・別ダイジェストも置き換えを許す（ADR 0020 の否定テスト 44・45）。
                let unlock_key = match self.platform.obtain_unlock_key() {
                    Ok(key) => key,
                    Err(err) => return platform_err(id, err),
                };
                if let Err(err) = self.check_checkpoint_pin(
                    &checkpoint_scope,
                    &current_pin,
                    &response.registry,
                    &unlock_key,
                ) {
                    return platform_err(id, err);
                }
                return self.install_creator_states(
                    id,
                    &checkpoint_scope,
                    scope,
                    account_tag,
                    session_generation,
                    &pairing_id,
                    pairing_number,
                    &response.registry,
                    &response,
                );
            }
            TransferSubject::CreatorRegistration { .. } => {
                let Ok(setup) =
                    serde_json::from_slice::<serk_core::vault_creation::CreatorSetup>(plaintext)
                else {
                    return bad(id, "invalid creator setup");
                };
                return self.install_verified_creator(
                    id,
                    &setup,
                    scope,
                    session_generation,
                    pairing_id,
                    pairing_number,
                    None,
                );
            }
            TransferSubject::CreatorRegistrationKeyStates {
                account_tag: expected,
                signer_id,
                ..
            } => {
                let Ok(payload) =
                    serk_core::local_transfer::CreatorRegistrationKeyStatesPayload::from_slice(
                        plaintext,
                    )
                else {
                    return bad(id, "invalid creator registration states");
                };
                let setup = &payload.setup;
                if setup.account_tag != *expected
                    || setup.signer_id != *signer_id
                    || setup.scope.subject != TransferSubject::CreatorCheckpoint
                    || setup.scope.origin != scope.origin
                    || setup.scope.account_id != scope.account_id
                    || setup.scope.account_key_id != scope.account_key_id
                {
                    return bad(id, "creator setup does not match the approved transfer");
                }
                return self.install_verified_creator(
                    id,
                    setup,
                    scope,
                    session_generation,
                    pairing_id,
                    pairing_number,
                    Some(&payload.states),
                );
            }
            _ => {}
        }
        match self.accept_creator_checkpoint(
            scope,
            session_generation,
            plaintext,
            &pairing_id,
            pairing_number,
        ) {
            Ok(()) => Response::ok(id, serde_json::json!({"stored": true})),
            Err(err) => platform_err(id, err),
        }
    }
    pub(super) fn local_transfer_commit(&self, id: Option<u64>, request_id: &str) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        let Some(transfer) = transfers.approved_vaults.remove(request_id) else {
            return Response::err(id, ErrorCode::NotFound, "承認済みの保存要求がありません");
        };
        if transfer.expires_at_ms <= now_ms() || self.core().lock_epoch() != transfer.lock_epoch {
            return Response::err(
                id,
                ErrorCode::Denied,
                "保存の承認が期限切れか、Windows サービスがロックされました",
            );
        }
        if let TransferSubject::CreatedVaultKey { .. } = &transfer.scope.subject {
            return self.store_created_vault_deposit(id, &transfer);
        }
        self.store_approved_vault_deposit(
            id,
            &transfer.scope,
            &transfer.tag,
            transfer.generation,
            &transfer.pairing_id,
            transfer.pairing_number,
            &transfer.plaintext,
        )
    }

    /// 鍵が無くなった `:w:` の記録を消す（解錠したときと、解錠中の削除のあと。ADR 0020 の「記録を消す時」）。
    ///
    /// ロック中の削除ではアンロック鍵が無く記録を書き換えられないので、次の解錠で消す。消すものがあるときだけ
    /// 書く。失敗しても、解錠も削除も失敗にしない（記録が残っても、鍵が無ければ拡張へは渡らない）。
    pub(super) fn prune_web_key_records(&self) {
        let mut core = self.core();
        let now = self.now();
        let Ok(generation) = core.generation(now) else {
            return;
        };
        let Ok(Some(current)) = self.platform.load_key_records() else {
            return;
        };
        if let Ok(Some(pruned)) = core.records_without_orphans(now, generation, &current) {
            let _ = self.platform.save_key_records(&pruned);
        }
    }

    /// 記録を 1 件足して保存する。鍵を保存する前に、同じ `core` のロックの中で呼ぶ（ADR 0020 の「保存の順」）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn save_key_record(
        &self,
        id: Option<u64>,
        core: &mut AgentCore,
        now: Instant,
        session_generation: u64,
        key_id: &str,
        record: KeyRecord,
        key: &SymmetricKey,
    ) -> Result<(), Response> {
        let current = self
            .platform
            .load_key_records()
            .map_err(|e| platform_err(id, e))?;
        let sealed = core
            .records_with(
                now,
                session_generation,
                key_id,
                record,
                key,
                current.as_ref(),
            )
            .map_err(|e| engine_err(id, &e))?;
        self.platform
            .save_key_records(&sealed)
            .map_err(|e| platform_err(id, e))
    }

    #[allow(clippy::too_many_arguments)]
    fn store_approved_vault_deposit(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
        session_generation: u64,
        pairing_id: &str,
        pairing_number: u64,
        plaintext: &[u8],
    ) -> Response {
        let TransferSubject::VaultKey {
            vault_id,
            generation,
            key_epoch,
        } = &scope.subject
        else {
            return Response::err(
                id,
                ErrorCode::Unsupported,
                "この登録の用途には対応していません",
            );
        };
        let Ok(key) = SymmetricKey::from_slice(plaintext) else {
            return bad(id, "invalid Vault Key");
        };
        let Ok(account) = ServerAccount::from_origin(&scope.origin, &scope.account_id) else {
            return bad(id, "invalid Vault deposit");
        };
        let key_id = serk_core::local_transfer::web_vault_key_id(
            &account,
            account_tag,
            vault_id,
            *generation as i64,
            *key_epoch as i64,
        );
        let record = KeyRecord {
            origin: scope.origin.clone(),
            account_id: scope.account_id.clone(),
            account_tag: account_tag.to_owned(),
            vault_id: vault_id.clone(),
            generation: *generation,
            key_epoch: *key_epoch,
            route: RecordRoute::WebDeposit,
            pairing_id: pairing_id.to_owned(),
            pairing_number,
            creator: None,
            mac: String::new(),
        };
        // 鍵の衝突を見る → 記録を保存 → 鍵を保存、を同じロックの中で続ける（2 つの預託が同時に来ても、片方の
        // 記録が消えないように）。違う鍵が届いたときは、記録も鍵も変えない
        let mut core = self.core();
        let now = self.now();
        if let Err(e) = core.check_same_key(now, session_generation, &key_id, vault_id, &key) {
            return engine_err(id, &e);
        }
        if let Err(response) = self.save_key_record(
            id,
            &mut core,
            now,
            session_generation,
            &key_id,
            record,
            &key,
        ) {
            return response;
        }
        let mut save = |f: &SealedFile| self.platform.save_sealed(f).map_err(|e| e.message);
        match core.store_key(
            now,
            session_generation,
            &key_id,
            vault_id,
            key,
            true,
            &mut save,
        ) {
            Ok(()) => Response::ok(id, serde_json::json!({"stored": true})),
            Err(e) => engine_err(id, &e),
        }
    }
}
