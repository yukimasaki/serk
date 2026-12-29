//! 署名付きの Vault Key をサービス内で作成し、サーバと照合されるまで隔離する。
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serk_core::account_encryption::{
    AccountEncryptionBinding, PublicVaultKeyBinding, wrap_vault_key,
};
use serk_core::local_transfer::{Subject as TransferSubject, created_vault_key_id, pairing_slot};
use serk_core::transfer::is_usable_recipient;
use serk_core::vault_creation::{
    CreatedVault, CreatorServiceAccount, CreatorSetup, NewVaultRequest, VaultReceiptVerifier,
    valid_vault_text,
};
use serk_core::{VaultMetadata, encrypt_vault_metadata, generate_vault_key};

use sha2::{Digest as _, Sha256};

use super::*;
use crate::confirm_text::Peer;
use crate::key_records::{CreatorMetadata, CreatorState, RecordRoute};

const DRAFT_TTL: Duration = Duration::from_secs(300);
const MAX_DRAFTS: usize = 16;
const KEY_EPOCH: i64 = 1;

/// キーは、呼び出し側の要求の ID（[`NewVaultRequest::request_id`]）。
pub(super) type Drafts = BTreeMap<String, PendingVault>;

pub(super) struct PendingVault {
    setup: CreatorSetup,
    request_digest: String,
    draft: CreatedVault,
    key: Option<SymmetricKey>,
    committed_generation: Option<i64>,
    /// 拡張に渡すための記録を保存できたか。
    recorded: bool,
    generation: u64,
    peer_pid: u32,
    until: Instant,
}

impl<P: Platform> Service<P> {
    pub(super) fn expire_vault_drafts(&self, now: Instant, generation: Option<u64>) {
        lock_ignoring_poison(&self.vault_drafts)
            .retain(|_, entry| generation == Some(entry.generation) && entry.until > now);
    }

    pub(super) fn creator_setup(
        &self,
        id: Option<u64>,
        account: &CreatorServiceAccount,
    ) -> Response {
        if self.signed().is_none() {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        }
        if !valid_account(account) {
            return bad(id, "invalid creator account");
        }
        match self.current_creator_setup(account) {
            Ok(current) => Response::ok(id, json!(current.map(|(setup, _)| setup))),
            Err(err) => platform_err(id, err),
        }
    }

    /// 今のペアリングで届いた受取先の登録と、その経路の控え（ADR 0020 の「ペアリングをやり直したとき」）。
    ///
    /// 控えが無い・中身が控えと違う・ペアリングをやり直した登録は、無いものとして扱う。だれの公開鍵かを
    /// 確かめられないので、Vault の作成に使わない。登録し直すと使えるようになる。
    pub(super) fn current_creator_setup(
        &self,
        account: &CreatorServiceAccount,
    ) -> Result<Option<(CreatorSetup, CreatorSetupSource)>, PlatformError> {
        let (Some(setup), Some(source)) = (
            self.platform.load_creator_setup(account)?,
            self.platform.load_creator_setup_source(account)?,
        ) else {
            return Ok(None);
        };
        let current = source.setup_sha256 == setup_digest(&setup)?
            && self.pairing_is_current(
                &account.origin,
                &account.account_id,
                &account.account_tag,
                &source.pairing_id,
                source.pairing_number,
            );
        Ok(current.then_some((setup, source)))
    }

    /// WebUI の応答として認証した登録を保存する。`pairing_id`・`pairing_number` は、認証に使ったペアリング。
    /// `states` があるときは、失効一覧 → 状態 → 控え の順で保存する（ADR 0020）。
    #[allow(clippy::too_many_arguments)]
    pub(super) fn install_verified_creator(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
        state_scope: &Scope,
        generation: u64,
        pairing_id: String,
        pairing_number: u64,
        states: Option<&serk_core::local_transfer::CreatorStatesResponse>,
    ) -> Response {
        let _serial = lock_ignoring_poison(&self.creator_lock);
        if recipient(setup).is_none() {
            return bad(id, "invalid creator setup");
        }
        let account = setup.service_account();
        let old = match self.platform.load_creator_setup(&account) {
            Ok(old) => old,
            Err(err) => return platform_err(id, err),
        };
        // 控えのダイジェストが保存済みの登録と合わないときは前のペアリング扱いにせず、厳しく判定する。
        let previous_pairing = match &old {
            Some(old) => {
                let digest = match setup_digest(old) {
                    Ok(digest) => digest,
                    Err(err) => return platform_err(id, err),
                };
                match self.platform.load_creator_setup_source(&account) {
                    Ok(Some(source)) if source.setup_sha256 == digest => {
                        match self.setup_source_is_previous_pairing(&account, &source) {
                            Ok(previous) => previous,
                            Err(err) => return platform_err(id, err),
                        }
                    }
                    Ok(_) => false,
                    Err(err) => return platform_err(id, err),
                }
            }
            None => false,
        };
        if old
            .as_ref()
            .is_some_and(|old| is_rollback(old, setup, previous_pairing))
        {
            return bad(id, "受取先鍵または署名鍵一覧が以前のバージョンです");
        }
        if let Err(response) = self.check_creator_checkpoint(id, setup) {
            return response;
        }
        match self.platform.creator_signing_key(&setup.scope.account_id) {
            Ok((key, _)) if key.signer_id() == setup.signer_id => {}
            Ok(_) => return bad(id, "署名鍵が一致しません"),
            Err(err) => return platform_err(id, err),
        }
        {
            let mut core = self.core();
            if core.generation(self.now()).ok() != Some(generation) {
                return engine_err(id, &EngineError::SessionChanged);
            }
            if let Err(err) = self.save_registration(setup, pairing_id.clone(), pairing_number) {
                return platform_err(id, err);
            }
        }
        match states {
            Some(states) => self.install_creator_states_locked(
                id,
                &setup.scope,
                state_scope,
                &setup.account_tag,
                generation,
                &pairing_id,
                pairing_number,
                &setup.checkpoint,
                states,
            ),
            None => {
                match self.accept_creator_checkpoint_locked(
                    &setup.scope,
                    generation,
                    &setup.checkpoint,
                    &pairing_id,
                    pairing_number,
                ) {
                    Ok(()) => Response::ok(id, json!({"stored": true})),
                    Err(err) => platform_err(id, err),
                }
            }
        }
    }

    /// 受取先の登録と、それを認証したペアリングの控えを、この順に保存する。
    ///
    /// あいだで止まると、控えのダイジェストが合わないので、登録は無いものとして扱われる。
    pub(super) fn save_registration(
        &self,
        setup: &CreatorSetup,
        pairing_id: String,
        pairing_number: u64,
    ) -> Result<(), PlatformError> {
        let setup_sha256 = setup_digest(setup)?;
        self.platform.save_creator_setup(setup)?;
        self.platform.save_creator_setup_source(
            &setup.service_account(),
            &CreatorSetupSource {
                setup_sha256,
                pairing_id,
                pairing_number,
            },
        )
    }

    pub(super) fn begin_vault_creation(
        &self,
        id: Option<u64>,
        req: &NewVaultRequest,
        resume_existing: bool,
        conn: &ConnectionInfo,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let Some(public) = recipient(&req.setup) else {
            return bad(id, "invalid creator setup");
        };
        if conn.pipe_client_pid == 0
            || !valid_vault_id(&req.request_id)
            || !valid_vault_text(&req.name, &req.description)
        {
            return bad(id, "invalid new Vault");
        }

        let _serial = lock_ignoring_poison(&self.creator_lock);
        if let Err(response) = self.check_registered_creator(id, &req.setup) {
            return response;
        }
        let Ok(body) = serk_core::json::to_vec_zeroizing(req) else {
            return bad(id, "invalid new Vault");
        };
        let digest = payload_digest("vault-creation-draft", &body);
        let mut drafts = lock_ignoring_poison(&self.vault_drafts);
        let now = self.now();
        let generation = match self.core().generation(now) {
            Ok(generation) => generation,
            Err(err) => return engine_err(id, &err),
        };
        drafts.retain(|_, entry| entry.until > now && entry.generation == generation);
        let at_capacity = drafts.values().filter(|entry| entry.key.is_some()).count() >= MAX_DRAFTS;
        let existing = drafts.get_mut(&req.request_id);
        if let Some(old) = existing.as_ref() {
            if old.request_digest != digest {
                return bad(id, "要求 ID は別の作成要求に使用されています");
            }
            if old.peer_pid == conn.pipe_client_pid {
                return Response::ok(id, json!(old.draft));
            }
        } else {
            if resume_existing {
                return Response::err(id, ErrorCode::NotFound, "保留中の Vault の鍵がありません");
            }
            if at_capacity {
                return bad(id, "保留中の Vault の作成が上限に達しました");
            }
        }
        // 呼び出し側に Vault の ID を選ばせない。既にある Vault のラップに署名させられないようにするため
        let vault_id = match new_vault_id() {
            Ok(vault_id) => vault_id,
            Err(err) => return platform_err(id, err),
        };
        if existing.is_none() {
            if let Err(response) = self.check_unknown_vault(id, now, generation, &vault_id) {
                return response;
            }
        }

        let prompt = ConfirmText::vault_creation(
            &req.name,
            &req.setup.recipient.key_id.to_string(),
            existing.is_some(),
            Peer::new(&req.setup.scope.origin, &req.setup.scope.account_id),
        );
        let generation = match self.approve_vault_creation(
            signed,
            id,
            Subject::vault_creation(
                "create-vault",
                format!("{digest}/{}", conn.pipe_client_pid).as_bytes(),
            ),
            &prompt,
            proof,
        ) {
            Ok(generation) => generation,
            Err(response) => return response,
        };
        let mut core = self.core();
        if core.generation(self.now()).ok() != Some(generation) {
            return engine_err(id, &EngineError::SessionChanged);
        }
        if let Some(old) = existing {
            old.peer_pid = conn.pipe_client_pid;
            return Response::ok(id, json!(old.draft));
        }
        let pending = match self.build_vault_draft(
            req,
            vault_id,
            &public,
            digest,
            generation,
            conn.pipe_client_pid,
        ) {
            Ok(pending) => pending,
            Err(err) => return platform_err(id, err),
        };
        let response = Response::ok(id, json!(pending.draft));
        drafts.insert(req.request_id.clone(), pending);
        response
    }

    /// 常駐サービスが既に知っている Vault の ID なら断る。
    ///
    /// Vault の ID は常駐サービスが作るので、既にある Vault と重なることは無い。それでも、既にある Vault のラップに
    /// 署名しないことを、作り方に頼らずに守る（ADR 0020 の「偽のペアリングでできること」）。
    pub(super) fn check_unknown_vault(
        &self,
        id: Option<u64>,
        now: Instant,
        generation: u64,
        vault_id: &str,
    ) -> Result<(), Response> {
        let records = self
            .platform
            .load_key_records()
            .map_err(|err| platform_err(id, err))?;
        if self
            .core()
            .knows_vault(now, generation, vault_id, records.as_ref())
            .map_err(|err| engine_err(id, &err))?
        {
            return Err(bad(
                id,
                "この Vault ID の鍵か記録が、このデバイスに既にあります",
            ));
        }
        Ok(())
    }

    fn build_vault_draft(
        &self,
        req: &NewVaultRequest,
        vault_id: String,
        public: &[u8; 32],
        request_digest: String,
        generation: u64,
        peer_pid: u32,
    ) -> Result<PendingVault, PlatformError> {
        let setup = &req.setup;
        let (signer, _) = self.platform.creator_signing_key(&setup.scope.account_id)?;
        if signer.signer_id() != setup.signer_id {
            return Err(PlatformError::new(
                ErrorCode::BadRequest,
                "署名鍵が一致しません",
            ));
        }
        let binding = PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                account_id: &setup.scope.account_id,
                key_id: &setup.recipient.key_id,
                generation: setup.recipient.generation,
            },
            vault_id: &vault_id,
            key_epoch: KEY_EPOCH as u64,
        };
        let key = generate_vault_key().map_err(crypto_err)?;
        let wrapped = wrap_vault_key(public, &key, &binding).map_err(crypto_err)?;
        let wrapped_key = signer
            .sign_vault_wrap(
                &setup.signer_id,
                &setup.scope.account_key_id,
                &binding,
                &wrapped,
            )
            .map_err(crypto_err)?;
        let meta = VaultMetadata {
            name: req.name.clone(),
            description: req.description.clone(),
            sensitive: false,
            extra: Default::default(),
        };
        let encrypted_metadata = encrypt_vault_metadata(&key, &vault_id, &meta)
            .map_err(crypto_err)?
            .to_string();
        Ok(PendingVault {
            setup: setup.clone(),
            request_digest,
            draft: CreatedVault {
                id: vault_id,
                account_key_id: setup.scope.account_key_id.clone(),
                key_id: setup.recipient.key_id.clone(),
                recipient_generation: setup.recipient.generation,
                encrypted_metadata,
                wrapped_key,
            },
            key: Some(key),
            committed_generation: None,
            recorded: false,
            generation,
            peer_pid,
            until: self.now() + DRAFT_TTL,
        })
    }

    pub(super) fn commit_vault_creation(
        &self,
        id: Option<u64>,
        account: &CreatorServiceAccount,
        draft: &CreatedVault,
        server_generation: i64,
        receipt: &str,
        conn: &ConnectionInfo,
    ) -> Response {
        let _serial = lock_ignoring_poison(&self.creator_lock);
        let mut drafts = lock_ignoring_poison(&self.vault_drafts);
        let now = self.now();
        let Some(pending) = drafts
            .values_mut()
            .find(|entry| entry.draft.id == draft.id && entry.until > now)
        else {
            return Response::err(id, ErrorCode::NotFound, "保留中の Vault の鍵がありません");
        };
        if conn.pipe_client_pid == 0
            || pending.peer_pid != conn.pipe_client_pid
            || server_generation <= 0
            || pending.draft != *draft
            || pending.setup.service_account() != *account
        {
            return bad(id, "Vault の確定応答が作成時の暗号文と一致しません");
        }
        let source = match self.check_registered_creator(id, &pending.setup) {
            Ok(source) => source,
            Err(response) => return response,
        };
        let verified = VaultReceiptVerifier::parse(&pending.setup.receipt_public_key)
            .and_then(|key| key.verify(&account.account_id, server_generation, draft, receipt));
        if verified.is_err() {
            return bad(id, "サーバの Vault 作成の証跡を確認できません");
        }
        let Ok(server_account) = ServerAccount::from_origin(&account.origin, &account.account_id)
        else {
            return bad(id, "invalid Vault creation account");
        };
        let key_id = created_vault_key_id(
            &server_account,
            &account.account_tag,
            &draft.id,
            server_generation,
            KEY_EPOCH,
        );
        if pending.committed_generation == Some(server_generation) {
            return Response::ok(id, json!({"stored": true, "recorded": pending.recorded}));
        }
        let Some(key) = pending.key.as_ref() else {
            return bad(id, "Vault の作成世代が一致しません");
        };
        let mut core = self.core();
        match core.key_lookup(now, &key_id) {
            Ok((Some(_), _)) => return engine_err(id, &EngineError::KeyConflict),
            Ok((None, _)) => {}
            Err(err) => return engine_err(id, &err),
        }
        // 自分で作ったラップなので、記録の中身はすべて手元にある。記録、鍵の順に保存する（ADR 0020）。
        // 記録を保存できなくても、鍵は保存する。サーバには Vault が既にあり、ここで止めると鍵を失うため。
        // 記録の無い鍵は拡張に渡らない。WebUI から預け直すと渡せる。
        pending.recorded = created_key_record(&pending.setup, &source, draft, server_generation)
            .is_some_and(|record| {
                self.save_key_record(id, &mut core, now, pending.generation, &key_id, record, key)
                    .is_ok()
            });
        let mut save = |f: &SealedFile| self.platform.save_sealed(f).map_err(|err| err.message);
        match core.store_key(
            now,
            pending.generation,
            &key_id,
            &draft.id,
            key.clone(),
            true,
            &mut save,
        ) {
            Ok(()) => {
                pending.key = None;
                pending.committed_generation = Some(server_generation);
                if !pending.recorded {
                    eprintln!(
                        "serk-win-agent: 作成した Vault の記録を保存できませんでした。ブラウザ拡張機能で使うには、WebUI から鍵を保存し直してください"
                    );
                }
                Response::ok(id, json!({"stored": true, "recorded": pending.recorded}))
            }
            Err(err) => engine_err(id, &err),
        }
    }

    pub(super) fn read_created_vault_metadata(
        &self,
        id: Option<u64>,
        conn: &ConnectionInfo,
        key_id: String,
        envelope: &str,
        ctx: CallerContext,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        if self.signed().is_none() {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        }
        let Some((tag, digest)) = key_id.split_once(":c:") else {
            return bad(id, "invalid created Vault key ID");
        };
        if !canonical_hex(tag, 12) || !canonical_hex(digest, 32) {
            return bad(id, "invalid created Vault key ID");
        }
        let (vault_id, generation) = match self.lookup(id, &key_id) {
            Ok((Some(vault), generation)) => (vault, generation),
            Ok((None, _)) => return engine_err(id, &EngineError::NotFound),
            Err(response) => return response,
        };
        let mut req = access(
            Action::Decrypt,
            vault_id.clone(),
            None,
            Some(key_id.clone()),
            None,
            Operation::Read,
            ctx,
            conn,
            Some(generation),
        );
        let bind = Bind {
            payload_sha256: Some(payload_digest("vault-metadata", envelope.as_bytes())),
            ..Bind::default()
        };
        if let Ok(opened) = envelope.parse() {
            req.metadata_name =
                self.core()
                    .metadata_name(self.now(), generation, &key_id, &vault_id, &opened);
        }
        let allowed = match self.authorize(id, &req, bind, proof) {
            Ok(allowed) => allowed,
            Err(response) => return response,
        };
        let opened = self.core().created_vault_metadata(
            self.now(),
            generation,
            &key_id,
            &vault_id,
            envelope,
        );
        match opened {
            Ok(meta) => {
                self.remember_name(&req, &allowed);
                Response::ok(id, json!({"name": meta.name, "sensitive": meta.sensitive}))
            }
            Err(err) => engine_err(id, &err),
        }
    }

    /// 受取先の登録が、前のペアリングのものか（やり直しの番号だけを比べる。ADR 0020）。
    fn setup_source_is_previous_pairing(
        &self,
        account: &CreatorServiceAccount,
        source: &CreatorSetupSource,
    ) -> Result<bool, PlatformError> {
        let slot = pairing_slot(&account.origin, &account.account_id)
            .map_err(|_| PlatformError::new(ErrorCode::BadRequest, "invalid pairing scope"))?;
        Ok(self.platform.load_pairing_numbers()?.current(&slot) > source.pairing_number)
    }

    fn check_registered_creator(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
    ) -> Result<CreatorSetupSource, Response> {
        match self.current_creator_setup(&setup.service_account()) {
            Ok(Some((expected, source))) if expected == *setup => {
                self.check_creator_checkpoint(id, setup).map(|()| source)
            }
            Ok(_) => Err(Response::err(
                id,
                ErrorCode::NotFound,
                "Vault 作成用の公開鍵を登録してください",
            )),
            Err(err) => Err(platform_err(id, err)),
        }
    }

    fn check_creator_checkpoint(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
    ) -> Result<(), Response> {
        let Some(pin) = self
            .platform
            .load_creator_checkpoint(&setup.scope)
            .map_err(|err| platform_err(id, err))?
        else {
            return Ok(());
        };
        let unlock_key = self
            .platform
            .obtain_unlock_key()
            .map_err(|err| platform_err(id, err))?;
        self.check_checkpoint_pin(&setup.scope, &pin, &setup.checkpoint, &unlock_key)
            .map_err(|_| bad(id, "サービスで確認済みの署名鍵一覧と一致しません"))
    }

    fn approve_vault_creation(
        &self,
        signed: &Signed,
        id: Option<u64>,
        subject: Subject,
        prompt: &ConfirmText,
        proof: Option<&ApprovalProof>,
    ) -> Result<u64, Response> {
        let (epoch, generation) = {
            let mut core = self.core();
            let generation = core
                .generation(self.now())
                .map_err(|err| engine_err(id, &err))?;
            (core.lock_epoch(), generation)
        };
        self.signed_gate(
            signed,
            id,
            subject,
            prompt,
            None,
            epoch,
            Some(generation),
            proof,
        )?;
        Ok(generation)
    }
}

fn setup_digest(setup: &CreatorSetup) -> Result<[u8; 32], PlatformError> {
    let body = serde_json::to_vec(setup)
        .map_err(|_| PlatformError::new(ErrorCode::Internal, "Vault 作成用の登録を読めません"))?;
    Ok(Sha256::digest(body).into())
}

/// 常駐サービスが自分で作った Vault の記録。ラップは下書きのもの（サーバの証跡で確かめた、自分の署名つきのもの）、
/// 一覧の確認値とペアリングは、作成に使った登録のもの。確認値が控えと食い違えば、渡すときに断る。
fn created_key_record(
    setup: &CreatorSetup,
    source: &CreatorSetupSource,
    draft: &CreatedVault,
    server_generation: i64,
) -> Option<KeyRecord> {
    let registry_digest = URL_SAFE_NO_PAD
        .decode(&setup.checkpoint.digest)
        .ok()?
        .try_into()
        .ok()?;
    Some(KeyRecord {
        origin: setup.scope.origin.clone(),
        account_id: setup.scope.account_id.clone(),
        account_tag: setup.account_tag.clone(),
        vault_id: draft.id.clone(),
        generation: u64::try_from(server_generation).ok()?,
        key_epoch: KEY_EPOCH as u64,
        route: RecordRoute::CreatorVerified,
        pairing_id: source.pairing_id.clone(),
        pairing_number: source.pairing_number,
        mac: String::new(),
        creator: Some(CreatorMetadata {
            account_key_id: draft.account_key_id.clone(),
            recipient_key_id: draft.key_id.clone(),
            recipient_key_epoch: draft.recipient_generation,
            signing_key_id: setup.signer_id.clone(),
            wrapped_key_sha256: Sha256::digest(draft.wrapped_key.as_bytes()).into(),
            registry_version: setup.checkpoint.version,
            registry_digest,
            state: CreatorState::Verified,
        }),
    })
}

fn crypto_err(_: serk_core::Error) -> PlatformError {
    PlatformError::new(
        ErrorCode::CryptoFailed,
        "Vault の鍵か暗号文を作成できません",
    )
}

fn valid_account(account: &CreatorServiceAccount) -> bool {
    canonical_hex(&account.account_tag, 12)
        && pairing_slot(&account.origin, &account.account_id).is_ok()
}

/// 新しい Vault の ID（128 bit の乱数）。CLI と WebUI が作る ID と同じ形。
fn new_vault_id() -> Result<String, PlatformError> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|_| PlatformError::new(ErrorCode::Internal, "乱数を取れません"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn valid_vault_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn canonical_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn recipient(setup: &CreatorSetup) -> Option<[u8; 32]> {
    if setup.scope.subject != TransferSubject::CreatorCheckpoint
        || setup.scope.validate().is_err()
        || VaultReceiptVerifier::parse(&setup.receipt_public_key).is_err()
        || !canonical_hex(&setup.account_tag, 12)
        || setup.checkpoint.validate().is_err()
        || setup.checkpoint.account_id != setup.scope.account_id
        || setup.checkpoint.account_key_id != setup.scope.account_key_id
        || !canonical_hex(&setup.signer_id, 32)
        || !canonical_hex(&setup.recipient.key_id, 32)
        || i64::try_from(setup.recipient.generation)
            .ok()
            .is_none_or(|generation| generation <= 0)
        || setup.recipient.public_key.len() != 43
    {
        return None;
    }
    let public = URL_SAFE_NO_PAD
        .decode(&setup.recipient.public_key)
        .ok()?
        .try_into()
        .ok()?;
    is_usable_recipient(&public).then_some(public)
}

/// 受取先の登録が巻き戻しか（ADR 0020 の否定テスト 44・45）。
///
/// 前のペアリングで届いた登録は、世代と版の下限だけに使い、公開鍵やダイジェストは縛らない。
/// 同じペアリング内では、同じ世代・違う公開鍵と同じ版・違うダイジェストを従来どおり拒否する。
fn is_rollback(old: &CreatorSetup, new: &CreatorSetup, previous_pairing: bool) -> bool {
    if previous_pairing {
        old.recipient.generation > new.recipient.generation
            || old.checkpoint.version > new.checkpoint.version
    } else {
        old.recipient.generation > new.recipient.generation
            || (old.recipient.generation == new.recipient.generation
                && (old.recipient != new.recipient || old.scope != new.scope))
            || (old.scope == new.scope
                && (old.checkpoint.version > new.checkpoint.version
                    || (old.checkpoint.version == new.checkpoint.version
                        && old.checkpoint != new.checkpoint)))
    }
}
