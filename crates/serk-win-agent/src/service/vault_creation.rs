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
    CreatedVault, CreatorServiceAccount, CreatorSetup, VaultCreationRequest, VaultReceiptVerifier,
    valid_vault_text,
};
use serk_core::{VaultMetadata, encrypt_vault_metadata, generate_vault_key};

use super::*;

const DRAFT_TTL: Duration = Duration::from_secs(300);
const MAX_DRAFTS: usize = 16;
const KEY_EPOCH: i64 = 1;

pub(super) type Drafts = BTreeMap<String, PendingVault>;

pub(super) struct PendingVault {
    setup: CreatorSetup,
    request_digest: String,
    draft: CreatedVault,
    key: Option<SymmetricKey>,
    committed_generation: Option<i64>,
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
        match self.platform.load_creator_setup(account) {
            Ok(setup) => Response::ok(id, json!(setup)),
            Err(err) => platform_err(id, err),
        }
    }

    pub(super) fn register_vault_creator(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
        proof: Option<&ApprovalProof>,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        if recipient(setup).is_none() {
            return bad(id, "invalid creator setup");
        }
        let _serial = lock_ignoring_poison(&self.creator_lock);
        match self.platform.load_creator_setup(&setup.service_account()) {
            Ok(Some(old)) if old == *setup => return Response::ok(id, json!({"registered": true})),
            Ok(Some(old)) if is_rollback(&old, setup) => {
                return bad(id, "受取先鍵または署名鍵一覧が以前の版です");
            }
            Ok(_) => {}
            Err(err) => return platform_err(id, err),
        }
        if let Err(response) = self.check_creator_checkpoint(id, setup) {
            return response;
        }
        match self.platform.creator_signing_key(&setup.scope.account_id) {
            Ok((signer, _)) if signer.signer_id() == setup.signer_id => {}
            Ok(_) => return bad(id, "署名鍵が一致しません"),
            Err(err) => return platform_err(id, err),
        }
        let prompt = ConfirmText {
            heading: "Vault 作成用の公開鍵を登録しますか".into(),
            body: format!(
                "サーバ\n{}\n\nアカウント ID\n{}\n\n公開鍵 ID\n{}\n\n世代\n{}\n\n公開鍵\n{}\n\nサーバの検証鍵\n{}",
                setup.scope.origin,
                setup.scope.account_id,
                setup.recipient.key_id,
                setup.recipient.generation,
                setup.recipient.public_key,
                setup.receipt_public_key,
            ),
            approve_label: "登録".into(),
            timed_label: None,
        };
        let Ok(body) = serde_json::to_vec(setup) else {
            return bad(id, "invalid creator setup");
        };
        let generation = match self.approve_vault_creation(
            signed,
            id,
            Subject::vault_creation("register-vault-creator", &body),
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
        match self.platform.save_creator_setup(setup) {
            Ok(()) => Response::ok(id, json!({"registered": true})),
            Err(err) => platform_err(id, err),
        }
    }

    pub(super) fn install_verified_creator(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
        generation: u64,
    ) -> Response {
        let _serial = lock_ignoring_poison(&self.creator_lock);
        if recipient(setup).is_none() {
            return bad(id, "invalid creator setup");
        }
        match self.platform.load_creator_setup(&setup.service_account()) {
            Ok(Some(old)) if is_rollback(&old, setup) => {
                return bad(id, "受取先鍵または署名鍵一覧が以前の版です");
            }
            Ok(_) => {}
            Err(err) => return platform_err(id, err),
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
            if let Err(err) = self.platform.save_creator_setup(setup) {
                return platform_err(id, err);
            }
        }
        match self.accept_creator_checkpoint_locked(&setup.scope, generation, &setup.checkpoint) {
            Ok(()) => Response::ok(id, json!({"stored": true})),
            Err(err) => platform_err(id, err),
        }
    }

    pub(super) fn begin_vault_creation(
        &self,
        id: Option<u64>,
        req: &VaultCreationRequest,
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
            || !valid_vault_id(&req.id)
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
        let existing = drafts.get_mut(&req.id);
        if let Some(old) = existing.as_ref() {
            if old.request_digest != digest {
                return bad(id, "Vault ID は別の作成要求に使用されています");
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

        let prompt = ConfirmText {
            heading: if existing.is_some() {
                "Vault の作成を再開しますか"
            } else {
                "Vault を作成しますか"
            }
            .into(),
            body: format!(
                "サーバ\n{}\n\nアカウント ID\n{}\n\nVault\n{}\n\nVault ID\n{}\n\n公開鍵 ID\n{}",
                req.setup.scope.origin,
                req.setup.scope.account_id,
                req.name,
                req.id,
                req.setup.recipient.key_id
            ),
            approve_label: "作成".into(),
            timed_label: None,
        };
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
        let pending =
            match self.build_vault_draft(req, &public, digest, generation, conn.pipe_client_pid) {
                Ok(pending) => pending,
                Err(err) => return platform_err(id, err),
            };
        let response = Response::ok(id, json!(pending.draft));
        drafts.insert(req.id.clone(), pending);
        response
    }

    fn build_vault_draft(
        &self,
        req: &VaultCreationRequest,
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
            vault_id: &req.id,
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
        let encrypted_metadata = encrypt_vault_metadata(&key, &req.id, &meta)
            .map_err(crypto_err)?
            .to_string();
        Ok(PendingVault {
            setup: setup.clone(),
            request_digest,
            draft: CreatedVault {
                id: req.id.clone(),
                account_key_id: setup.scope.account_key_id.clone(),
                key_id: setup.recipient.key_id.clone(),
                recipient_generation: setup.recipient.generation,
                encrypted_metadata,
                wrapped_key,
            },
            key: Some(key),
            committed_generation: None,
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
        let Some(pending) = drafts.get_mut(&draft.id).filter(|entry| entry.until > now) else {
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
        if let Err(response) = self.check_registered_creator(id, &pending.setup) {
            return response;
        }
        let verified = VaultReceiptVerifier::parse(&pending.setup.receipt_public_key)
            .and_then(|key| key.verify(&account.account_id, server_generation, draft, receipt));
        if verified.is_err() {
            return bad(id, "サーバの Vault 作成の証跡を確認できません");
        }
        let key_id = created_vault_key_id(
            &account.account_tag,
            &draft.id,
            server_generation,
            KEY_EPOCH,
        );
        if pending.committed_generation == Some(server_generation) {
            return Response::ok(id, json!({"stored": true}));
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
                Response::ok(id, json!({"stored": true}))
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
        let req = access(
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
        if let Err(response) = self.authorize(id, &req, bind, proof) {
            return response;
        }
        match self.core().created_vault_metadata(
            self.now(),
            generation,
            &key_id,
            &vault_id,
            envelope,
        ) {
            Ok(meta) => Response::ok(id, json!({"name": meta.name, "sensitive": meta.sensitive})),
            Err(err) => engine_err(id, &err),
        }
    }

    fn check_registered_creator(
        &self,
        id: Option<u64>,
        setup: &CreatorSetup,
    ) -> Result<(), Response> {
        match self.platform.load_creator_setup(&setup.service_account()) {
            Ok(Some(expected)) if expected == *setup => self.check_creator_checkpoint(id, setup),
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
        let local = self
            .platform
            .load_creator_checkpoint(&setup.scope)
            .map_err(|err| platform_err(id, err))?;
        if let Some(pin) = local {
            if pin.version > setup.checkpoint.version
                || (pin.version == setup.checkpoint.version && pin != setup.checkpoint)
            {
                return Err(bad(id, "サービスで確認済みの署名鍵一覧と一致しません"));
            }
        }
        Ok(())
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

fn is_rollback(old: &CreatorSetup, new: &CreatorSetup) -> bool {
    old.recipient.generation > new.recipient.generation
        || (old.recipient.generation == new.recipient.generation
            && (old.recipient != new.recipient || old.scope != new.scope))
        || (old.scope == new.scope
            && (old.checkpoint.version > new.checkpoint.version
                || (old.checkpoint.version == new.checkpoint.version
                    && old.checkpoint != new.checkpoint)))
}
