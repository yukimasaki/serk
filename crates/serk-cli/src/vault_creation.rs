//! Windows サービスで作った Vault Key を、作成 API の確定応答と照合する。
use anyhow::Context as _;
use serk_core::AccountKey;
use serk_core::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};
use serk_core::creator::{CreatorRegistry, SignedVaultWrap, verify_enrollment_proof};
use serk_core::local_transfer::{Scope, Subject};
use serk_core::vault_creation::{
    CreatedVault, CreatorServiceAccount, CreatorSetup, VaultCreationRequest, VaultReceiptVerifier,
    VaultRecipient, valid_vault_text,
};

use crate::agent::AgentError;
use crate::api::{ApiError, VaultDto};
use crate::session::{self, Ctx};
use crate::state::{
    Account, AccountEncryptionKey, CachedVault, Mode, PendingVaultCreation, StoredVault,
    VerifiedVault,
};
use crate::store::Store;

fn service_account(account: &Account) -> anyhow::Result<CreatorServiceAccount> {
    Ok(CreatorServiceAccount {
        origin: url::Url::parse(&account.server)?
            .origin()
            .ascii_serialization(),
        account_id: account
            .account_id
            .clone()
            .context("アカウント ID を確認できません")?,
        account_tag: account.tag.clone(),
    })
}

fn recipient(key: &AccountEncryptionKey) -> VaultRecipient {
    VaultRecipient {
        key_id: key.key_id.clone(),
        generation: key.generation,
        public_key: key.public_key.clone(),
    }
}

/// Account Key を実際に開いた CLI だけが、サービスに登録する公開鍵を選ぶ。
pub(crate) fn register(
    ctx: &Ctx,
    account: &Account,
    key: &AccountKey,
    registry: &CreatorRegistry,
) -> anyhow::Result<()> {
    let identity = service_account(account)?;
    let state = session::with_api(&ctx.home, account, |api| api.account_encryption())?;
    session::verify_account_encryption_key(
        &state,
        &identity.account_id,
        &registry.account_key_id,
        key,
    )?;
    let public = state.key.context("アカウントの公開鍵を用意してください")?;
    let mut link = session::link_for(ctx, account)?.pin_service_mode();
    anyhow::ensure!(link.is_service(), "Windows の常駐サービスが必要です");
    let mut nonce = [0; 32];
    getrandom::getrandom(&mut nonce).map_err(|_| anyhow::anyhow!("乱数の取得に失敗しました"))?;
    let enrolled = link.creator_enrollment(&identity.account_id, &nonce)?;
    verify_enrollment_proof(
        &identity.account_id,
        &nonce,
        &enrolled.public_key,
        &enrolled.proof,
    )?;
    anyhow::ensure!(
        registry.signers.iter().any(|signer| !signer.revoked
            && signer.signer_id == enrolled.signer_id
            && signer.service_id == enrolled.service_id
            && signer.public_key == enrolled.public_key),
        "Windows サービスの署名鍵を確認できません",
    );
    let checkpoint = registry.checkpoint()?;
    registry.verify(
        key,
        &identity.account_id,
        &public.account_key_id,
        &checkpoint,
    )?;
    let capabilities =
        session::with_api(&ctx.home, account, |api| api.vault_creation_capabilities())?;
    VaultReceiptVerifier::parse(&capabilities.receipt_public_key)?;
    let setup = CreatorSetup {
        scope: Scope {
            origin: identity.origin,
            account_id: identity.account_id,
            account_key_id: public.account_key_id.clone(),
            subject: Subject::CreatorCheckpoint,
        },
        account_tag: identity.account_tag,
        recipient: recipient(&public),
        checkpoint,
        signer_id: enrolled.signer_id,
        receipt_public_key: capabilities.receipt_public_key,
    };
    link.register_vault_creator(&setup)?;
    Ok(())
}

/// 版 2 のサービスモードで通常 Vault を作る。準備済みの鍵が使えない場合は停止する。
pub(crate) fn create_if_supported(
    ctx: &Ctx,
    account: &Account,
    name: &str,
    description: &str,
    sensitive: bool,
) -> anyhow::Result<bool> {
    if sensitive || account.mode != Mode::Agent {
        return Ok(false);
    }
    account.ensure_logged_in()?;
    let mut link = session::link_for(ctx, account)?;
    if !link.is_service() {
        return Ok(false);
    }
    link.ping()?;
    if !link.is_service() {
        return Ok(false);
    }
    let capabilities = match session::with_api(&ctx.home, account, |api| {
        api.vault_creation_capabilities()
    }) {
        Ok(capabilities) if capabilities.public_key_wrap => Some(capabilities),
        Ok(_) => None,
        Err(err) if err.downcast_ref::<ApiError>().and_then(ApiError::status) == Some(404) => None,
        Err(err) => return Err(err),
    };
    let mut previous = ctx.home.pending_vault_creation()?;
    if capabilities.is_none() && previous.is_none() {
        return Ok(false);
    }
    anyhow::ensure!(
        valid_vault_text(name, description),
        "Vault の名前か説明が長すぎるか、名前に使えない文字があります"
    );
    // 先行の作成が保存した Vault と預託記録を、作成ロックの中で取り直す。
    let (cache, _) = session::sync_now(&ctx.home, account)?;
    let current = ctx.home.account()?;
    let identity = service_account(&current)?;
    anyhow::ensure!(
        identity == service_account(account)?,
        "ログイン中のアカウントが変わりました"
    );
    let account = &current;
    if let Some(pending) = previous.as_ref() {
        anyhow::ensure!(
            pending.account == identity,
            "保留中の Vault 作成のアカウントが一致しません"
        );
        let same_request = pending.request_digest == request_digest(&pending.id, name, description);
        let stored = account
            .agent
            .as_ref()
            .and_then(|agent| agent.stored.get(&pending.id));
        match cache
            .vaults
            .get(&pending.id)
            .and_then(|vault| recovered_vault(stored, pending, vault))
        {
            Some(Recovery::Stored) => {
                ctx.home.clear_pending_vault_creation()?;
                if same_request {
                    println!("Vault は作成済みです（{}）", pending.id);
                    return Ok(true);
                }
                previous = None;
            }
            Some(Recovery::Edited) => {
                ctx.home.clear_pending_vault_creation()?;
                if same_request {
                    anyhow::bail!(
                        "Vault {} は作成後に編集されました。解錠して現在の鍵を預け直してください",
                        pending.id
                    );
                }
                previous = None;
            }
            None => anyhow::ensure!(
                same_request,
                "保留中の Vault は別の名前か説明で作成されています。同じ名前と説明で再実行してください"
            ),
        }
    }
    let Some(capabilities) = capabilities else {
        anyhow::ensure!(
            previous.is_none(),
            "公開鍵ラップが無効です。保留中の Vault 作成は再開できません"
        );
        return Ok(false);
    };
    let master = session::fetch_master_kdf(&ctx.home, account)?;
    let legacy = account.newest_known().account_key_id.is_none()
        && master
            .as_ref()
            .is_none_or(|state| state.key_hierarchy.unwrap_or(1) == 1);
    let mut link = link.pin_service_mode();
    if legacy && account.account_id.is_none() {
        return Ok(false);
    }
    let setup = match link.creator_setup(&identity) {
        Ok(None) | Err(AgentError::Unsupported(_)) if legacy => return Ok(false),
        result => result?.context(
            "Vault 作成用の公開鍵を `serk account register-vault-creator` で登録してください",
        )?,
    };
    let master = master.context("Account Key の現在の状態を確認できません")?;
    anyhow::ensure!(
        master.key_hierarchy == Some(2) && master.pending_account_key_id.is_none(),
        "Account Key の現在の状態では Vault を作成できません"
    );
    anyhow::ensure!(
        setup.service_account() == identity
            && master.account_key_id.as_deref() == Some(setup.scope.account_key_id.as_str())
            && setup.receipt_public_key == capabilities.receipt_public_key,
        "Vault 作成用の公開鍵を登録し直してください"
    );
    let registry = current_registry(ctx, account, &setup)?;

    let mut pending = match previous {
        Some(pending) => pending,
        None => {
            let id = crate::items::new_id()?;
            let digest = request_digest(&id, name, description);
            PendingVaultCreation {
                account: identity,
                id,
                request_digest: digest,
                server_generation: None,
                draft: None,
            }
        }
    };
    link.unlock()?;
    let keys = session::open_keys(ctx, account)?;
    let store = Store::new(cache, keys).with_home(ctx.home.clone());
    crate::items::ensure_vault_name_free(&store, name, Some(&pending.id))?;
    let new_request = pending.draft.is_none();
    let request = VaultCreationRequest {
        setup,
        id: pending.id.clone(),
        name: name.into(),
        description: description.into(),
    };
    let draft = match link.begin_vault_creation(&request, !new_request) {
        Ok(draft) => draft,
        Err(err) => {
            if !new_request && matches!(err, AgentError::KeyNotFound) {
                let result =
                    session::with_api(&ctx.home, account, |api| api.get_vault(&pending.id));
                if result
                    .as_ref()
                    .err()
                    .and_then(|error| error.downcast_ref::<ApiError>())
                    .and_then(ApiError::status)
                    == Some(404)
                {
                    ctx.home.clear_pending_vault_creation()?;
                    anyhow::bail!("保留中の Vault の鍵は期限切れです。もう一度作成してください");
                }
                if let Ok(reply) = result {
                    let mut vault = CachedVault::from(reply);
                    vault.creator_registry = Some(registry.clone().into());
                    let stored = account
                        .agent
                        .as_ref()
                        .and_then(|agent| agent.stored.get(&vault.id));
                    match recovered_vault(stored, &pending, &vault) {
                        Some(Recovery::Stored) => {
                            ctx.home.clear_pending_vault_creation()?;
                            println!("Vault は作成済みです（{}）", vault.id);
                            return Ok(true);
                        }
                        Some(Recovery::Edited) => {
                            ctx.home.clear_pending_vault_creation()?;
                            anyhow::bail!(
                                "Vault {} は作成後に編集されました。解錠して現在の鍵を預け直してください",
                                vault.id
                            );
                        }
                        None => anyhow::bail!(
                            "Vault {} はサーバに作成済みです。解錠してローカルの鍵を預け直してください",
                            vault.id
                        ),
                    }
                }
            }
            return Err(anyhow::Error::from(err)
                .context(format!("Vault {} の作成を開始できません", pending.id)));
        }
    };
    anyhow::ensure!(
        pending.draft.as_ref().is_none_or(|old| old == &draft),
        "保留中の Vault の暗号文が一致しません"
    );
    verify_draft(&draft, &request, &registry)?;
    pending.draft = Some(draft.clone());
    ctx.home.save_pending_vault_creation(&pending)?;

    let reply = match submit(ctx, account, &draft, !new_request) {
        Ok(reply) => reply,
        Err(err)
            if new_request
                && err.downcast_ref::<ApiError>().and_then(ApiError::code)
                    == Some("public_vault_wrap_disabled") =>
        {
            ctx.home.clear_pending_vault_creation()?;
            return Err(err.context("サーバの公開鍵ラップによる Vault 作成が無効です"));
        }
        Err(err) => {
            return Err(err.context(format!(
                "Vault {} の確定に失敗しました。同じ名前と説明で再実行してください",
                draft.id
            )));
        }
    };
    let mut returned = CachedVault::from(reply);
    returned.creator_registry = Some(registry.clone().into());
    if let Some(outcome) = recovered_vault(
        account
            .agent
            .as_ref()
            .and_then(|agent| agent.stored.get(&returned.id)),
        &pending,
        &returned,
    ) {
        ctx.home.clear_pending_vault_creation()?;
        match outcome {
            Recovery::Stored => {
                println!("Vault は作成済みです（{}）", returned.id);
                return Ok(true);
            }
            Recovery::Edited => anyhow::bail!(
                "Vault {} は作成後に編集されました。解錠して現在の鍵を預け直してください",
                draft.id
            ),
        }
    }
    let mut vault = checked_created_vault(returned, &draft)?;
    crate::keys::check_vault_epoch(Some(&ctx.home), &vault)?;
    let receipt = session::with_api(&ctx.home, account, |api| {
        api.vault_creation_receipt(&draft.id)
    })?;
    VaultReceiptVerifier::parse(&request.setup.receipt_public_key)?.verify(
        &pending.account.account_id,
        vault.generation,
        &draft,
        &receipt,
    )?;
    pending.server_generation = Some(vault.generation);
    ctx.home.save_pending_vault_creation(&pending)?;
    link.commit_vault_creation(&pending.account, &draft, vault.generation, &receipt)
        .with_context(|| {
            format!(
                "Vault {} はサーバに作成済みです。ローカルの鍵を確認してください",
                draft.id
            )
        })?;
    vault.creator_registry = Some(registry.into());
    ctx.home.note_verified_all(
        &[],
        &[VerifiedVault {
            vault_id: vault.id.clone(),
            key_epoch: vault.key_epoch,
            seq: vault.version,
        }],
    )?;
    let (account, ()) = ctx.home.update_master_kdf(|disk| {
        anyhow::ensure!(
            service_account(disk)? == pending.account,
            "ログイン中のアカウントが変わりました"
        );
        disk.agent
            .as_mut()
            .context("Windows サービスの設定がありません")?
            .stored
            .insert(vault.id.clone(), StoredVault::of(&vault));
        Ok(())
    })?;
    ctx.home.clear_pending_vault_creation()?;
    crate::items::after_write(ctx, &account);
    println!("Vault を作りました: {name}（{}）", draft.id);
    Ok(true)
}

fn current_registry(
    ctx: &Ctx,
    account: &Account,
    setup: &CreatorSetup,
) -> anyhow::Result<CreatorRegistry> {
    let (state, registry) = session::with_api(&ctx.home, account, |api| {
        Ok((api.account_encryption()?, api.creator_registry()?))
    })?;
    let public = state.key.context("アカウントの公開鍵がありません")?;
    anyhow::ensure!(
        state.account_id == setup.scope.account_id
            && state.last_generation == public.generation
            && public.account_key_id == setup.scope.account_key_id
            && recipient(&public) == setup.recipient,
        "受取先の公開鍵が登録時と一致しません"
    );
    let registry = registry.context("署名鍵一覧がありません")?;
    anyhow::ensure!(
        registry.checkpoint()? == setup.checkpoint
            && registry
                .signers
                .iter()
                .any(|signer| signer.signer_id == setup.signer_id && !signer.revoked),
        "署名鍵一覧が変わりました。Vault 作成用の公開鍵を登録し直してください"
    );
    let pin = ctx
        .home
        .creator_pin()?
        .context("署名鍵一覧の確認値を取得してください")?;
    anyhow::ensure!(
        pin == setup.checkpoint,
        "署名鍵一覧の確認値が登録時と一致しません"
    );
    Ok(registry)
}

fn verify_draft(
    draft: &CreatedVault,
    request: &VaultCreationRequest,
    registry: &CreatorRegistry,
) -> anyhow::Result<()> {
    let setup = &request.setup;
    anyhow::ensure!(
        draft.id == request.id
            && draft.account_key_id == setup.scope.account_key_id
            && draft.key_id == setup.recipient.key_id
            && draft.recipient_generation == setup.recipient.generation,
        "サービスの作成した Vault が要求と一致しません"
    );
    let signed = SignedVaultWrap::parse(&draft.wrapped_key)?;
    anyhow::ensure!(
        signed.signer_id == setup.signer_id,
        "サービスの署名鍵が一致しません"
    );
    let binding = PublicVaultKeyBinding {
        recipient: AccountEncryptionBinding {
            account_id: &setup.scope.account_id,
            key_id: &draft.key_id,
            generation: draft.recipient_generation,
        },
        vault_id: &draft.id,
        key_epoch: 1,
    };
    registry.validate_vault_signature(&draft.account_key_id, &binding, &signed)?;
    Ok(())
}

fn submit(
    ctx: &Ctx,
    account: &Account,
    draft: &CreatedVault,
    resuming: bool,
) -> anyhow::Result<VaultDto> {
    session::with_api(&ctx.home, account, |api| {
        if resuming {
            match api.get_vault(&draft.id) {
                Ok(reply) => return Ok(reply),
                Err(err) if err.status() == Some(404) => {}
                Err(err) => return Err(err),
            }
        }
        match api.create_signed_vault(draft) {
            Ok(reply) => Ok(reply),
            Err(err) => match api.get_vault(&draft.id) {
                Ok(reply) => Ok(reply),
                Err(_) => Err(err),
            },
        }
    })
}

fn same_created_binding(response: &CachedVault, draft: &CreatedVault) -> bool {
    response.id == draft.id
        && response.key_epoch == 1
        && response.generation > 0
        && response.version >= response.generation
        && response.sync_cursor >= response.version
        && response.account_key_id.as_deref() == Some(draft.account_key_id.as_str())
        && response.wrapped_key == draft.wrapped_key
        && response.wrapping.key_wrap_kind.as_deref() == Some("hpke")
        && response.wrapping.recipient_key_id.as_deref() == Some(draft.key_id.as_str())
        && response.wrapping.recipient_key_generation == Some(draft.recipient_generation)
}

fn checked_created_vault(
    response: CachedVault,
    draft: &CreatedVault,
) -> anyhow::Result<CachedVault> {
    anyhow::ensure!(
        same_created_binding(&response, draft)
            && response.encrypted_metadata == draft.encrypted_metadata,
        "サーバの確定応答が作成時の暗号文と一致しません"
    );
    Ok(response)
}

fn request_digest(id: &str, name: &str, description: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;
    let mut hash = sha2::Sha256::new().chain_update(b"serk/v1/pending-vault-creation");
    for value in [id, name, description] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.finalize())
}

#[derive(Debug, PartialEq, Eq)]
enum Recovery {
    Stored,
    Edited,
}

fn recovered_vault(
    stored: Option<&StoredVault>,
    pending: &PendingVaultCreation,
    vault: &CachedVault,
) -> Option<Recovery> {
    let draft = pending.draft.as_ref()?;
    if vault.id != draft.id
        || pending
            .server_generation
            .is_some_and(|generation| generation != vault.generation)
    {
        return None;
    }
    let same = same_created_binding(vault, draft);
    if stored.is_some_and(|stored| stored.same_key(vault)) && (same || vault.key_epoch > 1) {
        return Some(Recovery::Stored);
    }
    if same && vault.encrypted_metadata != draft.encrypted_metadata {
        return Some(Recovery::Edited);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_rotated_vault_only_with_the_current_deposited_key() {
        let pending = PendingVaultCreation {
            account: CreatorServiceAccount {
                origin: "https://example.com".into(),
                account_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                account_tag: "001122334455".into(),
            },
            id: "new-vault".into(),
            request_digest: request_digest("new-vault", "Development", "first description"),
            server_generation: Some(7),
            draft: Some(CreatedVault {
                id: "new-vault".into(),
                account_key_id: "aa".repeat(16),
                key_id: "bb".repeat(16),
                recipient_generation: 2,
                encrypted_metadata: "created meta".into(),
                wrapped_key: "created wrap".into(),
            }),
        };
        assert_ne!(
            pending.request_digest,
            request_digest(&pending.id, "Development", "changed")
        );
        let rotated = CachedVault::from(serde_json::from_value::<VaultDto>(serde_json::json!({
            "id": pending.id, "generation": 7, "key_epoch": 2, "version": 9, "sync_cursor": 9,
            "account_key_id": "aa".repeat(16), "encrypted_metadata": "rotated meta", "wrapped_key": "rotated wrap",
        })).unwrap());
        assert_eq!(recovered_vault(None, &pending, &rotated), None);
        let stored = StoredVault::of(&rotated);
        assert_eq!(
            recovered_vault(Some(&stored), &pending, &rotated),
            Some(Recovery::Stored)
        );
        let mut replaced = rotated;
        replaced.generation = 8;
        assert_eq!(
            recovered_vault(Some(&StoredVault::of(&replaced)), &pending, &replaced),
            None
        );
    }

    #[test]
    fn rejects_changed_create_responses_before_the_key_can_be_committed() {
        let draft = CreatedVault {
            id: "new-vault".into(),
            account_key_id: "aa".repeat(16),
            key_id: "bb".repeat(16),
            recipient_generation: 2,
            encrypted_metadata: "ciphertext".into(),
            wrapped_key: "signed-wrap".into(),
        };
        let response = serde_json::json!({
            "id": draft.id, "generation": 7, "key_epoch": 1, "version": 7, "sync_cursor": 7,
            "account_key_id": draft.account_key_id, "key_wrap_kind": "hpke",
            "recipient_key_id": draft.key_id, "recipient_key_generation": draft.recipient_generation,
            "encrypted_metadata": draft.encrypted_metadata, "wrapped_key": draft.wrapped_key,
        });
        let decode = |value| CachedVault::from(serde_json::from_value::<VaultDto>(value).unwrap());
        assert_eq!(
            checked_created_vault(decode(response.clone()), &draft)
                .unwrap()
                .generation,
            7
        );
        for (field, replacement) in [
            ("id", serde_json::json!("other")),
            ("generation", serde_json::json!(0)),
            ("key_epoch", serde_json::json!(2)),
            ("sync_cursor", serde_json::json!(6)),
            ("account_key_id", serde_json::json!("cc".repeat(16))),
            ("key_wrap_kind", serde_json::json!("symmetric")),
            ("recipient_key_id", serde_json::json!("dd".repeat(16))),
            ("recipient_key_generation", serde_json::json!(1)),
            ("encrypted_metadata", serde_json::json!("different")),
            ("wrapped_key", serde_json::json!("different")),
        ] {
            let mut changed = response.clone();
            changed[field] = replacement;
            assert!(
                checked_created_vault(decode(changed), &draft).is_err(),
                "{field}"
            );
        }
    }
}
