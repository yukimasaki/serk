//! Windows サービスで作った Vault Key を、作成 API の確定応答と照合する。
use anyhow::Context as _;
use serk_core::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};
use serk_core::creator::{CreatorRegistry, SignedVaultWrap};
use serk_core::local_transfer::ServerAccount;
use serk_core::vault_creation::{
    CreatedVault, CreatorServiceAccount, CreatorSetup, NewVaultRequest, VaultReceiptVerifier,
    VaultRecipient, valid_vault_text,
};

use crate::agent::AgentError;
use crate::api::{ApiError, VaultDto};
use crate::session::{self, Ctx};
use crate::state::{
    Account, AccountEncryptionKey, CachedVault, KeyMatch, Mode, PendingVaultCreation, StoredVault,
    VerifiedVault,
};
use crate::store::Store;

fn service_account(account: &Account) -> anyhow::Result<CreatorServiceAccount> {
    let account_id = account
        .account_id
        .as_deref()
        .context("アカウント ID を確認できません")?;
    let peer = ServerAccount::from_server(&account.server, account_id)?;
    Ok(CreatorServiceAccount {
        origin: peer.origin().to_owned(),
        account_id: account_id.to_owned(),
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
        let same_request =
            pending.request_digest == request_digest(&pending.request_id, name, description);
        let vault_id = pending.vault_id().unwrap_or_default();
        let stored = account
            .agent
            .as_ref()
            .and_then(|agent| agent.stored.get(vault_id));
        match cache
            .vaults
            .get(vault_id)
            .and_then(|vault| recovered_vault(stored, pending, vault))
        {
            Some(Recovery::Stored) => {
                ctx.home.clear_pending_vault_creation()?;
                if same_request {
                    println!("Vault は作成済みです（{vault_id}）");
                    return Ok(true);
                }
                previous = None;
            }
            Some(Recovery::Edited) => {
                ctx.home.clear_pending_vault_creation()?;
                if same_request {
                    anyhow::bail!(edited_guide(vault_id));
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
    let master = master.context("アカウントの鍵の現在の状態を確認できません")?;
    anyhow::ensure!(
        master.key_hierarchy == Some(2) && master.pending_account_key_id.is_none(),
        "アカウントの鍵の現在の状態では Vault を作成できません"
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
        None => new_pending(identity.clone(), name, description)?,
    };
    link.unlock()?;
    // 混ざった控えに Windows Hello の Vault を足すと戻せなくなるので、サーバに作る前に止める。
    let config = account
        .agent
        .as_ref()
        .context("Windows サービスの設定がありません")?;
    if !config.sealed_by_service && !config.has_no_keys() {
        anyhow::ensure!(
            config.only_created_vaults(),
            "先に `serk agent migrate` で user モードのエージェントの鍵を Windows サービスへ移行してください"
        );
        session::adopt_service_keys(ctx, account, &mut link)?;
    }
    let known: std::collections::BTreeSet<String> = cache.vaults.keys().cloned().collect();
    let keys = session::open_keys(ctx, account)?;
    let store = Store::new(cache, keys).with_home(ctx.home.clone());
    crate::items::ensure_vault_name_free(&store, name, pending.vault_id())?;
    let mut new_request = pending.draft.is_none();
    let mut request = NewVaultRequest {
        setup,
        request_id: pending.request_id.clone(),
        name: name.into(),
        description: description.into(),
    };
    let mut begun = link.begin_vault_creation(&request, !new_request);
    if let (Err(AgentError::KeyNotFound), Some(vault_id)) = (&begun, pending.vault_id()) {
        // サービスは下書きを失った。サーバにも無ければ、新しい Vault として作り直す
        let result = session::with_api(&ctx.home, account, |api| api.get_vault(vault_id));
        let missing = result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<ApiError>())
            .and_then(ApiError::status)
            == Some(404);
        if missing {
            ctx.home.clear_pending_vault_creation()?;
            pending = new_pending(identity, name, description)?;
            request.request_id.clone_from(&pending.request_id);
            new_request = true;
            begun = link.begin_vault_creation(&request, false);
        } else if let Ok(reply) = result {
            return already_created(ctx, account, &pending, reply, &registry);
        }
    }
    let draft = match begun {
        Ok(draft) => draft,
        Err(err) => {
            let outdated = matches!(&err, AgentError::Other { code, message }
                if code == "bad_request" && message.contains("invalid vault_creation"));
            return Err(anyhow::Error::from(err).context(if outdated {
                "Windows の serk を更新してください"
            } else {
                "Vault の作成を開始できません"
            }));
        }
    };
    anyhow::ensure!(
        pending.draft.as_ref().is_none_or(|old| old == &draft),
        "保留中の Vault の暗号文が一致しません"
    );
    // Vault の ID はサービスが決める。既にある Vault を指す下書きを、サーバに送らない
    anyhow::ensure!(
        !new_request || !known.contains(&draft.id),
        "サービスが返した Vault の ID は、既に使われています"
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
            Recovery::Edited => anyhow::bail!(edited_guide(&draft.id)),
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
    vault.creator_registry = Some(registry.into());
    let (account, recorded) = commit(ctx, &mut link, &pending, &draft, &vault, &receipt)
        .inspect_err(|_| {
            session::forget_after_logout(&ctx.home, &mut link, &pending.account.account_tag);
        })
        .with_context(|| {
            format!(
                "Vault {0} はサーバに作成済みです。ログアウトしていれば、ログインし直してから \
                 `serk agent deposit-vault {0}` で鍵を保存してください。ログインしたままなら、\
                 同じ名前と説明で再実行してください",
                draft.id
            )
        })?;
    ctx.home.clear_pending_vault_creation()?;
    crate::items::after_write(ctx, &account);
    println!("Vault を作りました: {name}（{}）", draft.id);
    if !recorded {
        eprintln!(
            "Chrome 拡張機能で使うには、`serk agent deposit-vault {}` で WebUI から鍵を保存し直してください",
            draft.id
        );
    }
    Ok(true)
}

/// サービスに鍵を保存させ、端末の控えに入れる。2 つ目は、サービスが鍵の記録を作れたか。
fn commit(
    ctx: &Ctx,
    link: &mut crate::agent::Link,
    pending: &PendingVaultCreation,
    draft: &CreatedVault,
    vault: &CachedVault,
    receipt: &str,
) -> anyhow::Result<(Account, bool)> {
    let recorded =
        link.commit_vault_creation(&pending.account, draft, vault.generation, receipt)?;
    ctx.home.note_verified_all(
        &[],
        &[VerifiedVault {
            vault_id: vault.id.clone(),
            key_epoch: vault.key_epoch,
            seq: vault.version,
        }],
    )?;
    let (account, ()) = ctx.home.update_master_kdf(|disk| {
        disk.ensure_logged_in()?;
        anyhow::ensure!(
            service_account(disk)? == pending.account,
            "ログイン中のアカウントが変わりました"
        );
        let owner = disk.server_account().context(session::ACCOUNT_UNKNOWN)?;
        let config = disk
            .agent
            .as_mut()
            .context("Windows サービスの設定がありません")?;
        // ほかに預けた鍵が無ければ、この端末の鍵はすべて、いま確定を返したサービスにある。
        config.sealed_by_service |= config.has_no_keys();
        config
            .stored
            .insert(vault.id.clone(), StoredVault::of(vault, &owner));
        Ok(())
    })?;
    Ok((account, recorded))
}

fn new_pending(
    account: CreatorServiceAccount,
    name: &str,
    description: &str,
) -> anyhow::Result<PendingVaultCreation> {
    let request_id = crate::items::new_id()?;
    let request_digest = request_digest(&request_id, name, description);
    Ok(PendingVaultCreation {
        account,
        request_id,
        request_digest,
        server_generation: None,
        draft: None,
    })
}

/// サービスは下書きを失ったが、サーバには Vault がある。
fn already_created(
    ctx: &Ctx,
    account: &Account,
    pending: &PendingVaultCreation,
    reply: VaultDto,
    registry: &CreatorRegistry,
) -> anyhow::Result<bool> {
    let mut vault = CachedVault::from(reply);
    vault.creator_registry = Some(registry.clone().into());
    let stored = account
        .agent
        .as_ref()
        .and_then(|agent| agent.stored.get(&vault.id));
    match recovered_vault(stored, pending, &vault) {
        Some(Recovery::Stored) => {
            ctx.home.clear_pending_vault_creation()?;
            println!("Vault は作成済みです（{}）", vault.id);
            Ok(true)
        }
        Some(Recovery::Edited) => {
            ctx.home.clear_pending_vault_creation()?;
            anyhow::bail!(edited_guide(&vault.id))
        }
        None => anyhow::bail!(
            "Vault {} はサーバに作成済みです。`serk agent deposit-vault {0}` で鍵を保存し直してください",
            vault.id
        ),
    }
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
    crate::account::ensure_revocations_kept(&ctx.home, &registry)?;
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
        .context("署名鍵一覧のチェックポイントを取得してください")?;
    anyhow::ensure!(
        pin == setup.checkpoint,
        "署名鍵一覧のチェックポイントが登録時と一致しません"
    );
    Ok(registry)
}

fn verify_draft(
    draft: &CreatedVault,
    request: &NewVaultRequest,
    registry: &CreatorRegistry,
) -> anyhow::Result<()> {
    let setup = &request.setup;
    anyhow::ensure!(
        draft.account_key_id == setup.scope.account_key_id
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

/// 作成を終える前に編集された Vault の案内。Windows Hello で作った Vault の鍵は、解錠では預け直せない。
fn edited_guide(vault_id: &str) -> String {
    format!(
        "Vault {vault_id} は作成後に編集されました。`serk agent deposit-vault {vault_id}` で鍵を保存してください"
    )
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
    // 作成が済んだかだけを見る。署名鍵の一覧が新しくなっていても、作った Vault であることは変わらない。
    if stored.is_some_and(|stored| stored.key_match(vault) != KeyMatch::Changed)
        && (same || vault.key_epoch > 1)
    {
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
            request_id: "request".into(),
            request_digest: request_digest("request", "Development", "first description"),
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
            request_digest(&pending.request_id, "Development", "changed")
        );
        let rotated = CachedVault::from(serde_json::from_value::<VaultDto>(serde_json::json!({
            "id": pending.vault_id(), "generation": 7, "key_epoch": 2, "version": 9, "sync_cursor": 9,
            "account_key_id": "aa".repeat(16), "encrypted_metadata": "rotated meta", "wrapped_key": "rotated wrap",
        })).unwrap());
        assert_eq!(recovered_vault(None, &pending, &rotated), None);
        let owner =
            ServerAccount::from_origin(&pending.account.origin, &pending.account.account_id)
                .unwrap();
        let stored = StoredVault::of(&rotated, &owner);
        assert_eq!(
            recovered_vault(Some(&stored), &pending, &rotated),
            Some(Recovery::Stored)
        );
        let mut replaced = rotated;
        replaced.generation = 8;
        assert_eq!(
            recovered_vault(
                Some(&StoredVault::of(&replaced, &owner)),
                &pending,
                &replaced
            ),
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
