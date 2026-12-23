//! WebUI からの、公開鍵ラップの Vault の鍵（`:c:`）の預託（ADR 0020 の「WebUI からの `:c:` の預託で確かめること」）。
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serk_core::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};
use serk_core::creator::SignedVaultWrap;
use serk_core::local_transfer::{
    CreatedVaultDeposit, Subject as TransferSubject, created_vault_key_id, wrapped_key_digest,
    wrapped_key_sha256,
};
use serk_core::vault_creation::CreatorServiceAccount;

use super::local_transfer::ApprovedDeposit;
use super::*;
use crate::key_records::{CreatorMetadata, CreatorState, RecordRoute};

/// 確かめた預託。
pub(super) struct CheckedDeposit {
    key: SymmetricKey,
    /// 拡張に渡すための記録。このサービスが署名したラップでなければ無い。
    record: Option<KeyRecord>,
}

fn account(scope: &Scope, account_tag: &str) -> CreatorServiceAccount {
    CreatorServiceAccount {
        origin: scope.origin.clone(),
        account_id: scope.account_id.clone(),
        account_tag: account_tag.to_owned(),
    }
}

impl<P: Platform> Service<P> {
    /// 承認の画面を出す前に、預託の要求を確かめる。ほかの用途なら何もしない。
    ///
    /// 受取先の登録が今のペアリングのもので、Account Key の ID が同じであることと、拡張に出せるかの表示が
    /// 正しいことを見る。
    pub(super) fn check_created_deposit_request(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
    ) -> Result<(), Response> {
        let TransferSubject::CreatedVaultKey {
            signer_id,
            extension,
            ..
        } = &scope.subject
        else {
            return Ok(());
        };
        self.creator_setup_for_deposit(id, scope, account_tag)?;
        let (signer, _) = self
            .platform
            .creator_signing_key(&scope.account_id)
            .map_err(|err| platform_err(id, err))?;
        if (signer.signer_id() == *signer_id) != *extension {
            return Err(bad(id, "extension does not match the creator signer"));
        }
        Ok(())
    }

    fn creator_setup_for_deposit(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
    ) -> Result<CreatorSetupSource, Response> {
        match self.current_creator_setup(&account(scope, account_tag)) {
            Ok(Some((setup, source))) if setup.scope.account_key_id == scope.account_key_id => {
                Ok(source)
            }
            Ok(_) => Err(Response::err(
                id,
                ErrorCode::NotFound,
                "Vault 作成用の公開鍵を登録してください",
            )),
            Err(err) => Err(platform_err(id, err)),
        }
    }

    /// WebUI の応答の中身を、サービスの控えと自分の署名の鍵で確かめる。`creator_lock` を持って呼ぶ。
    ///
    /// 署名の鍵の失効と、鍵がラップの中身であることは、WebUI の検証に頼る（ADR 0020 の「残る制約」）。
    pub(super) fn check_created_deposit(
        &self,
        id: Option<u64>,
        deposit: &ApprovedDeposit,
    ) -> Result<CheckedDeposit, Response> {
        let scope = &deposit.scope;
        let TransferSubject::CreatedVaultKey {
            vault_id,
            generation,
            key_epoch,
            recipient_key_id,
            recipient_generation,
            signer_id,
            wrapped_key_sha256: expected,
            ..
        } = &scope.subject
        else {
            return Err(bad(id, "invalid Vault deposit"));
        };
        self.check_created_deposit_request(id, scope, &deposit.tag)?;
        let source = self.creator_setup_for_deposit(id, scope, &deposit.tag)?;
        if source.pairing_id != deposit.pairing_id
            || source.pairing_number != deposit.pairing_number
        {
            return Err(Response::err(
                id,
                ErrorCode::Denied,
                "WebUI の応答を確認できません",
            ));
        }
        let invalid = || bad(id, "Vault の鍵の預託の中身が要求と一致しません");
        let payload = CreatedVaultDeposit::from_slice(&deposit.plaintext).map_err(|_| invalid())?;
        let key = payload.key().map_err(|_| invalid())?;

        // 控えと完全に同じ版だけを受ける。新しい版も断り、確認値の登録に任せる（ここで控えを進めない）
        let pin_scope = Scope {
            subject: TransferSubject::CreatorCheckpoint,
            ..scope.clone()
        };
        let pin = self
            .platform
            .load_creator_checkpoint(&pin_scope)
            .map_err(|err| platform_err(id, err))?;
        if pin.as_ref() != Some(&payload.registry) {
            return Err(bad(
                id,
                "署名鍵の確認値が、この端末の控えと一致しません。確認値を登録し直してください",
            ));
        }

        let digest = wrapped_key_sha256(&payload.wrapped_key);
        let signed = SignedVaultWrap::parse(&payload.wrapped_key).map_err(|_| invalid())?;
        if wrapped_key_digest(&payload.wrapped_key) != *expected || signed.signer_id != signer_id {
            return Err(invalid());
        }
        let (signer, _) = self
            .platform
            .creator_signing_key(&scope.account_id)
            .map_err(|err| platform_err(id, err))?;
        let record = if signer.signer_id() == *signer_id {
            let binding = PublicVaultKeyBinding {
                recipient: AccountEncryptionBinding {
                    account_id: &scope.account_id,
                    key_id: recipient_key_id,
                    generation: *recipient_generation,
                },
                vault_id,
                key_epoch: *key_epoch,
            };
            signer
                .verify_own_wrap(&scope.account_key_id, &binding, &payload.wrapped_key)
                .map_err(|_| invalid())?;
            let registry_digest = URL_SAFE_NO_PAD
                .decode(&payload.registry.digest)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(invalid)?;
            Some(KeyRecord {
                origin: scope.origin.clone(),
                account_id: scope.account_id.clone(),
                account_tag: deposit.tag.clone(),
                vault_id: vault_id.clone(),
                generation: *generation,
                key_epoch: *key_epoch,
                route: RecordRoute::CreatorVerified,
                pairing_id: deposit.pairing_id.clone(),
                pairing_number: deposit.pairing_number,
                mac: String::new(),
                creator: Some(CreatorMetadata {
                    account_key_id: scope.account_key_id.clone(),
                    recipient_key_id: recipient_key_id.clone(),
                    recipient_key_epoch: *recipient_generation,
                    signing_key_id: signer_id.clone(),
                    wrapped_key_sha256: digest,
                    registry_version: payload.registry.version,
                    registry_digest,
                    state: CreatorState::Verified,
                }),
            })
        } else {
            None
        };
        Ok(CheckedDeposit { key, record })
    }

    /// もう一度確かめてから、記録、鍵の順に保存する。`recorded` が偽なら、拡張には出せない。
    pub(super) fn store_created_vault_deposit(
        &self,
        id: Option<u64>,
        deposit: &ApprovedDeposit,
    ) -> Response {
        // 保存を終えるまで、控えと受取先の登録を変えさせない
        let _serial = lock_ignoring_poison(&self.creator_lock);
        let CheckedDeposit { key, record } = match self.check_created_deposit(id, deposit) {
            Ok(checked) => checked,
            Err(response) => return response,
        };
        let TransferSubject::CreatedVaultKey {
            vault_id,
            generation,
            key_epoch,
            ..
        } = &deposit.scope.subject
        else {
            return bad(id, "invalid Vault deposit");
        };
        let key_id = created_vault_key_id(
            &deposit.tag,
            vault_id,
            *generation as i64,
            *key_epoch as i64,
        );
        let mut core = self.core();
        let now = self.now();
        if let Err(e) = core.check_same_key(now, deposit.generation, &key_id, vault_id, &key) {
            return engine_err(id, &e);
        }
        let recorded = record.is_some();
        if let Some(record) = record {
            if let Err(response) = self.save_key_record(
                id,
                &mut core,
                now,
                deposit.generation,
                &key_id,
                record,
                &key,
            ) {
                return response;
            }
        }
        let mut save = |f: &SealedFile| self.platform.save_sealed(f).map_err(|e| e.message);
        match core.store_key(
            now,
            deposit.generation,
            &key_id,
            vault_id,
            key,
            true,
            &mut save,
        ) {
            Ok(()) => Response::ok(
                id,
                json!({
                    "stored": true,
                    "recorded": recorded,
                    // 拡張に出せない理由（CLI が案内に使う）
                    "reason": (!recorded).then_some("created_by_another_service"),
                }),
            ),
            Err(e) => engine_err(id, &e),
        }
    }
}
