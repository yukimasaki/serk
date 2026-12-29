//! WebUI からの、公開鍵ラップの Vault の鍵（`:c:`）の預託（ADR 0020 の「WebUI からの `:c:` の預託で確かめること」）。
use std::collections::BTreeSet;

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
use crate::confirm_text::OtherDeviceInfo;
use crate::key_records::{CreatorMetadata, CreatorState, RecordRoute};

/// 別のデバイスの署名鍵の状態（ADR 0020 の「記録を作る範囲」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OtherSignerStatus {
    Active,
    Revoked,
    Unverified,
}

impl OtherSignerStatus {
    /// 拡張に出せない理由（`store_created_vault_deposit` の `reason`）。
    fn reason(self) -> Option<&'static str> {
        match self {
            Self::Active => None,
            Self::Revoked => Some("creator_key_revoked"),
            Self::Unverified => Some("creator_key_unverified"),
        }
    }

    /// 承認の画面に出す状態。
    fn label(self) -> &'static str {
        match self {
            Self::Active => "有効",
            Self::Revoked => "失効",
            Self::Unverified => "未確認",
        }
    }
}

/// 確かめた預託。
pub(super) struct CheckedDeposit {
    key: SymmetricKey,
    /// 拡張に渡すための記録。自分の署名または今のペアリングで有効な別 PC の署名でなければ無い。
    record: Option<KeyRecord>,
    /// 記録を作れなかった理由（CLI の案内に使う）。
    reason: Option<&'static str>,
}

fn account(scope: &Scope, account_tag: &str) -> CreatorServiceAccount {
    CreatorServiceAccount {
        origin: scope.origin.clone(),
        account_id: scope.account_id.clone(),
        account_tag: account_tag.to_owned(),
    }
}

/// 預託の対象の鍵。
struct DepositTarget {
    account: ServerAccount,
    vault: ExtensionVaultRef,
    key_id: String,
}

impl DepositTarget {
    fn new(
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
        vault_id: &str,
        generation: u64,
        key_epoch: u64,
    ) -> Result<Self, Response> {
        let account = ServerAccount::from_origin(&scope.origin, &scope.account_id)
            .map_err(|_| bad(id, "invalid Vault deposit"))?;
        Ok(Self {
            key_id: created_vault_key_id(
                &account,
                account_tag,
                vault_id,
                generation as i64,
                key_epoch as i64,
            ),
            account,
            vault: ExtensionVaultRef {
                vault_id: vault_id.to_owned(),
                generation,
                key_epoch,
            },
        })
    }

    fn key(&self) -> KeyTarget<'_> {
        KeyTarget {
            account: &self.account,
            vault: &self.vault,
        }
    }
}

impl<P: Platform> Service<P> {
    /// 拡張に渡す鍵を選ぶときに使う記録（ADR 0020 の「偽のペアリングでできること」）。
    ///
    /// WebUI から預かった `:c:` の記録のうち、ペアリングをやり直す前のものは除く。偽のペアリングで作られた
    /// 記録が、対称ラップの Vault を止め続けないようにするため。署名の鍵の失効を反映していないかもしれない
    /// 記録は残し、`:v:`・`:w:` を止める理由に数える。記録そのものは消さない。
    pub(super) fn extension_records(&self, id: Option<u64>) -> Result<KeyRecords, Response> {
        let mut records = self.load_extension_records(id)?;
        records.records.retain(|_, record| {
            !(self.is_superseded_deposit(record)
                && record
                    .creator
                    .as_ref()
                    .is_some_and(|c| c.state == CreatorState::Verified)
                && self.recorded_registry(record).is_some())
        });
        Ok(records)
    }

    /// WebUI から預かった `:c:` の記録で、そのあとにペアリングをやり直したもの。
    ///
    /// 自分で作った記録と、知らない組み合わせ（作成者の情報が無いなど）は含めない。
    fn is_superseded_deposit(&self, record: &KeyRecord) -> bool {
        record.route == RecordRoute::CreatorDeposited
            && record.creator.is_some()
            && self.pairing_was_replaced(record)
    }

    /// 承認の画面を出す前に、預託の要求を確かめ、拡張に出せるか（`extension`）を決めて要求に入れる。
    /// ほかの用途なら何もしない。
    pub(super) fn prepare_created_deposit(
        &self,
        id: Option<u64>,
        scope: &mut Scope,
        account_tag: &str,
    ) -> Result<(), Response> {
        let Some(usable) = self.created_deposit_extension(id, scope, account_tag)? else {
            return Ok(());
        };
        if let TransferSubject::CreatedVaultKey { extension, .. } = &mut scope.subject {
            *extension = usable;
        }
        Ok(())
    }

    /// 受取先の登録が今のペアリングのもので、Account Key の ID が同じであることを見て、預けた鍵を拡張に出せるかを
    /// 返す。同じ Vault の鍵を別の識別子で預かっていて、いま拡張に渡せるときは断る（2 つになると、どちらも渡らず、
    /// 使えていたものが止まるため）。毎回の承認の Vault は拡張に渡らないので、断らない。ほかの用途なら `None`。
    fn created_deposit_extension(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
    ) -> Result<Option<bool>, Response> {
        let TransferSubject::CreatedVaultKey {
            vault_id,
            generation,
            key_epoch,
            signer_id,
            ..
        } = &scope.subject
        else {
            return Ok(None);
        };
        let source = self.creator_setup_for_deposit(id, scope, account_tag)?;
        let (signer, _) = self
            .platform
            .creator_signing_key(&scope.account_id)
            .map_err(|err| platform_err(id, err))?;
        let target = DepositTarget::new(id, scope, account_tag, vault_id, *generation, *key_epoch)?;
        let prompts = self.prompts_every_time(vault_id);
        let in_use = if prompts {
            None
        } else {
            self.record_in_extension_use(id, target.key())?
        };
        if let Some(used) = in_use {
            if used.account_tag != account_tag {
                let tag = used.account_tag;
                return Err(bad(
                    id,
                    &format!(
                        "この Vault の鍵は、別の CLI の設定（識別子 {tag}）で保存済みで、拡張機能に渡せる状態です。この設定で保存するには、先に `serk agent forget {tag}` を実行してください（その設定で保存した鍵はすべて消えます）"
                    ),
                ));
            }
        }
        // 別の識別子の鍵が残っていれば、預けても拡張に渡らない（ADR 0014 の 9-1）
        let others = self.other_deposit_tags(id, &target)?;
        let own_signer = signer.signer_id() == *signer_id;
        let active = if own_signer {
            true
        } else {
            match self.device_pin(id, scope) {
                Ok(Some(pin)) => {
                    self.other_signer_status(id, scope, signer_id, account_tag, &source, &pin)?
                        == OtherSignerStatus::Active
                }
                _ => false,
            }
        };
        Ok(Some(
            active
                && others.is_empty()
                && !prompts
                && !self.has_unrestored_key(id, target.key())?,
        ))
    }

    /// このデバイスに控えた署名鍵一覧の確認値。控えが無ければ `None`。
    fn device_pin(
        &self,
        id: Option<u64>,
        scope: &Scope,
    ) -> Result<Option<CreatorRegistryPin>, Response> {
        let pin_scope = Scope {
            subject: TransferSubject::CreatorCheckpoint,
            ..scope.clone()
        };
        self.platform
            .load_creator_checkpoint(&pin_scope)
            .map_err(|err| platform_err(id, err))
    }

    /// 別のデバイスの署名鍵が、このデバイスの控えと今のペアリングで「有効」と確認されているか。
    ///
    /// 失効一覧にある ID は失効、状態の記録が無い・MAC が合わない・版やダイジェストが控えと違う・
    /// 前のペアリングのものは未確認として扱う（ADR 0020 の「記録を作る範囲」）。
    pub(super) fn other_signer_status(
        &self,
        id: Option<u64>,
        scope: &Scope,
        signer_id: &str,
        account_tag: &str,
        source: &CreatorSetupSource,
        pin: &CreatorRegistryPin,
    ) -> Result<OtherSignerStatus, Response> {
        let Some(sealed) = self
            .platform
            .load_creator_key_states()
            .map_err(|err| platform_err(id, err))?
        else {
            return Ok(OtherSignerStatus::Unverified);
        };
        let unlock_key = self
            .platform
            .obtain_unlock_key()
            .map_err(|err| platform_err(id, err))?;
        let states = sealed
            .open(&unlock_key)
            .map_err(|_| Response::err(id, ErrorCode::Internal, "署名鍵の状態を読めません"))?;
        if states.is_revoked(
            &scope.origin,
            &scope.account_id,
            &scope.account_key_id,
            signer_id,
        ) {
            return Ok(OtherSignerStatus::Revoked);
        }
        let pairing_is_current = self.pairing_is_current(
            &scope.origin,
            &scope.account_id,
            account_tag,
            &source.pairing_id,
            source.pairing_number,
        );
        if states.is_active(
            &unlock_key,
            signer_id,
            scope,
            pin,
            &source.pairing_id,
            source.pairing_number,
            pairing_is_current,
        ) {
            Ok(OtherSignerStatus::Active)
        } else {
            Ok(OtherSignerStatus::Unverified)
        }
    }

    /// 承認の画面に出す、別のデバイスの署名鍵の確認値。自分の署名鍵なら `None`。
    pub(super) fn other_device_info(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
        signer_id: &str,
    ) -> Option<OtherDeviceInfo> {
        let (own, _) = self.platform.creator_signing_key(&scope.account_id).ok()?;
        if own.signer_id() == signer_id {
            return None;
        }
        let source = self
            .creator_setup_for_deposit(id, scope, account_tag)
            .ok()?;
        let pin = self.device_pin(id, scope).ok().flatten()?;
        let status = self
            .other_signer_status(id, scope, signer_id, account_tag, &source, &pin)
            .ok()?;
        let notice = match status {
            OtherSignerStatus::Active => None,
            OtherSignerStatus::Revoked => Some(
                "別のデバイスの署名鍵が失効しています。署名鍵のチェックポイントを登録し直してください"
                    .to_owned(),
            ),
            OtherSignerStatus::Unverified => Some(
                "別のデバイスの署名鍵の状態を確認できません。署名鍵のチェックポイントを登録し直してください"
                    .to_owned(),
            ),
        };
        Some(OtherDeviceInfo {
            signing_key_id: signer_id.to_owned(),
            state: status.label(),
            registry_version: pin.version,
            registry_digest: pin.digest.chars().take(12).collect(),
            notice,
        })
    }

    /// 毎回の承認の Vault か。拡張には渡さない（ADR 0014 の 6）。
    fn prompts_every_time(&self, vault_id: &str) -> bool {
        self.core()
            .config()
            .vault(vault_id)
            .require_prompt_every_time
    }

    /// 同じ Vault・世代に、復元できていない鍵があるか。あれば拡張には渡らない（ADR 0014 の 9-1）。
    fn has_unrestored_key(&self, id: Option<u64>, target: KeyTarget<'_>) -> Result<bool, Response> {
        self.core()
            .has_unrestored_key(self.now(), target)
            .map_err(|err| engine_err(id, &err))
    }

    /// 同じ Vault・世代の `:c:` の鍵を預かっている、ほかの識別子。
    fn other_deposit_tags(
        &self,
        id: Option<u64>,
        target: &DepositTarget,
    ) -> Result<BTreeSet<String>, Response> {
        self.core()
            .other_creator_tags(self.now(), &target.key_id, target.key())
            .map_err(|err| engine_err(id, &err))
    }

    /// いま拡張に渡せる `:c:` の鍵があれば、その記録。渡すときと同じ関数で選ぶ。
    fn record_in_extension_use(
        &self,
        id: Option<u64>,
        target: KeyTarget<'_>,
    ) -> Result<Option<KeyRecord>, Response> {
        let records = self.extension_records(id)?;
        let mut core = self.core();
        let Some(registry) = self.creator_registry(&mut core, &records, target) else {
            return Ok(None);
        };
        core.creator_record_for_extension(self.now(), target, &records, registry, |record| {
            self.is_current_pairing(record)
        })
        .map_err(|err| engine_err(id, &err))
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
        // 承認の画面に出した値から変わっていれば、やり直してもらう
        let approved = matches!(
            &scope.subject,
            TransferSubject::CreatedVaultKey { extension, .. } if Some(*extension)
                == self.created_deposit_extension(id, scope, &deposit.tag)?
        );
        if !approved {
            return Err(bad(id, "状態が変わったので、もう一度実行してください"));
        }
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
        let invalid = || bad(id, "Vault の鍵の保存の中身が要求と一致しません");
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
                "署名鍵のチェックポイントが、このデバイスの控えと一致しません。チェックポイントを登録し直してください",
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
        // 残っている記録と違うラップか鍵なら断る。WebUI から預かった記録のうち、ペアリングをやり直す前のものと、
        // 別のサーバかアカウントのもの（ここでの `--replace` では古くならない）は、偽のものかもしれないので比べない
        // （比べると、正しい預け直しまで断る）。自分で作った記録とは必ず比べる
        let target =
            DepositTarget::new(id, scope, &deposit.tag, vault_id, *generation, *key_epoch)?;
        let current = self
            .platform
            .load_key_records()
            .map_err(|err| platform_err(id, err))?;
        let own_record = self
            .core()
            .check_creator_records(
                self.now(),
                deposit.generation,
                target.key(),
                &digest,
                signer_id,
                &key,
                current.as_ref(),
                |record| {
                    !(self.is_superseded_deposit(record)
                        || (record.route == RecordRoute::CreatorDeposited
                            && !target.key().is_same_account(record)))
                },
            )
            .map_err(|err| engine_err(id, &err))?;
        let registry_digest = URL_SAFE_NO_PAD
            .decode(&payload.registry.digest)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(invalid)?;
        let make_record = |route: RecordRoute| KeyRecord {
            origin: scope.origin.clone(),
            account_id: scope.account_id.clone(),
            account_tag: deposit.tag.clone(),
            vault_id: vault_id.clone(),
            generation: *generation,
            key_epoch: *key_epoch,
            route,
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
        };
        let (record, reason) = if signer.signer_id() == *signer_id {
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
            // 自分で作った記録と同じラップ・同じ鍵なら、自分で作ったという印を残す
            let route = if own_record {
                RecordRoute::CreatorVerified
            } else {
                RecordRoute::CreatorDeposited
            };
            (Some(make_record(route)), None)
        } else {
            // 別のデバイスの署名鍵は、このデバイスの控えと今のペアリングで有効と確認できたときだけ記録する
            let status = self.other_signer_status(
                id,
                scope,
                signer_id,
                &deposit.tag,
                &source,
                &payload.registry,
            )?;
            match status {
                OtherSignerStatus::Active => {
                    (Some(make_record(RecordRoute::CreatorDeposited)), None)
                }
                other => (None, other.reason()),
            }
        };
        Ok(CheckedDeposit {
            key,
            record,
            reason,
        })
    }

    /// もう一度確かめてから、記録、鍵の順に保存する。`recorded` が偽なら、拡張には出せない。
    pub(super) fn store_created_vault_deposit(
        &self,
        id: Option<u64>,
        deposit: &ApprovedDeposit,
    ) -> Response {
        // 保存を終えるまで、控えと受取先の登録を変えさせない
        let _serial = lock_ignoring_poison(&self.creator_lock);
        let CheckedDeposit {
            key,
            record,
            reason,
        } = match self.check_created_deposit(id, deposit) {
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
        let target = match DepositTarget::new(
            id,
            &deposit.scope,
            &deposit.tag,
            vault_id,
            *generation,
            *key_epoch,
        ) {
            Ok(target) => target,
            Err(response) => return response,
        };
        let key_id = &target.key_id;
        let others = match self.other_deposit_tags(id, &target) {
            Ok(others) => others,
            Err(response) => return response,
        };
        let prompts = self.prompts_every_time(vault_id);
        let unrestored = match self.has_unrestored_key(id, target.key()) {
            Ok(unrestored) => unrestored,
            Err(response) => return response,
        };
        let mut core = self.core();
        let now = self.now();
        if let Err(e) = core.check_same_key(now, deposit.generation, key_id, vault_id, &key) {
            return engine_err(id, &e);
        }
        let recorded = record.is_some();
        if let Some(record) = record {
            if let Err(response) =
                self.save_key_record(id, &mut core, now, deposit.generation, key_id, record, &key)
            {
                return response;
            }
        }
        let mut save = |f: &SealedFile| self.platform.save_sealed(f).map_err(|e| e.message);
        match core.store_key(
            now,
            deposit.generation,
            key_id,
            vault_id,
            key,
            true,
            &mut save,
        ) {
            Ok(()) => {
                // 拡張に出せない理由（CLI が案内に使う）。毎回の承認は、ほかの理由を直しても変わらないので先に見る
                let reason = if prompts {
                    Some("prompt_every_time")
                } else if reason.is_some() {
                    reason
                } else if !recorded {
                    Some("created_by_another_service")
                } else if !others.is_empty() {
                    Some("other_account_tags")
                } else {
                    unrestored.then_some("unrestored_key")
                };
                let mut result = json!({"stored": true, "recorded": recorded, "reason": reason});
                if !others.is_empty() {
                    result["other_account_tags"] = json!(others);
                }
                Response::ok(id, result)
            }
            Err(e) => engine_err(id, &e),
        }
    }
}
