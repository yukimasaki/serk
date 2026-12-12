//! サービス側のペアリング・一時受取要求・Windows Hello での単発承認。
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serk_core::local_transfer::{PairingKey, Pending, Reply, Scope, Subject as TransferSubject};
use zeroize::Zeroizing;

use super::{
    ApprovalProof, ConfirmText, ErrorCode, Platform, Response, Service, Subject, SymmetricKey, bad,
    decode_secret, engine_err, lock_ignoring_poison, platform_err,
};
use crate::protocol::SecretString;
use crate::sealed::SealedFile;

const MAX_PENDING_TRANSFERS: usize = 16;

#[derive(Default)]
pub(super) struct LocalTransfers {
    pending: HashMap<String, Transfer>,
    completed_checkpoints: HashMap<String, (Scope, u64)>,
    approved_vaults: HashMap<String, ApprovedDeposit>,
}
struct ApprovedDeposit {
    tag: String,
    scope: Scope,
    generation: u64,
    lock_epoch: u64,
    expires_at_ms: u64,
    plaintext: Zeroizing<Vec<u8>>,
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

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as u64)
}

fn pairing_slot(origin: &str, account_id: &str, tag: &str) -> serk_core::Result<String> {
    let scope = serk_core::local_transfer::pairing_slot(origin, account_id)?;
    Ok(format!("{scope}-{tag}"))
}

impl<P: Platform> Service<P> {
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
        let prompt = ConfirmText {
            heading: if replace {
                "WebUI の登録を更新しますか"
            } else {
                "WebUI をこの端末に登録しますか"
            }
            .into(),
            body: if replace {
                format!(
                    "サーバ\n{origin}\n\nアカウント ID\n{account_id}\n\n登録済みのブラウザとの接続を解除します"
                )
            } else {
                format!("サーバ\n{origin}\n\nアカウント ID\n{account_id}")
            },
            approve_label: if replace { "更新" } else { "登録" }.into(),
            timed_label: None,
        };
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
                format!("{slot}:{service_id}").as_bytes(),
            ),
            &prompt,
            None,
            epoch,
            None,
            proof,
        ) {
            return response;
        }
        let mut transfers = lock_ignoring_poison(&signed.local_transfers);
        if self.core().lock_epoch() != epoch {
            return Response::err(id, ErrorCode::Locked, "承認中にロックされました");
        }
        let Ok(receipt) = pairing.receipt(origin, account_id) else {
            return bad(id, "invalid pairing scope");
        };
        match self.platform.load_web_pairing(&slot) {
            Ok(Some(current)) if current.verify_receipt(origin, account_id, &receipt).is_ok() => {
                if replace {
                    return bad(
                        id,
                        "登録済みの鍵です。登録を確認するには --replace を外してください",
                    );
                }
            }
            Ok(Some(_)) if !replace => return bad(id, "WebUI のペアリングは登録済みです"),
            Ok(_) => {
                if let Err(err) = self.platform.save_web_pairing(&slot, &pairing) {
                    return platform_err(id, err);
                }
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
            Err(err) => return platform_err(id, err),
        }
        Response::ok(id, serde_json::json!({"paired": true, "receipt": receipt}))
    }

    pub(super) fn local_transfer_begin(
        &self,
        id: Option<u64>,
        scope: Scope,
        account_tag: String,
        vault_deposit: bool,
    ) -> Response {
        let Some(signed) = self.signed() else {
            return Response::err(id, ErrorCode::Unsupported, "サービスモードが必要です");
        };
        let supported = if vault_deposit {
            matches!(scope.subject, TransferSubject::VaultKey { .. })
        } else {
            scope.subject.is_creator_transfer()
        };
        if !supported {
            return Response::err(
                id,
                ErrorCode::Unsupported,
                "この登録の用途には対応していません",
            );
        }
        if let TransferSubject::CreatorRegistration {
            account_tag: expected,
            signer_id,
            service_id,
            public_key,
            ..
        } = &scope.subject
        {
            let (signer, service) = match self.platform.creator_signing_key(&scope.account_id) {
                Ok(pair) => pair,
                Err(err) => return platform_err(id, err),
            };
            if *expected != account_tag
                || signer.signer_id() != *signer_id
                || service != *service_id
                || signer.public_key() != *public_key
            {
                return bad(id, "invalid creator signer");
            }
        }
        let Ok(slot) = pairing_slot(&scope.origin, &scope.account_id, &account_tag) else {
            return bad(id, "invalid pairing scope");
        };
        let (generation, lock_epoch) = {
            let mut core = self.core();
            match core.generation(self.now()) {
                Ok(generation) => (generation, core.lock_epoch()),
                Err(e) => return engine_err(id, &e),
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
            return bad(id, "too many transfer requests");
        }
        let pairing = match self.platform.load_web_pairing(&slot) {
            Ok(Some(key)) => key,
            Ok(None) => {
                return Response::err(
                    id,
                    ErrorCode::NotFound,
                    "WebUI をこのサービスに登録してください",
                );
            }
            Err(e) => return platform_err(id, e),
        };
        let pending = match Pending::begin(scope, &pairing, now) {
            Ok(pending) => pending,
            Err(_) => return bad(id, "could not start a local transfer"),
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
        Response::ok(id, serde_json::json!({"offer": offer}))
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
            return Response::err(id, ErrorCode::NotFound, "署名鍵の確認値の要求がありません");
        };
        let offer = transfer.pending.offer();
        if offer.request.scope.origin != origin
            || !offer.request.scope.subject.is_creator_transfer()
            || offer.request.expires_at_ms <= now_ms()
            || transfer.lock_epoch != self.core().lock_epoch()
        {
            return Response::err(id, ErrorCode::NotFound, "署名鍵の確認値の要求がありません");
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
            return Response::err(id, ErrorCode::NotFound, "預託の要求がありません");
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
        let pairing = match self.platform.load_web_pairing(&slot) {
            Ok(Some(key)) => key,
            Ok(None) => return Response::err(id, ErrorCode::NotFound, "WebUI の登録がありません"),
            Err(e) => return platform_err(id, e),
        };
        if transfer.pending.authenticate(&pairing, reply, now).is_err() {
            return Response::err(id, ErrorCode::Denied, "WebUI の応答を確認できません");
        }
        let Ok(binding) = serde_json::to_vec(&(request, reply, &transfer.account_tag)) else {
            return bad(id, "invalid transfer");
        };
        let prompt = match &request.scope.subject {
            TransferSubject::VaultKey {
                vault_id,
                key_epoch,
                ..
            } => ConfirmText {
                heading: "Vault の鍵をこの端末に預けますか".to_owned(),
                body: format!(
                    "サーバ\n{}\n\nアカウント ID\n{}\n\nVault ID\n{vault_id}\n\n鍵の世代\n{key_epoch}",
                    request.scope.origin, request.scope.account_id
                ),
                approve_label: "鍵を預ける".to_owned(),
                timed_label: None,
            },
            TransferSubject::CreatorCheckpoint | TransferSubject::CreatorRegistration { .. } => {
                ConfirmText {
                    heading: if matches!(
                        request.scope.subject,
                        TransferSubject::CreatorRegistration { .. }
                    ) {
                        "Vault 作成用の公開鍵を登録しますか"
                    } else {
                        "署名鍵の確認値をこの端末に登録しますか"
                    }
                    .into(),
                    body: format!(
                        "サーバ\n{}\n\nアカウント ID\n{}",
                        request.scope.origin, request.scope.account_id
                    ),
                    approve_label: "登録".into(),
                    timed_label: None,
                }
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
        if matches!(scope.subject, TransferSubject::VaultKey { .. }) {
            transfers.approved_vaults.insert(
                reply.request_id.clone(),
                ApprovedDeposit {
                    tag: transfer.account_tag,
                    scope,
                    generation: transfer.generation,
                    lock_epoch: transfer.lock_epoch,
                    expires_at_ms: expiry,
                    plaintext,
                },
            );
            return Response::ok(id, serde_json::json!({"approved": true}));
        }
        let result = self.install_local_transfer(id, &scope, transfer.generation, &plaintext);
        if result.body.is_ok() && scope.subject.is_creator_transfer() {
            transfers
                .completed_checkpoints
                .insert(reply.request_id.clone(), (scope, expiry));
        }
        result
    }

    fn install_local_transfer(
        &self,
        id: Option<u64>,
        scope: &Scope,
        session_generation: u64,
        plaintext: &[u8],
    ) -> Response {
        if let TransferSubject::CreatorRegistration {
            account_tag,
            signer_id,
            ..
        } = &scope.subject
        {
            let Ok(setup) =
                serde_json::from_slice::<serk_core::vault_creation::CreatorSetup>(plaintext)
            else {
                return bad(id, "invalid creator setup");
            };
            if setup.account_tag != *account_tag
                || setup.signer_id != *signer_id
                || setup.scope.subject != TransferSubject::CreatorCheckpoint
                || setup.scope.origin != scope.origin
                || setup.scope.account_id != scope.account_id
                || setup.scope.account_key_id != scope.account_key_id
            {
                return bad(id, "creator setup does not match the approved transfer");
            }
            return self.install_verified_creator(id, &setup, session_generation);
        }
        match self.accept_creator_checkpoint(scope, session_generation, plaintext) {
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
            return Response::err(id, ErrorCode::NotFound, "承認済みの預託要求がありません");
        };
        if transfer.expires_at_ms <= now_ms() || self.core().lock_epoch() != transfer.lock_epoch {
            return Response::err(
                id,
                ErrorCode::Denied,
                "預託の承認が期限切れか、常駐エージェントがロックされました",
            );
        }
        self.store_approved_vault_deposit(
            id,
            &transfer.scope,
            &transfer.tag,
            transfer.generation,
            &transfer.plaintext,
        )
    }

    fn store_approved_vault_deposit(
        &self,
        id: Option<u64>,
        scope: &Scope,
        account_tag: &str,
        session_generation: u64,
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
        let key_id = serk_core::local_transfer::web_vault_key_id(
            account_tag,
            vault_id,
            *generation as i64,
            *key_epoch as i64,
        );
        let mut save = |f: &SealedFile| self.platform.save_sealed(f).map_err(|e| e.message);
        match self.core().store_key(
            self.now(),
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
