//! Vault の API（暗号化メタデータ・ラップ済み Vault Key・`sync_cursor`）。
//!
//! どのクエリも `user_id` で絞り、他のユーザーの Vault は存在しないものとして 404 を返す。
//!
//! - `version`（`ETag`）：Vault 自身（メタデータ・ラップ済み鍵）の最終変更の同期カウンタ。
//!   `PATCH` と `DELETE` の `If-Match` はこの値で照合する（ADR 0009）
//! - `sync_cursor`：Vault と中のアイテムの最終変更の同期カウンタ。中身ごと消す `DELETE` では
//!   `If-Match` に加えて `?sync_cursor=` でこの値も照合し、まだ見ていないアイテムの変更が
//!   あれば 409 を返す
//! - `generation`：作成したときの同期カウンタ。変わらない。同じ ID で作り直した Vault
//!   （別の Vault Key）と見分けるため、アイテムの作成で照合する
//! - `key_epoch`：鍵の世代。作成で 1、Vault Key のローテーションの切り替えで 1 増える
//!   （ADR 0013）。アイテムの作成・更新と Vault の変更は、暗号化に使った `key_epoch` が
//!   今の値と違えば 409（`vault_key_changed`）で断る

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use serk_core::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};
use serk_core::creator::SignedVaultWrap;
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::api::account::{WrapWrite, check_wrapping_key};
use crate::api::account_encryption::{check_vault_recipient, validate_vault_wrap};
use crate::api::auth::AuthUser;
use crate::api::page::{Candidate, VAULT_ROW_OVERHEAD, plan_page, row_budget};
use crate::api::quota;
use crate::api::{ApiJson, if_match, validate_envelope, validate_id, with_etag};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

/// Vault Key のラップ形式（ADR 0020）。
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize, sqlx::Type)]
#[serde(rename_all = "snake_case")]
#[sqlx(rename_all = "snake_case")]
pub enum KeyWrapKind {
    #[default]
    Symmetric,
    Hpke,
}

impl KeyWrapKind {
    fn is_symmetric(&self) -> bool {
        *self == Self::Symmetric
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct Vault {
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
    /// 作成したときの同期カウンタ（同じ ID で作り直した Vault を見分ける）。
    pub generation: i64,
    /// 鍵の世代（ラップ済み鍵の AAD に入っている値）。
    pub key_epoch: i64,
    pub version: i64,
    /// Vault とその中のアイテムの最終変更の同期カウンタ。
    pub sync_cursor: i64,
    pub created_at: i64,
    pub updated_at: i64,
    /// Vault Key をラップした Account Key の ID（ADR 0019 の 1）。公開鍵ラップでは受取先の秘密鍵の
    /// 封印に使った Account Key の ID。鍵の階層の版 1 では `null`。
    pub account_key_id: Option<String>,
    /// 従来のレスポンスで省略された場合は対称ラップ。
    #[serde(skip_serializing_if = "KeyWrapKind::is_symmetric")]
    pub key_wrap_kind: KeyWrapKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recipient_key_generation: Option<i64>,
}

pub(crate) const VAULT_COLUMNS: &str = "id, encrypted_metadata, wrapped_key, generation, key_epoch, version, sync_cursor, created_at, \
     updated_at, account_key_id, key_wrap_kind, recipient_key_id, recipient_key_generation";

/// アカウントあたりの Vault の数の上限。第 2 段の切り替え（ADR 0012 の 5 節）は全 Vault のラップを
/// 1 つの要求で送るので、その本文の大きさ（`account::SWITCH_BODY_LIMIT`）を決めるために置く。
pub const MAX_VAULTS_PER_ACCOUNT: usize = 10_000;

/// 文字列のバイト数（DB の `data_bytes`・`payload_bytes` に入れる）。
pub(crate) fn byte_len(value: &str) -> i64 {
    i64::try_from(value.len()).unwrap_or(i64::MAX)
}

/// 自分の Vault の内部キー・世代・鍵の世代を引く。無ければ 404。
pub(crate) async fn vault_key_state(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<(i64, i64, i64)> {
    sqlx::query_as("SELECT pk, generation, key_epoch FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user_id)
        .bind(vault_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)
}

/// リクエストの暗号化に使った鍵の世代が、今の鍵の世代と合うかを確かめる。
///
/// 合わなければ、古い（または知らない）Vault Key で暗号化した暗号文なので受け付けない。
pub(crate) fn check_key_epoch(requested: i64, current: i64) -> ApiResult<()> {
    if requested == current {
        Ok(())
    } else {
        Err(ApiError::Conflict("vault_key_changed"))
    }
}

/// 自分の Vault の内部キー（`vaults.pk`）を引く。無ければ 404。
pub(crate) async fn vault_pk(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<i64> {
    sqlx::query_scalar("SELECT pk FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user_id)
        .bind(vault_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(ApiError::NotFound)
}

pub(crate) async fn fetch_vault(
    tx: &mut Transaction<'_, Sqlite>,
    user_id: i64,
    vault_id: &str,
) -> ApiResult<Vault> {
    sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {VAULT_COLUMNS} FROM vaults WHERE user_id = ? AND id = ?"
    )))
    .bind(user_id)
    .bind(vault_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(ApiError::NotFound)
}

#[derive(Deserialize)]
pub struct ListQuery {
    /// 前のページの `cursor`。この値より大きい `sync_cursor` の Vault を返す。
    #[serde(default)]
    pub after: i64,
}

#[derive(Debug, Serialize)]
pub struct VaultPage {
    /// `sync_cursor` の小さい順。
    pub vaults: Vec<Vault>,
    /// 次のページを取るときに `after` に渡す値。
    pub cursor: i64,
    /// 続きがある。
    pub has_more: bool,
}

/// 一覧のページの境目を決めるクエリ（`VAULT_ROW_OVERHEAD`・`user_id`・`after`・件数の上限）。
fn list_boundary_query() -> &'static str {
    "SELECT sync_cursor AS seq, data_bytes + ? AS size FROM vaults
     WHERE user_id = ? AND sync_cursor > ? ORDER BY sync_cursor LIMIT ?"
}

/// Vault の一覧。アイテム一覧と同じく、件数とバイト数の上限でページに分ける。
///
/// `sync_cursor` の小さい順に返す。一覧を取っているあいだに Vault か中のアイテムが変わると
/// `sync_cursor` が大きくなるので、後のページでもう一度返る（取りこぼしはしない）。
/// 暗号文は、索引だけで決めたページの範囲だけを読む。
pub async fn list(
    State(state): State<AppState>,
    user: AuthUser,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<VaultPage>> {
    if q.after < 0 {
        return Err(ApiError::BadRequest("invalid_cursor"));
    }
    let max_changes = state.settings.page_max_changes.max(1);
    let max_bytes = row_budget(state.settings.page_max_bytes);

    let mut tx = state.pool.begin().await?;
    // 索引（`vaults_user_cursor`）だけからページの終わりを決める。
    let limit = i64::try_from(max_changes.saturating_add(1)).unwrap_or(i64::MAX);
    let candidates: Vec<Candidate> = sqlx::query_as(list_boundary_query())
        .bind(VAULT_ROW_OVERHEAD)
        .bind(user.user_id)
        .bind(q.after)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;
    let upto = plan_page(&candidates, false, max_changes, max_bytes);
    let last = upto.or(candidates.last().map(|c| c.seq)).unwrap_or(q.after);

    let vaults: Vec<Vault> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT {VAULT_COLUMNS} FROM vaults
         WHERE user_id = ? AND sync_cursor > ? AND sync_cursor <= ? ORDER BY sync_cursor"
    )))
    .bind(user.user_id)
    .bind(q.after)
    .bind(last)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(VaultPage {
        vaults,
        cursor: last,
        has_more: upto.is_some(),
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVault {
    /// クライアントが決める ID（AAD に含めるため）。
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
    /// ラップに使った Master Key の世代（ADR 0012）。付けなければ、v1（世代 0）のアカウントの
    /// ときだけ受け付ける。鍵の階層の版 2 では照らさない。
    #[serde(default)]
    pub master_key_generation: Option<i64>,
    /// ラップに使った鍵の階層の版（ADR 0017 の 1）。付けなければ 1。
    #[serde(default)]
    pub key_hierarchy: Option<i64>,
    /// 版 2：ラップに使った Account Key の ID。
    #[serde(default)]
    pub account_key_id: Option<String>,
    #[serde(default)]
    pub key_wrap_kind: KeyWrapKind,
    pub recipient_key_id: Option<String>,
    pub recipient_key_generation: Option<i64>,
}

pub async fn create(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<CreateVault>,
) -> ApiResult<Response> {
    validate_id(&req.id)?;
    validate_envelope(&req.encrypted_metadata)?;
    let recipient = match (
        req.key_wrap_kind,
        req.recipient_key_id.as_deref(),
        req.recipient_key_generation,
    ) {
        (KeyWrapKind::Symmetric, None, None) => {
            validate_envelope(&req.wrapped_key)?;
            None
        }
        (KeyWrapKind::Hpke, Some(id), Some(generation)) => {
            if !state.settings.public_vault_wrap {
                return Err(ApiError::Conflict("public_vault_wrap_disabled"));
            }
            if req.key_hierarchy != Some(2) {
                return Err(ApiError::Conflict("key_hierarchy_changed"));
            }
            let signed = SignedVaultWrap::parse(&req.wrapped_key)
                .map_err(|_| ApiError::BadRequest("invalid_creator_signature"))?;
            validate_vault_wrap(signed.wrapped, id, generation)?;
            Some((id, generation, signed))
        }
        _ => return Err(ApiError::BadRequest("invalid_vault_wrap_recipient")),
    };

    // 世代の照合は、書き込みと同じトランザクションの中で行う（切り替えと直列にする）。
    let mut tx = user.begin_write(&state).await?;
    let account_key_id = match recipient {
        Some((id, generation, signed)) => {
            let account_key_id = check_vault_recipient(
                &mut tx,
                user.user_id,
                id,
                generation,
                req.account_key_id.as_deref(),
            )
            .await?;
            let registry = super::creator_registry::load(&mut *tx, user.user_id)
                .await?
                .ok_or(ApiError::Conflict("creator_registry_missing"))?;
            let account_id: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT public_id FROM users WHERE id = ?")
                    .bind(user.user_id)
                    .fetch_one(&mut *tx)
                    .await?;
            let account_id =
                account_id.ok_or_else(|| ApiError::internal("public_id がありません"))?;
            use base64::Engine as _;
            let account_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(account_id);
            let binding = PublicVaultKeyBinding {
                recipient: AccountEncryptionBinding {
                    account_id: &account_id,
                    key_id: id,
                    generation: u64::try_from(generation)
                        .map_err(|_| ApiError::BadRequest("invalid_recipient_key_generation"))?,
                },
                vault_id: &req.id,
                key_epoch: 1,
            };
            registry
                .validate_vault_signature(&account_key_id, &binding, &signed)
                .map_err(|_| ApiError::BadRequest("invalid_creator_signature"))?;
            Some(account_key_id)
        }
        None => {
            check_wrapping_key(
                &mut tx,
                user.user_id,
                WrapWrite::CreateVault,
                req.master_key_generation,
                req.key_hierarchy,
                req.account_key_id.as_deref(),
            )
            .await?
        }
    };
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM vaults WHERE user_id = ?")
        .bind(user.user_id)
        .fetch_one(&mut *tx)
        .await?;
    if usize::try_from(count).unwrap_or(usize::MAX) >= MAX_VAULTS_PER_ACCOUNT {
        return Err(ApiError::Conflict("too_many_vaults"));
    }
    let before = quota::usage(&mut tx, user.user_id).await?;
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    let now = now_ms();
    let inserted = sqlx::query(
        "INSERT INTO vaults (user_id, id, encrypted_metadata, wrapped_key, generation, version,
                             sync_cursor, data_bytes, created_at, updated_at, account_key_id,
                             key_wrap_kind, recipient_key_id, recipient_key_generation)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user.user_id)
    .bind(&req.id)
    .bind(&req.encrypted_metadata)
    .bind(&req.wrapped_key)
    .bind(seq)
    .bind(seq)
    .bind(seq)
    .bind(byte_len(&req.encrypted_metadata) + byte_len(&req.wrapped_key))
    .bind(now)
    .bind(now)
    .bind(&account_key_id)
    .bind(req.key_wrap_kind)
    .bind(&req.recipient_key_id)
    .bind(req.recipient_key_generation)
    .execute(&mut *tx)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict("vault_exists"));
        }
        Err(e) => return Err(e.into()),
    }
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
    let vault = fetch_vault(&mut tx, user.user_id, &req.id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::CREATED, vault))
}

pub async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Response> {
    let mut tx = state.pool.begin().await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    tx.commit().await?;
    // 拡張用のセッションには、範囲を記録したときと同じ `generation` の Vault だけを返す
    // （範囲の照合のあとに、消して同じ ID で作り直された Vault を返さない）。
    if let Some(scope) = &user.scope
        && !scope
            .iter()
            .any(|s| s.vault_id == vault.id && s.generation == vault.generation)
    {
        return Err(ApiError::NotFound);
    }
    Ok(with_etag(vault.version, StatusCode::OK, vault))
}

/// 旧式の Vault 作成を引き続き使えるよう、承認を始める前に作成方式を知らせる。
pub async fn creation_capabilities(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    super::account::require_full_session(&user)?;
    let key = vault_receipt_key(&state)?;
    Ok(Json(serde_json::json!({
        "public_key_wrap": state.settings.public_vault_wrap,
        "receipt_public_key": key.public_key(),
        "creator_key_states": true,
    })))
}

/// 作成が確定したデータベースの行を読み、サービスが検証できる証跡を返す。
pub async fn creation_receipt(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    use base64::Engine as _;
    use serk_core::vault_creation::CreatedVault;

    super::account::require_full_session(&user)?;
    let mut tx = state.pool.begin().await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    let account_id: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT public_id FROM users WHERE id = ?")
            .bind(user.user_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    if vault.key_wrap_kind != KeyWrapKind::Hpke || vault.key_epoch != 1 {
        return Err(ApiError::Conflict("invalid_vault_creation_receipt"));
    }
    let (Some(key_id), Some(account_key_id), Some(generation)) = (
        vault.recipient_key_id,
        vault.account_key_id,
        vault
            .recipient_key_generation
            .and_then(|value| u64::try_from(value).ok()),
    ) else {
        return Err(ApiError::internal("Vault の受取先鍵がありません"));
    };
    let account_id =
        account_id.ok_or_else(|| ApiError::internal("公開アカウント ID がありません"))?;
    let account_id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(account_id);
    let draft = CreatedVault {
        id: vault.id,
        account_key_id,
        key_id,
        recipient_generation: generation,
        encrypted_metadata: vault.encrypted_metadata,
        wrapped_key: vault.wrapped_key,
    };
    let signature = vault_receipt_key(&state)?
        .issue(&account_id, vault.generation, &draft)
        .map_err(|_| ApiError::internal("Vault 作成の証跡を署名できません"))?;
    Ok(Json(serde_json::json!({"signature": signature})))
}

fn vault_receipt_key(state: &AppState) -> ApiResult<serk_core::vault_creation::VaultReceiptKey> {
    serk_core::vault_creation::VaultReceiptKey::derive(&state.server_secret)
        .map_err(|_| ApiError::internal("Vault 作成の証跡を署名する鍵を用意できません"))
}

#[derive(Deserialize)]
pub struct UpdateVault {
    pub encrypted_metadata: Option<String>,
    /// Master Key の変更でラップし直した Vault Key（同じ鍵の世代でラップすること）。
    /// 鍵そのものを替えるときは、ローテーションの API（ADR 0013）を使う。
    pub wrapped_key: Option<String>,
    /// `wrapped_key` のラップに使った Master Key の世代（ADR 0012）。`wrapped_key` を変えるときに
    /// 照合する。付けなければ、v1（世代 0）のアカウントのときだけ受け付ける。
    #[serde(default)]
    pub master_key_generation: Option<i64>,
    /// `wrapped_key` のラップに使った鍵の階層の版（ADR 0017 の 1）。付けなければ 1。
    #[serde(default)]
    pub key_hierarchy: Option<i64>,
    /// 版 2：`wrapped_key` のラップに使った Account Key の ID。
    #[serde(default)]
    pub account_key_id: Option<String>,
    /// 暗号化・ラップに使った鍵の世代。今の `key_epoch` と違えば 409。
    pub key_epoch: i64,
}

pub async fn update(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<UpdateVault>,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    if req.encrypted_metadata.is_none() && req.wrapped_key.is_none() {
        return Err(ApiError::BadRequest("nothing_to_update"));
    }
    for value in [&req.encrypted_metadata, &req.wrapped_key]
        .into_iter()
        .flatten()
    {
        validate_envelope(value)?;
    }

    let mut tx = user.begin_write(&state).await?;
    if req.wrapped_key.is_some() {
        // `wrapped_key` を置き換えると Vault 全体が開けなくなり得るため、パスキー登録済み
        // アカウントではセッション種別を問わず step-up を求める（#317、ADR 0015 の 4）。
        crate::api::account::ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
        check_wrapping_key(
            &mut tx,
            user.user_id,
            WrapWrite::UpdateVault,
            req.master_key_generation,
            req.key_hierarchy,
            req.account_key_id.as_deref(),
        )
        .await?;
    }
    let current = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if current.version != expected {
        return Err(ApiError::VersionConflict {
            current_version: current.version,
        });
    }
    check_key_epoch(req.key_epoch, current.key_epoch)?;
    // 公開鍵ラップを置き換える場合は、新しい Vault Key を使うローテーションを通す。
    if current.key_wrap_kind == KeyWrapKind::Hpke && req.wrapped_key.is_some() {
        return Err(ApiError::Conflict("vault_key_rotation_required"));
    }
    let before = quota::usage(&mut tx, user.user_id).await?;
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    sqlx::query(
        "UPDATE vaults
         SET encrypted_metadata = COALESCE(?, encrypted_metadata),
             wrapped_key = COALESCE(?, wrapped_key),
             data_bytes = ?,
             version = ?, sync_cursor = ?, updated_at = ?
         WHERE user_id = ? AND id = ?",
    )
    .bind(&req.encrypted_metadata)
    .bind(&req.wrapped_key)
    .bind(
        byte_len(
            req.encrypted_metadata
                .as_ref()
                .unwrap_or(&current.encrypted_metadata),
        ) + byte_len(req.wrapped_key.as_ref().unwrap_or(&current.wrapped_key)),
    )
    .bind(seq)
    .bind(seq)
    .bind(now_ms())
    .bind(user.user_id)
    .bind(&vault_id)
    .execute(&mut *tx)
    .await?;
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::OK, vault))
}

#[derive(Deserialize)]
pub struct DeleteVaultQuery {
    /// 削除を決めたときに見ていた Vault の `sync_cursor`。
    pub sync_cursor: Option<i64>,
}

/// Vault を中のアイテムと履歴ごと完全に削除し、差分同期用の削除記録を残す。
///
/// 事前条件は 2 つ。`If-Match` は取得時の `ETag`（`version`）で、`?sync_cursor=` は取得時の
/// `sync_cursor`。どちらかが違えば 409 で、現在の値を返す（`current_version` と
/// `current_sync_cursor`）。`sync_cursor` が無ければ 400。
pub async fn delete(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    Query(q): Query<DeleteVaultQuery>,
    headers: HeaderMap,
) -> ApiResult<StatusCode> {
    let expected = if_match(&headers)?;
    let expected_cursor = q
        .sync_cursor
        .ok_or(ApiError::BadRequest("sync_cursor_required"))?;
    let mut tx = user.begin_write(&state).await?;
    // 中のアイテムと履歴ごと完全に消す（ゴミ箱を通らない）ので、パスキーのあるアカウントには step-up を
    // 求める（#193、ADR 0015 の 4）。
    crate::api::account::ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
    let current = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if current.version != expected || current.sync_cursor != expected_cursor {
        return Err(ApiError::VaultConflict {
            current_version: current.version,
            current_sync_cursor: current.sync_cursor,
        });
    }
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    let now = now_ms();
    sqlx::query("DELETE FROM vaults WHERE user_id = ? AND id = ?")
        .bind(user.user_id)
        .bind(&vault_id)
        .execute(&mut *tx)
        .await?;
    // Vault ごと消したので、中のアイテムの個別の削除記録は要らない。
    sqlx::query("DELETE FROM tombstones WHERE user_id = ? AND vault_id = ?")
        .bind(user.user_id)
        .bind(&vault_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO tombstones (user_id, vault_id, item_id, change_seq, deleted_at)
         VALUES (?, ?, NULL, ?, ?)",
    )
    .bind(user.user_id)
    .bind(&vault_id)
    .bind(seq)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    quota::cap_tombstones(&mut tx, user.user_id, state.settings.account_item_limit).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一覧の境目のクエリは、索引だけを番号順に読む。
    #[tokio::test]
    async fn list_boundary_query_reads_only_the_covering_index() {
        let pool = crate::db::connect_in_memory().await.unwrap();
        let plan: Vec<(i64, i64, i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "EXPLAIN QUERY PLAN {}",
            list_boundary_query()
        )))
        .bind(VAULT_ROW_OVERHEAD)
        .bind(1)
        .bind(0)
        .bind(10)
        .fetch_all(&pool)
        .await
        .unwrap();
        let detail: Vec<&str> = plan.iter().map(|p| p.3.as_str()).collect();
        assert!(
            detail
                .iter()
                .any(|d| d.contains("USING COVERING INDEX vaults_user_cursor")),
            "{detail:?}"
        );
        assert!(
            !detail.iter().any(|d| d.contains("TEMP B-TREE")),
            "{detail:?}"
        );
    }
}
