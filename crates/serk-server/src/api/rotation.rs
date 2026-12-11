//! Vault Key のローテーション（ADR 0013）。
//!
//! サーバは暗号文を受け取るだけで、鍵も平文も持たない。手順：
//!
//! 1. `POST /vaults/{id}/rotation`（`If-Match` は Vault の `version`）：新しい Vault Key を
//!    ラップしたもの（`key_epoch` は今の値 + 1）と、新しい鍵で暗号化し直したメタデータを、
//!    保留中のローテーションとして残す。保留中のものがあれば置き換える（送り済みの暗号文も消す）。
//!    サーバはローテーションごとに ID（`rotation_id`）を乱数で作って返す。このあとの一時保存と
//!    切り替えは、この ID が今の保留中のものと合わなければ 409（`rotation_changed`）で断る。
//!    2 つの端末が同時に始めたとき、先に始めた端末の暗号文を、あとから始めた端末の鍵で
//!    切り替えてしまわないため
//! 2. `PUT /vaults/{id}/rotation/items`：新しい鍵で暗号化し直した現行のアイテムと履歴を、
//!    1 つずつの「かけら」で送る。かけらには、暗号化し直したときのアイテムの `version` を付ける。
//!    今の `version` と合わないかけらと、無い版の履歴のかけらは残さず、応答の `stale` で返す
//! 3. `POST /vaults/{id}/rotation/commit`（`If-Match` は Vault の `version`）：Vault のすべての
//!    アイテム（ゴミ箱のものを含む）と履歴について、今の `version` で暗号化し直した暗号文が
//!    そろっていれば、1 つのトランザクションで置き換え、`key_epoch` を進める。そろっていなければ
//!    409（`rotation_incomplete`）で、足りないアイテムの ID を返す
//!
//! 切り替えるまでは、今の鍵と暗号文が正のまま残る。途中で止まっても、`GET` で保留中の
//! ラップ済み鍵と足りないアイテムを取り、続きから行える。`DELETE` で取りやめる。
//!
//! 切り替えでは、アイテムごとに同期の変更番号を進め（差分同期で暗号文が変わったことを伝える）、
//! Vault の行は最後の番号にする。1 つの番号にまとめると、差分同期のページに分けられないため。
//! 中身は変わらないので、アイテムの `revision` は変えず、履歴も増やさない。

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use serde::{Deserialize, Serialize};
use sqlx::{Sqlite, Transaction};

use crate::AppState;
use crate::api::account::{WrapWrite, check_wrapping_key};
use crate::api::auth::{AuthUser, new_token};
use crate::api::items::MAX_ITEM_ENVELOPE_LEN;
use crate::api::quota;
use crate::api::vaults::{byte_len, fetch_vault, vault_pk};
use crate::api::{ApiJson, if_match, validate_envelope, with_etag};
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

#[derive(sqlx::FromRow)]
struct Pending {
    rotation_id: String,
    key_epoch: i64,
    wrapped_key: String,
    encrypted_metadata: String,
    base_version: i64,
}

/// 保留中のローテーション（`GET` と `POST` の応答）。
#[derive(Debug, Serialize)]
pub struct RotationStatus {
    /// このローテーションの ID。一時保存と切り替えのリクエストに入れる。
    pub rotation_id: String,
    /// 切り替えたあとの鍵の世代。
    pub key_epoch: i64,
    pub wrapped_key: String,
    pub encrypted_metadata: String,
    /// 始めたときの Vault の `version`。
    pub base_version: i64,
    /// まだ今の `version` で暗号化し直した暗号文がそろっていないアイテムの ID。
    pub missing: Vec<String>,
}

async fn pending(tx: &mut Transaction<'_, Sqlite>, vault_pk: i64) -> ApiResult<Option<Pending>> {
    Ok(sqlx::query_as(
        "SELECT rotation_id, key_epoch, wrapped_key, encrypted_metadata, base_version
         FROM vault_rotations WHERE vault_pk = ?",
    )
    .bind(vault_pk)
    .fetch_optional(&mut **tx)
    .await?)
}

/// 今の `version` で暗号化し直した現行の暗号文か、履歴のどれかがそろっていないアイテム。
async fn missing(tx: &mut Transaction<'_, Sqlite>, vault_pk: i64) -> ApiResult<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT i.id FROM items i
         WHERE i.vault_pk = ? AND (
             NOT EXISTS (
                 SELECT 1 FROM vault_rotation_items s
                 WHERE s.vault_pk = i.vault_pk AND s.item_pk = i.pk AND s.item_version = i.version)
             OR EXISTS (
                 SELECT 1 FROM item_revisions r
                 WHERE r.item_pk = i.pk AND NOT EXISTS (
                     SELECT 1 FROM vault_rotation_revisions s
                     WHERE s.vault_pk = i.vault_pk AND s.item_pk = r.item_pk
                       AND s.revision_number = r.revision_number AND s.item_version = i.version)))
         ORDER BY i.pk",
    )
    .bind(vault_pk)
    .fetch_all(&mut **tx)
    .await?)
}

async fn status(
    tx: &mut Transaction<'_, Sqlite>,
    vault_pk: i64,
    p: Pending,
) -> ApiResult<RotationStatus> {
    Ok(RotationStatus {
        rotation_id: p.rotation_id,
        key_epoch: p.key_epoch,
        wrapped_key: p.wrapped_key,
        encrypted_metadata: p.encrypted_metadata,
        base_version: p.base_version,
        missing: missing(tx, vault_pk).await?,
    })
}

#[derive(Deserialize)]
pub struct BeginRotation {
    /// 切り替えたあとの鍵の世代（今の `key_epoch` + 1）。
    pub key_epoch: i64,
    /// 新しい Vault Key を、`key_epoch` を AAD に入れてラップしたもの。
    pub wrapped_key: String,
    /// 新しい Vault Key で暗号化し直したメタデータ。
    pub encrypted_metadata: String,
    /// 新しい Vault Key のラップに使った Master Key の世代（ADR 0012）。付けなければ、v1（世代 0）の
    /// アカウントのときだけ受け付ける。鍵の階層の版 2 では照らさない。
    #[serde(default)]
    pub master_key_generation: Option<i64>,
    /// 新しい Vault Key のラップに使った鍵の階層の版（ADR 0017 の 1）。付けなければ 1。
    #[serde(default)]
    pub key_hierarchy: Option<i64>,
    /// 版 2：新しい Vault Key のラップに使った Account Key の ID。
    #[serde(default)]
    pub account_key_id: Option<String>,
}

/// 保留中のローテーションを始める（あれば置き換える）。
pub async fn begin(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<BeginRotation>,
) -> ApiResult<(StatusCode, Json<RotationStatus>)> {
    let expected = if_match(&headers)?;
    validate_envelope(&req.wrapped_key)?;
    validate_envelope(&req.encrypted_metadata)?;
    let mut tx = user.begin_write(&state).await?;
    // 確定すると古い鍵で読めなくなるので、パスキーのあるアカウントには step-up を求める（#199、
    // ADR 0015 の 4）。確定のときにも求めるが、始めるときにも求めて、確定できないローテーションを残さない。
    crate::api::account::ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
    // 新しい Vault Key は Master Key でラップしてあるので、Vault の作成・ラップの更新と同じく、
    // 書き込みと同じトランザクションで Master Key の世代を照らす（ADR 0012 の 5-1）。
    // 版 2 では Account Key でラップしてあるので、Account Key の ID を照らし、記録する（ADR 0017 の 1）。
    let account_key_id = check_wrapping_key(
        &mut tx,
        user.user_id,
        WrapWrite::BeginRotation,
        req.master_key_generation,
        req.key_hierarchy,
        req.account_key_id.as_deref(),
    )
    .await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if vault.version != expected {
        return Err(ApiError::VersionConflict {
            current_version: vault.version,
        });
    }
    if req.key_epoch != vault.key_epoch + 1 {
        return Err(ApiError::Conflict("vault_key_changed"));
    }
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let before = quota::usage(&mut tx, user.user_id).await?;
    // 置き換えるときは、前の鍵で暗号化し直したかけらも消す（外部キーで一緒に消える）。
    sqlx::query("DELETE FROM vault_rotations WHERE vault_pk = ?")
        .bind(vpk)
        .execute(&mut *tx)
        .await?;
    let rotation_id = new_token("rot_")?;
    sqlx::query(
        "INSERT INTO vault_rotations
             (vault_pk, rotation_id, key_epoch, wrapped_key, encrypted_metadata, base_version,
              created_at, master_key_generation, account_key_id)
         VALUES (?, ?, ?, ?, ?, ?, ?, (SELECT master_key_generation FROM users WHERE id = ?), ?)",
    )
    .bind(vpk)
    .bind(rotation_id.as_str())
    .bind(req.key_epoch)
    .bind(&req.wrapped_key)
    .bind(&req.encrypted_metadata)
    .bind(vault.version)
    .bind(now_ms())
    .bind(user.user_id)
    .bind(&account_key_id)
    .execute(&mut *tx)
    .await?;
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
    let p = pending(&mut tx, vpk).await?.ok_or(ApiError::NotFound)?;
    let out = status(&mut tx, vpk, p).await?;
    tx.commit().await?;
    Ok((StatusCode::CREATED, Json(out)))
}

/// 保留中のローテーション。無ければ 404。
pub async fn get_one(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
) -> ApiResult<Json<RotationStatus>> {
    let mut tx = state.pool.begin().await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let p = pending(&mut tx, vpk).await?.ok_or(ApiError::NotFound)?;
    let out = status(&mut tx, vpk, p).await?;
    tx.commit().await?;
    Ok(Json(out))
}

/// 保留中のローテーションを取りやめる（送り済みの暗号文も消す）。
#[derive(Deserialize)]
pub struct AbortRotation {
    /// 渡せば、このローテーションのときだけ取りやめる（ほかの端末が始め直したものは消さない。#199）。
    #[serde(default)]
    pub rotation_id: Option<String>,
}

pub async fn abort(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    Query(q): Query<AbortRotation>,
) -> ApiResult<StatusCode> {
    let mut tx = user.begin_write(&state).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    sqlx::query(
        "DELETE FROM vault_rotations WHERE vault_pk = ? AND (? IS NULL OR rotation_id = ?)",
    )
    .bind(vpk)
    .bind(q.rotation_id.as_deref())
    .bind(q.rotation_id.as_deref())
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

/// 暗号化し直したかけら 1 つ。
#[derive(Deserialize)]
pub struct Piece {
    /// アイテムの ID。
    pub id: String,
    /// 暗号化し直したときのアイテムの `version`。
    pub version: i64,
    /// 履歴なら、その `revision_number`。現行のアイテムなら無し。
    #[serde(default)]
    pub revision_number: Option<i64>,
    pub encrypted_payload: String,
}

#[derive(Deserialize)]
pub struct StagePieces {
    /// 始めたときに受け取ったローテーションの ID。
    pub rotation_id: String,
    pub pieces: Vec<Piece>,
}

/// リクエストのローテーションの ID が、今の保留中のものかを確かめる。
fn check_rotation_id(p: Option<&Pending>, requested: &str) -> ApiResult<()> {
    match p {
        None => Err(ApiError::Conflict("no_rotation")),
        Some(p) if p.rotation_id == requested => Ok(()),
        // 別の端末が始め直した。このローテーションの鍵で暗号化したものは使えない。
        Some(_) => Err(ApiError::Conflict("rotation_changed")),
    }
}

#[derive(Debug, Serialize)]
pub struct StageResult {
    /// `version` が今の値と合わなかった（そのあいだに変わった・消えた）アイテムの ID。
    /// そのかけらは残していない。
    pub stale: Vec<String>,
}

/// 新しい鍵で暗号化し直したかけらを残す（同じかけらは置き換える）。
pub async fn stage(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    ApiJson(req): ApiJson<StagePieces>,
) -> ApiResult<Json<StageResult>> {
    for p in &req.pieces {
        if p.encrypted_payload.len() > MAX_ITEM_ENVELOPE_LEN {
            return Err(ApiError::PayloadTooLarge);
        }
        validate_envelope(&p.encrypted_payload)?;
    }
    let mut tx = user.begin_write(&state).await?;
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    check_rotation_id(pending(&mut tx, vpk).await?.as_ref(), &req.rotation_id)?;
    let before = quota::usage(&mut tx, user.user_id).await?;
    let mut stale: Vec<String> = Vec::new();
    for p in &req.pieces {
        let current: Option<(i64, i64)> =
            sqlx::query_as("SELECT pk, version FROM items WHERE vault_pk = ? AND id = ?")
                .bind(vpk)
                .bind(&p.id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some((item_pk, version)) = current.filter(|(_, v)| *v == p.version) else {
            if !stale.contains(&p.id) {
                stale.push(p.id.clone());
            }
            continue;
        };
        match p.revision_number {
            None => {
                sqlx::query(
                    "INSERT INTO vault_rotation_items
                         (vault_pk, item_pk, item_version, encrypted_payload)
                     VALUES (?, ?, ?, ?)
                     ON CONFLICT (vault_pk, item_pk) DO UPDATE SET
                         item_version = excluded.item_version,
                         encrypted_payload = excluded.encrypted_payload",
                )
                .bind(vpk)
                .bind(item_pk)
                .bind(version)
                .bind(&p.encrypted_payload)
                .execute(&mut *tx)
                .await?;
            }
            Some(n) => {
                // 無い版の履歴は残さない（一時保存の量を、実際の履歴の件数までにする）。
                let exists: Option<i64> = sqlx::query_scalar(
                    "SELECT 1 FROM item_revisions WHERE item_pk = ? AND revision_number = ?",
                )
                .bind(item_pk)
                .bind(n)
                .fetch_optional(&mut *tx)
                .await?;
                if exists.is_none() {
                    if !stale.contains(&p.id) {
                        stale.push(p.id.clone());
                    }
                    continue;
                }
                sqlx::query(
                    "INSERT INTO vault_rotation_revisions
                         (vault_pk, item_pk, revision_number, item_version, encrypted_payload)
                     VALUES (?, ?, ?, ?, ?)
                     ON CONFLICT (vault_pk, item_pk, revision_number) DO UPDATE SET
                         item_version = excluded.item_version,
                         encrypted_payload = excluded.encrypted_payload",
                )
                .bind(vpk)
                .bind(item_pk)
                .bind(n)
                .bind(version)
                .bind(&p.encrypted_payload)
                .execute(&mut *tx)
                .await?;
            }
        }
    }
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
    tx.commit().await?;
    Ok(Json(StageResult { stale }))
}

#[derive(Deserialize)]
pub struct CommitRotation {
    /// 始めたときに受け取ったローテーションの ID。
    pub rotation_id: String,
}

/// そろっていれば、新しい鍵に切り替える。
pub async fn commit(
    State(state): State<AppState>,
    user: AuthUser,
    Path(vault_id): Path<String>,
    headers: HeaderMap,
    ApiJson(req): ApiJson<CommitRotation>,
) -> ApiResult<Response> {
    let expected = if_match(&headers)?;
    let mut tx = user.begin_write(&state).await?;
    // 確定で、Vault のアイテムは新しい鍵でしか読めなくなる。パスキーのあるアカウントには step-up を
    // 求める（#199、ADR 0015 の 4）。
    crate::api::account::ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    if vault.version != expected {
        return Err(ApiError::VersionConflict {
            current_version: vault.version,
        });
    }
    let vpk = vault_pk(&mut tx, user.user_id, &vault_id).await?;
    let p = pending(&mut tx, vpk).await?;
    check_rotation_id(p.as_ref(), &req.rotation_id)?;
    let p = p.ok_or(ApiError::Conflict("no_rotation"))?;
    // 始めたあとにメタデータか鍵が変わった。始め直してもらう。
    if p.base_version != vault.version || p.key_epoch != vault.key_epoch + 1 {
        return Err(ApiError::Conflict("rotation_stale"));
    }
    // 始めたあとに、新しい Vault Key のラップに使った鍵が変わった。入れずに始め直してもらう。
    // - 版 1 で始めたもの（`account_key_id` が NULL）：Master Key の世代で照らす（第 2 段の切り替えは
    //   保留中のローテーションがあれば断るので、通常は起きない。ADR 0012 の 5-2）
    // - 版 2 で始めたもの：Account Key の ID で照らす。Master Key の世代は照らさない（パスワードの変更や
    //   第 2 段の切り替えのあとも、Account Key でラップした鍵は開ける。ADR 0017 の 1）。Account Key の
    //   作り直しのあいだは保留の ID と、作り直しの外では今の ID と照らす（ADR 0019 の 3）
    let same_master: bool = sqlx::query_scalar(
        "SELECT CASE WHEN r.account_key_id IS NULL
                     THEN r.master_key_generation = u.master_key_generation
                          AND u.key_hierarchy = 1
                     WHEN u.pending_account_key_id IS NOT NULL
                     THEN r.account_key_id = u.pending_account_key_id
                          AND u.pending_account_key_generation = u.master_key_generation
                     ELSE u.account_key_id IS NOT NULL AND r.account_key_id = u.account_key_id END
         FROM vault_rotations r JOIN users u ON u.id = ? WHERE r.vault_pk = ?",
    )
    .bind(user.user_id)
    .bind(vpk)
    .fetch_one(&mut *tx)
    .await?;
    if !same_master {
        return Err(ApiError::Conflict("rotation_stale"));
    }
    let missing = missing(&mut tx, vpk).await?;
    if !missing.is_empty() {
        return Err(ApiError::RotationIncomplete { missing });
    }
    let before = quota::usage(&mut tx, user.user_id).await?;

    // 現行のアイテムを置き換える（アイテムごとに同期の変更番号を進める）。
    let item_pks: Vec<i64> =
        sqlx::query_scalar("SELECT pk FROM items WHERE vault_pk = ? ORDER BY pk")
            .bind(vpk)
            .fetch_all(&mut *tx)
            .await?;
    for item_pk in item_pks {
        let payload: String = sqlx::query_scalar(
            "SELECT encrypted_payload FROM vault_rotation_items WHERE vault_pk = ? AND item_pk = ?",
        )
        .bind(vpk)
        .bind(item_pk)
        .fetch_one(&mut *tx)
        .await?;
        let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
        sqlx::query(
            "UPDATE items SET encrypted_payload = ?, payload_bytes = ?, version = ? WHERE pk = ?",
        )
        .bind(&payload)
        .bind(byte_len(&payload))
        .bind(seq)
        .bind(item_pk)
        .execute(&mut *tx)
        .await?;
    }
    // 履歴を置き換える（そろっていることは確かめてある）。
    sqlx::query(
        "UPDATE item_revisions SET encrypted_payload = (
             SELECT s.encrypted_payload FROM vault_rotation_revisions s
             WHERE s.vault_pk = ? AND s.item_pk = item_revisions.item_pk
               AND s.revision_number = item_revisions.revision_number)
         WHERE item_pk IN (SELECT pk FROM items WHERE vault_pk = ?)",
    )
    .bind(vpk)
    .bind(vpk)
    .execute(&mut *tx)
    .await?;
    // 最後に Vault の行（新しいラップ済み鍵）を、最後の番号で置き換える。ラップに使った Account Key の
    // ID（版 1 なら NULL）も、始めたときに記録したものにする（ADR 0019 の 3）。
    let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
    sqlx::query(
        "UPDATE vaults
         SET wrapped_key = ?, encrypted_metadata = ?, key_epoch = ?, data_bytes = ?,
             version = ?, sync_cursor = ?, updated_at = ?,
             account_key_id = (SELECT account_key_id FROM vault_rotations WHERE vault_pk = ?),
             key_wrap_kind = 'symmetric', recipient_key_id = NULL, recipient_key_generation = NULL
         WHERE pk = ?",
    )
    .bind(&p.wrapped_key)
    .bind(&p.encrypted_metadata)
    .bind(p.key_epoch)
    .bind(byte_len(&p.encrypted_metadata) + byte_len(&p.wrapped_key))
    .bind(seq)
    .bind(seq)
    .bind(now_ms())
    .bind(vpk)
    .bind(vpk)
    .execute(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM vault_rotations WHERE vault_pk = ?")
        .bind(vpk)
        .execute(&mut *tx)
        .await?;
    // 暗号化し直した暗号文が今のものより大きければ、保存している量が増える。
    quota::check(&state.settings, &mut tx, user.user_id, &before).await?;
    let vault = fetch_vault(&mut tx, user.user_id, &vault_id).await?;
    tx.commit().await?;
    Ok(with_etag(vault.version, StatusCode::OK, vault))
}
