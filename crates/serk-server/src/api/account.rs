//! 鍵導出の第 2 段のパラメータと、その切り替え（ADR 0012 の 3・5 節）。マスターパスワードの変更と
//! アカウントの情報（ADR 0016 の 2・3-3）。
//!
//! 第 2 段のパラメータと Master Key の世代は、ログインしたセッションにだけ返す（ログインの前に
//! 返すと、応答が変わったかどうかで登録済みかが分かるため）。
//!
//! サーバは送られたラップが正しいかを確かめられない（ゼロ知識）。クライアントは送る前に、新しい
//! Master Key で取り出して確かめる（ADR 0012 の 4 節の手順 4）。

use std::collections::{HashMap, HashSet};

use axum::Json;
use axum::extract::State;
use serde::{Deserialize, Serialize};

use zeroize::Zeroizing;

use crate::AppState;
use crate::api::auth::{
    AuthUser, CostDto, MasterKdfDto, NewVerifier, TokenResponse, decode_auth_key,
    ensure_auth_epoch, ensure_layers_current, insert_session, new_verifier, normalize_email,
    verify_auth_key,
};
use crate::api::passkeys::{ensure_session, passkey_count};
use crate::api::vaults::byte_len;
use crate::api::{ApiJson, SecretJson, SecretJsonResponse, validate_envelope, validate_id};
use crate::config::Argon2Cost;
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};

#[derive(Debug, Serialize)]
pub struct MasterKdfState {
    /// Master Key の世代。0 は v1（第 2 段なし）。
    pub master_key_generation: i64,
    /// 今の第 2 段のパラメータ。v1 なら `null`。
    pub master_kdf: Option<MasterKdfDto>,
    /// サーバの目標（`SERK_KDF_TARGET`）。設定が無ければ `null`。
    pub master_kdf_target: Option<CostDto>,
}

#[derive(sqlx::FromRow)]
struct MasterRow {
    master_key_generation: i64,
    master_kdf_memory_kib: Option<u32>,
    master_kdf_iterations: Option<u32>,
    master_kdf_parallelism: Option<u32>,
    master_kdf_salt: Option<Vec<u8>>,
}

impl MasterRow {
    fn cost(&self) -> Option<Argon2Cost> {
        Some(Argon2Cost {
            memory_kib: self.master_kdf_memory_kib?,
            iterations: self.master_kdf_iterations?,
            parallelism: self.master_kdf_parallelism?,
        })
    }

    fn dto(&self) -> Option<MasterKdfDto> {
        use base64::Engine as _;
        let cost = self.cost()?;
        Some(MasterKdfDto {
            memory_kib: cost.memory_kib,
            iterations: cost.iterations,
            parallelism: cost.parallelism,
            salt: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(self.master_kdf_salt.as_ref()?),
        })
    }
}

const MASTER_COLUMNS: &str = "master_key_generation, master_kdf_memory_kib, master_kdf_iterations,
     master_kdf_parallelism, master_kdf_salt";

async fn master_row<'e, E>(executor: E, user_id: i64) -> ApiResult<MasterRow>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    Ok(
        sqlx::query_as(&format!("SELECT {MASTER_COLUMNS} FROM users WHERE id = ?"))
            .bind(user_id)
            .fetch_one(executor)
            .await?,
    )
}

/// `GET /account/master-kdf`：Master Key の世代、今の第 2 段のパラメータ、目標を返す。
pub async fn get_master_kdf(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<MasterKdfState>> {
    let row = master_row(&state.pool, user.user_id).await?;
    Ok(Json(MasterKdfState {
        master_key_generation: row.master_key_generation,
        master_kdf: row.dto(),
        master_kdf_target: state.settings.kdf_target.map(CostDto::from),
    }))
}

/// 切り替えで送る、1 つの Vault の新しいラップ。
#[derive(Debug, Clone, Deserialize, sqlx::FromRow)]
pub struct VaultRewrap {
    pub vault_id: String,
    /// クライアントが見ている `generation`。
    pub generation: i64,
    /// クライアントが見ている `version`。
    pub version: i64,
    /// ラップの AAD に入れた鍵の世代（ADR 0013）。今の `key_epoch` と同じでなければ断る。
    /// 第 2 段の切り替えでは Vault の鍵の世代を変えない。
    pub key_epoch: i64,
    /// 新しい Master Key でラップし直した Vault Key（AAD は今と同じ）。
    pub wrapped_key: String,
}

#[derive(Debug, Deserialize)]
pub struct SwitchMasterKdf {
    /// クライアントが見ている Master Key の世代。
    pub expected_generation: i64,
    /// 新しい第 2 段のパラメータ（コストはサーバの目標と同じ、ソルトは 16 バイト）。
    pub master_kdf: MasterKdfDto,
    /// 新しいラップ。[`stage_vaults`] で同じソルトに預けたラップとあわせて、そのユーザーの全 Vault
    /// （過不足なく）。全部を預けたなら空でよい。
    #[serde(default)]
    pub vaults: Vec<VaultRewrap>,
}

/// 送られたラップの形を確かめる（ID、長さ、エンベロープ、同じ Vault が 2 回ないこと）。
fn validate_rewraps<'a>(vaults: impl IntoIterator<Item = &'a VaultRewrap>) -> ApiResult<()> {
    let mut seen = HashSet::new();
    for v in vaults {
        validate_id(&v.vault_id)?;
        if v.wrapped_key.len() > MAX_REWRAPPED_KEY_LEN {
            return Err(ApiError::BadRequest("invalid_envelope"));
        }
        validate_envelope(&v.wrapped_key)?;
        if !seen.insert(v.vault_id.as_str()) {
            return Err(ApiError::BadRequest("duplicate_vault"));
        }
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct StageVaults {
    /// 確定で送るのと同じ、クライアントが見ている Master Key の世代。
    pub expected_generation: i64,
    /// 確定で送るのと同じ、新しい第 2 段のパラメータ（コストはサーバの目標と同じ）。
    pub master_kdf: MasterKdfDto,
    pub vaults: Vec<VaultRewrap>,
}

#[derive(Debug, Serialize)]
pub struct StagedVaults {
    /// このソルトに預けてあるラップの数。
    pub staged: i64,
}

/// 預けたラップの用途（`master_kdf_staged_vaults.purpose`、ADR 0016 の 2-4）。
///
/// 第 2 段の切り替えとパスワードの変更は、どちらも全 Vault のラップを新しい Master Key のものに
/// 置き換える。照合・置き換え・一時保存の扱いは同じで、違うのは第 2 段のコストの決まりだけ
/// （[`check_switch_preconditions`]）。互いの一時保存を上書きしないよう、用途ごとに分けて預ける。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// 第 2 段の切り替え（ADR 0012 の 5 節）。
    Kdf,
    /// マスターパスワードの変更（ADR 0016 の 2）。
    Password,
}

impl Purpose {
    fn as_str(self) -> &'static str {
        match self {
            Self::Kdf => "kdf",
            Self::Password => "password",
        }
    }
}

/// `POST /account/master-kdf/staged-vaults`：切り替えで送るラップの一部を預ける（ADR 0012 の 5 節）。
///
/// 全 Vault のラップが 1 つの要求の本文（[`SWITCH_BODY_LIMIT`]）に収まらないアカウントのため。
/// 預けられるのは、そのユーザーの今ある Vault だけ（無ければ 409 `version_conflict`）。同じ Vault を
/// 預け直すと置き換える。違うソルトで預けてあったものは消す（違う Master Key のラップを混ぜない）。
/// 預けただけでは何も変わらない。確定は `POST /account/master-kdf`。
pub async fn stage_vaults(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<StageVaults>,
) -> ApiResult<Json<StagedVaults>> {
    stage(&state, &user, Purpose::Kdf, &req).await.map(Json)
}

/// `POST /account/password/staged-vaults`：パスワードの変更で送るラップの一部を預ける
/// （ADR 0016 の 2-4）。中身は第 2 段の切り替えと同じで、第 2 段のコストは 2-2 の表で照らす。
/// 預けただけでは何も変わらないので、本人の確かめ（Auth Key の照らし直し）は確定のときに行う。
pub async fn stage_password_vaults(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<StageVaults>,
) -> ApiResult<Json<StagedVaults>> {
    require_full_session(&user)?;
    stage(&state, &user, Purpose::Password, &req)
        .await
        .map(Json)
}

/// ラップを `purpose` の用途で預ける（[`stage_vaults`] と [`stage_password_vaults`] の中身）。
async fn stage(
    state: &AppState,
    user: &AuthUser,
    purpose: Purpose,
    req: &StageVaults,
) -> ApiResult<StagedVaults> {
    let salt = req.master_kdf.salt_bytes()?;
    validate_rewraps(&req.vaults)?;
    let mut tx = user.begin_write(state).await?;
    // 確定と同じ照合を、預けるのと同じトランザクションで行う。遅れて届いた分（別の端末がもう
    // 切り替えた・目標が変わった）を預けて残さない。
    check_switch_preconditions(
        state,
        &mut tx,
        user.user_id,
        purpose,
        req.expected_generation,
        &req.master_kdf,
    )
    .await?;
    // 同じ用途で、違うパラメータ（ソルトかコスト）で預けてあったものは消す（違う Master Key の
    // ラップを混ぜない）。ほかの用途で預けたものは残す（別の端末の切り替えを壊さない）。
    let cost = req.master_kdf.cost();
    sqlx::query(
        "DELETE FROM master_kdf_staged_vaults
         WHERE user_id = ? AND purpose = ?
           AND NOT (master_kdf_salt = ? AND master_kdf_memory_kib = ?
                    AND master_kdf_iterations = ? AND master_kdf_parallelism = ?)",
    )
    .bind(user.user_id)
    .bind(purpose.as_str())
    .bind(&salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .execute(&mut *tx)
    .await?;
    let now = now_ms();
    for v in &req.vaults {
        let inserted = sqlx::query(
            "INSERT INTO master_kdf_staged_vaults
                 (user_id, purpose, vault_id, master_kdf_salt, master_kdf_memory_kib,
                  master_kdf_iterations, master_kdf_parallelism, generation, version, key_epoch,
                  wrapped_key, created_at)
             SELECT ?, ?, id, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM vaults WHERE user_id = ? AND id = ?
             ON CONFLICT (user_id, purpose, vault_id) DO UPDATE SET
                 generation = excluded.generation, version = excluded.version,
                 key_epoch = excluded.key_epoch,
                 wrapped_key = excluded.wrapped_key, created_at = excluded.created_at",
        )
        .bind(user.user_id)
        .bind(purpose.as_str())
        .bind(&salt)
        .bind(cost.memory_kib)
        .bind(cost.iterations)
        .bind(cost.parallelism)
        .bind(v.generation)
        .bind(v.version)
        .bind(v.key_epoch)
        .bind(&v.wrapped_key)
        .bind(now)
        .bind(user.user_id)
        .bind(&v.vault_id)
        .execute(&mut *tx)
        .await?;
        if inserted.rows_affected() == 0 {
            return Err(ApiError::Conflict("version_conflict"));
        }
    }
    let staged: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM master_kdf_staged_vaults WHERE user_id = ? AND purpose = ?",
    )
    .bind(user.user_id)
    .bind(purpose.as_str())
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(StagedVaults { staged })
}

/// 切り替えとラップを預けるときの照合（同じ書き込みのトランザクションの中で行う）。
///
/// - 同じ DB を使う別のプロセスが目標を上げていれば（層が 1 つ増える）、このプロセスの目標は古い。
///   古い目標で、もう高いコストに切り替えたアカウントを低いコストに戻さないよう 503 で断る
/// - 保留中の Vault Key のローテーションがあれば 409 `rotation_pending`
/// - 世代が `expected_generation` と違えば 409 `master_key_changed`
/// - 第 2 段のコストを、用途ごとの決まりで照らす（[`expected_master_cost`]）。違えば 409
///   `kdf_target_changed`。第 2 段の切り替えで、今の値がもう目標なら 409 `kdf_up_to_date`
///
/// 鍵の階層の版 2（ADR 0017 の 1）を入れるときは、版 2 のアカウントではローテーションと Vault の
/// 集合を照らさず、`account_key_id` を照らす形をここに足す。
async fn check_switch_preconditions(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: i64,
    purpose: Purpose,
    expected_generation: i64,
    master_kdf: &MasterKdfDto,
) -> ApiResult<()> {
    ensure_layers_current(state, &mut **tx).await?;
    // 保留中の Vault Key のローテーション（ADR 0013）は、新しい Vault Key を今の Master Key で
    // ラップして持っている。切り替えると、そのラップは新しい Master Key で開けなくなるので、
    // ローテーションを確定するか取りやめるまで切り替えない。
    let rotating: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM vault_rotations r JOIN vaults v ON v.pk = r.vault_pk
                        WHERE v.user_id = ?)",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    if rotating {
        return Err(ApiError::Conflict("rotation_pending"));
    }
    let current = master_row(&mut **tx, user_id).await?;
    if current.master_key_generation != expected_generation {
        return Err(ApiError::Conflict("master_key_changed"));
    }
    let salt = master_kdf.salt_bytes()?;
    // パスワードの変更では、第 2 段のソルトを必ず新しく作る（ADR 0016 の 2-2）。
    if purpose == Purpose::Password && current.master_kdf_salt.as_deref() == Some(salt.as_slice()) {
        return Err(ApiError::BadRequest("invalid_master_kdf"));
    }
    if master_kdf.cost() != expected_master_cost(state, purpose, &current)? {
        return Err(ApiError::Conflict("kdf_target_changed"));
    }
    if purpose == Purpose::Kdf && current.cost() == state.settings.kdf_target {
        return Err(ApiError::Conflict("kdf_up_to_date"));
    }
    Ok(())
}

/// 新しい第 2 段のコストの決まり。
///
/// - 第 2 段の切り替え（ADR 0012 の 5 節）：サーバの目標。目標が無ければ切り替えられない
/// - パスワードの変更（ADR 0016 の 2-2 の表）：目標があれば目標。無ければ、v2 のアカウントは今の
///   コスト、v1 のアカウントは `serk-core` の第 2 段の下限。変えたあとは必ず v2 になる
fn expected_master_cost(
    state: &AppState,
    purpose: Purpose,
    current: &MasterRow,
) -> ApiResult<Argon2Cost> {
    if let Some(target) = state.settings.kdf_target {
        return Ok(target);
    }
    match purpose {
        Purpose::Kdf => Err(ApiError::Conflict("kdf_target_changed")),
        Purpose::Password => Ok(current.cost().unwrap_or(Argon2Cost {
            memory_kib: serk_core::kdf::MASTER_COST_MIN.memory_kib,
            iterations: serk_core::kdf::MASTER_COST_MIN.iterations,
            parallelism: serk_core::kdf::MASTER_COST_MIN.parallelism,
        })),
    }
}

/// `DELETE /account/master-kdf/staged-vaults`：第 2 段の切り替えのために預けたラップを消す。
pub async fn clear_staged_vaults(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<axum::http::StatusCode> {
    clear_staged(&state, &user, Purpose::Kdf).await
}

/// `DELETE /account/password/staged-vaults`：パスワードの変更のために預けたラップを消す。
pub async fn clear_password_staged_vaults(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<axum::http::StatusCode> {
    require_full_session(&user)?;
    clear_staged(&state, &user, Purpose::Password).await
}

async fn clear_staged(
    state: &AppState,
    user: &AuthUser,
    purpose: Purpose,
) -> ApiResult<axum::http::StatusCode> {
    let mut tx = user.begin_write(state).await?;
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE user_id = ? AND purpose = ?")
        .bind(user.user_id)
        .bind(purpose.as_str())
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// 預けたまま確定しなかったラップを、[`STAGED_TTL_MS`] を過ぎたら消す（定期処理）。
pub async fn purge_stale_staged_vaults(pool: &sqlx::SqlitePool) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE created_at <= ?")
        .bind(now_ms().saturating_sub(STAGED_TTL_MS))
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
}

/// 預けたラップを残す期間（ミリ秒）。
pub const STAGED_TTL_MS: i64 = 24 * 60 * 60 * 1000;

/// 切り替えの応答。新しいラップは、差分同期（ページに分かれる）で取る。
#[derive(Debug, Serialize)]
pub struct SwitchedMasterKdf {
    pub master_key_generation: i64,
}

/// 切り替えで送る 1 つのラップの長さの上限（バイト）。32 バイトの Vault Key をラップした
/// エンベロープは約 120 バイトなので、余裕を持たせる。
pub const MAX_REWRAPPED_KEY_LEN: usize = 256;

/// `POST /account/master-kdf` の本文の上限。アカウントあたりの Vault の上限
/// （[`crate::api::vaults::MAX_VAULTS_PER_ACCOUNT`]）の数だけ、最長の ID と最長のラップを並べても
/// 収まる大きさにする（1 件あたり、ID 128・ラップ 256・数値 2 つと JSON の外側で 512 バイトと見込む）。
pub const SWITCH_BODY_LIMIT: usize = crate::api::vaults::MAX_VAULTS_PER_ACCOUNT * 512 + 4096;

/// `POST /account/master-kdf`：第 2 段を切り替え、全 Vault のラップを 1 つのトランザクションで
/// 置き換える（ADR 0012 の 5 節）。
///
/// - 世代が `expected_generation` と違えば 409 `master_key_changed`
/// - 目標の設定が無い・コストが目標と違えば 409 `kdf_target_changed`。今の値がもう目標なら
///   409 `kdf_up_to_date`
/// - Vault の並びが、そのユーザーの Vault の集合と過不足なく一致し、各 `generation` と `version`
///   が今の値と一致しなければ 409 `version_conflict`（クライアントは同期し直してやり直す）
///
/// Vault ごとに別の変更番号を `version` と `sync_cursor` に入れる（差分同期のページ分けが、
/// 同じ番号の変更を分けないため）。失敗すれば何も変わらない。
pub async fn switch_master_kdf(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<SwitchMasterKdf>,
) -> ApiResult<Json<SwitchedMasterKdf>> {
    validate_rewraps(&req.vaults)?;
    // Vault の作成・ラップの更新と直列にする（ADR 0012 の 5-1。どれも書き込みのロックを最初に取る）。
    let mut tx = user.begin_write(&state).await?;
    let generation = replace_master_key(
        &state,
        &mut tx,
        user.user_id,
        Purpose::Kdf,
        req.expected_generation,
        &req.master_kdf,
        &req.vaults,
    )
    .await?;
    commit_and_checkpoint(&state, tx, "第 2 段の切り替え").await?;
    Ok(Json(SwitchedMasterKdf {
        master_key_generation: generation,
    }))
}

/// 全 Vault のラップを新しい Master Key のものに置き換え、第 2 段のパラメータを書いて世代を 1 進める
/// （第 2 段の切り替えとパスワードの変更の共通の中身。ADR 0012 の 5 節、ADR 0016 の 2-4 の 2〜4）。
///
/// 書き込みのトランザクションの中で呼ぶ。照合（[`check_switch_preconditions`]）、同じ用途で同じ
/// パラメータで預けたラップと本文のラップを合わせた全 Vault との照合、置き換えを行い、そのユーザーの
/// 一時保存を用途によらずすべて消す（ほかの用途で預けたラップは、古い Master Key のもの。確定したあとの
/// DB に残さない）。新しい世代を返す。
async fn replace_master_key(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: i64,
    purpose: Purpose,
    expected_generation: i64,
    master_kdf: &MasterKdfDto,
    vaults: &[VaultRewrap],
) -> ApiResult<i64> {
    let salt = master_kdf.salt_bytes()?;
    check_switch_preconditions(state, tx, user_id, purpose, expected_generation, master_kdf)
        .await?;

    // メタデータは中身を読まず、バイト数だけを SQLite に数えさせる（大きなメタデータの Vault が
    // 多くても、切り替えでメモリに読み込まない）。
    let existing: Vec<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT id, generation, version, key_epoch, octet_length(encrypted_metadata)
         FROM vaults WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_all(&mut **tx)
    .await?;
    // 同じ用途・同じパラメータ（ソルトとコスト）で預けたラップと、本文のラップをあわせる。
    // 両方にある Vault は 400。
    let cost = master_kdf.cost();
    let staged: Vec<VaultRewrap> = sqlx::query_as(
        "SELECT vault_id, generation, version, key_epoch, wrapped_key FROM master_kdf_staged_vaults
         WHERE user_id = ? AND purpose = ? AND master_kdf_salt = ? AND master_kdf_memory_kib = ?
           AND master_kdf_iterations = ? AND master_kdf_parallelism = ?",
    )
    .bind(user_id)
    .bind(purpose.as_str())
    .bind(&salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .fetch_all(&mut **tx)
    .await?;
    validate_rewraps(staged.iter().chain(vaults))?;
    let sent: HashMap<&str, &VaultRewrap> = staged
        .iter()
        .chain(vaults)
        .map(|v| (v.vault_id.as_str(), v))
        .collect();
    if existing.len() != sent.len() {
        return Err(ApiError::Conflict("version_conflict"));
    }
    let mut rewraps = Vec::with_capacity(existing.len());
    for (id, generation, version, key_epoch, metadata_bytes) in existing {
        // 鍵の世代も照らす（ラップの AAD に入る。違う世代のラップを入れると、その Vault を開けない）。
        let v = sent
            .get(id.as_str())
            .filter(|v| {
                v.generation == generation && v.version == version && v.key_epoch == key_epoch
            })
            .ok_or(ApiError::Conflict("version_conflict"))?;
        rewraps.push((id, metadata_bytes + byte_len(&v.wrapped_key), *v));
    }
    rewraps.sort_by(|a, b| a.0.cmp(&b.0));

    let now = now_ms();
    for (id, data_bytes, v) in &rewraps {
        let seq = db::next_sync_seq(tx, user_id).await?;
        sqlx::query(
            "UPDATE vaults SET wrapped_key = ?, data_bytes = ?, version = ?, sync_cursor = ?,
                               updated_at = ?
             WHERE user_id = ? AND id = ?",
        )
        .bind(&v.wrapped_key)
        .bind(data_bytes)
        .bind(seq)
        .bind(seq)
        .bind(now)
        .bind(user_id)
        .bind(id)
        .execute(&mut **tx)
        .await?;
    }
    let generation: i64 = sqlx::query_scalar(
        "UPDATE users
         SET master_kdf_memory_kib = ?, master_kdf_iterations = ?, master_kdf_parallelism = ?,
             master_kdf_salt = ?, master_key_generation = master_key_generation + 1
         WHERE id = ?
         RETURNING master_key_generation",
    )
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .bind(&salt)
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE user_id = ?")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    Ok(generation)
}

/// 古いラップ（と検証子）を置き換えたトランザクションに WAL の切り詰め待ちを記録してコミットし、
/// 裏で WAL を切り詰める（ADR 0012 の 8 節、ADR 0016 の 2-4 の 7）。
async fn commit_and_checkpoint(
    state: &AppState,
    mut tx: sqlx::Transaction<'static, sqlx::Sqlite>,
    what: &'static str,
) -> ApiResult<()> {
    // 置き換えたのと同じトランザクションで、WAL を切り詰める印を書く（コミットの直後に落ちても、
    // 次の起動で切り詰める）。
    db::mark_wal_pending(&mut tx).await?;
    tx.commit().await?;
    // 古い値を WAL のファイルに残さない。読み取り中の接続があると待つので、応答を待たせないよう
    // 裏で流す。もうコミットしたので、切り詰められなくても応答は成功にし、ログに残す（定期処理が
    // 切り詰め直す）。
    let pool = state.pool.clone();
    tokio::spawn(async move {
        if let Err(err) =
            db::checkpoint_if_pending(&pool, what, db::CheckpointMode::Running, false).await
        {
            tracing::warn!(error = %err, what, "置き換えのあとの WAL の切り詰めに失敗しました");
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// POST /account/password（ADR 0016 の 2）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChangePassword {
    /// 今のパスワードから作った Auth Key（base64url）。照らし直す（ADR 0016 の 2-5）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub current_auth_key: Zeroizing<String>,
    /// 新しいパスワードから作った Auth Key（base64url）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub new_auth_key: Zeroizing<String>,
    /// クライアントが見ている Master Key の世代。
    pub expected_generation: i64,
    /// 新しい第 2 段のパラメータ（ソルトは新しく作る。コストは ADR 0016 の 2-2 の表）。
    pub master_kdf: MasterKdfDto,
    /// 新しいラップ。`POST /account/password/staged-vaults` で同じパラメータに預けたラップと
    /// あわせて、そのユーザーの全 Vault（過不足なく）。
    #[serde(default)]
    pub vaults: Vec<VaultRewrap>,
}

/// パスワードの変更の応答。この要求のセッションは失効させたので、`session` のトークンに入れ替える。
#[derive(Serialize)]
pub struct PasswordChanged {
    pub master_key_generation: i64,
    pub session: TokenResponse,
}

/// `POST /account/password`：マスターパスワードを変える（ADR 0016 の 2）。
///
/// Vault Key は変えず、全 Vault のラップと Auth Key の検証子を 1 つのトランザクションで入れ替える。
///
/// 1. 今の Auth Key を照らし直す（合わなければ 403 `reauthentication_failed`、ロック中は 429）
/// 2. 新しい検証子を、書き込みのロックを取る**前**に計算する
/// 3. 書き込みのトランザクションで、セッションが有効か（401）、照らし直したあとにパスワードが
///    変わっていないか（409 `credentials_changed`）、パスキーのあるアカウントなら step-up が
///    足りるか（403 `step_up_required`。パスキーの数はこの時点で数える）を確かめる
/// 4. 第 2 段の切り替えと同じ照合と置き換え（[`replace_master_key`]）
/// 5. 検証子を書き、`auth_epoch` を 1 進める
/// 6. そのユーザーのセッションをすべて失効させ（拡張用も）、この端末のために新しいセッションを作る
///    （`device_name` と `second_factor_at` は元のセッションから写す）。保留中のログインも消す
/// 7. WAL の切り詰め待ちを記録してコミットし、裏で切り詰める
pub async fn change_password(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<ChangePassword, SWITCH_BODY_LIMIT>,
) -> ApiResult<SecretJsonResponse<PasswordChanged>> {
    require_full_session(&user)?;
    req.master_kdf.salt_bytes()?;
    validate_rewraps(&req.vaults)?;
    let new_auth_key = decode_auth_key(&req.new_auth_key)?;
    // 本人の確かめは、重いラップの検査より前に、トランザクションの外で行う（Argon2id のあいだ
    // 書き込みのロックを持たない）。
    let auth_epoch = verify_auth_key(&state, user.user_id, &req.current_auth_key).await?;
    let NewVerifier {
        verifier,
        verifier_salt,
        cost,
        added_layers,
    } = new_verifier(&state, new_auth_key).await?;

    let mut tx = user.begin_write(&state).await?;
    ensure_auth_epoch(
        &mut *tx,
        user.user_id,
        auth_epoch,
        ApiError::Conflict("credentials_changed"),
    )
    .await?;
    ensure_step_up_if_passkeys(&state, &mut tx, &user).await?;
    let generation = replace_master_key(
        &state,
        &mut tx,
        user.user_id,
        Purpose::Password,
        req.expected_generation,
        &req.master_kdf,
        &req.vaults,
    )
    .await?;
    // 検証子の層の並びは、`replace_master_key` の照合（`ensure_layers_current`）で、計算に使った
    // ものと同じだと確かめてある。
    sqlx::query(
        "UPDATE users
         SET verifier = ?, verifier_salt = ?, verifier_memory_kib = ?, verifier_iterations = ?,
             verifier_parallelism = ?, verifier_layers = ?, auth_epoch = auth_epoch + 1
         WHERE id = ?",
    )
    .bind(verifier.as_slice())
    .bind(&verifier_salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .bind(added_layers)
    .bind(user.user_id)
    .execute(&mut *tx)
    .await?;

    let (device_name, second_factor_at): (String, Option<i64>) =
        sqlx::query_as("SELECT device_name, second_factor_at FROM sessions WHERE id = ?")
            .bind(&user.session_id)
            .fetch_one(&mut *tx)
            .await?;
    sqlx::query("UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
        .bind(now_ms())
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    // 古いパスワードを知った人が始めたログインを、変えたあとで承認させない。
    sqlx::query("DELETE FROM pending_logins WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    let session = insert_session(
        &state,
        &mut *tx,
        user.user_id,
        &device_name,
        second_factor_at,
    )
    .await?;
    commit_and_checkpoint(&state, tx, "パスワードの変更").await?;
    Ok(SecretJsonResponse(PasswordChanged {
        master_key_generation: generation,
        session,
    }))
}

/// パスキーを登録したアカウントなら、このセッションの step-up を確かめる（書き込みのトランザクションの
/// 中で呼ぶ。足りなければ 403 `step_up_required`）。
///
/// step-up が要るかは、確定するこの時点のパスキーの数で決める（同じセッションで最初のパスキーの
/// 登録が並んで確定しても、取りこぼさない。ADR 0016 の 2-5）。
async fn ensure_step_up_if_passkeys(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user: &AuthUser,
) -> ApiResult<()> {
    let step_up = passkey_count(&mut **tx, user.user_id).await? > 0;
    ensure_session(state, &mut **tx, user, step_up).await
}

/// Auth Key を照らし直してから（トランザクションの外。Argon2id のあいだ書き込みのロックを持たない）、
/// 書き込みのトランザクションを始め、照らしたあとにパスワードが変わっていないこと（409
/// `credentials_changed`）と、パスキーがあれば step-up（403 `step_up_required`）を確かめる
/// （ADR 0016 の 2-5。メールアドレスの変更と削除の本人の確かめ）。
async fn begin_reauthenticated(
    state: &AppState,
    user: &AuthUser,
    current_auth_key: &str,
) -> ApiResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
    require_full_session(user)?;
    let auth_epoch = verify_auth_key(state, user.user_id, current_auth_key).await?;
    let mut tx = user.begin_write(state).await?;
    ensure_auth_epoch(
        &mut *tx,
        user.user_id,
        auth_epoch,
        ApiError::Conflict("credentials_changed"),
    )
    .await?;
    ensure_step_up_if_passkeys(state, &mut tx, user).await?;
    Ok(tx)
}

// ---------------------------------------------------------------------------
// POST /account/email（ADR 0016 の 3）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChangeEmail {
    /// 今のパスワードから作った Auth Key（base64url）。照らし直す（ADR 0016 の 2-5）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub current_auth_key: Zeroizing<String>,
    pub new_email: String,
}

#[derive(Debug, Serialize)]
pub struct EmailChanged {
    /// 正規化した新しいメールアドレス。
    pub email: String,
}

/// `POST /account/email`：メールアドレスを変える（ADR 0016 の 3）。
///
/// メールアドレスは鍵の導出にも AAD にも入らないので、ラップと暗号文は変えない。本人の確かめは
/// パスワードの変更と同じ（Auth Key の照らし直し、`auth_epoch`、パスキーがあれば step-up）。
/// セッションは失効させない。ほかのアカウントが使っていれば 409 `email_taken`。
///
/// 古いメールアドレスに宛てた未使用の招待を消す決まり（3-1）は、招待（段取り 2）を入れるときに
/// この関数に足す（招待のテーブルはまだ無い）。
pub async fn change_email(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<ChangeEmail>,
) -> ApiResult<Json<EmailChanged>> {
    let email = normalize_email(&req.new_email)?;
    let mut tx = begin_reauthenticated(&state, &user, &req.current_auth_key).await?;
    let updated = sqlx::query("UPDATE users SET email = ? WHERE id = ?")
        .bind(&email)
        .bind(user.user_id)
        .execute(&mut *tx)
        .await;
    match updated {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return Err(ApiError::Conflict("email_taken"));
        }
        Err(e) => return Err(e.into()),
    }
    tx.commit().await?;
    Ok(Json(EmailChanged { email }))
}

// ---------------------------------------------------------------------------
// DELETE /account（ADR 0016 の 5）
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DeleteAccount {
    /// 今のパスワードから作った Auth Key（base64url）。照らし直す（ADR 0016 の 2-5）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub current_auth_key: Zeroizing<String>,
}

/// `DELETE /account`：アカウントとすべてのデータを消す（ADR 0016 の 5）。204。
///
/// 本人の確かめはパスワードの変更と同じ。パスキーのあるアカウントは step-up も求める（復旧コードで
/// ログインしたセッションも、2 つ目の要素を確かめた時刻を持つので通る）。`users` の行を消すと、
/// 参照するテーブルの行は `ON DELETE CASCADE` で消える（[`crate::db::delete_user`]）。猶予の期間は
/// 置かない。WAL の切り詰め待ちを記録してコミットし、裏で切り詰める。メモリのログインの失敗の
/// 記録も消す。
pub async fn delete_account(
    State(state): State<AppState>,
    user: AuthUser,
    SecretJson(req): SecretJson<DeleteAccount>,
) -> ApiResult<axum::http::StatusCode> {
    let mut tx = begin_reauthenticated(&state, &user, &req.current_auth_key).await?;
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = ?")
        .bind(user.user_id)
        .fetch_one(&mut *tx)
        .await?;
    db::delete_user(&mut tx, user.user_id).await?;
    commit_and_checkpoint(&state, tx, "アカウントの削除").await?;
    state.login_limiter.reset(&email);
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// 拡張用のセッションでは呼ばせない（どの route も [`crate::api::scope`] の一覧に無いので、
/// 認証の段で 403 になっている。ここでも確かめる）。
fn require_full_session(user: &AuthUser) -> ApiResult<()> {
    if user.scope.is_some() {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GET /account（ADR 0016 の 3-3）
// ---------------------------------------------------------------------------

/// `GET /account` の応答。
#[derive(Debug, Serialize)]
pub struct AccountInfo {
    /// アカウントを外に示す ID（`users.public_id`、16 バイトの base64url）。登録で作り、変えない。
    pub account_id: String,
    pub email: String,
    pub master_key_generation: i64,
    /// 登録したパスキーの数。
    pub passkeys: i64,
}

/// `GET /account`：アカウントの ID・メールアドレス・Master Key の世代・パスキーの数を返す。
///
/// 端末は `account_id` で、手元の記録（確認済みの版番号など）が同じアカウントのものかを決める
/// （ADR 0016 の 3-3）。普通のセッションだけで呼べる（拡張用のセッションの範囲には入れない）。
pub async fn get_account(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<AccountInfo>> {
    use base64::Engine as _;
    require_full_session(&user)?;
    let read = || async {
        let row: Option<(Option<Vec<u8>>, String, i64)> = sqlx::query_as(
            "SELECT public_id, email, master_key_generation FROM users WHERE id = ?",
        )
        .bind(user.user_id)
        .fetch_optional(&state.pool)
        .await?;
        row.ok_or(ApiError::Unauthorized)
    };
    let (mut public_id, mut email, mut generation) = read().await?;
    if public_id.is_none() {
        // `public_id` を知らない古い版のプロセスが登録した行。起動のときと同じ値を入れてから読み直す。
        db::backfill_public_ids(&state.pool, &state.server_secret).await?;
        (public_id, email, generation) = read().await?;
    }
    let public_id = public_id.ok_or(ApiError::internal("public_id がありません"))?;
    let passkeys = passkey_count(&state.pool, user.user_id).await?;
    Ok(Json(AccountInfo {
        account_id: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public_id),
        email,
        master_key_generation: generation,
        passkeys,
    }))
}

/// Vault を書き込むトランザクションの中で、Master Key の世代を照らす（ADR 0012 の 5-1・6 節）。
///
/// `sent` はクライアントが付けた世代。付けていない要求は、アカウントが v1（世代 0）のときだけ
/// 受け付ける。違えば 409 `master_key_changed`（旧い Master Key でラップした Vault を混ぜない）。
pub(crate) async fn check_master_key_generation(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: i64,
    sent: Option<i64>,
) -> ApiResult<()> {
    let current: i64 = sqlx::query_scalar("SELECT master_key_generation FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await?;
    if sent.unwrap_or(0) == current {
        Ok(())
    } else {
        Err(ApiError::Conflict("master_key_changed"))
    }
}
