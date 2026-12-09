//! 鍵導出の第 2 段のパラメータと、その切り替え（ADR 0012 の 3・5 節）。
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

use crate::AppState;
use crate::api::auth::{AuthUser, CostDto, MasterKdfDto, ensure_layers_current};
use crate::api::vaults::byte_len;
use crate::api::{ApiJson, validate_envelope, validate_id};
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
    let salt = req.master_kdf.salt_bytes()?;
    validate_rewraps(&req.vaults)?;
    let mut tx = db::begin_write(&state.pool).await?;
    // 確定と同じ照合を、預けるのと同じトランザクションで行う。遅れて届いた分（別の端末がもう
    // 切り替えた・目標が変わった）を預けて残さない。
    check_switch_preconditions(
        &state,
        &mut tx,
        user.user_id,
        req.expected_generation,
        &req.master_kdf,
    )
    .await?;
    // 違うパラメータ（ソルトかコスト）で預けてあったものは消す（違う Master Key のラップを混ぜない）。
    let cost = req.master_kdf.cost();
    sqlx::query(
        "DELETE FROM master_kdf_staged_vaults
         WHERE user_id = ?
           AND NOT (master_kdf_salt = ? AND master_kdf_memory_kib = ?
                    AND master_kdf_iterations = ? AND master_kdf_parallelism = ?)",
    )
    .bind(user.user_id)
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
                 (user_id, vault_id, master_kdf_salt, master_kdf_memory_kib, master_kdf_iterations,
                  master_kdf_parallelism, generation, version, key_epoch, wrapped_key, created_at)
             SELECT ?, id, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM vaults WHERE user_id = ? AND id = ?
             ON CONFLICT (user_id, vault_id) DO UPDATE SET
                 generation = excluded.generation, version = excluded.version,
                 key_epoch = excluded.key_epoch,
                 wrapped_key = excluded.wrapped_key, created_at = excluded.created_at",
        )
        .bind(user.user_id)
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
    let staged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM master_kdf_staged_vaults WHERE user_id = ?")
            .bind(user.user_id)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Json(StagedVaults { staged }))
}

/// 切り替えとラップを預けるときの照合（同じ書き込みのトランザクションの中で行う）。
///
/// - 同じ DB を使う別のプロセスが目標を上げていれば（層が 1 つ増える）、このプロセスの目標は古い。
///   古い目標で、もう高いコストに切り替えたアカウントを低いコストに戻さないよう 503 で断る
/// - 世代が `expected_generation` と違えば 409 `master_key_changed`
/// - 目標の設定が無い・コストが目標と違えば 409 `kdf_target_changed`。今の値がもう目標なら
///   409 `kdf_up_to_date`
async fn check_switch_preconditions(
    state: &AppState,
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    user_id: i64,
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
    master_kdf.check_against_target(state)?;
    if current.cost() == state.settings.kdf_target {
        return Err(ApiError::Conflict("kdf_up_to_date"));
    }
    Ok(())
}

/// `DELETE /account/master-kdf/staged-vaults`：預けたラップを消す。
pub async fn clear_staged_vaults(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<axum::http::StatusCode> {
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&state.pool)
        .await?;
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
    let salt = req.master_kdf.salt_bytes()?;
    validate_rewraps(&req.vaults)?;

    // Vault の作成・ラップの更新と直列にする（ADR 0012 の 5-1。どれも書き込みのロックを最初に取る）。
    let mut tx = db::begin_write(&state.pool).await?;
    check_switch_preconditions(
        &state,
        &mut tx,
        user.user_id,
        req.expected_generation,
        &req.master_kdf,
    )
    .await?;

    // メタデータは中身を読まず、バイト数だけを SQLite に数えさせる（大きなメタデータの Vault が
    // 多くても、切り替えでメモリに読み込まない）。
    let existing: Vec<(String, i64, i64, i64, i64)> = sqlx::query_as(
        "SELECT id, generation, version, key_epoch, octet_length(encrypted_metadata)
         FROM vaults WHERE user_id = ?",
    )
    .bind(user.user_id)
    .fetch_all(&mut *tx)
    .await?;
    // 同じパラメータ（ソルトとコスト）で預けたラップと、本文のラップをあわせる。両方にある Vault は 400。
    let cost = req.master_kdf.cost();
    let staged: Vec<VaultRewrap> = sqlx::query_as(
        "SELECT vault_id, generation, version, key_epoch, wrapped_key FROM master_kdf_staged_vaults
         WHERE user_id = ? AND master_kdf_salt = ? AND master_kdf_memory_kib = ?
           AND master_kdf_iterations = ? AND master_kdf_parallelism = ?",
    )
    .bind(user.user_id)
    .bind(&salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .fetch_all(&mut *tx)
    .await?;
    validate_rewraps(staged.iter().chain(&req.vaults))?;
    let sent: HashMap<&str, &VaultRewrap> = staged
        .iter()
        .chain(&req.vaults)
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
        let seq = db::next_sync_seq(&mut tx, user.user_id).await?;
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
        .bind(user.user_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    let cost = req.master_kdf.cost();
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
    .bind(user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM master_kdf_staged_vaults WHERE user_id = ?")
        .bind(user.user_id)
        .execute(&mut *tx)
        .await?;
    // 旧いラップを置き換えたのと同じトランザクションで、WAL を切り詰める印を書く（コミットの直後に
    // 落ちても、次の起動で切り詰める）。
    db::mark_wal_pending(&mut tx).await?;
    tx.commit().await?;

    // 旧いラップを WAL のファイルに残さない（ADR 0012 の 8 節）。読み取り中の接続があると待つので、
    // 応答を待たせないよう裏で流す。切り替えはもうコミットしたので、切り詰められなくても応答は
    // 成功にし、ログに残す（定期処理が切り詰め直す）。
    let pool = state.pool.clone();
    tokio::spawn(async move {
        if let Err(err) = db::checkpoint_if_pending(
            &pool,
            "第 2 段の切り替え",
            db::CheckpointMode::Running,
            false,
        )
        .await
        {
            tracing::warn!(error = %err, "切り替えのあとの WAL の切り詰めに失敗しました");
        }
    });
    Ok(Json(SwitchedMasterKdf {
        master_key_generation: generation,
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
