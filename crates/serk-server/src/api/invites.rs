//! 招待コード（ADR 0016 の 1-2）。
//!
//! `SERK_SIGNUPS_ALLOWED=invite` のサーバは、招待コードを持つ人だけを登録させる。コードは管理者の
//! サブコマンド（`serk-server invite create`）が DB に直接書き、標準出力に一度だけ出す。サーバは
//! SHA-256 だけを持つ。
//!
//! - 確かめ：`POST /auth/registration-params`（本文 `{"invite_code", "email"}`）。コードを URL の
//!   クエリに入れない（アクセスのログに残るため）
//! - 登録：`POST /auth/register` の `invite_code`。検証子の計算の前に確かめ、ユーザーを挿入する
//!   トランザクションでもう一度確かめて使用済みにする
//! - 無効なコードは、送り元（`crate::source::ClientSource`、#190）ごとに数えて絞る（サーバ全体の枠は置かない）

use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::SecretJson;
use crate::api::auth::{CostDto, RegistrationParams, ensure_signups_allowed, normalize_email};
use crate::api::passkeys::{display_code, encode_crockford, normalize_code};
use crate::db::now_ms;
use crate::error::{ApiError, ApiResult};
use crate::source::ClientSource;

/// 招待コードの乱数の長さ（バイト）。80 ビット。
const INVITE_BYTES: usize = 10;
/// 招待コードの文字数（Crockford の base32、区切りを除く）。
const INVITE_LEN: usize = 16;

/// 保存する形（用途の印を前に付けた SHA-256）。
fn invite_hash(normalized: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"serk-invite-code-v1\0");
    hasher.update(normalized.as_bytes());
    hasher.finalize().to_vec()
}

/// 招待コードを作って保存し、行の ID と表示の形のコードを返す（管理者のサブコマンド）。
pub async fn create(
    pool: &sqlx::SqlitePool,
    email: Option<&str>,
    ttl: std::time::Duration,
) -> anyhow::Result<(i64, Zeroizing<String>)> {
    let email = match email {
        Some(e) => Some(
            normalize_email(e)
                .map_err(|_| anyhow::anyhow!("メールアドレスの形が正しくありません"))?,
        ),
        None => None,
    };
    let mut bytes = Zeroizing::new([0u8; INVITE_BYTES]);
    getrandom::getrandom(bytes.as_mut_slice())
        .map_err(|_| anyhow::anyhow!("乱数を作れませんでした"))?;
    let code = encode_crockford(bytes.as_slice());
    let now = now_ms();
    let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO invites (code_hash, email, created_at, expires_at) VALUES (?, ?, ?, ?) RETURNING id",
    )
    .bind(invite_hash(&code))
    .bind(email)
    .bind(now)
    .bind(now.saturating_add(ttl_ms))
    .fetch_one(pool)
    .await?;
    Ok((id, display_code(&code)))
}

/// 招待の一覧の 1 行（コードは持たない）。
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InviteRow {
    pub id: i64,
    pub email: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
}

/// 招待の一覧（新しいものから）。
pub async fn list(pool: &sqlx::SqlitePool) -> anyhow::Result<Vec<InviteRow>> {
    Ok(sqlx::query_as(
        "SELECT id, email, created_at, expires_at, used_at FROM invites ORDER BY id DESC",
    )
    .fetch_all(pool)
    .await?)
}

/// 未使用の招待を取り消す（行を消す）。消したら `true`。使用済みの行は残す（コードの使い回しを防ぐ）。
pub async fn revoke(pool: &sqlx::SqlitePool, id: i64) -> anyhow::Result<bool> {
    let res = sqlx::query("DELETE FROM invites WHERE id = ? AND used_at IS NULL")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected() == 1)
}

/// 有効な招待（期限内・未使用・メールアドレスを付けた招待なら一致）の条件。
const VALID: &str =
    "code_hash = ? AND used_at IS NULL AND expires_at > ? AND (email IS NULL OR email = ?)";

/// コードが有効かを確かめる（書き込まない）。形が違うコードも無効。
pub(crate) async fn is_valid<'e, E>(executor: E, code: &str, email: &str) -> ApiResult<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let Some(normalized) = normalize_code(code, INVITE_LEN) else {
        return Ok(false);
    };
    // 埋め込むのは固定の条件 `VALID` だけで、利用者の値はバインドで渡す。
    let found: Option<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT id FROM invites WHERE {VALID}"
    )))
    .bind(invite_hash(&normalized))
    .bind(now_ms())
    .bind(email)
    .fetch_optional(executor)
    .await?;
    Ok(found.is_some())
}

/// 登録のトランザクションの中で、コードをもう一度確かめて使用済みにする。メールアドレスの欄は消す
/// （使用済みの行にメールアドレスを残さない）。有効でなければ `false`。
pub(crate) async fn consume(
    conn: &mut sqlx::SqliteConnection,
    code: &str,
    email: &str,
) -> ApiResult<bool> {
    let Some(normalized) = normalize_code(code, INVITE_LEN) else {
        return Ok(false);
    };
    let now = now_ms();
    // 埋め込むのは固定の条件 `VALID` だけで、利用者の値はバインドで渡す。
    let res = sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE invites SET used_at = ?, email = NULL WHERE {VALID}"
    )))
    .bind(now)
    .bind(invite_hash(&normalized))
    .bind(now)
    .bind(email)
    .execute(&mut *conn)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// そのメールアドレスに宛てた未使用の招待を消す（アカウントの削除とメールアドレスの変更。ADR 0016 の
/// 3-1・5-1）。
pub async fn delete_unused_for(
    conn: &mut sqlx::SqliteConnection,
    email: &str,
) -> Result<u64, sqlx::Error> {
    sqlx::query("DELETE FROM invites WHERE email = ? AND used_at IS NULL")
        .bind(email)
        .execute(&mut *conn)
        .await
        .map(|r| r.rows_affected())
}

/// 使ってから・期限が切れてから `retention` を過ぎた招待を消す（定期処理）。
pub async fn purge(
    pool: &sqlx::SqlitePool,
    retention: std::time::Duration,
) -> Result<u64, sqlx::Error> {
    let cutoff = now_ms().saturating_sub(i64::try_from(retention.as_millis()).unwrap_or(i64::MAX));
    sqlx::query("DELETE FROM invites WHERE used_at <= ? OR expires_at <= ?")
        .bind(cutoff)
        .bind(cutoff)
        .execute(pool)
        .await
        .map(|r| r.rows_affected())
}

/// 招待コードを確かめる（ADR 0016 の 1-2）。送り元ごとに、無効なコードを `invite_failure_window` のあいだ
/// `invite_failures_per_source` 回まで許し、超えたら 429。送り元の取り方は [`ClientSource`]（#190）。
/// 合えば `true`。合わなければ無効なコードとして数えたまま `false`。
pub(crate) async fn verify<'e, E>(
    state: &AppState,
    source: &ClientSource,
    executor: E,
    code: &str,
    email: &str,
) -> ApiResult<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    // 確かめる前に 1 回の失敗として数え、合ったら戻す（`SourceLimiter` の決まり）。
    let guard = state
        .invite_limiter
        .begin(source, state.settings.invite_limits())?;
    let ok = is_valid(executor, code, email).await?;
    if ok {
        guard.succeeded();
    }
    Ok(ok)
}

#[derive(Deserialize)]
pub struct InviteCheck {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub invite_code: Zeroizing<String>,
    pub email: String,
}

/// `POST /auth/registration-params`：招待コードを確かめ、通れば `GET` と同じ応答を返す（ADR 0016 の 1-2）。
///
/// 招待制でないサーバでは、コードを見ずに `GET` と同じ扱いにする（閉じていれば 403
/// `registration_closed`）。メールアドレスは、メールアドレスを付けた招待との一致を確かめるためだけに使い、
/// 登録済みのアカウントがあるかは見ない。メールアドレスが違うときも、無効なコードと同じ `invite_invalid`。
pub async fn check_registration(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<InviteCheck>,
) -> ApiResult<Json<RegistrationParams>> {
    ensure_signups_allowed(&state)?;
    if state.settings.invite_only {
        let email = normalize_email(&req.email)?;
        if !verify(&state, &source, &state.pool, &req.invite_code, &email).await? {
            return Err(ApiError::Forbidden("invite_invalid"));
        }
    }
    Ok(Json(RegistrationParams {
        master_kdf_target: state.settings.kdf_target.map(CostDto::from),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invite_hash_ignores_display_form() {
        let a = normalize_code("abcd-efgh-jkmn-pqrs", INVITE_LEN).unwrap();
        let b = normalize_code("ABCDEFGHJKMNPQRS", INVITE_LEN).unwrap();
        assert_eq!(invite_hash(&a), invite_hash(&b));
        assert!(normalize_code("ABCD", INVITE_LEN).is_none());
    }
}
