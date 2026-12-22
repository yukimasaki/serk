//! 派生 Auth Key 方式の認証（ADR 0007）。
//!
//! - 登録：クライアントの KDF パラメータ・ソルトと Auth Key を受け、Auth Key にサーバ側
//!   Argon2id（アカウント固有のソルト）を適用した検証子だけを保存する
//! - ログイン：Auth Key を検証し、短命のアクセストークンとローテーションするリフレッシュトークンを
//!   発行する。DB にはトークンの SHA-256 だけを保存する
//! - 端末（セッション）単位で失効できる
//!
//! Auth Key の生値・Master Key・トークンの生値は、保存もログ出力もしない。

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{FromRef, FromRequestParts, Path, State};
use axum::http::request::Parts;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::AppState;
use crate::api::invites;
use crate::api::scope::{self, MAX_SCOPE_VAULTS, ScopedVault};
use crate::api::{ApiJson, SecretJson, SecretJsonResponse, validate_id};
use crate::config::Argon2Cost;
use crate::db::{self, now_ms};
use crate::error::{ApiError, ApiResult};
use crate::source::{ClientSource, SourceGuard};

/// Auth Key の長さ（バイト）。
const AUTH_KEY_LEN: usize = 32;
use crate::verifier::VERIFIER_LEN;
/// サーバ側ソルトの長さ（バイト）。
const VERIFIER_SALT_LEN: usize = 16;
/// クライアントの KDF ソルトの長さ（バイト）。登録はこの長さだけを受け付け、存在しない
/// アカウントに返すダミーのソルトも同じ長さにする（長さでアカウントの有無が分からないように）。
const CLIENT_SALT_LEN: usize = 16;
const _: () = assert!(CLIENT_SALT_LEN >= serk_core::kdf::MIN_SALT_LEN);
/// 第 2 段のソルトの長さ（バイト、ADR 0012）。
pub(crate) const MASTER_SALT_LEN: usize = serk_core::kdf::MASTER_KDF_SALT_LEN;

const ACCESS_TOKEN_PREFIX: &str = "serk_at_";
const REFRESH_TOKEN_PREFIX: &str = "serk_rt_";

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

/// クライアントの Argon2id パラメータ（JSON 表現）。ソルトは base64url。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParamsDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

/// Argon2id のコスト（JSON 表現）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl From<Argon2Cost> for CostDto {
    fn from(c: Argon2Cost) -> Self {
        Self {
            memory_kib: c.memory_kib,
            iterations: c.iterations,
            parallelism: c.parallelism,
        }
    }
}

impl From<CostDto> for Argon2Cost {
    fn from(c: CostDto) -> Self {
        Self {
            memory_kib: c.memory_kib,
            iterations: c.iterations,
            parallelism: c.parallelism,
        }
    }
}

/// 鍵導出の第 2 段のパラメータ（JSON 表現、ADR 0012）。ソルトは base64url の 16 バイト。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterKdfDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt: String,
}

/// base64url の第 2 段のソルトを読む。16 バイトでなければ 400 `invalid_master_kdf`。
pub(crate) fn master_salt_bytes(value: &str) -> ApiResult<Vec<u8>> {
    let salt = decode_b64(value, "invalid_master_kdf")?;
    if salt.len() == MASTER_SALT_LEN {
        Ok(salt)
    } else {
        Err(ApiError::BadRequest("invalid_master_kdf"))
    }
}

impl MasterKdfDto {
    pub(crate) fn cost(&self) -> Argon2Cost {
        Argon2Cost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }

    /// ソルトを読む。16 バイトでなければ 400 `invalid_master_kdf`。
    pub(crate) fn salt_bytes(&self) -> ApiResult<Vec<u8>> {
        master_salt_bytes(&self.salt)
    }

    /// 送られた第 2 段のパラメータを、サーバの今の目標と照らす（登録と切り替えで使う）。
    ///
    /// 目標の設定が無い、またはコストが目標と完全に一致しなければ 409 `kdf_target_changed`
    /// （クライアントは目標を取り直す）。目標は起動のときに `serk-core` の範囲で検査してあるので、
    /// 一致すれば範囲にも収まる。ソルトが 16 バイトでなければ 400。戻り値はソルト。
    pub(crate) fn check_against_target(&self, state: &AppState) -> ApiResult<Vec<u8>> {
        let salt = self.salt_bytes()?;
        match state.settings.kdf_target {
            Some(target) if target == self.cost() => Ok(salt),
            _ => Err(ApiError::Conflict("kdf_target_changed")),
        }
    }
}

/// メールアドレスを正規化する（前後の空白を除き、小文字にする）。ログイン・`kdf-params`・管理者の
/// サブコマンドなど、登録済みのアカウントを引くときに使う。前からある緩い検査のままにし、
/// [`normalize_new_email`] の厳しい検査を入れる前に登録したアカウントも引けるようにする。
pub fn normalize_email(email: &str) -> ApiResult<String> {
    let email = email.trim().to_lowercase();
    let valid = email.len() <= 254
        && email
            .split_once('@')
            .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
        && !email.chars().any(char::is_whitespace);
    if valid {
        Ok(email)
    } else {
        Err(ApiError::BadRequest("invalid_email"))
    }
}

/// 新しく保存するメールアドレス（登録とメールアドレスの変更）を正規化し、厳しく確かめる（#193）。
///
/// 制御文字（端末のエスケープシーケンス）と書式文字（表示の向きや幅を変える文字）は断る。管理者の
/// サブコマンドが端末に出し、パスキーの認証器の画面にも出るため。`@` は 1 つだけ、ドメインのラベルは
/// 空にしない。
pub fn normalize_new_email(email: &str) -> ApiResult<String> {
    let email = normalize_email(email)?;
    let valid = email.split_once('@').is_some_and(|(_, domain)| {
        !domain.contains('@') && domain.split('.').all(|label| !label.is_empty())
    }) && !email.chars().any(|c| c.is_control() || is_format_char(c));
    if valid {
        Ok(email)
    } else {
        Err(ApiError::BadRequest("invalid_email"))
    }
}

/// Unicode の書式文字（一般カテゴリ Cf）。
fn is_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

fn decode_b64(value: &str, what: &'static str) -> ApiResult<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| ApiError::BadRequest(what))
}

fn random_bytes<const N: usize>() -> ApiResult<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| ApiError::internal("乱数の取得に失敗しました"))?;
    Ok(out)
}

pub(crate) fn new_token(prefix: &str) -> ApiResult<Zeroizing<String>> {
    let bytes = Zeroizing::new(random_bytes::<32>()?);
    let mut token = Zeroizing::new(String::with_capacity(prefix.len() + 43));
    token.push_str(prefix);
    URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut token);
    Ok(token)
}

pub(crate) fn token_hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

/// Auth Key から、記録した層をすべて当てた検証子を作る（重いので blocking スレッドで動かす）。
///
/// 層のコストの並びは `AppState::verifier_layers`（ADR 0012 の 2-1）。登録・ログインのどちらも、
/// アカウントの有無に関係なく並びをすべて計算する。
///
/// 同時に計算する数を `Settings::max_concurrent_kdf` で抑える。空きが無ければ、計算の前に
/// 503 で断る（未認証のリクエストが集中してもメモリを使い切らないようにする）。
/// Argon2id の作業領域は自前で確保し、終わったらゼロ化する。
async fn compute_verifier(
    state: &AppState,
    auth_key: Zeroizing<Vec<u8>>,
    salt: Vec<u8>,
    hold: Option<SourceGuard>,
    registration_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> ApiResult<Zeroizing<[u8; VERIFIER_LEN]>> {
    let permit = state
        .kdf_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Busy)?;
    let layers = state.verifier_layers.clone();
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let _registration_permit = registration_permit;
        // 送り元の同時の数も、確かめ終わるまで戻さない（接続を切られても、枠を使い続けているため。#190）。
        let _hold = hold;
        crate::verifier::compute(&auth_key, &salt, &layers)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|_| ApiError::internal("検証子の計算に失敗しました"))
}

/// このプロセスが起動のときに読んだ検証子の層の並びが、DB の記録と同じことを確かめる。
///
/// 同じ DB を使う別のプロセスが目標を上げて層を足すと、このプロセスの並びは古くなる。古い並びで
/// ログインを確かめると正しい Auth Key を断り、登録すると層の足りない検証子を作るので、
/// 503 `server_outdated` で断る（ADR 0012 の 2-1）。アカウントの有無を見る前に確かめるので、
/// 応答からアカウントの有無は分からない。
pub(crate) async fn ensure_layers_current<'e, E>(state: &AppState, executor: E) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    if db::recorded_verifier_layer_count(executor).await? == Some(state.verifier_layers.len()) {
        Ok(())
    } else {
        tracing::error!(
            "同じ DB を使う別のプロセスが鍵導出の目標を上げました。このプロセスを起動し直すまで、登録とログインを断ります"
        );
        Err(ApiError::ServerOutdated)
    }
}

/// 新しく作った検証子と、書き込むときに一緒に入れる値（登録とパスワードの変更）。
pub(crate) struct NewVerifier {
    pub verifier: Zeroizing<[u8; VERIFIER_LEN]>,
    pub verifier_salt: Vec<u8>,
    /// 1 層目のコスト（`users.verifier_*_kib` などに入れる）。
    pub cost: Argon2Cost,
    /// 1 層目の上に重ねた層の数（`users.verifier_layers`）。
    pub added_layers: i64,
}

/// Auth Key から、新しい `verifier_salt` で検証子を作る（重いので、書き込みのロックを取る**前**に
/// 呼ぶ。書き込みのトランザクションでは [`ensure_layers_current`] で層の並びを確かめ直す）。
pub(crate) async fn new_verifier(
    state: &AppState,
    auth_key: Zeroizing<Vec<u8>>,
    hold: Option<SourceGuard>,
    registration_permit: Option<tokio::sync::OwnedSemaphorePermit>,
) -> ApiResult<NewVerifier> {
    let verifier_salt = random_bytes::<VERIFIER_SALT_LEN>()?.to_vec();
    let (cost, added_layers) = match state.verifier_layers.split_first() {
        Some((first, rest)) => (
            *first,
            i64::try_from(rest.len()).map_err(ApiError::internal)?,
        ),
        None => return Err(ApiError::internal("検証子の層の並びが空です")),
    };
    let verifier = compute_verifier(
        state,
        auth_key,
        verifier_salt.clone(),
        hold,
        registration_permit,
    )
    .await?;
    Ok(NewVerifier {
        verifier,
        verifier_salt,
        cost,
        added_layers,
    })
}

pub(crate) fn reserve_registration_slot(
    state: &AppState,
) -> ApiResult<Option<tokio::sync::OwnedSemaphorePermit>> {
    state
        .registration_slots
        .as_ref()
        .map(|slots| {
            slots
                .clone()
                .try_acquire_owned()
                .map_err(|_| ApiError::Busy)
        })
        .transpose()
}

/// base64url の Auth Key を、先に確保したゼロ化されるバッファへ直接デコードする。
///
/// 途中まで正しい表記でデコードに失敗しても、書きかけのバイト列はこのバッファごと消える。
/// バッファは余裕を持たせて確保し（デコーダは出力の長さを多めに見積もる）、32 バイトでなければ断る。
pub(crate) fn decode_auth_key(value: &str) -> ApiResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(vec![0u8; AUTH_KEY_LEN + 3]);
    let written = URL_SAFE_NO_PAD
        .decode_slice(value, bytes.as_mut_slice())
        .map_err(|_| ApiError::BadRequest("invalid_auth_key"))?;
    if written != AUTH_KEY_LEN {
        return Err(ApiError::BadRequest("invalid_auth_key"));
    }
    // `truncate` は容量を手放さない。残りの領域もドロップ時にゼロ化される。
    bytes.truncate(AUTH_KEY_LEN);
    Ok(bytes)
}

/// ログインしているアカウントの Auth Key を照らし直す（パスキーの最初の登録、ADR 0015 の 6。
/// パスワードの変更の本人の確かめ、ADR 0016 の 2-5）。
///
/// 失敗はログインと同じメールアドレスごとの制限で数え、ロック中なら 429 を返す。合わなければ
/// 403 `reauthentication_failed`（401 にすると、クライアントがセッションの切れと取り違えるため）。
///
/// 合えば、照らした検証子と同じ断面で読んだ認証の鍵の世代（`users.auth_epoch`）を返す。照らした
/// 結果をあとの書き込みで使う処理は、書き込みのトランザクションでこの値と今の値を
/// [`ensure_auth_epoch`] で照らす（照らしたあとにパスワードが変わっていれば断る。ADR 0016 の 2-3）。
pub(crate) async fn verify_auth_key(
    state: &AppState,
    user_id: i64,
    auth_key: &str,
) -> ApiResult<i64> {
    let auth_key = decode_auth_key(auth_key)?;
    let mut snapshot = state.pool.begin().await?;
    ensure_layers_current(state, &mut *snapshot).await?;
    let row: Option<(String, Vec<u8>, Vec<u8>, i64)> =
        sqlx::query_as("SELECT email, verifier, verifier_salt, auth_epoch FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&mut *snapshot)
            .await?;
    snapshot.commit().await?;
    let (email, expected, salt, auth_epoch) = row.ok_or(ApiError::Unauthorized)?;
    if let Some(left) = state.login_limiter.check(&email) {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: left.as_secs() + 1,
        });
    }
    let actual = compute_verifier(state, auth_key, salt, None, None).await?;
    if bool::from(actual.as_slice().ct_eq(&expected)) {
        state.login_limiter.reset(&email);
        Ok(auth_epoch)
    } else {
        state.login_limiter.record_failure(
            &email,
            state.settings.login_max_failures,
            state.settings.login_lockout,
        );
        Err(ApiError::Forbidden("reauthentication_failed"))
    }
}

/// 認証の鍵の世代（`users.auth_epoch`）が、Auth Key を照らしたときの値のままかを確かめる
/// （書き込みのトランザクションの中で呼ぶ。ADR 0016 の 2-3）。違えば（照らしたあとにパスワードが
/// 変わった）`changed` のエラーを返す。アカウントが無ければ 401。
pub(crate) async fn ensure_auth_epoch<'e, E>(
    executor: E,
    user_id: i64,
    expected: i64,
    changed: ApiError,
) -> ApiResult<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let current: Option<i64> = sqlx::query_scalar("SELECT auth_epoch FROM users WHERE id = ?")
        .bind(user_id)
        .fetch_optional(executor)
        .await?;
    match current {
        Some(current) if current == expected => Ok(()),
        Some(_) => Err(changed),
        None => Err(ApiError::Unauthorized),
    }
}

// ---------------------------------------------------------------------------
// ログイン試行の制限
// ---------------------------------------------------------------------------

/// メールアドレスごとの連続失敗を数え、上限を超えたらしばらく 429 を返す。
///
/// 存在しないアカウントにも同じように働かせ、応答の差でアカウントの有無が分からないようにする。
/// プロセス内のメモリだけで持つ（複数台構成にするときは共有ストアへ移す）。
///
/// 覚えておくメールアドレスは [`LIMITER_MAX_ENTRIES`] 件まで。上限に達したら期限切れの記録
/// （ロックが切れたもの、最後の失敗からロック時間を過ぎたもの）だけを捨てる。それでも空きが
/// 無ければ、記録の無いメールアドレスのログインをロック時間のあいだまとめて 429 にする。
/// 数えている途中の記録は消さないので、別のアカウントへの試行で回数が戻ることはない。
#[derive(Debug, Default)]
pub struct LoginLimiter {
    state: Mutex<LimiterState>,
}

#[derive(Debug, Default)]
struct LimiterState {
    entries: HashMap<String, Attempts>,
}

#[derive(Debug, Clone, Copy)]
struct Attempts {
    failures: u32,
    last_failure: Instant,
    locked_until: Option<Instant>,
}

impl Attempts {
    /// ロックが切れたか、ロックされずに最後の失敗からロック時間が過ぎた。
    fn expired(&self, now: Instant, lockout: Duration) -> bool {
        match self.locked_until {
            Some(until) => until <= now,
            None => self.last_failure + lockout <= now,
        }
    }
}

/// 覚えておくメールアドレスの上限。
const LIMITER_MAX_ENTRIES: usize = 10_000;

impl LoginLimiter {
    /// ロック中なら残り時間を返す。
    pub(crate) fn check(&self, email: &str) -> Option<Duration> {
        let state = self.state.lock().ok()?;
        let now = Instant::now();
        state
            .entries
            .get(email)
            .and_then(|attempts| attempts.locked_until)
            .and_then(|until| until.checked_duration_since(now))
    }

    pub(crate) fn record_failure(&self, email: &str, max_failures: u32, lockout: Duration) {
        self.record_failure_with_capacity(email, max_failures, lockout, LIMITER_MAX_ENTRIES);
    }

    fn record_failure_with_capacity(
        &self,
        email: &str,
        max_failures: u32,
        lockout: Duration,
        capacity: usize,
    ) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let now = Instant::now();
        if !state.entries.contains_key(email) && state.entries.len() >= capacity {
            state.entries.retain(|_, a| !a.expired(now, lockout));
            if state.entries.len() >= capacity {
                // 記録の無いメールアドレスをまとめて止めると、失敗を流し続ける誰かが全員のログインを
                // 止められる（#190）。ロックされていない記録のうち、最後の失敗が古いものから消す。
                // それでも空かなければ（全部ロック中）、最後の失敗が古いロックから消す。
                let victim = state
                    .entries
                    .iter()
                    .min_by_key(|(_, a)| (a.locked_until.is_some(), a.last_failure))
                    .map(|(k, _)| k.clone());
                if let Some(victim) = victim {
                    state.entries.remove(&victim);
                }
                tracing::warn!("ログイン失敗の記録が上限に達したため、古い記録を消しました");
            }
        }
        let entry = state.entries.entry(email.to_owned()).or_insert(Attempts {
            failures: 0,
            last_failure: now,
            locked_until: None,
        });
        if entry.expired(now, lockout) {
            // ロックが切れた・しばらく失敗が無かったら数え直す。
            *entry = Attempts {
                failures: 0,
                last_failure: now,
                locked_until: None,
            };
        }
        entry.failures += 1;
        entry.last_failure = now;
        if entry.failures >= max_failures {
            entry.locked_until = Some(now + lockout);
        }
    }

    pub(crate) fn reset(&self, email: &str) {
        if let Ok(mut state) = self.state.lock() {
            state.entries.remove(email);
        }
    }
}

// ---------------------------------------------------------------------------
// 認証済みユーザーの取り出し
// ---------------------------------------------------------------------------

/// `Authorization: Bearer <アクセストークン>` で認証したユーザー。
///
/// 拡張用のセッション（ADR 0014 の 2）なら、取り出すときに [`scope::authorize`] で route と
/// 範囲を照らし、許していない要求は 403 で断る。
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: i64,
    pub session_id: String,
    /// 拡張用のセッションの範囲。普通のセッションなら `None`。
    pub scope: Option<Vec<ScopedVault>>,
    pub cli_approval: bool,
    /// 拡張のログインや範囲の変更を、WebUI のパスキーの承認で始めたセッションか
    /// （`sessions.login_method = extension_approval`。ADR 0014 の 9-4）。
    pub extension_approval: bool,
}

/// セッションの種類（`sessions.kind`）。
pub(crate) const KIND_FULL: &str = "full";
pub(crate) const KIND_EXTENSION: &str = "extension";
pub(crate) const KIND_CLI_APPROVAL: &str = "cli_approval";

/// 拡張のログインや範囲の変更を、WebUI のパスキーの承認で始めたセッション
/// （`sessions.login_method`。ADR 0014 の 9-4）。
pub(crate) const LOGIN_METHOD_EXTENSION_APPROVAL: &str = "extension_approval";

#[derive(sqlx::FromRow)]
struct AccessSession {
    id: String,
    user_id: i64,
    kind: String,
    login_method: String,
    access_expires_at: i64,
    revoked_at: Option<i64>,
    revoked_reason: Option<String>,
    pending_confirm_expires_at: Option<i64>,
    /// 1 つ前のリフレッシュトークンが残っているか（このアクセストークンの組が、まだ使われていない）。
    has_previous_refresh_token: bool,
}

/// アクセストークンのハッシュで、使えるセッションを引く。無い・失効した・期限切れなら 401。
async fn find_access_session<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Sqlite>,
    access_token_hash: &[u8],
) -> ApiResult<AccessSession> {
    let session: AccessSession = sqlx::query_as(
        "SELECT id, user_id, kind, login_method, access_expires_at, revoked_at, revoked_reason,
                pending_confirm_expires_at,
                previous_refresh_token_hash IS NOT NULL AS has_previous_refresh_token
         FROM sessions WHERE access_token_hash = ?",
    )
    .bind(access_token_hash)
    .fetch_optional(executor)
    .await?
    .ok_or(ApiError::Unauthorized)?;
    if let Some(at) = session.revoked_at {
        return Err(match session.revoked_reason {
            Some(reason) => ApiError::SessionRevoked { reason, at },
            None => ApiError::Unauthorized,
        });
    }
    if session.access_expires_at <= now_ms() {
        return Err(ApiError::Unauthorized);
    }
    Ok(session)
}

/// 新しいアクセストークンが届いたので、1 つ前のリフレッシュトークンを使えなくする（ADR 0007 の 2-1）。
///
/// 書き込みのロックを取ってから、アクセストークンのハッシュで行を読み直す。待っているあいだに
/// [`refresh`] がトークンを取り替えていれば、行が見つからないので 401 にする（両方の組を通さない）。
/// 並んで届いた別の要求が先に消していたときは、何も書かずに通す。
async fn clear_previous_refresh_token(
    pool: &sqlx::SqlitePool,
    access_token_hash: &[u8],
) -> ApiResult<AccessSession> {
    let mut tx = db::begin_write(pool).await?;
    let session = find_access_session(&mut *tx, access_token_hash).await?;
    if session.has_previous_refresh_token {
        sqlx::query(
            "UPDATE sessions
             SET previous_refresh_token_hash = NULL, previous_refresh_expires_at = NULL
             WHERE id = ?",
        )
        .bind(&session.id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
    }
    Ok(session)
}

impl<S> FromRequestParts<S> for AuthUser
where
    AppState: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let state = AppState::from_ref(state);
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| t.starts_with(ACCESS_TOKEN_PREFIX))
            .ok_or(ApiError::Unauthorized)?;
        let access_token_hash = token_hash(token);
        let mut session = find_access_session(&state.pool, &access_token_hash).await?;
        // 範囲の照合より前に行う。断る要求でも、新しい組が届いたことは分かるため。1 つ前が無い
        // ふだんの要求では、書き込みを起こさない。
        if session.has_previous_refresh_token {
            session = clear_previous_refresh_token(&state.pool, &access_token_hash).await?;
        }
        let AccessSession {
            id: session_id,
            user_id,
            kind,
            login_method,
            pending_confirm_expires_at,
            ..
        } = session;
        let extension_approval = login_method == LOGIN_METHOD_EXTENSION_APPROVAL;
        let scope = match kind.as_str() {
            KIND_FULL | KIND_CLI_APPROVAL => None,
            KIND_EXTENSION => {
                let scope: Vec<ScopedVault> = sqlx::query_as(
                    "SELECT vault_id, generation FROM session_vault_scopes
                     WHERE session_id = ? ORDER BY vault_id",
                )
                .bind(&session_id)
                .fetch_all(&state.pool)
                .await?;
                scope::authorize(parts, &state.pool, user_id, &scope, extension_approval).await?;
                Some(scope)
            }
            // 知らない種類のセッションは、何にも使わせない。
            _ => return Err(ApiError::Unauthorized),
        };
        // 範囲の変更で発行したセッションは、許した要求の最初の 1 回で確定する（ADR 0014 の 9-4）。
        // 確認の要らないセッション（`pending_confirm_expires_at` が NULL）では、書き込みを起こさない。
        if pending_confirm_expires_at.is_some() {
            let mut tx = db::begin_write(&state.pool).await?;
            match confirm_pending_extension_session(&mut tx, &session_id, now_ms()).await {
                Ok(()) => tx.commit().await?,
                Err(ApiError::Unauthorized) => {
                    // 断ったときも、新しいセッションを失効させた結果を残してから返す。
                    tx.commit().await?;
                    return Err(ApiError::Unauthorized);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(Self {
            user_id,
            session_id,
            scope,
            cli_approval: kind == KIND_CLI_APPROVAL,
            extension_approval,
        })
    }
}

/// 確認待ちのセッションの行（[`confirm_pending_extension_session`] が読む）。
#[derive(sqlx::FromRow)]
struct PendingConfirmRow {
    user_id: i64,
    revoked_at: Option<i64>,
    pending_confirm_expires_at: Option<i64>,
    replaces_session_id: Option<String>,
    login_credential_id: Option<i64>,
}

/// 範囲の変更で発行した拡張用のセッションの「最初の要求の確認」を行う（ADR 0014 の 9-4）。
///
/// 新しいセッションは、最初の要求を受け取るまで確定しない（`pending_confirm_expires_at` を持つ）。
/// 最初の要求（アクセストークンでも、リフレッシュでも）の書き込みトランザクションで、置き換える
/// 古いセッションを失効させ、新しいセッションを確定する。
///
/// - 期限を過ぎていたら、新しいセッションを失効させる（古いセッションはそのまま）
/// - 承認に使ったパスキーが消えていたら、新しいセッションを失効させる
/// - 置き換える古いセッションがすでに失効していたら、新しいセッションを失効させる
///
/// 断るときは、新しいセッションの失効を書いて `Err(ApiError::Unauthorized)` を返す。呼び出し側は、
/// トランザクションをコミットしてからエラーを返すこと（落とすと失効も巻き戻る）。
/// `pending_confirm_expires_at` が無いセッション（普通のセッション・確認済み）では何もしない。
pub(crate) async fn confirm_pending_extension_session(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    session_id: &str,
    now: i64,
) -> ApiResult<()> {
    let row: Option<PendingConfirmRow> = sqlx::query_as(
        "SELECT user_id, revoked_at, pending_confirm_expires_at, replaces_session_id,
                login_credential_id
         FROM sessions WHERE id = ?",
    )
    .bind(session_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some(PendingConfirmRow {
        user_id,
        revoked_at,
        pending_confirm_expires_at: Some(confirm_deadline),
        replaces_session_id,
        login_credential_id,
    }) = row
    else {
        return Ok(());
    };
    if revoked_at.is_some() {
        return Err(ApiError::Unauthorized);
    }
    let credential_alive: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM webauthn_credentials WHERE id = ? AND user_id = ?")
            .bind(login_credential_id)
            .bind(user_id)
            .fetch_optional(&mut **tx)
            .await?;
    let replaced_alive = match &replaces_session_id {
        Some(old) => sqlx::query_scalar::<_, i64>(
            "SELECT 1 FROM sessions
                 WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND refresh_expires_at > ?",
        )
        .bind(old)
        .bind(user_id)
        .bind(now)
        .fetch_optional(&mut **tx)
        .await?
        .is_some(),
        None => true,
    };
    if now >= confirm_deadline || credential_alive.is_none() || !replaced_alive {
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(session_id)
            .execute(&mut **tx)
            .await?;
        return Err(ApiError::Unauthorized);
    }
    // 古いセッションを失効させてから、新しいセッションを確定する（同じトランザクション）。
    if let Some(old) = &replaces_session_id {
        sqlx::query("UPDATE sessions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
            .bind(now)
            .bind(old)
            .execute(&mut **tx)
            .await?;
    }
    sqlx::query(
        "UPDATE sessions SET pending_confirm_expires_at = NULL, replaces_session_id = NULL
         WHERE id = ?",
    )
    .bind(session_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

impl AuthUser {
    /// このセッションで認証した書き込みのトランザクションを始める（ADR 0016 の 2-3）。
    ///
    /// 書き込みのロックを取ってから、セッションが失効しておらず期限内であることを確かめる。
    /// セッションは要求の初めに確かめただけなので、そのあとにパスワードの変更や最初のパスキーの
    /// 登録がセッションを一括で失効させても、ここで断る（401）。SQLite は書き込みを 1 つずつ通すので、
    /// 一括の失効より後に始まった書き込みは必ず断られる。セッションで認証した書き込みは、どれも
    /// この関数で始める（個々の handler で確かめない）。
    pub(crate) async fn begin_write(
        &self,
        state: &AppState,
    ) -> ApiResult<sqlx::Transaction<'static, sqlx::Sqlite>> {
        let mut tx = db::begin_write(&state.pool).await?;
        let alive: Option<i64> = sqlx::query_scalar(
            "SELECT 1 FROM sessions
             WHERE id = ? AND user_id = ? AND revoked_at IS NULL AND access_expires_at > ?",
        )
        .bind(&self.session_id)
        .bind(self.user_id)
        .bind(now_ms())
        .fetch_optional(&mut *tx)
        .await?;
        if alive.is_none() {
            return Err(ApiError::Unauthorized);
        }
        Ok(tx)
    }
}

// ---------------------------------------------------------------------------
// POST /auth/register
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterRequest {
    pub email: String,
    pub kdf: KdfParamsDto,
    /// 鍵導出の第 2 段（ADR 0012）。サーバに目標（`SERK_KDF_TARGET`）があれば必須で、目標と
    /// 同じコストでなければ 409 `kdf_target_changed`。目標が無ければ付けない（v1 で作る）。
    #[serde(default)]
    pub master_kdf: Option<MasterKdfDto>,
    /// base64url の Auth Key（32 バイト）。
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub auth_key: Zeroizing<String>,
    /// 招待コード（招待制のサーバで必須。ADR 0016 の 1-2）。
    #[serde(default, deserialize_with = "optional_secret")]
    pub invite_code: Option<Zeroizing<String>>,
}

/// 省いてよい秘密の文字列（読んだバッファを残さない）。
fn optional_secret<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    #[derive(Deserialize)]
    struct Secret(
        #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")] Zeroizing<String>,
    );
    Ok(Option::<Secret>::deserialize(deserializer)?.map(|s| s.0))
}

/// `POST /auth/register`。
///
/// 登録の試みは、送り元ごとに数えて絞る（#190 の `register_limiter`）。
///
/// 招待制のサーバ（ADR 0016 の 1-2）では、検証子の計算の**前**に、送り元ごとの無効なコードの回数と
/// コードが有効かを確かめ（合わなければ 403 `invite_invalid`）、ユーザーを挿入するのと同じ書き込みの
/// トランザクションでもう一度確かめて使用済みにする。メールアドレスの重複（409 `email_taken`）で
/// 戻したときは、コードも使われないまま残る。検証子の計算の枠のうち、登録が同時に使える数にも上限を
/// 置く（ログインのための枠を空けておく）。
pub async fn register(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<RegisterRequest>,
) -> ApiResult<Response> {
    ensure_signups_allowed(&state)?;
    // 送り元ごとに、同時の数と試みの数を、鍵の確かめの前で数える（#190）。登録は、ログインとは別の
    // 記録で、成功しても数える（ADR 0016 の 1-3）。
    let source_guard = state
        .register_limiter
        .begin(&source, state.settings.register_limits())?;
    let email = normalize_new_email(&req.email)?;
    let salt = decode_b64(&req.kdf.salt, "invalid_kdf_params")?;
    let client_cost = Argon2Cost {
        memory_kib: req.kdf.memory_kib,
        iterations: req.kdf.iterations,
        parallelism: req.kdf.parallelism,
    };
    // KDF のコストとソルトの長さは、サーバの既定（`Settings::default_client_kdf`）と同じものだけを
    // 受け付ける。`kdf-params` が存在しないアカウントに返す値と同じになり、応答の値から
    // アカウントの有無が分からない。
    if salt.len() != CLIENT_SALT_LEN || client_cost != state.settings.default_client_kdf {
        return Err(ApiError::BadRequest("invalid_kdf_params"));
    }
    // 別のプロセスが目標を上げていれば、このプロセスの目標は古い。目標と比べる前に確かめ、
    // 409（パラメータの取り直し）ではなく 503 `server_outdated` を返す。挿入のトランザクションでも
    // もう一度確かめる。
    ensure_layers_current(&state, &state.pool).await?;
    // 目標があれば最初から v2（世代 1）で作り、無ければ v1（世代 0）で作る（ADR 0012 の 7 節）。
    let master = match (&req.master_kdf, state.settings.kdf_target) {
        (None, None) => None,
        (Some(master), Some(_)) => Some((master.cost(), master.check_against_target(&state)?)),
        _ => return Err(ApiError::Conflict("kdf_target_changed")),
    };
    let auth_key = decode_auth_key(&req.auth_key)?;
    let invite_code = if state.settings.invite_only {
        let Some(code) = req.invite_code.as_ref() else {
            return Err(ApiError::Forbidden("invite_required"));
        };
        if !invites::verify(&state, &source, &state.pool, code, &email).await? {
            return Err(ApiError::Forbidden("invite_invalid"));
        }
        Some(code)
    } else {
        None
    };
    // 登録が同時に使える計算の枠（ログインのための枠を空けておく。ADR 0016 の 1-2）。空きが無ければ 503。
    let registration_permit = reserve_registration_slot(&state)?;
    let NewVerifier {
        verifier,
        verifier_salt,
        cost,
        added_layers,
    } = new_verifier(&state, auth_key, Some(source_guard), registration_permit).await?;
    // アカウントを外に示す ID（ADR 0016 の 3-3）。登録で作り、変えない。
    let public_id = random_bytes::<{ db::PUBLIC_ID_LEN }>()?;

    // 層の並びを確かめるのと挿入を、同じ書き込みのトランザクションで行う。目標を上げて層を足す
    // 処理（`db::pinned_verifier_layers`）と直列になり、古い並びの検証子を挿入しない。
    let mut tx = db::begin_write(&state.pool).await?;
    ensure_layers_current(&state, &mut *tx).await?;
    // 確かめたあとに使われた・取り消された・期限が切れたコードを通さない。
    if let Some(code) = invite_code
        && !invites::consume(&mut tx, code, &email).await?
    {
        return Err(ApiError::Forbidden("invite_invalid"));
    }
    // 消したアカウントの `id` を使い直さない（ADR 0016 の 2-3）。メールアドレスが重なって挿入に
    // 失敗したら、記録ごと巻き戻る。
    let user_id = db::next_user_id(&mut tx).await?;
    let result = sqlx::query(
        "INSERT INTO users (id, public_id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                            kdf_salt, verifier, verifier_salt, verifier_memory_kib,
                            verifier_iterations, verifier_parallelism, verifier_layers,
                            master_kdf_memory_kib, master_kdf_iterations, master_kdf_parallelism,
                            master_kdf_salt, master_key_generation, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(user_id)
    .bind(public_id.as_slice())
    .bind(&email)
    .bind(client_cost.memory_kib)
    .bind(client_cost.iterations)
    .bind(client_cost.parallelism)
    .bind(&salt)
    .bind(verifier.as_slice())
    .bind(&verifier_salt)
    .bind(cost.memory_kib)
    .bind(cost.iterations)
    .bind(cost.parallelism)
    .bind(added_layers)
    .bind(master.as_ref().map(|(c, _)| c.memory_kib))
    .bind(master.as_ref().map(|(c, _)| c.iterations))
    .bind(master.as_ref().map(|(c, _)| c.parallelism))
    .bind(master.as_ref().map(|(_, salt)| salt.clone()))
    .bind(i64::from(master.is_some()))
    .bind(now_ms())
    .execute(&mut *tx)
    .await;
    match result {
        Ok(_) => {
            tx.commit().await?;
            Ok((
                StatusCode::CREATED,
                Json(serde_json::json!({ "status": "registered" })),
            )
                .into_response())
        }
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            Err(ApiError::Conflict("email_taken"))
        }
        Err(e) => Err(e.into()),
    }
}

// ---------------------------------------------------------------------------
// GET /auth/registration-params
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct RegistrationParams {
    /// 新しく登録するときの第 2 段の目標のコスト。`null` なら v1（第 2 段なし）で登録する。
    pub master_kdf_target: Option<CostDto>,
}

/// 新しく登録するときの第 2 段の目標を返す（ADR 0012 の 3 節）。
///
/// サーバ全体で 1 つの値で、メールアドレスを受け取らないので、アカウントの有無とは関係が無い。
///
/// 招待制のサーバでは 403 `invite_required` を返す。クライアントは招待コードを聞き、
/// `POST /auth/registration-params` で確かめる（[`invites::check_registration`]）。
pub async fn registration_params(
    State(state): State<AppState>,
) -> ApiResult<Json<RegistrationParams>> {
    ensure_signups_allowed(&state)?;
    if state.settings.invite_only {
        return Err(ApiError::Forbidden("invite_required"));
    }
    Ok(Json(RegistrationParams {
        master_kdf_target: state.settings.kdf_target.map(CostDto::from),
    }))
}

/// 登録を閉じている（`SERK_SIGNUPS_ALLOWED=false`）なら、403 `registration_closed` で断る。
/// 鍵の検証（Argon2id）やメールアドレスの検査より前に断り、登録済みかどうかも答えない。
pub(crate) fn ensure_signups_allowed(state: &AppState) -> ApiResult<()> {
    if state.settings.signups_allowed {
        Ok(())
    } else {
        Err(ApiError::Forbidden("registration_closed"))
    }
}

// ---------------------------------------------------------------------------
// POST /auth/kdf-params
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct KdfParamsRequest {
    pub email: String,
}

/// ログイン前に KDF パラメータとソルトを返す。
///
/// 存在しないアカウントにも、サーバの秘密とメールアドレスから決まるダミーのソルトと既定の
/// パラメータを返す。同じメールアドレスには毎回同じ値を返すので、応答の違いでアカウントの
/// 有無を調べにくい（どちらの経路も DB を 1 回引くだけで、処理時間もほぼ同じ）。
pub async fn kdf_params(
    State(state): State<AppState>,
    ApiJson(req): ApiJson<KdfParamsRequest>,
) -> ApiResult<Json<KdfParamsDto>> {
    let email = normalize_email(&req.email)?;
    let row: Option<(u32, u32, u32, Vec<u8>)> = sqlx::query_as(
        "SELECT kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt
         FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&state.pool)
    .await?;
    let dto = match row {
        Some((memory_kib, iterations, parallelism, salt)) => KdfParamsDto {
            memory_kib,
            iterations,
            parallelism,
            salt: URL_SAFE_NO_PAD.encode(salt),
        },
        None => {
            let cost = state.settings.default_client_kdf;
            KdfParamsDto {
                memory_kib: cost.memory_kib,
                iterations: cost.iterations,
                parallelism: cost.parallelism,
                salt: URL_SAFE_NO_PAD.encode(dummy_salt(&state, &email)),
            }
        }
    };
    Ok(Json(dto))
}

fn dummy_salt(state: &AppState, email: &str) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(b"serk/v1/dummy-kdf-salt");
    hasher.update(state.server_secret.as_slice());
    hasher.update(email.as_bytes());
    hasher.finalize()[..CLIENT_SALT_LEN].to_vec()
}

// ---------------------------------------------------------------------------
// POST /auth/login
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginRequest {
    pub email: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub auth_key: Zeroizing<String>,
    #[serde(default)]
    pub device_name: String,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub session_id: String,
    pub token_type: &'static str,
    pub access_token: Zeroizing<String>,
    pub access_expires_at: i64,
    pub refresh_token: Zeroizing<String>,
    pub refresh_expires_at: i64,
}

#[derive(sqlx::FromRow)]
struct VerifierRow {
    id: i64,
    verifier: Vec<u8>,
    verifier_salt: Vec<u8>,
    verifier_layers: i64,
    auth_epoch: i64,
}

pub async fn login(
    State(state): State<AppState>,
    source: ClientSource,
    SecretJson(req): SecretJson<LoginRequest>,
) -> ApiResult<Response> {
    let email = normalize_email(&req.email)?;
    if let Some(left) = state.login_limiter.check(&email) {
        return Err(ApiError::TooManyRequests {
            retry_after_secs: left.as_secs() + 1,
        });
    }
    // 送り元ごとに、同時に鍵を確かめている数と失敗の数を、鍵の確かめの前で数える（#190）。1 つの
    // 送り元が鍵の確かめの枠（`kdf_slots`）を占めて、ほかの利用者のログインを 503 にしないため。
    let source_guard = state
        .source_limiter
        .begin(&source, state.settings.source_limits())?;
    let auth_key = decode_auth_key(&req.auth_key)?;
    // 層の並びの確認と検証子の読み出しを、同じ読み取りの断面で行う（間に別のプロセスが層を
    // 重ねても、古い並びで新しい検証子を照らさない）。
    let mut snapshot = state.pool.begin().await?;
    ensure_layers_current(&state, &mut *snapshot).await?;
    let row: Option<VerifierRow> = sqlx::query_as(
        "SELECT id, verifier, verifier_salt, verifier_layers, auth_epoch FROM users WHERE email = ?",
    )
    .bind(&email)
    .fetch_optional(&mut *snapshot)
    .await?;
    snapshot.commit().await?;

    // アカウントが無くても、記録した層の並びをすべて計算する。同じコストの Argon2id を同じ回数
    // 回すので、処理時間からアカウントの有無が分からない（ADR 0012 の 2-1）。全アカウントの層の数は
    // 起動のときにそろえてある。
    let (user_id, expected, salt, auth_epoch) = match row {
        Some(r) => {
            if usize::try_from(r.verifier_layers).ok() != Some(state.verifier_layers.len() - 1) {
                // 層を知らない旧い版のプロセスが、目標を上げたあとに登録した行。定期処理が層を
                // 重ねるまで、正しい Auth Key でも一致しない（ほかの失敗と同じ 401 にする）。
                tracing::warn!(
                    "検証子の層が足りないアカウントがあります（定期処理で層を重ねます）"
                );
            }
            (Some(r.id), r.verifier, r.verifier_salt, r.auth_epoch)
        }
        None => (None, vec![0u8; VERIFIER_LEN], dummy_salt(&state, &email), 0),
    };
    let actual = compute_verifier(&state, auth_key, salt, Some(source_guard.clone()), None).await?;
    let matches: bool = actual.as_slice().ct_eq(&expected).into();

    let Some(user_id) = user_id.filter(|_| matches) else {
        state.login_limiter.record_failure(
            &email,
            state.settings.login_max_failures,
            state.settings.login_lockout,
        );
        return Err(ApiError::Unauthorized);
    };
    // 鍵が合った。確かめる前に数えた送り元の失敗を戻す。
    source_guard.succeeded();
    let device_name = normalize_device_name(&req.device_name);

    // パスキーの有無の判定とセッションの作成を、同じ書き込みのトランザクションで行う。最初の
    // パスキーの登録（ほかのセッションを失効させる、ADR 0015 の 4）と並んでも、2 つ目の要素を
    // 確かめていないセッションを登録のあとに残さない。
    let mut tx = db::begin_write(&state.pool).await?;
    // 照らしたあと、発行の前にパスワードが変わっていれば（一括の失効のあとに古いパスワードの
    // セッションを作らない。ADR 0016 の 2-3）、ほかの失敗と同じ 401 にする。
    ensure_auth_epoch(&mut *tx, user_id, auth_epoch, ApiError::Unauthorized).await?;
    if crate::api::passkeys::passkey_count(&mut *tx, user_id).await? == 0 {
        let tokens = insert_session(
            &state,
            &mut *tx,
            user_id,
            &device_name,
            None,
            LoginInfo::AUTH_KEY,
        )
        .await?;
        tx.commit().await?;
        state.login_limiter.reset(&email);
        return Ok(SecretJsonResponse(tokens).into_response());
    }
    drop(tx);
    // パスキーを登録したアカウントは、トークンを出さずに保留中のログインを返す（202、ADR 0015 の
    // 2）。メールアドレスごとの失敗の記録は、2 つ目の要素を通ってトークンを出したときに消す。
    let pending =
        crate::api::login::start_pending_login(&state, user_id, auth_epoch, &device_name).await?;
    Ok((StatusCode::ACCEPTED, SecretJsonResponse(pending)).into_response())
}

/// 端末の名前の文字数の上限（Unicode のコードポイントで数える）。
pub const DEVICE_NAME_MAX_CHARS: usize = 100;

/// 端末の名前が空のときに使う名前。WebUI の表示（`web/src/lib/deviceName.ts`）と同じ文字列にする。
pub const DEFAULT_DEVICE_NAME: &str = "不明な端末";

/// 端末の名前を、保存して承認の画面に出せる形にそろえる（#221）。
///
/// 制御文字（Unicode の Cc）と書式文字（Cf。U+202E などの双方向の制御、ゼロ幅の文字）を取り除き、
/// 前後の空白を削り、[`DEVICE_NAME_MAX_CHARS`] 文字に切り、切ったあとの末尾の空白を削る。残りが空なら
/// [`DEFAULT_DEVICE_NAME`] にする。断らない（400 にしない）のは、古い CLI や拡張が送る名前でも
/// ログインを止めないため。WebUI の `normalizeDeviceName` と同じ規則にする。
pub fn normalize_device_name(raw: &str) -> String {
    let kept: String = raw
        .chars()
        .filter(|&c| !c.is_control() && !is_format_char(c))
        .collect();
    let cut: String = kept.trim().chars().take(DEVICE_NAME_MAX_CHARS).collect();
    let cut = cut.trim_end();
    if cut.is_empty() {
        DEFAULT_DEVICE_NAME.to_owned()
    } else {
        cut.to_owned()
    }
}

/// 普通のセッションを作り、トークンを返す。
///
/// `second_factor_at` は、2 つ目の要素を通って作るセッションなら、その時刻（ADR 0015 の 4）。
/// セッションをどう始めたか（ADR 0017 の 4・6。`sessions.login_method`・`login_credential_id`）。
#[derive(Debug, Clone, Copy)]
pub(crate) struct LoginInfo {
    /// `auth_key`（Auth Key で始めた）か `passkey_prf`（PRF のパスキーだけで始めた）。
    pub method: &'static str,
    /// 始めるときに確かめたパスキー（`webauthn_credentials.id`）。復旧コードで始めた・パスキーを
    /// 確かめていないなら `None`。
    pub credential_id: Option<i64>,
}

impl LoginInfo {
    pub(crate) fn recovery_key(credential_id: Option<i64>) -> Self {
        Self {
            method: "recovery_key",
            credential_id,
        }
    }

    pub(crate) const AUTH_KEY: Self = Self {
        method: "auth_key",
        credential_id: None,
    };

    /// Auth Key に加えて、パスキーで確かめて始めた。
    pub(crate) fn with_passkey(credential_id: i64) -> Self {
        Self {
            method: "auth_key",
            credential_id: Some(credential_id),
        }
    }

    /// WebUI のパスキー承認で始めた CLI のセッション。
    pub(crate) fn cli_approval(credential_id: i64) -> Self {
        Self {
            method: KIND_CLI_APPROVAL,
            credential_id: Some(credential_id),
        }
    }

    /// PRF のパスキーだけで始めた。
    pub(crate) fn passkey_prf(credential_id: i64) -> Self {
        Self {
            method: "passkey_prf",
            credential_id: Some(credential_id),
        }
    }
}

pub(crate) async fn insert_session<'e, E>(
    state: &AppState,
    executor: E,
    user_id: i64,
    device_name: &str,
    second_factor_at: Option<i64>,
    login: LoginInfo,
) -> ApiResult<TokenResponse>
where
    E: sqlx::Executor<'e, Database = sqlx::Sqlite>,
{
    let session_id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let tokens = issue_tokens(state, session_id.clone())?;
    let now = now_ms();
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_name, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at,
                               second_factor_at, login_method, login_credential_id, kind)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&session_id)
    .bind(user_id)
    .bind(device_name)
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(now)
    .bind(second_factor_at)
    .bind(login.method)
    .bind(login.credential_id)
    .bind(if login.method == KIND_CLI_APPROVAL {
        KIND_CLI_APPROVAL
    } else {
        KIND_FULL
    })
    .execute(executor)
    .await
    .map_err(second_factor_refused)?;
    Ok(tokens)
}

/// DB のトリガー `sessions_require_second_factor`（パスキーを登録したアカウントに、2 つ目の要素を
/// 確かめていないセッションを作らせない）に止められたら、409 `second_factor_required` にする。
/// クライアントはログインをやり直し、保留中のログイン（202）を受け取る。
fn second_factor_refused(err: sqlx::Error) -> ApiError {
    match &err {
        sqlx::Error::Database(db) if db.message().contains("second_factor_required") => {
            ApiError::Conflict("second_factor_required")
        }
        _ => ApiError::from(err),
    }
}

fn ttl_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

fn issue_tokens(state: &AppState, session_id: String) -> ApiResult<TokenResponse> {
    let now = now_ms();
    Ok(TokenResponse {
        session_id,
        token_type: "Bearer",
        access_token: new_token(ACCESS_TOKEN_PREFIX)?,
        access_expires_at: now.saturating_add(ttl_ms(state.settings.access_token_ttl)),
        refresh_token: new_token(REFRESH_TOKEN_PREFIX)?,
        refresh_expires_at: now.saturating_add(ttl_ms(state.settings.refresh_token_ttl)),
    })
}

// ---------------------------------------------------------------------------
// POST /auth/refresh
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RefreshRequest {
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub refresh_token: Zeroizing<String>,
}

/// リフレッシュの対象のセッションの行。
#[derive(sqlx::FromRow)]
struct RefreshSession {
    id: String,
    refresh_token_hash: Vec<u8>,
    refresh_expires_at: i64,
    pending_confirm_expires_at: Option<i64>,
}

/// リフレッシュトークンを使って、アクセストークンとリフレッシュトークンを取り替える。
///
/// 出されたトークンは、今のトークン、1 つ前、使用済みの順に照らす（ADR 0007 の 2-1）。
///
/// - 1 つ前のトークンは、新しい組が初めて使われるまで受け付け、もう一度発行する（応答が失われても
///   続けられるように）。先に渡した組は無効にするので、有効な組はいつも 1 つだけ
/// - 使用済みの古いトークンが再び使われたら、盗用とみなしてセッションごと失効させる
///
/// 同じセッションのトークンを入れ替える処理をほかに足すときは、`previous_refresh_token_hash` と
/// `previous_refresh_expires_at` を必ず NULL にする。残すと、入れ替える前のリフレッシュトークンで
/// 組を取り直せてしまう。
pub async fn refresh(
    State(state): State<AppState>,
    SecretJson(req): SecretJson<RefreshRequest>,
) -> ApiResult<SecretJsonResponse<TokenResponse>> {
    let presented = token_hash(&req.refresh_token);
    let mut tx = db::begin_write(&state.pool).await?;
    // 書き込みロックを待つあいだに期限が切れることがあるので、時刻はロックを取ってから読む。
    let now = now_ms();

    let mut session: Option<RefreshSession> = sqlx::query_as(
        "SELECT id, refresh_token_hash, refresh_expires_at, pending_confirm_expires_at
         FROM sessions
         WHERE refresh_token_hash = ? AND revoked_at IS NULL AND refresh_expires_at > ?",
    )
    .bind(&presented)
    .bind(now)
    .fetch_optional(&mut *tx)
    .await?;
    let reissue = session.is_none();
    if reissue {
        session = sqlx::query_as(
            "SELECT id, refresh_token_hash, refresh_expires_at, pending_confirm_expires_at
             FROM sessions
             WHERE previous_refresh_token_hash = ? AND previous_refresh_expires_at > ?
               AND revoked_at IS NULL AND refresh_expires_at > ?",
        )
        .bind(&presented)
        .bind(now)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
    }

    let Some(RefreshSession {
        id: session_id,
        refresh_token_hash: replaced_hash,
        refresh_expires_at: replaced_expires_at,
        pending_confirm_expires_at: pending_confirm,
    }) = session
    else {
        let revoked: Option<(String, i64)> = sqlx::query_as(
            "SELECT revoked_reason, revoked_at FROM sessions
             WHERE revoked_reason IS NOT NULL AND revoked_at IS NOT NULL
               AND (refresh_token_hash = ? OR id = (
                 SELECT session_id FROM used_refresh_tokens WHERE token_hash = ? AND expires_at > ?))",
        )
        .bind(&presented)
        .bind(&presented)
        .bind(now)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((reason, at)) = revoked {
            return Err(ApiError::SessionRevoked { reason, at });
        }
        // ローテーション済みのトークン（何世代前でも、有効期限内なら記録がある）。
        let reused = sqlx::query(
            "UPDATE sessions SET revoked_at = ?
             WHERE revoked_at IS NULL AND id = (
                 SELECT session_id FROM used_refresh_tokens
                 WHERE token_hash = ? AND expires_at > ?)",
        )
        .bind(now)
        .bind(&presented)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        if reused.rows_affected() > 0 {
            tracing::warn!(
                "使用済みのリフレッシュトークンが提示されたため、セッションを失効させました"
            );
        }
        return Err(ApiError::Unauthorized);
    };

    // 範囲の変更で発行したセッションは、最初の要求（リフレッシュも含む）で確定する（ADR 0014 の
    // 9-4・9-5 の #36）。断ったときも、新しいセッションを失効させた結果を残してから返す。
    if pending_confirm.is_some()
        && let Err(err) = confirm_pending_extension_session(&mut tx, &session_id, now).await
    {
        if matches!(err, ApiError::Unauthorized) {
            tx.commit().await?;
        }
        return Err(err);
    }

    let tokens = issue_tokens(&state, session_id.clone())?;
    // 置き換えるのは、いつも今のリフレッシュトークン。発行し直しなら、先に渡した組のもの。
    sqlx::query(
        "INSERT INTO used_refresh_tokens (token_hash, session_id, expires_at) VALUES (?, ?, ?)",
    )
    .bind(&replaced_hash)
    .bind(&session_id)
    .bind(replaced_expires_at)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "UPDATE sessions
         SET access_token_hash = ?, access_expires_at = ?, refresh_token_hash = ?,
             refresh_expires_at = ?, last_used_at = ?
         WHERE id = ?",
    )
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(&session_id)
    .execute(&mut *tx)
    .await?;
    // 発行し直しでは、1 つ前を変えない（続けて応答が失われても、同じトークンで取り直せる）。
    if !reissue {
        sqlx::query(
            "UPDATE sessions
             SET previous_refresh_token_hash = ?, previous_refresh_expires_at = ?
             WHERE id = ?",
        )
        .bind(&replaced_hash)
        .bind(replaced_expires_at)
        .bind(&session_id)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    if reissue {
        tracing::info!(
            "新しいトークンが使われないまま 1 つ前のリフレッシュトークンが提示されたため、発行し直しました"
        );
    }
    Ok(SecretJsonResponse(tokens))
}

// ---------------------------------------------------------------------------
// POST /auth/extension-sessions
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ExtensionSessionRequest {
    /// 範囲にする Vault の ID（1 件以上、[`MAX_SCOPE_VAULTS`] 件まで。重なりは 1 件にまとめる）。
    pub vault_ids: Vec<String>,
    #[serde(default)]
    pub device_name: String,
    /// 置き換える古い拡張用のセッションの ID。指定すると、発行と同じトランザクションで失効させる。
    #[serde(default)]
    pub replaces: Option<String>,
}

/// 拡張用のセッションを発行する（ADR 0014 の 2）。
///
/// 普通のセッションのアクセストークンで呼ぶ（拡張用のセッションからは、範囲の照合で 403）。
/// 範囲は、いまある自分の Vault の ID と、その `generation` で記録する。どれかが無ければ 404 で、
/// 何も発行しない。
///
/// `replaces` を付けると、そのセッションを同じトランザクションで失効させる。応答が 201 なら、
/// `replaces` のセッションはもう使えない（既に失効していた・定期処理で消えていた場合も同じ）。
/// 自分の普通のセッションを指していれば 400 `not_extension_session` で、何も変えない。
/// 他人のセッションの ID は、無いものと同じに扱う（何も変えない）。
pub async fn issue_extension_session(
    State(state): State<AppState>,
    user: AuthUser,
    ApiJson(req): ApiJson<ExtensionSessionRequest>,
) -> ApiResult<(StatusCode, SecretJsonResponse<TokenResponse>)> {
    if user.scope.is_some() || user.cli_approval {
        return Err(ApiError::Forbidden("out_of_scope"));
    }
    let mut vault_ids = req.vault_ids;
    for id in &vault_ids {
        validate_id(id)?;
    }
    vault_ids.sort();
    vault_ids.dedup();
    if vault_ids.is_empty() || vault_ids.len() > MAX_SCOPE_VAULTS {
        return Err(ApiError::BadRequest("invalid_vault_ids"));
    }
    if let Some(old) = &req.replaces
        && (old.is_empty() || old.len() > 128)
    {
        return Err(ApiError::BadRequest("invalid_session_id"));
    }

    let session_id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let tokens = issue_tokens(&state, session_id.clone())?;
    let device_name = normalize_device_name(&req.device_name);

    let mut tx = db::begin_write(&state.pool).await?;
    let now = now_ms();
    // 認証のあとに親のセッションが失効していれば（最初のパスキーの登録でほかのセッションを
    // 失効させたときなど、ADR 0015 の 4）、拡張用のセッションを作らない。
    let parent_alive: Option<i64> = sqlx::query_scalar(
        "SELECT 1 FROM sessions WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(&user.session_id)
    .bind(user.user_id)
    .fetch_optional(&mut *tx)
    .await?;
    if parent_alive.is_none() {
        return Err(ApiError::Unauthorized);
    }
    let mut scope = Vec::with_capacity(vault_ids.len());
    for id in vault_ids {
        let generation: i64 =
            sqlx::query_scalar("SELECT generation FROM vaults WHERE user_id = ? AND id = ?")
                .bind(user.user_id)
                .bind(&id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(ApiError::NotFound)?;
        scope.push((id, generation));
    }
    if let Some(old) = &req.replaces {
        let kind: Option<String> =
            sqlx::query_scalar("SELECT kind FROM sessions WHERE id = ? AND user_id = ?")
                .bind(old)
                .bind(user.user_id)
                .fetch_optional(&mut *tx)
                .await?;
        match kind.as_deref() {
            Some(KIND_EXTENSION) => {
                sqlx::query(
                    "UPDATE sessions SET revoked_at = ?
                     WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
                )
                .bind(now)
                .bind(old)
                .bind(user.user_id)
                .execute(&mut *tx)
                .await?;
            }
            Some(_) => return Err(ApiError::BadRequest("not_extension_session")),
            None => {}
        }
    }
    // 元のセッションを始めたパスキーを写す（そのパスキーを消したら、拡張用のセッションも失効させる。
    // ADR 0017 の 4）。
    sqlx::query(
        "INSERT INTO sessions (id, user_id, device_name, kind, access_token_hash, access_expires_at,
                               refresh_token_hash, refresh_expires_at, created_at, last_used_at,
                               login_credential_id)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, login_credential_id FROM sessions WHERE id = ?",
    )
    .bind(&session_id)
    .bind(user.user_id)
    .bind(device_name)
    .bind(KIND_EXTENSION)
    .bind(token_hash(&tokens.access_token))
    .bind(tokens.access_expires_at)
    .bind(token_hash(&tokens.refresh_token))
    .bind(tokens.refresh_expires_at)
    .bind(now)
    .bind(now)
    .bind(&user.session_id)
    .execute(&mut *tx)
    .await?;
    for (vault_id, generation) in &scope {
        sqlx::query(
            "INSERT INTO session_vault_scopes (session_id, vault_id, generation) VALUES (?, ?, ?)",
        )
        .bind(&session_id)
        .bind(vault_id)
        .bind(generation)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok((StatusCode::CREATED, SecretJsonResponse(tokens)))
}

// ---------------------------------------------------------------------------
// ログアウトと端末の失効
// ---------------------------------------------------------------------------

/// いま使っている端末のセッションを失効させる。
pub async fn logout(State(state): State<AppState>, user: AuthUser) -> ApiResult<StatusCode> {
    revoke(&state.pool, user.user_id, &user.session_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, sqlx::FromRow)]
pub struct SessionInfo {
    pub id: String,
    pub device_name: String,
    /// `full`（普通のセッション）か `extension`（拡張用のセッション）。
    pub kind: String,
    pub created_at: i64,
    pub last_used_at: i64,
    /// `auth_key`（Auth Key で始めた）か `passkey_prf`（PRF のパスキーだけで始めた。ADR 0017 の 4）。
    pub login_method: String,
    /// 始めるときに確かめたパスキー（`webauthn_credentials.id`）。無ければ `null`。
    pub login_credential_id: Option<i64>,
    #[sqlx(skip)]
    pub current: bool,
}

/// 有効なセッション（端末）の一覧。
pub async fn list_sessions(
    State(state): State<AppState>,
    user: AuthUser,
) -> ApiResult<Json<serde_json::Value>> {
    let mut sessions: Vec<SessionInfo> = sqlx::query_as(
        "SELECT id, device_name, kind, created_at, last_used_at, login_method, login_credential_id
         FROM sessions
         WHERE user_id = ? AND revoked_at IS NULL AND refresh_expires_at > ?
         ORDER BY created_at",
    )
    .bind(user.user_id)
    .bind(now_ms())
    .fetch_all(&state.pool)
    .await?;
    for s in &mut sessions {
        s.current = s.id == user.session_id;
    }
    Ok(Json(serde_json::json!({ "sessions": sessions })))
}

/// 指定した端末のセッションを失効させる。他人のセッションは 404。
pub async fn revoke_session(
    State(state): State<AppState>,
    user: AuthUser,
    Path(session_id): Path<String>,
) -> ApiResult<StatusCode> {
    let mut tx = user.begin_write(&state).await?;
    if user.cli_approval && user.session_id != session_id {
        crate::api::passkeys::ensure_session(&state, &mut *tx, &user, true).await?;
    }
    if !revoke(&mut *tx, user.user_id, &session_id).await? {
        return Err(ApiError::NotFound);
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Sqlite>,
    user_id: i64,
    session_id: &str,
) -> ApiResult<bool> {
    let res = sqlx::query(
        "UPDATE sessions SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at IS NULL",
    )
    .bind(now_ms())
    .bind(session_id)
    .bind(user_id)
    .execute(executor)
    .await?;
    Ok(res.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 端末の名前から制御文字と書式文字を取り除き、空白を削って 100 文字に切る（#221）。
    #[test]
    fn device_names_are_normalized() {
        // 文字の並びを逆に見せる U+202E とゼロ幅の文字を取り除く。
        assert_eq!(normalize_device_name("my\u{202E}gpj.exe"), "mygpj.exe");
        assert_eq!(
            normalize_device_name("lap\u{200B}top\u{FEFF}\u{2066}"),
            "laptop"
        );
        // 改行やタブ（Cc）も取り除く。
        assert_eq!(normalize_device_name("a\nb\tc\u{7F}\u{85}"), "abc");
        // 前後の空白を削る。取り除いたあとに残った空白も削る。
        assert_eq!(
            normalize_device_name("  \u{200B} serk-cli (host) \u{3000}"),
            "serk-cli (host)"
        );
        // 空や、取り除くと空になる名前は、既定の名前にする。
        assert_eq!(normalize_device_name(""), DEFAULT_DEVICE_NAME);
        assert_eq!(
            normalize_device_name(" \u{202E}\u{200D}\n "),
            DEFAULT_DEVICE_NAME
        );
        // 100 文字（コードポイント）に切り、切ったあとの末尾の空白を削る。
        let long = format!("{} {}", "あ".repeat(99), "い".repeat(10));
        assert_eq!(normalize_device_name(&long), "あ".repeat(99));
        let emoji = "😀".repeat(150);
        assert_eq!(
            normalize_device_name(&emoji).chars().count(),
            DEVICE_NAME_MAX_CHARS
        );
        // 取り除くのは切る前なので、書式文字で 100 文字を埋めても名前は残る。
        let padded = format!("{}name", "\u{200B}".repeat(200));
        assert_eq!(normalize_device_name(&padded), "name");
        // 絵文字の結合（ZWJ は Cf）は崩れるが、文字そのものは残す。
        assert_eq!(normalize_device_name("👩\u{200D}💻"), "👩💻");
    }

    /// DB のトリガーに止められたセッションの作成は、409 `second_factor_required` にする。
    #[tokio::test]
    async fn sessions_refused_by_the_trigger_become_409() {
        let pool = db::connect_in_memory().await.unwrap();
        sqlx::query(
            "INSERT INTO users (email, kdf_memory_kib, kdf_iterations, kdf_parallelism, kdf_salt,
                                verifier, verifier_salt, verifier_memory_kib, verifier_iterations,
                                verifier_parallelism, created_at)
             VALUES ('x@example.com', 64, 1, 1, zeroblob(16), zeroblob(32), zeroblob(16), 64, 1, 1, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
             VALUES (1, x'01', '{}', 'k', 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let err = sqlx::query(
            "INSERT INTO sessions (id, user_id, access_token_hash, access_expires_at,
                                   refresh_token_hash, refresh_expires_at, created_at, last_used_at)
             VALUES ('s', 1, x'01', 0, x'02', 0, 0, 0)",
        )
        .execute(&pool)
        .await
        .unwrap_err();
        assert!(matches!(
            second_factor_refused(err),
            ApiError::Conflict("second_factor_required")
        ));
    }

    /// 認証の鍵の世代と、セッションで認証した書き込みの確かめ（ADR 0016 の 2-3）。要求の初めの認証の
    /// あとに失効した・パスワードが変わった場合は、HTTP では並べられないので、ここで直接確かめる。
    #[tokio::test]
    async fn writes_and_issuance_recheck_after_authentication() {
        let pool = db::connect_in_memory().await.unwrap();
        let state = AppState::new(pool.clone(), crate::config::Settings::for_tests())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                                kdf_salt, verifier, verifier_salt, verifier_memory_kib,
                                verifier_iterations, verifier_parallelism, created_at)
             VALUES (7, 'a@example.com', 8, 1, 1, x'00', x'00', x'00', 8, 1, 1, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let tokens = insert_session(&state, &pool, 7, "test", None, LoginInfo::AUTH_KEY)
            .await
            .unwrap();
        let user = AuthUser {
            user_id: 7,
            session_id: tokens.session_id.clone(),
            scope: None,
            cli_approval: false,
            extension_approval: false,
        };

        // 照らしたときの世代のままなら通り、変わっていれば渡したエラーで断る。
        ensure_auth_epoch(&pool, 7, 0, ApiError::Unauthorized)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET auth_epoch = 1")
            .execute(&pool)
            .await
            .unwrap();
        let err = ensure_auth_epoch(&pool, 7, 0, ApiError::Conflict("credentials_changed"))
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Conflict("credentials_changed")));

        // 書き込みは、認証のあとにセッションが失効していれば断る。
        drop(user.begin_write(&state).await.unwrap());
        sqlx::query("UPDATE sessions SET revoked_at = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            user.begin_write(&state).await,
            Err(ApiError::Unauthorized)
        ));
    }

    /// リフレッシュを直接呼ぶ。
    async fn refresh_tokens(state: &AppState, tokens: &TokenResponse) -> ApiResult<TokenResponse> {
        let req = RefreshRequest {
            refresh_token: tokens.refresh_token.clone(),
        };
        refresh(State(state.clone()), SecretJson(req))
            .await
            .map(|res| res.0)
    }

    /// 発行し直しと、新しいアクセストークンの最初の要求の順番（ADR 0007 の 2-1）。行を読んでから書き込みの
    /// ロックを取るまでのあいだに割り込む順番は、HTTP では決められないので、ここで直接確かめる。
    #[tokio::test]
    async fn the_first_request_rereads_the_session_after_taking_the_write_lock() {
        let pool = db::connect_in_memory().await.unwrap();
        let state = AppState::new(pool.clone(), crate::config::Settings::for_tests())
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO users (id, email, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                                kdf_salt, verifier, verifier_salt, verifier_memory_kib,
                                verifier_iterations, verifier_parallelism, created_at)
             VALUES (7, 'a@example.com', 8, 1, 1, x'00', x'00', x'00', 8, 1, 1, 0)",
        )
        .execute(&pool)
        .await
        .unwrap();
        let t1 = insert_session(&state, &pool, 7, "test", None, LoginInfo::AUTH_KEY)
            .await
            .unwrap();
        let has_previous = async |hash: &[u8]| {
            find_access_session(&pool, hash)
                .await
                .map(|s| s.has_previous_refresh_token)
        };

        // 発行し直しが先：最初の要求が行を読んだあとに発行し直されたら、前の組のアクセストークンは 401。
        // 新しい組の「1 つ前」も消さない。
        let t2 = refresh_tokens(&state, &t1).await.unwrap();
        let t2_access = token_hash(&t2.access_token);
        assert!(has_previous(&t2_access).await.unwrap());
        let t3 = refresh_tokens(&state, &t1).await.unwrap();
        let t3_access = token_hash(&t3.access_token);
        assert!(matches!(
            clear_previous_refresh_token(&pool, &t2_access).await,
            Err(ApiError::Unauthorized)
        ));
        assert!(has_previous(&t3_access).await.unwrap());

        // 最初の要求が先：同じ行を読んで並んだ要求は、2 つ目から消すものが無くても、どれも通る。
        for _ in 0..3 {
            let session = clear_previous_refresh_token(&pool, &t3_access)
                .await
                .unwrap();
            assert_eq!(session.id, t1.session_id);
        }
        assert!(!has_previous(&t3_access).await.unwrap());
        // そのあとの古いリフレッシュトークンは、発行し直さずに失効させる。
        assert!(matches!(
            refresh_tokens(&state, &t1).await,
            Err(ApiError::Unauthorized)
        ));
        assert!(matches!(
            clear_previous_refresh_token(&pool, &t3_access).await,
            Err(ApiError::Unauthorized)
        ));
    }

    #[test]
    fn new_emails_are_checked_strictly() {
        assert_eq!(
            normalize_new_email("  Alice@Example.COM ").ok().as_deref(),
            Some("alice@example.com")
        );
        for bad in [
            "a\u{1b}[31m@example.com",
            "a\u{0}b@example.com",
            "a\u{202e}b@example.com",
            "a\u{61c}b@example.com",
            "a\u{e0041}b@example.com",
            "a@b@example.com",
            "a@example..com",
            "a@.example.com",
        ] {
            assert!(normalize_new_email(bad).is_err(), "{bad:?}");
            // 登録済みのアカウントを引く正規化は、前のまま通す（ログインできなくしない）。
            assert!(normalize_email(bad).is_ok(), "{bad:?}");
        }
    }

    #[test]
    fn normalize_email_lowercases_and_validates() {
        assert_eq!(
            normalize_email("  Alice@Example.COM ").ok().as_deref(),
            Some("alice@example.com")
        );
        for bad in ["", "alice", "@example.com", "alice@", "a b@example.com"] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn limiter_locks_after_max_failures_and_resets() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_secs(60);
        for _ in 0..2 {
            limiter.record_failure("a@example.com", 3, lockout);
        }
        assert!(limiter.check("a@example.com").is_none());
        limiter.record_failure("a@example.com", 3, lockout);
        assert!(limiter.check("a@example.com").is_some());
        assert!(limiter.check("b@example.com").is_none());
        limiter.reset("a@example.com");
        assert!(limiter.check("a@example.com").is_none());
    }

    #[test]
    fn limiter_keeps_counts_when_full_and_stays_bounded() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_secs(60);
        let cap = 3;
        // ロック直前の記録。
        limiter.record_failure_with_capacity("victim@example.com", 3, lockout, cap);
        limiter.record_failure_with_capacity("victim@example.com", 3, lockout, cap);
        // 別のメールアドレスで記録を満杯にし、さらに新しいメールアドレスで試す。
        for i in 0..10 {
            limiter.record_failure_with_capacity(&format!("x{i}@example.com"), 3, lockout, cap);
        }
        let entries = limiter.state.lock().unwrap().entries.len();
        assert!(entries <= cap, "{entries}");
        // 記録の無いメールアドレスを、満杯でもまとめて止めない（#190）。
        assert!(limiter.check("new@example.com").is_none());
        // 消すのは最後の失敗が古い記録から。
        limiter.record_failure_with_capacity("a@example.com", 3, lockout, cap);
        limiter.record_failure_with_capacity("a@example.com", 3, lockout, cap);
        limiter.record_failure_with_capacity("a@example.com", 3, lockout, cap);
        assert!(limiter.check("a@example.com").is_some());
        for i in 10..20 {
            limiter.record_failure_with_capacity(&format!("x{i}@example.com"), 3, lockout, cap);
        }
        // ロック中の記録は、ロックされていない記録より後に消す。
        assert!(limiter.check("a@example.com").is_some());
    }

    #[test]
    fn limiter_drops_expired_records_first() {
        let limiter = LoginLimiter::default();
        let lockout = Duration::from_millis(1);
        limiter.record_failure_with_capacity("old@example.com", 3, lockout, 1);
        std::thread::sleep(Duration::from_millis(5));
        limiter.record_failure_with_capacity("new@example.com", 3, lockout, 1);
        let state = limiter.state.lock().unwrap();
        assert!(state.entries.contains_key("new@example.com"));
        assert!(!state.entries.contains_key("old@example.com"));
    }
}
