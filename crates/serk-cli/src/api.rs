//! `serk-server` の HTTP API（`/api/v1`）のクライアント。
//!
//! - 認証：`kdf-params` → `login`（Auth Key を base64url で送る）→ アクセストークン
//! - アクセストークンが切れていたら（401）、リフレッシュトークンで取り替えてから 1 回だけやり直す。
//!   リフレッシュトークンは毎回ローテーションされるので、新しいほうだけを保存する
//! - 秘密を含む本文（Auth Key、トークン）は、ドロップ時にゼロ化するバッファで作る。HTTP の
//!   ライブラリ（ureq）の内部のバッファまではゼロ化できない（best-effort）
//! - エラーの文には、サーバの応答の `error` のコードと状態コードだけを入れる

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::state::{
    AccountEncryptionState, CachedItem, CachedVault, KdfDto, MasterKdfDto, Session, VaultWrapping,
};

/// 応答の本文の上限（暗号文の上限 1.5 MiB を何件も含む同期のページのため、大きめに取る）。
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;

/// 全件の取り直しの続きのトークンを送るヘッダー。
pub const CONTINUATION_HEADER: &str = "X-Serk-Sync-Continuation";

/// API の失敗。
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("サーバに接続できません（{server}）: {reason}")]
    Connect { server: String, reason: String },
    #[error("サーバがエラーを返しました（HTTP {status}、{code}）")]
    Status {
        status: u16,
        code: String,
        /// 409 の `current_version`。
        current_version: Option<i64>,
    },
    #[error("サーバの応答の形式が不正です（{0}）")]
    Malformed(&'static str),
    #[error("セッションが切れました。`serk login` でログインし直してください")]
    SessionExpired,
    /// サーバがセッションを失効させた理由と時刻（401 `session_revoked`、ADR 0018 の 6）。
    #[error("セッションが切れました。`serk login` でログインし直してください")]
    SessionRevoked { reason: RevokedReason, at: i64 },
    #[error("このデバイスのセッションのファイルを更新できません: {0}")]
    Local(String),
    #[error(
        "サーバが、手元で見たバージョンより古いバージョンのアイテムを返しました（Vault {vault_id} のアイテム {item_id}、\
         手元はバージョン {known}、受け取ったのはバージョン {received}）。巻き戻しの疑いがあるので、同期を止めました"
    )]
    RolledBack {
        vault_id: String,
        item_id: String,
        known: i64,
        received: i64,
    },
    #[error("同期が決まった時間で終わりませんでした")]
    Deadline,
    #[error(
        "サーバが全件の再取得を {0} 回続けて拒否したので、同期を止めました。しばらくしてから `serk sync` をやり直してください"
    )]
    ResyncLimit(usize),
    #[error(
        "サーバが、手元で確認した世代より古い Vault Key を返しました（Vault {vault_id}、\
         手元は世代 {known}、受け取ったのは世代 {received}）。鍵の巻き戻しの疑いがあるので、同期を止めました"
    )]
    KeyRolledBack {
        vault_id: String,
        known: i64,
        received: i64,
    },
}

/// セッションの保存先。トークンの更新を、同じ状態のフォルダを使うプロセスのあいだで直列にする。
///
/// リフレッシュトークンは 1 回ごとに取り替えられ、新しい組が使われたあとに前のものを出すと、サーバは
/// セッションごと失効させる（ADR 0007 の 2-1）。2 つのプロセスが同じトークンで同時に更新すると、後のほうが正しいセッションまで
/// 失効させてしまうので、ロックの中でセッションを読み直し、ほかのプロセスが更新済みならそれを使う。
pub trait SessionStore {
    /// プロセス間のロックを取る。戻り値を捨てると外れる。
    fn lock_session(&self) -> Result<Box<dyn std::any::Any>, String>;
    fn load_session(&self) -> Result<Option<Session>, String>;
    fn save_session(&self, session: &Session) -> Result<(), String>;
}

impl ApiError {
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Status { code, .. } => Some(code),
            _ => None,
        }
    }
}

pub type ApiResult<T> = Result<T, ApiError>;

/// セッションを失効させた理由（401 `session_revoked` の `reason`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokedReason {
    /// 復旧キーでマスターパスワードが再設定された（ADR 0018 の 5）。
    Recovery,
    /// マスターパスワードが変更された（ADR 0016 の 2-4）。
    PasswordChanged,
}

/// 時刻（ミリ秒）として受け付ける上限（JavaScript の `Date` の範囲。WebUI と同じ）。
pub(crate) const MAX_TIME_MS: i64 = 8_640_000_000_000_000;

/// サーバの応答の ID を読む。ID は画面の案内やコマンドの例にそのまま入り、利用者や AI エージェントが読んで
/// 実行するので、[`crate::state::is_server_id`] の形でなければ、応答ごと断る。
///
/// ID を持つ応答の型は、すべてここを通す。
fn server_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let id = String::deserialize(de)?;
    checked_id::<D::Error>(&id)?;
    Ok(id)
}

fn optional_server_id<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<String>, D::Error> {
    let id = Option::<String>::deserialize(de)?;
    id.as_deref().map(checked_id::<D::Error>).transpose()?;
    Ok(id)
}

fn server_ids<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Vec<String>, D::Error> {
    let ids = Vec::<String>::deserialize(de)?;
    ids.iter().try_for_each(|id| checked_id::<D::Error>(id))?;
    Ok(ids)
}

fn checked_id<E: serde::de::Error>(id: &str) -> Result<(), E> {
    if crate::state::is_server_id(id) {
        Ok(())
    } else {
        // 値は文に入れない。
        Err(E::custom("invalid ID"))
    }
}

/// 画面に出す文字列（メールアドレス）を読む。制御文字があれば、応答ごと断る。
fn server_text<'de, D: serde::Deserializer<'de>>(de: D) -> Result<String, D::Error> {
    let text = String::deserialize(de)?;
    if text.chars().any(char::is_control) {
        return Err(serde::de::Error::custom("control character"));
    }
    Ok(text)
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultDto {
    #[serde(deserialize_with = "server_id")]
    pub id: String,
    pub encrypted_metadata: String,
    pub wrapped_key: String,
    pub generation: i64,
    /// 鍵の世代（ラップ済み鍵の AAD に入っている値。ADR 0013）。
    pub key_epoch: i64,
    pub version: i64,
    pub sync_cursor: i64,
    /// 版 2：Vault Key をラップした Account Key の ID（ADR 0019 の 1）。版 1 と、この欄を知らないサーバは返さない。
    #[serde(default, deserialize_with = "optional_server_id")]
    pub account_key_id: Option<String>,
    #[serde(flatten)]
    pub wrapping: VaultWrapping,
}

impl From<VaultDto> for CachedVault {
    fn from(v: VaultDto) -> Self {
        Self {
            id: v.id,
            encrypted_metadata: v.encrypted_metadata,
            wrapped_key: v.wrapped_key,
            generation: v.generation,
            key_epoch: v.key_epoch,
            version: v.version,
            sync_cursor: v.sync_cursor,
            account_key_id: v.account_key_id,
            wrapping: v.wrapping,
            account_encryption: None,
            creator_registry: None,
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct VaultCreationCapabilities {
    pub public_key_wrap: bool,
    pub receipt_public_key: String,
    /// 署名鍵の状態を運ぶ新用途をサーバと WebUI が扱えるか（古いサーバには無い）。
    #[serde(default)]
    pub creator_key_states: bool,
}

/// 保留中の Vault Key のローテーション（ADR 0013）。
#[derive(Debug, Clone, Deserialize)]
pub struct RotationDto {
    /// このローテーションの ID（一時保存と切り替えのリクエストに入れる）。
    #[serde(deserialize_with = "server_id")]
    pub rotation_id: String,
    /// 切り替えたあとの鍵の世代。
    pub key_epoch: i64,
    pub wrapped_key: String,
    pub encrypted_metadata: String,
    /// 始めたときの Vault の `version`。
    pub base_version: i64,
    /// 新しい鍵で暗号化し直した暗号文が、まだそろっていないアイテムの ID。
    #[serde(deserialize_with = "server_ids")]
    pub missing: Vec<String>,
}

/// 新しい鍵で暗号化し直したかけら（現行のアイテムか、履歴の 1 つ）。
#[derive(Debug, Clone, Serialize)]
pub struct RotationPiece {
    pub id: String,
    /// 暗号化し直したときのアイテムの `version`。
    pub version: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_number: Option<i64>,
    pub encrypted_payload: String,
}

/// 1 回のリクエストの本文の上限（サーバの上限 3 MiB + 16 KiB より小さくする）。
pub const ROTATION_BODY_LIMIT: usize = 3 * 1024 * 1024;

/// ローテーションのかけらを、リクエストの JSON 本文のバイト数で分ける（ADR 0013）。
///
/// 暗号文の長さだけで分けると、小さなアイテムや履歴が多い Vault では、ID・版番号・JSON の
/// キーの分だけ本文がサーバの上限を超え、同じまとまりで 413 になり続ける。
pub struct RotationBatcher {
    limit: usize,
    /// かけらの無い本文（`{"rotation_id": ..., "pieces": []}`）のバイト数。
    base: usize,
    pieces: Vec<RotationPiece>,
    bytes: usize,
}

impl RotationBatcher {
    pub fn new(rotation_id: &str, limit: usize) -> ApiResult<Self> {
        let base =
            serde_json::to_vec(&serde_json::json!({ "rotation_id": rotation_id, "pieces": [] }))
                .map_err(|_| ApiError::Malformed("rotation"))?
                .len();
        Ok(Self {
            limit,
            base,
            pieces: Vec::new(),
            bytes: 0,
        })
    }

    /// かけらを足す。足すと上限を超えるなら、それまでのまとまりを返す（呼び出し側が送る）。
    pub fn push(&mut self, piece: RotationPiece) -> ApiResult<Option<Vec<RotationPiece>>> {
        let size = serde_json::to_vec(&piece)
            .map_err(|_| ApiError::Malformed("rotation"))?
            .len();
        let comma = usize::from(!self.pieces.is_empty());
        let full = if !self.pieces.is_empty() && self.base + self.bytes + comma + size > self.limit
        {
            self.bytes = 0;
            Some(std::mem::take(&mut self.pieces))
        } else {
            None
        };
        self.bytes += size + usize::from(!self.pieces.is_empty());
        self.pieces.push(piece);
        Ok(full)
    }

    /// 残りのまとまり。
    pub fn finish(&mut self) -> Option<Vec<RotationPiece>> {
        self.bytes = 0;
        (!self.pieces.is_empty()).then(|| std::mem::take(&mut self.pieces))
    }
}

#[derive(Deserialize)]
struct StageResult {
    #[serde(deserialize_with = "server_ids")]
    stale: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ItemDto {
    #[serde(deserialize_with = "server_id")]
    pub id: String,
    #[serde(deserialize_with = "server_id")]
    pub vault_id: String,
    pub encrypted_payload: String,
    pub version: i64,
    /// 中身の版番号（AAD に入っている番号）。
    pub revision: i64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default)]
    pub deleted_at: Option<i64>,
}

impl From<ItemDto> for CachedItem {
    fn from(i: ItemDto) -> Self {
        Self {
            id: i.id,
            vault_id: i.vault_id,
            encrypted_payload: i.encrypted_payload,
            version: i.version,
            revision: i.revision,
            created_at: i.created_at,
            updated_at: i.updated_at,
            deleted_at: i.deleted_at,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeletedDto {
    #[serde(deserialize_with = "server_id")]
    pub vault_id: String,
    #[serde(default, deserialize_with = "optional_server_id")]
    pub item_id: Option<String>,
    /// 削除したときの同期の変更番号。
    pub change_seq: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SyncPage {
    pub cursor: i64,
    pub has_more: bool,
    /// このページを読んだときの Master Key の世代（ADR 0012）。第 2 段を知らないサーバは返さない。
    #[serde(default)]
    pub master_key_generation: Option<i64>,
    /// 全件の取り直しの続きのトークン。続きのページで `cursor` とともに送る。
    #[serde(default)]
    pub continuation: Option<String>,
    #[serde(default)]
    pub vaults: Vec<VaultDto>,
    #[serde(default)]
    pub items: Vec<ItemDto>,
    #[serde(default)]
    pub deleted: Vec<DeletedDto>,
}

/// Argon2id のコスト（ソルトを除く）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CostDto {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl CostDto {
    pub fn cost(&self) -> serk_core::KdfCost {
        serk_core::KdfCost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }
}

/// `GET /account/master-kdf` の応答（ADR 0012 の 3 節）。
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MasterKdfState {
    /// Master Key の世代。0 は v1（第 2 段なし）。
    pub master_key_generation: i64,
    /// 今の第 2 段のパラメータ。v1 なら `null`。
    #[serde(default)]
    pub master_kdf: Option<MasterKdfDto>,
    /// サーバの目標。設定が無ければ `null`。
    #[serde(default)]
    pub master_kdf_target: Option<CostDto>,
    /// 鍵の階層の版（ADR 0017 の 1）。版を知らないサーバは返さない（1 として読む）。
    #[serde(default)]
    pub key_hierarchy: Option<i64>,
    /// 版 2：Account Key の ID。
    #[serde(default, deserialize_with = "optional_server_id")]
    pub account_key_id: Option<String>,
    /// 版 2：今の世代の Master Key で包んだ Account Key。
    #[serde(default)]
    pub wrapped_account_key: Option<String>,
    /// Account Key の作り直し（ADR 0019）の途中なら、保留の Account Key の ID。
    #[serde(default, deserialize_with = "optional_server_id")]
    pub pending_account_key_id: Option<String>,
    /// 今の世代の Master Key で包んだ、保留の Account Key。
    #[serde(default)]
    pub pending_wrapped_account_key: Option<String>,
}

/// Vault Key のラップを書く要求に付ける、ラップに使った鍵の印（ADR 0012 の 5-1、ADR 0017 の 1
/// 「書き込みで版を照らす」）。サーバはアカウントの今の版・世代・Account Key の ID と照らす。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrapBinding {
    /// 版 1：`wrapped_key` をラップした Master Key の世代。
    Master { generation: i64 },
    /// 版 2：`wrapped_key` をラップした Account Key の ID。
    Account { account_key_id: String },
}

impl WrapBinding {
    /// 本文に足す欄（版 1 は `master_key_generation`、版 2 は `key_hierarchy` と `account_key_id`）。
    fn extend(&self, body: &mut serde_json::Map<String, serde_json::Value>) {
        match self {
            Self::Master { generation } => {
                body.insert("master_key_generation".into(), (*generation).into());
            }
            Self::Account { account_key_id } => {
                body.insert("key_hierarchy".into(), 2.into());
                body.insert("account_key_id".into(), account_key_id.clone().into());
            }
        }
    }
}

/// 版 2 のアカウントで、Master Key を変える確定（第 2 段の切り替え・パスワードの変更）に付ける、
/// 新しい Master Key で包み直した Account Key（ADR 0017 の 1）。
#[derive(Debug, Clone, Serialize)]
pub struct AccountKeyRewrap {
    pub account_key_id: String,
    pub wrapped_account_key: String,
}

/// 第 2 段の切り替えで送る、1 つの Vault の新しいラップ。
#[derive(Debug, Clone, Serialize)]
pub struct VaultRewrap {
    pub vault_id: String,
    pub generation: i64,
    pub version: i64,
    /// ラップの AAD に入れた鍵の世代（切り替えでは変えない）。
    pub key_epoch: i64,
    pub wrapped_key: String,
}

#[derive(Deserialize)]
struct RegistrationParams {
    /// 外側の `None` は欄が無い（不正な応答）、内側の `None` は明示の `null`（目標なし）。
    #[serde(default, deserialize_with = "present")]
    master_kdf_target: Option<Option<CostDto>>,
}

/// 欄があれば `Some`（値が `null` でも）にする。欄が無ければ `default` で `None` になる。
fn present<'de, D, T>(de: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(de).map(Some)
}

#[derive(Deserialize)]
struct Switched {
    master_key_generation: i64,
}

/// `GET /account` の応答（ADR 0016 の 3-3）。
#[derive(Debug, Clone, Deserialize)]
pub struct AccountInfo {
    /// アカウントの外向きの ID（16 バイトの base64url）。登録で作られ、変わらない。
    #[serde(deserialize_with = "server_id")]
    pub account_id: String,
    #[serde(deserialize_with = "server_text")]
    pub email: String,
    pub master_key_generation: i64,
    /// 登録したパスキーの数。
    pub passkeys: i64,
    /// 最後に復旧キーでマスターパスワードを再設定した時刻（ミリ秒）と端末の名前（ADR 0018 の 6）。
    /// 復旧キーを知らないサーバは返さない。
    #[serde(default)]
    pub recovery_used_at: Option<i64>,
    #[serde(default)]
    pub recovery_used_device: Option<String>,
}

/// `POST /account/account-key/rotation` の応答。`session` は、この端末の新しいセッション（ほかの
/// セッションと元のセッションはサーバが失効させた）。
#[derive(Deserialize)]
pub struct AccountKeyRotationStarted {
    #[serde(deserialize_with = "server_id")]
    pub pending_account_key_id: String,
    pub master_key_generation: i64,
    pub session: Session,
}

/// `GET /account/creator-keys/signers` の署名鍵 1 件（表示用）。
///
/// 公開鍵・ID・状態は MAC で認証する一覧の内容で、端末の名前・日時・Vault の数はサーバの記録。
#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct CreatorSignerInfo {
    #[serde(deserialize_with = "server_id")]
    pub signer_id: String,
    #[serde(deserialize_with = "server_id")]
    pub service_id: String,
    pub public_key: String,
    pub revoked: bool,
    /// 一覧を更新したセッションの端末の名前（古い署名鍵は空）。
    pub device_name: String,
    /// この一覧の機能より前の署名鍵は無い（null）。
    pub registered_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// この署名鍵で作った公開鍵ラップの Vault の数。
    pub vault_count: u32,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct CreatorSignerList {
    pub signers: Vec<CreatorSignerInfo>,
}

/// `POST /account/password` の応答。`session` は、この端末の新しいセッション（元のセッションは
/// サーバが失効させた）。
#[derive(Deserialize)]
pub struct PasswordChanged {
    pub master_key_generation: i64,
    pub session: Session,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RevisionDto {
    pub revision_number: i64,
    pub encrypted_payload: String,
    pub created_at: i64,
}

#[derive(Deserialize)]
struct RevisionList {
    revisions: Vec<RevisionDto>,
    #[serde(default)]
    has_more: bool,
}

/// 履歴の 1 ページの件数（ローテーションで取るとき）。履歴の暗号文は 1 つで最大 1.5 MiB なので、
/// 16 件で 24 MiB 程度に収まり、応答の上限（64 MiB）を超えない。
pub const REVISIONS_PAGE: u32 = 16;

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    current_version: Option<i64>,
    /// 401 `session_revoked` の理由と時刻。
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    at: Option<i64>,
}

impl ErrorBody {
    /// 401 `session_revoked` なら、理由と時刻。知らない理由や範囲の外の時刻は、ただの 401 として扱う。
    fn revoked(&self) -> Option<(RevokedReason, i64)> {
        if self.error.as_deref() != Some("session_revoked") {
            return None;
        }
        let reason = match self.reason.as_deref()? {
            "recovery" => RevokedReason::Recovery,
            "password_changed" => RevokedReason::PasswordChanged,
            _ => return None,
        };
        let at = self.at.filter(|at| (0..=MAX_TIME_MS).contains(at))?;
        Some((reason, at))
    }
}

/// サーバのアドレスを確かめ、末尾の `/` を落とす。
///
/// TLS を使わない `http://` は、ループバック（`localhost`・`127.0.0.1`・`[::1]`）だけに許す。
/// Auth Key とトークンを平文の通信路に流さないため。
pub fn normalize_server(url: &str) -> anyhow::Result<String> {
    let url = url.trim().trim_end_matches('/');
    let (scheme, rest) = url
        .split_once("://")
        .context("サーバの URL は https:// で始めてください")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    anyhow::ensure!(!host.is_empty(), "サーバの URL にホスト名がありません");
    anyhow::ensure!(
        !rest.contains(['?', '#']) && !host.contains('@'),
        "サーバの URL にクエリや認証情報を含めないでください"
    );
    match scheme.to_ascii_lowercase().as_str() {
        "https" => {}
        "http" => {
            let name = host
                .rsplit_once(':')
                .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
                .map_or(host, |(name, _)| name);
            let loopback = matches!(name, "localhost" | "127.0.0.1" | "[::1]");
            anyhow::ensure!(
                loopback,
                "http:// はループバック（localhost）のサーバにだけ使えます。https:// を使ってください"
            );
        }
        _ => anyhow::bail!("サーバの URL は https:// で始めてください"),
    }
    Ok(format!("{}://{rest}", scheme.to_ascii_lowercase()))
}

/// API のクライアント。
pub struct Client {
    server: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(server: &str) -> Self {
        Self::with_timeout(server, Duration::from_secs(60))
    }

    /// 1 回の要求の時間の上限を `timeout` にする。
    pub fn with_timeout(server: &str, timeout: Duration) -> Self {
        // aws-lc-rs は Windows 向けのクロスビルドに cmake と nasm を要するので、ring を使う。
        // rustls 0.23.48 は ring の provider を「耐量子の鍵交換が無い」として非推奨にしたが、
        // 代わりの ring の provider は無い。
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = ureq::tls::TlsConfig::builder()
            .provider(ureq::tls::TlsProvider::Rustls)
            .unversioned_rustls_crypto_provider(provider)
            .build();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .tls_config(tls)
            .max_redirects(0)
            .timeout_global(Some(timeout))
            .user_agent(concat!("serk-cli/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        Self {
            server: server.to_owned(),
            agent,
        }
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1{path}", self.server)
    }

    fn connect_error(&self, err: ureq::Error) -> ApiError {
        // ureq のエラー文には URL（秘密を含まない）とエラーの種類だけが入る。
        ApiError::Connect {
            server: self.server.clone(),
            reason: err.to_string(),
        }
    }

    /// 応答を読み、2xx でなければ [`ApiError::Status`] にする。
    fn finish(
        &self,
        res: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> ApiResult<(u16, Zeroizing<Vec<u8>>)> {
        let res = res.map_err(|e| self.connect_error(e))?;
        let status = res.status().as_u16();
        let body = Zeroizing::new(
            res.into_body()
                .with_config()
                .limit(MAX_RESPONSE_BYTES)
                .read_to_vec()
                .map_err(|e| self.connect_error(e))?,
        );
        if (200..300).contains(&status) {
            return Ok((status, body));
        }
        let parsed: Option<ErrorBody> = serde_json::from_slice(&body).ok();
        if let Some((reason, at)) = parsed
            .as_ref()
            .filter(|_| status == 401)
            .and_then(ErrorBody::revoked)
        {
            return Err(ApiError::SessionRevoked { reason, at });
        }
        Err(ApiError::Status {
            status,
            code: parsed
                .as_ref()
                .and_then(|b| b.error.clone())
                .filter(|c| {
                    c.len() <= 64
                        && c.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                })
                .unwrap_or_else(|| "unknown".to_owned()),
            current_version: parsed.and_then(|b| b.current_version),
        })
    }

    fn post_json(&self, path: &str, body: &[u8]) -> ApiResult<(u16, Zeroizing<Vec<u8>>)> {
        let res = self
            .agent
            .post(self.url(path))
            .content_type("application/json")
            .send(body);
        self.finish(res)
    }

    pub fn kdf_params(&self, email: &str) -> ApiResult<KdfDto> {
        let body = serde_json::to_vec(&serde_json::json!({ "email": email }))
            .map_err(|_| ApiError::Malformed("kdf-params"))?;
        let (_, res) = self.post_json("/auth/kdf-params", &body)?;
        serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("kdf-params"))
    }

    /// 新しく登録するときの第 2 段の目標（`GET /auth/registration-params`）。`None` なら v1 で登録する。
    pub fn registration_params(&self) -> ApiResult<Option<CostDto>> {
        let res = self.agent.get(self.url("/auth/registration-params")).call();
        // 第 2 段を知らない serk-server（知らない route に `{"error":"not_found"}` の 404 を返す）では、
        // 今までどおり第 2 段なしで登録する。プロキシの 404（HTML など）は、登録できると確かめられた
        // ことにしない。
        let (_, body) = match self.finish(res) {
            Err(ApiError::Status {
                status: 404,
                ref code,
                ..
            }) if code == "not_found" => return Ok(None),
            other => other?,
        };
        parse_registration_params(&body)
    }

    /// 招待制のサーバ（`GET` が 403 `invite_required`）で、招待コードを確かめて第 2 段の目標を取る
    /// （`POST /auth/registration-params`、ADR 0016 の 1-2）。コードは URL に入れず、本文で送る。
    /// 無効なら 403 `invite_invalid`。
    pub fn registration_params_with_invite(
        &self,
        invite_code: &str,
        email: &str,
    ) -> ApiResult<Option<CostDto>> {
        #[derive(Serialize)]
        struct Req<'a> {
            invite_code: &'a str,
            email: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req { invite_code, email })
            .map_err(|_| ApiError::Malformed("registration-params"))?;
        let (_, res) = self.post_json("/auth/registration-params", &body)?;
        parse_registration_params(&res)
    }

    pub fn register(
        &self,
        email: &str,
        kdf: &KdfDto,
        master_kdf: Option<&MasterKdfDto>,
        auth_key: &str,
        invite_code: Option<&str>,
    ) -> ApiResult<()> {
        #[derive(Serialize)]
        struct Req<'a> {
            email: &'a str,
            kdf: &'a KdfDto,
            #[serde(skip_serializing_if = "Option::is_none")]
            master_kdf: Option<&'a MasterKdfDto>,
            auth_key: &'a str,
            #[serde(skip_serializing_if = "Option::is_none")]
            invite_code: Option<&'a str>,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            email,
            kdf,
            master_kdf,
            auth_key,
            invite_code,
        })
        .map_err(|_| ApiError::Malformed("register"))?;
        self.post_json("/auth/register", &body)?;
        Ok(())
    }
}

/// `registration-params` の応答を読む。
fn parse_registration_params(body: &[u8]) -> ApiResult<Option<CostDto>> {
    // 目標の欄が無い応答（空のオブジェクトなど）は、明示の `null`（目標なし）と区別して断る。
    // serde は配列（`[null]`）も構造体として読むので、先に JSON のオブジェクトであることを確かめる。
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| ApiError::Malformed("registration-params"))?;
    if !value.is_object() {
        return Err(ApiError::Malformed("registration-params"));
    }
    let params: RegistrationParams =
        serde_json::from_value(value).map_err(|_| ApiError::Malformed("registration-params"))?;
    params
        .master_kdf_target
        .ok_or(ApiError::Malformed("registration-params"))
}

impl Client {
    /// Auth Key でログインする。パスキーを登録したアカウントは、トークンの代わりに保留中のログイン
    /// （202）を返すので、[`Client::poll_login`] か [`Client::recovery_login`] で終える（ADR 0015 の 3-2）。
    pub fn login(&self, email: &str, auth_key: &str, device_name: &str) -> ApiResult<LoginOutcome> {
        #[derive(Serialize)]
        struct Req<'a> {
            email: &'a str,
            auth_key: &'a str,
            device_name: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            email,
            auth_key,
            device_name,
        })
        .map_err(|_| ApiError::Malformed("login"))?;
        let (status, res) = match self.post_json("/auth/login", &body) {
            // 最初のパスキーの登録と並び、2 つ目の要素の無いセッションをサーバが断った。やり直すと 202。
            Err(ApiError::Status {
                status: 409,
                ref code,
                ..
            }) if code == "second_factor_required" => self.post_json("/auth/login", &body)?,
            other => other?,
        };
        if status == 202 {
            let pending: PendingLogin =
                serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("login"))?;
            return Ok(LoginOutcome::SecondFactor(pending));
        }
        serde_json::from_slice(&res)
            .map(LoginOutcome::Signed)
            .map_err(|_| ApiError::Malformed("login"))
    }

    /// 保留中のログインの承認を 1 回問い合わせる（`POST /auth/login/poll`）。拒否・期限切れは 410。
    pub fn poll_login(&self, pending: &PendingLogin) -> ApiResult<PollOutcome> {
        let body = pending.reference("poll")?;
        match self.post_json("/auth/login/poll", &body) {
            Ok((202, _)) => Ok(PollOutcome::Pending),
            Ok((_, res)) => serde_json::from_slice(&res)
                .map(PollOutcome::Approved)
                .map_err(|_| ApiError::Malformed("poll")),
            Err(ApiError::Status {
                status: 429,
                ref code,
                ..
            }) if code == "slow_down" => Ok(PollOutcome::SlowDown),
            Err(e) => Err(e),
        }
    }

    pub(crate) fn start_cli_approval(
        &self,
        email: &str,
        device_name: &str,
    ) -> ApiResult<(PendingLogin, String)> {
        #[derive(Deserialize)]
        struct Device {
            device_name: String,
        }

        let body = serde_json::json!({ "email": email, "device_name": device_name });
        let (_, res) = self.post_json("/auth/cli-approval/start", body.to_string().as_bytes())?;
        let pending =
            serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("cli-approval/start"))?;
        let device: Device =
            serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("cli-approval/start"))?;
        Ok((pending, device.device_name))
    }

    pub(crate) fn poll_cli_approval(
        &self,
        pending: &PendingLogin,
    ) -> ApiResult<PollOutcome<ApprovedCliLogin>> {
        #[derive(Deserialize)]
        struct Identity {
            account_id: String,
            email: String,
        }

        let body = pending.reference("cli-approval/poll")?;
        match self.post_json("/auth/cli-approval/poll", &body) {
            Ok((202, _)) => Ok(PollOutcome::Pending),
            Ok((200, res)) => {
                // トークンは Session に直接読み込み、serde の中間表現に平文で保持しない。
                let session = serde_json::from_slice(&res)
                    .map_err(|_| ApiError::Malformed("cli-approval/poll"))?;
                let identity: Identity = serde_json::from_slice(&res)
                    .map_err(|_| ApiError::Malformed("cli-approval/poll"))?;
                Ok(PollOutcome::Approved(ApprovedCliLogin {
                    session,
                    account_id: identity.account_id,
                    email: identity.email,
                }))
            }
            Ok(_) => Err(ApiError::Malformed("cli-approval/poll")),
            Err(e) if e.status() == Some(429) && e.code() == Some("slow_down") => {
                Ok(PollOutcome::SlowDown)
            }
            Err(e) => Err(e),
        }
    }

    /// 復旧コードで保留中のログインを終える（`POST /auth/login/recovery`）。
    pub fn recovery_login(
        &self,
        pending: &PendingLogin,
        recovery_code: &str,
    ) -> ApiResult<Session> {
        #[derive(Serialize)]
        struct Req<'a> {
            pending_login_id: &'a str,
            poll_secret: &'a str,
            recovery_code: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            pending_login_id: &pending.pending_login_id,
            poll_secret: &pending.poll_secret,
            recovery_code,
        })
        .map_err(|_| ApiError::Malformed("recovery"))?;
        let (_, res) = self.post_json("/auth/login/recovery", &body)?;
        serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("recovery"))
    }

    /// アクセストークンのセッションを、サーバが理由を付けて失効させたか（ADR 0018 の 6）。サーバは失効から
    /// 30 日間、トークンの期限を過ぎても理由を返す。トークンを取り替えない要求（`GET /account`）で確かめる。
    /// 理由が無い・通信できないときは `None`。
    pub fn revocation_of(&self, access_token: &str) -> Option<(RevokedReason, i64)> {
        let auth = Zeroizing::new(format!("Bearer {access_token}"));
        let res = self
            .agent
            .get(self.url("/account"))
            .header("Authorization", auth.as_str())
            .call();
        match self.finish(res) {
            Err(ApiError::SessionRevoked { reason, at }) => Some((reason, at)),
            _ => None,
        }
    }

    fn refresh(&self, session: &Session) -> ApiResult<Session> {
        #[derive(Serialize)]
        struct Req<'a> {
            refresh_token: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            refresh_token: &session.refresh_token,
        })
        .map_err(|_| ApiError::Malformed("refresh"))?;
        match self.post_json("/auth/refresh", &body) {
            Ok((_, res)) => {
                serde_json::from_slice(&res).map_err(|_| ApiError::Malformed("refresh"))
            }
            Err(ApiError::Status { status: 401, .. }) => Err(ApiError::SessionExpired),
            Err(e) => Err(e),
        }
    }
}

/// ログインの結果。
pub enum LoginOutcome {
    Signed(Session),
    /// パスキーを登録したアカウント：2 つ目の要素を求められた（ADR 0015 の 2）。
    SecondFactor(PendingLogin),
}

/// 保留中のログイン（`POST /auth/login` の 202）。`poll_secret` と承認のコードは秘密として扱う。
#[derive(Deserialize)]
pub struct PendingLogin {
    pub pending_login_id: String,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub poll_secret: Zeroizing<String>,
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")]
    pub user_code: Zeroizing<String>,
    /// 承認の画面の URL。サーバにパスキーの設定が無ければ `None`（復旧コードだけで通れる）。
    pub verification_uri: Option<String>,
    /// 承認のコードを URL のフラグメントに入れた承認の画面の URL。
    #[serde(default, deserialize_with = "optional_secret")]
    pub verification_uri_complete: Option<Zeroizing<String>>,
    /// 期限（UNIX ミリ秒）。
    pub expires_at: i64,
    /// ポーリングの間隔（秒）。
    pub interval: u64,
}

fn optional_secret<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<Zeroizing<String>>, D::Error> {
    Option::<String>::deserialize(d).map(|v| v.map(Zeroizing::new))
}

impl PendingLogin {
    /// 保留中のログインを指す本文（`pending_login_id` と `poll_secret`）。
    fn reference(&self, what: &'static str) -> ApiResult<Zeroizing<Vec<u8>>> {
        #[derive(Serialize)]
        struct Req<'a> {
            pending_login_id: &'a str,
            poll_secret: &'a str,
        }
        serk_core::json::to_vec_zeroizing(&Req {
            pending_login_id: &self.pending_login_id,
            poll_secret: &self.poll_secret,
        })
        .map_err(|_| ApiError::Malformed(what))
    }
}

impl std::fmt::Debug for PendingLogin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingLogin")
            .field("expires_at", &self.expires_at)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// 承認の問い合わせの結果。
pub enum PollOutcome<T = Session> {
    /// まだ承認されていない。
    Pending,
    /// 間隔より早く問い合わせた（`slow_down`）。間隔を延ばす。
    SlowDown,
    Approved(T),
}

pub(crate) struct ApprovedCliLogin {
    pub session: Session,
    pub account_id: String,
    pub email: String,
}

/// HTTP のメソッド。
#[derive(Debug, Clone, Copy)]
enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

/// ログイン済みのセッションで API を呼ぶ。トークンを取り替えたら `refreshed` が真になる。
pub struct Authed<'a> {
    client: &'a Client,
    pub session: Session,
    /// トークンを取り替えた（`store` があるときは、取り替えたものを保存済み）。
    pub refreshed: bool,
    store: Option<&'a dyn SessionStore>,
}

impl<'a> Authed<'a> {
    pub fn new(client: &'a Client, session: Session) -> Self {
        Self {
            client,
            session,
            refreshed: false,
            store: None,
        }
    }

    /// トークンを取り替えるときに `store` のロックを取り、取り替えたものを保存する。
    pub fn with_store(client: &'a Client, session: Session, store: &'a dyn SessionStore) -> Self {
        Self {
            store: Some(store),
            ..Self::new(client, session)
        }
    }

    fn send_once(
        &self,
        method: Method,
        path: &str,
        if_match: Option<i64>,
        body: Option<&[u8]>,
        extra: Option<(&str, &str)>,
    ) -> ApiResult<(u16, Zeroizing<Vec<u8>>, Option<i64>)> {
        let url = self.client.url(path);
        let auth = Zeroizing::new(format!("Bearer {}", self.session.access_token.as_str()));
        let etag = if_match.map(|v| format!("\"{v}\""));
        let res = match method {
            Method::Delete if body.is_some() => {
                // 本文を送る DELETE（`DELETE /account`。Auth Key を照らし直すため）。
                let mut req = self
                    .client
                    .agent
                    .delete(&url)
                    .force_send_body()
                    .header("Authorization", auth.as_str())
                    .content_type("application/json");
                if let Some((name, value)) = extra {
                    req = req.header(name, value);
                }
                req.send(body.unwrap_or(b"{}"))
            }
            Method::Get | Method::Delete => {
                let mut req = match method {
                    Method::Get => self.client.agent.get(&url),
                    _ => self.client.agent.delete(&url),
                }
                .header("Authorization", auth.as_str());
                if let Some(etag) = &etag {
                    req = req.header("If-Match", etag.as_str());
                }
                if let Some((name, value)) = extra {
                    req = req.header(name, value);
                }
                req.call()
            }
            Method::Post | Method::Put | Method::Patch => {
                let mut req = match method {
                    Method::Post => self.client.agent.post(&url),
                    Method::Patch => self.client.agent.patch(&url),
                    _ => self.client.agent.put(&url),
                }
                .header("Authorization", auth.as_str())
                .content_type("application/json");
                if let Some(etag) = &etag {
                    req = req.header("If-Match", etag.as_str());
                }
                if let Some((name, value)) = extra {
                    req = req.header(name, value);
                }
                req.send(body.unwrap_or(b"{}"))
            }
        };
        let res = res.map_err(|e| self.client.connect_error(e))?;
        let etag = res
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim_matches('"').parse().ok());
        let (status, body) = self.client.finish(Ok(res))?;
        Ok((status, body, etag))
    }

    fn send(
        &mut self,
        method: Method,
        path: &str,
        if_match: Option<i64>,
        body: Option<&[u8]>,
    ) -> ApiResult<(u16, Zeroizing<Vec<u8>>, Option<i64>)> {
        self.send_with(method, path, if_match, body, None)
    }

    /// `send` に、ヘッダーを 1 つ足して送る。
    fn send_with(
        &mut self,
        method: Method,
        path: &str,
        if_match: Option<i64>,
        body: Option<&[u8]>,
        extra: Option<(&str, &str)>,
    ) -> ApiResult<(u16, Zeroizing<Vec<u8>>, Option<i64>)> {
        let now = now_ms();
        if self.session.access_expires_at <= now + 5_000 {
            self.refresh()?;
        }
        match self.send_once(method, path, if_match, body, extra) {
            Err(ApiError::Status { status: 401, .. }) if !self.refreshed => {
                self.refresh()?;
                self.send_once(method, path, if_match, body, extra)
            }
            Err(ApiError::Status { status: 401, .. }) => Err(ApiError::SessionExpired),
            other => other,
        }
    }

    /// このセッションを、サーバが理由を付けて失効させたか（[`Client::revocation_of`]）。
    pub fn revocation(&self) -> Option<(RevokedReason, i64)> {
        self.client.revocation_of(&self.session.access_token)
    }

    fn refresh(&mut self) -> ApiResult<()> {
        if self.session.refresh_expires_at <= now_ms() {
            return Err(ApiError::SessionExpired);
        }
        let Some(store) = self.store else {
            self.session = self.client.refresh(&self.session)?;
            self.refreshed = true;
            return Ok(());
        };
        let _guard = store.lock_session().map_err(ApiError::Local)?;
        // ロックを待つあいだに、ほかのプロセスが取り替えていれば、それを使う。
        // `session.json` の削除も同じロックの中で行われる（`Home::remove_session`）。
        // `session.json` が消えていれば（ほかのプロセスがログアウトした）、取り替えて作り直さない。
        let Some(disk) = store.load_session().map_err(ApiError::Local)? else {
            return Err(ApiError::SessionExpired);
        };
        if *disk.refresh_token != *self.session.refresh_token {
            self.session = disk;
            self.refreshed = true;
            return Ok(());
        }
        // 保存してから使い始める（ADR 0007 の 2-1）。保存できなければ前のトークンのまま残し、次の要求で
        // 取り直す。保存できていない組を使うと、ディスクのリフレッシュトークンが使用済みになる。
        let next = self.client.refresh(&self.session)?;
        store.save_session(&next).map_err(ApiError::Local)?;
        self.session = next;
        self.refreshed = true;
        Ok(())
    }

    fn json<T: for<'de> Deserialize<'de>>(body: &[u8], what: &'static str) -> ApiResult<T> {
        serde_json::from_slice(body).map_err(|_| ApiError::Malformed(what))
    }

    pub(crate) fn relay_transfer(
        &mut self,
        offer: &serk_core::local_transfer::Offer,
    ) -> ApiResult<()> {
        let body = serde_json::to_vec(offer).map_err(|_| ApiError::Malformed("local transfer"))?;
        self.send(Method::Post, "/local-transfer", None, Some(&body))
            .map(drop)
    }

    pub(crate) fn poll_local_transfer(
        &mut self,
        id: &str,
    ) -> ApiResult<Option<serk_core::local_transfer::Reply>> {
        let (status, body, _) = self.send(
            Method::Get,
            &format!("/local-transfer/{id}/reply"),
            None,
            None,
        )?;
        if status == 202 {
            return Ok(None);
        }
        Self::json(&body, "local transfer").map(Some)
    }

    pub(crate) fn remove_local_transfer(&mut self, id: &str) -> ApiResult<()> {
        self.send(Method::Delete, &format!("/local-transfer/{id}"), None, None)
            .map(drop)
    }

    pub fn logout(&mut self) -> ApiResult<()> {
        self.send(Method::Post, "/auth/logout", None, None)?;
        Ok(())
    }

    /// 差分同期の 1 ページを取る。`continuation` は、全件の取り直しの続きのとき、前のページの
    /// 応答のトークンを渡す。トークンは URL ではなく [`CONTINUATION_HEADER`] ヘッダーで送る
    /// （プロキシのアクセスログに残さないため）。
    pub fn sync(&mut self, since: i64, continuation: Option<&str>) -> ApiResult<SyncPage> {
        let extra = continuation.map(|token| (CONTINUATION_HEADER, token));
        let path = format!("/sync?since={since}");
        let (_, body, _) = self.send_with(Method::Get, &path, None, None, extra)?;
        Self::json(&body, "sync")
    }

    /// Vault を作る。`binding` は、`wrapped_key` をラップした鍵（版 1 は Master Key の世代、版 2 は
    /// Account Key の ID。ADR 0012 の 5-1、ADR 0017 の 1。サーバの今の値と違えば 409）。
    pub fn create_vault(
        &mut self,
        id: &str,
        encrypted_metadata: &str,
        wrapped_key: &str,
        binding: &WrapBinding,
    ) -> ApiResult<VaultDto> {
        let mut body = serde_json::Map::new();
        body.insert("id".into(), id.into());
        body.insert("encrypted_metadata".into(), encrypted_metadata.into());
        body.insert("wrapped_key".into(), wrapped_key.into());
        binding.extend(&mut body);
        let body = serde_json::to_vec(&body).map_err(|_| ApiError::Malformed("vault"))?;
        let (_, res, _) = self.send(Method::Post, "/vaults", None, Some(&body))?;
        Self::json(&res, "vault")
    }

    pub(crate) fn vault_creation_capabilities(&mut self) -> ApiResult<VaultCreationCapabilities> {
        let (_, body, _) = self.send(Method::Get, "/account/vault-creation", None, None)?;
        Self::json(&body, "vault creation capabilities")
    }

    pub(crate) fn vault_creation_receipt(&mut self, id: &str) -> ApiResult<String> {
        #[derive(Deserialize)]
        struct Receipt {
            signature: String,
        }
        let (_, body, _) = self.send(
            Method::Get,
            &format!("/vaults/{id}/creation-receipt"),
            None,
            None,
        )?;
        Ok(Self::json::<Receipt>(&body, "vault creation receipt")?.signature)
    }

    pub(crate) fn create_signed_vault(
        &mut self,
        vault: &serk_core::vault_creation::CreatedVault,
    ) -> ApiResult<VaultDto> {
        let body = serde_json::to_vec(&serde_json::json!({
            "id": vault.id,
            "encrypted_metadata": vault.encrypted_metadata,
            "wrapped_key": vault.wrapped_key,
            "key_hierarchy": 2,
            "account_key_id": vault.account_key_id,
            "key_wrap_kind": "hpke",
            "recipient_key_id": vault.key_id,
            "recipient_key_generation": vault.recipient_generation,
        }))
        .map_err(|_| ApiError::Malformed("vault"))?;
        let (_, res, _) = self.send(Method::Post, "/vaults", None, Some(&body))?;
        Self::json(&res, "vault")
    }

    pub(crate) fn get_vault(&mut self, id: &str) -> ApiResult<VaultDto> {
        let (_, body, _) = self.send(Method::Get, &format!("/vaults/{id}"), None, None)?;
        Self::json(&body, "vault")
    }

    /// Vault のメタデータ（名前・説明・高機密の印の暗号文）を差し替える。`version` は変更を始めた
    /// 時点の Vault の版（`If-Match`。進んでいれば 409）、`key_epoch` は暗号化に使った鍵の世代。
    pub fn update_vault(
        &mut self,
        id: &str,
        version: i64,
        encrypted_metadata: &str,
        key_epoch: i64,
    ) -> ApiResult<VaultDto> {
        let body = serde_json::to_vec(&serde_json::json!({
            "encrypted_metadata": encrypted_metadata,
            "key_epoch": key_epoch,
        }))
        .map_err(|_| ApiError::Malformed("vault"))?;
        let (_, res, _) = self.send(
            Method::Patch,
            &format!("/vaults/{id}"),
            Some(version),
            Some(&body),
        )?;
        Self::json(&res, "vault")
    }

    pub fn create_item(
        &mut self,
        vault_id: &str,
        id: &str,
        encrypted_payload: &str,
        vault_generation: i64,
        key_epoch: i64,
    ) -> ApiResult<ItemDto> {
        // 作成の版番号は 1（`encrypted_payload` は版番号 1 で暗号化してあること）。
        let body = serde_json::to_vec(&serde_json::json!({
            "id": id,
            "encrypted_payload": encrypted_payload,
            "revision": 1,
            "vault_generation": vault_generation,
            "key_epoch": key_epoch,
        }))
        .map_err(|_| ApiError::Malformed("item"))?;
        let (_, res, _) = self.send(
            Method::Post,
            &format!("/vaults/{vault_id}/items"),
            None,
            Some(&body),
        )?;
        Self::json(&res, "item")
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_item(
        &mut self,
        vault_id: &str,
        item_id: &str,
        version: i64,
        revision: u64,
        encrypted_payload: &str,
        encrypted_revision: &str,
        key_epoch: i64,
    ) -> ApiResult<ItemDto> {
        let body = serde_json::to_vec(&serde_json::json!({
            "encrypted_payload": encrypted_payload,
            "revision": revision,
            "encrypted_revision": encrypted_revision,
            "key_epoch": key_epoch,
        }))
        .map_err(|_| ApiError::Malformed("item"))?;
        let (_, res, _) = self.send(
            Method::Put,
            &format!("/vaults/{vault_id}/items/{item_id}"),
            Some(version),
            Some(&body),
        )?;
        Self::json(&res, "item")
    }

    /// ゴミ箱へ移す（`purge` なら履歴ごと完全に削除する）。
    pub fn delete_item(
        &mut self,
        vault_id: &str,
        item_id: &str,
        version: i64,
        purge: bool,
    ) -> ApiResult<Option<ItemDto>> {
        let q = if purge { "?purge=true" } else { "" };
        let (_, res, _) = self.send(
            Method::Delete,
            &format!("/vaults/{vault_id}/items/{item_id}{q}"),
            Some(version),
            None,
        )?;
        // 完全削除は 204（本文なし）、ゴミ箱へ移したときはアイテムを返す。
        if purge {
            Ok(None)
        } else {
            Self::json(&res, "item").map(Some)
        }
    }

    pub fn restore_item(
        &mut self,
        vault_id: &str,
        item_id: &str,
        version: i64,
    ) -> ApiResult<ItemDto> {
        let (_, res, _) = self.send(
            Method::Post,
            &format!("/vaults/{vault_id}/items/{item_id}/restore"),
            Some(version),
            None,
        )?;
        Self::json(&res, "item")
    }

    /// 保留中のローテーション。無ければ `None`。
    pub fn rotation(&mut self, vault_id: &str) -> ApiResult<Option<RotationDto>> {
        match self.send(
            Method::Get,
            &format!("/vaults/{vault_id}/rotation"),
            None,
            None,
        ) {
            Ok((_, body, _)) => Self::json(&body, "rotation").map(Some),
            Err(ApiError::Status { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// ローテーションを始める（保留中のものがあれば置き換える）。`binding` は、新しい鍵をラップした
    /// 鍵（版 1 は Master Key の世代、版 2 は Account Key の ID。ADR 0012 の 5-2、ADR 0017 の 1）。
    pub fn begin_rotation(
        &mut self,
        vault_id: &str,
        vault_version: i64,
        key_epoch: i64,
        wrapped_key: &str,
        encrypted_metadata: &str,
        binding: &WrapBinding,
    ) -> ApiResult<RotationDto> {
        let mut body = serde_json::Map::new();
        body.insert("key_epoch".into(), key_epoch.into());
        body.insert("wrapped_key".into(), wrapped_key.into());
        body.insert("encrypted_metadata".into(), encrypted_metadata.into());
        binding.extend(&mut body);
        let body = serde_json::to_vec(&body).map_err(|_| ApiError::Malformed("rotation"))?;
        let (_, res, _) = self.send(
            Method::Post,
            &format!("/vaults/{vault_id}/rotation"),
            Some(vault_version),
            Some(&body),
        )?;
        Self::json(&res, "rotation")
    }

    /// 暗号化し直したかけらを送る。`version` が合わなかったアイテムの ID を返す。
    pub fn stage_rotation(
        &mut self,
        vault_id: &str,
        rotation_id: &str,
        pieces: &[RotationPiece],
    ) -> ApiResult<Vec<String>> {
        let body = serde_json::to_vec(
            &serde_json::json!({ "rotation_id": rotation_id, "pieces": pieces }),
        )
        .map_err(|_| ApiError::Malformed("rotation"))?;
        let (_, res, _) = self.send(
            Method::Put,
            &format!("/vaults/{vault_id}/rotation/items"),
            None,
            Some(&body),
        )?;
        Ok(Self::json::<StageResult>(&res, "rotation")?.stale)
    }

    /// 新しい鍵に切り替える。
    pub fn commit_rotation(
        &mut self,
        vault_id: &str,
        vault_version: i64,
        rotation_id: &str,
    ) -> ApiResult<VaultDto> {
        let body = serde_json::to_vec(&serde_json::json!({ "rotation_id": rotation_id }))
            .map_err(|_| ApiError::Malformed("rotation"))?;
        let (_, res, _) = self.send(
            Method::Post,
            &format!("/vaults/{vault_id}/rotation/commit"),
            Some(vault_version),
            Some(&body),
        )?;
        Self::json(&res, "vault")
    }

    /// 保留中のローテーションを取りやめる。`rotation_id` を渡すと、そのローテーションのときだけ取りやめる
    /// （ほかの端末が始め直したものは消さない）。
    pub fn abort_rotation(&mut self, vault_id: &str, rotation_id: Option<&str>) -> ApiResult<()> {
        let query = match rotation_id {
            // サーバが出す ID は base64url。ほかの文字を含むなら、クエリに入れずに断る。
            Some(id)
                if !id.is_empty()
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
            {
                format!("?rotation_id={id}")
            }
            Some(_) => return Err(ApiError::Malformed("rotation_id")),
            None => String::new(),
        };
        self.send(
            Method::Delete,
            &format!("/vaults/{vault_id}/rotation{query}"),
            None,
            None,
        )?;
        Ok(())
    }

    /// 履歴を新しい順に 1 ページ取る。`before` より古い版だけを、`limit` 件まで。続きがあれば
    /// 2 つ目が `true`（最後の版番号を次の `before` にする）。
    pub fn revisions_page(
        &mut self,
        vault_id: &str,
        item_id: &str,
        before: Option<i64>,
        limit: u32,
    ) -> ApiResult<(Vec<RevisionDto>, bool)> {
        let mut path = format!("/vaults/{vault_id}/items/{item_id}/revisions?limit={limit}");
        if let Some(before) = before {
            path.push_str(&format!("&before={before}"));
        }
        let (_, body, _) = self.send(Method::Get, &path, None, None)?;
        let list = Self::json::<RevisionList>(&body, "revisions")?;
        Ok((list.revisions, list.has_more))
    }

    /// Master Key の世代、今の第 2 段のパラメータ、目標（`GET /account/master-kdf`）。
    pub fn master_kdf(&mut self) -> ApiResult<MasterKdfState> {
        #[cfg(test)]
        MASTER_KDF_CALLS.with(|c| c.set(c.get() + 1));
        let (_, body, _) = self.send(Method::Get, "/account/master-kdf", None, None)?;
        Self::json(&body, "master-kdf")
    }

    /// 第 2 段を切り替える（`POST /account/master-kdf`）。`vaults` は、同じパラメータで預けた
    /// ラップとあわせて全 Vault。新しい Master Key の世代を返す。
    ///
    /// 版 2 のアカウントでは `vaults` を空にし、`account_key` に新しい Master Key で包んだ Account Key を
    /// 渡す（`key_hierarchy: 2` を付ける。ADR 0017 の 1）。
    pub fn switch_master_kdf(
        &mut self,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        vaults: &[VaultRewrap],
        account_key: Option<&AccountKeyRewrap>,
    ) -> ApiResult<i64> {
        #[derive(Serialize)]
        struct Req<'a> {
            expected_generation: i64,
            master_kdf: &'a MasterKdfDto,
            vaults: &'a [VaultRewrap],
            #[serde(skip_serializing_if = "Option::is_none")]
            key_hierarchy: Option<i64>,
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            account_key: Option<&'a AccountKeyRewrap>,
        }
        let body = serde_json::to_vec(&Req {
            expected_generation,
            master_kdf,
            vaults,
            key_hierarchy: account_key.map(|_| 2),
            account_key,
        })
        .map_err(|_| ApiError::Malformed("master-kdf"))?;
        let (_, res, _) = self.send(Method::Post, "/account/master-kdf", None, Some(&body))?;
        Ok(Self::json::<Switched>(&res, "master-kdf")?.master_key_generation)
    }

    /// テストだけ：Vault を消す（`DELETE /vaults/{id}`。ほかのクライアントが消した、の代わり）。
    #[cfg(test)]
    pub fn delete_vault(&mut self, id: &str, version: i64, sync_cursor: i64) -> ApiResult<()> {
        self.send(
            Method::Delete,
            &format!("/vaults/{id}?sync_cursor={sync_cursor}"),
            Some(version),
            None,
        )?;
        Ok(())
    }

    /// テストだけ：本文をそのまま送って、鍵の階層を版 2 に切り替える（ほかのクライアントの切り替えの
    /// 代わり）。新しい Master Key の世代を返す。
    #[cfg(test)]
    pub fn switch_key_hierarchy_json(&mut self, body: &serde_json::Value) -> ApiResult<i64> {
        let body = serde_json::to_vec(body).map_err(|_| ApiError::Malformed("key-hierarchy"))?;
        let (_, res, _) = self.send(Method::Post, "/account/key-hierarchy", None, Some(&body))?;
        Ok(Self::json::<Switched>(&res, "key-hierarchy")?.master_key_generation)
    }

    /// 鍵の階層を版 2 に切り替える（`POST /account/key-hierarchy`、ADR 0017 の 1）。`vaults` は、同じ
    /// 試み（`account_key.account_key_id`）で預けたラップとあわせて全 Vault。新しい世代を返す。
    pub fn switch_key_hierarchy(
        &mut self,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        account_key: &AccountKeyRewrap,
        vaults: &[VaultRewrap],
    ) -> ApiResult<i64> {
        #[derive(Serialize)]
        struct Req<'a> {
            expected_generation: i64,
            master_kdf: &'a MasterKdfDto,
            #[serde(flatten)]
            account_key: &'a AccountKeyRewrap,
            vaults: &'a [VaultRewrap],
        }
        let body = serde_json::to_vec(&Req {
            expected_generation,
            master_kdf,
            account_key,
            vaults,
        })
        .map_err(|_| ApiError::Malformed("key-hierarchy"))?;
        let (_, res, _) = self.send(Method::Post, "/account/key-hierarchy", None, Some(&body))?;
        Ok(Self::json::<Switched>(&res, "key-hierarchy")?.master_key_generation)
    }

    /// 版 2 への切り替えで送るラップの一部を、試み（`account_key_id`）に預ける
    /// （`POST /account/key-hierarchy/staged-vaults`）。`vaults` が空なら何も預けず、切り替えられるかだけを
    /// サーバに照らさせる（無効なら 409 `key_hierarchy_disabled`）。
    pub fn stage_key_hierarchy_vaults(
        &mut self,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        account_key_id: &str,
        vaults: &[VaultRewrap],
    ) -> ApiResult<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "expected_generation": expected_generation,
            "master_kdf": master_kdf,
            "key_hierarchy": 2,
            "account_key_id": account_key_id,
            "vaults": vaults,
        }))
        .map_err(|_| ApiError::Malformed("key-hierarchy"))?;
        self.send(
            Method::Post,
            "/account/key-hierarchy/staged-vaults",
            None,
            Some(&body),
        )?;
        Ok(())
    }

    /// 版 2 への切り替えの試み（`account_key_id`）で預けたラップを消す。
    pub fn clear_key_hierarchy_attempt(&mut self, account_key_id: &str) -> ApiResult<()> {
        self.send(
            Method::Delete,
            &format!("/account/key-hierarchy/staged-vaults?account_key_id={account_key_id}"),
            None,
            None,
        )?;
        Ok(())
    }

    /// Account Key の作り直しを始める（`POST /account/account-key/rotation`、ADR 0019 の 2）。この要求の
    /// セッションはサーバが失効させるので、応答の新しいセッションに入れ替える。
    pub(crate) fn account_key_rotation_requires_webui(&mut self) -> ApiResult<bool> {
        #[derive(Deserialize)]
        struct Status {
            requires_webui: bool,
        }
        match self.send(Method::Get, "/account/account-key/rotation", None, None) {
            Ok((_, body, _)) => {
                Ok(Self::json::<Status>(&body, "account key rotation status")?.requires_webui)
            }
            Err(err) if matches!(err.status(), Some(404 | 405)) => Ok(false),
            Err(err) => Err(err),
        }
    }

    pub fn begin_account_key_rotation(
        &mut self,
        current_auth_key: &str,
        expected_account_key_id: &str,
        expected_generation: i64,
        pending: &AccountKeyRewrap,
    ) -> ApiResult<AccountKeyRotationStarted> {
        #[derive(Serialize)]
        struct Req<'a> {
            current_auth_key: &'a str,
            expected_account_key_id: &'a str,
            expected_generation: i64,
            pending_account_key_id: &'a str,
            pending_wrapped_account_key: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            current_auth_key,
            expected_account_key_id,
            expected_generation,
            pending_account_key_id: &pending.account_key_id,
            pending_wrapped_account_key: &pending.wrapped_account_key,
        })
        .map_err(|_| ApiError::Malformed("account-key"))?;
        let (_, res, _) = self.send(
            Method::Post,
            "/account/account-key/rotation",
            None,
            Some(&body),
        )?;
        Self::json(&res, "account-key")
    }

    /// Account Key の作り直しを確定する（`POST /account/account-key/rotation/finalize`）。新しい世代を返す。
    /// まだの Vault があれば 409 `account_key_rotation_incomplete`。
    pub fn finalize_account_key_rotation(
        &mut self,
        pending_account_key_id: &str,
        expected_generation: i64,
    ) -> ApiResult<i64> {
        let body = serde_json::to_vec(&serde_json::json!({
            "pending_account_key_id": pending_account_key_id,
            "expected_generation": expected_generation,
        }))
        .map_err(|_| ApiError::Malformed("account-key"))?;
        let (_, res, _) = self.send(
            Method::Post,
            "/account/account-key/rotation/finalize",
            None,
            Some(&body),
        )?;
        Ok(Self::json::<Switched>(&res, "account-key")?.master_key_generation)
    }

    /// Account Key の作り直しを取りやめる（`DELETE /account/account-key/rotation`）。
    pub fn abort_account_key_rotation(&mut self, pending_account_key_id: &str) -> ApiResult<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "pending_account_key_id": pending_account_key_id,
        }))
        .map_err(|_| ApiError::Malformed("account-key"))?;
        self.send(
            Method::Delete,
            "/account/account-key/rotation",
            None,
            Some(&body),
        )?;
        Ok(())
    }

    /// 切り替えで送るラップの一部を預ける（`POST /account/master-kdf/staged-vaults`）。
    pub fn stage_master_kdf_vaults(
        &mut self,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        vaults: &[VaultRewrap],
    ) -> ApiResult<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "expected_generation": expected_generation,
            "master_kdf": master_kdf,
            "vaults": vaults,
        }))
        .map_err(|_| ApiError::Malformed("master-kdf"))?;
        self.send(
            Method::Post,
            "/account/master-kdf/staged-vaults",
            None,
            Some(&body),
        )?;
        Ok(())
    }

    /// アカウントの ID・メールアドレス・Master Key の世代・パスキーの数（`GET /account`）。
    pub fn account(&mut self) -> ApiResult<AccountInfo> {
        let (_, body, _) = self.send(Method::Get, "/account", None, None)?;
        Self::json(&body, "account")
    }

    /// 公開鍵と封印済み秘密鍵（`GET /account/encryption-key`）。
    pub fn account_encryption(&mut self) -> ApiResult<AccountEncryptionState> {
        let (_, body, _) = self.send(Method::Get, "/account/encryption-key", None, None)?;
        Self::json(&body, "account encryption key")
    }

    pub fn put_account_encryption(
        &mut self,
        key: &crate::state::AccountEncryptionKey,
        current_auth_key: &str,
    ) -> ApiResult<AccountEncryptionState> {
        #[derive(Serialize)]
        struct Request<'a> {
            key: &'a crate::state::AccountEncryptionKey,
            current_auth_key: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Request {
            key,
            current_auth_key,
        })
        .map_err(|_| ApiError::Malformed("account encryption key"))?;
        let (_, response, _) =
            self.send(Method::Put, "/account/encryption-key", None, Some(&body))?;
        Self::json(&response, "account encryption key")
    }

    pub fn creator_registry(&mut self) -> ApiResult<Option<serk_core::creator::CreatorRegistry>> {
        let (_, body, _) = self.send(Method::Get, "/account/creator-keys", None, None)?;
        Self::json(&body, "creator registry")
    }

    /// 削除していない Vault のすべて（同期とは別に読む。キャッシュは変えない）。
    pub(crate) fn vaults(&mut self) -> ApiResult<Vec<VaultDto>> {
        #[derive(Deserialize)]
        struct Page {
            vaults: Vec<VaultDto>,
            cursor: i64,
            has_more: bool,
        }
        let mut all = Vec::new();
        let mut after = 0;
        loop {
            let path = format!("/vaults?after={after}");
            let (_, body, _) = self.send(Method::Get, &path, None, None)?;
            let page: Page = Self::json(&body, "vaults")?;
            all.extend(page.vaults);
            if !page.has_more {
                return Ok(all);
            }
            // 進まないページを返し続けるサーバで、終わらなくなるのを防ぐ。
            if page.cursor <= after {
                return Err(ApiError::Malformed("vaults"));
            }
            after = page.cursor;
        }
    }

    /// 登録済みの署名鍵の一覧（表示用。端末の名前・日時・その鍵で作った Vault の数）。
    pub fn creator_signers(&mut self) -> ApiResult<CreatorSignerList> {
        let (_, body, _) = self.send(Method::Get, "/account/creator-keys/signers", None, None)?;
        Self::json(&body, "creator signers")
    }

    pub fn put_creator_registry(
        &mut self,
        registry: &serk_core::creator::CreatorRegistry,
        current_auth_key: &str,
        acknowledged_vaults: &[String],
    ) -> ApiResult<serk_core::creator::CreatorRegistry> {
        #[derive(Serialize)]
        struct Request<'a> {
            registry: &'a serk_core::creator::CreatorRegistry,
            current_auth_key: &'a str,
            // この欄を知らないサーバは、欄があると断る。要るときだけ送る。
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            acknowledged_vaults: &'a [String],
        }
        let body = serk_core::json::to_vec_zeroizing(&Request {
            registry,
            current_auth_key,
            acknowledged_vaults,
        })
        .map_err(|_| ApiError::Malformed("creator registry"))?;
        let (_, response, _) =
            self.send(Method::Put, "/account/creator-keys", None, Some(&body))?;
        Self::json(&response, "creator registry")
    }

    /// マスターパスワードを変える（`POST /account/password`、ADR 0016 の 2-4）。`vaults` は、同じ
    /// パラメータで預けたラップとあわせて全 Vault。
    ///
    /// 版 2 のアカウントでは `vaults` を空にし、`account_key` に新しい Master Key で包んだ Account Key を
    /// 渡す（`key_hierarchy: 2` を付ける。ADR 0017 の 1）。一時保存は使わない。
    pub fn change_password(
        &mut self,
        current_auth_key: &str,
        new_auth_key: &str,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        vaults: &[VaultRewrap],
        account_key: Option<&AccountKeyRewrap>,
    ) -> ApiResult<PasswordChanged> {
        #[derive(Serialize)]
        struct Req<'a> {
            current_auth_key: &'a str,
            new_auth_key: &'a str,
            expected_generation: i64,
            master_kdf: &'a MasterKdfDto,
            vaults: &'a [VaultRewrap],
            #[serde(skip_serializing_if = "Option::is_none")]
            key_hierarchy: Option<i64>,
            #[serde(flatten, skip_serializing_if = "Option::is_none")]
            account_key: Option<&'a AccountKeyRewrap>,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            current_auth_key,
            new_auth_key,
            expected_generation,
            master_kdf,
            vaults,
            key_hierarchy: account_key.map(|_| 2),
            account_key,
        })
        .map_err(|_| ApiError::Malformed("password"))?;
        let (_, res, _) = self.send(Method::Post, "/account/password", None, Some(&body))?;
        Self::json(&res, "password")
    }

    /// パスワードの変更で送るラップの一部を預ける（`POST /account/password/staged-vaults`）。
    pub fn stage_password_vaults(
        &mut self,
        expected_generation: i64,
        master_kdf: &MasterKdfDto,
        vaults: &[VaultRewrap],
    ) -> ApiResult<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "expected_generation": expected_generation,
            "master_kdf": master_kdf,
            "vaults": vaults,
        }))
        .map_err(|_| ApiError::Malformed("password"))?;
        self.send(
            Method::Post,
            "/account/password/staged-vaults",
            None,
            Some(&body),
        )?;
        Ok(())
    }

    /// メールアドレスを変える（`POST /account/email`、ADR 0016 の 3-1）。正規化した新しいアドレスを返す。
    pub fn change_email(&mut self, current_auth_key: &str, new_email: &str) -> ApiResult<String> {
        #[derive(Serialize)]
        struct Req<'a> {
            current_auth_key: &'a str,
            new_email: &'a str,
        }
        #[derive(Deserialize)]
        struct Res {
            #[serde(deserialize_with = "server_text")]
            email: String,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req {
            current_auth_key,
            new_email,
        })
        .map_err(|_| ApiError::Malformed("email"))?;
        let (_, res, _) = self.send(Method::Post, "/account/email", None, Some(&body))?;
        Ok(Self::json::<Res>(&res, "email")?.email)
    }

    /// アカウントとすべてのデータを消す（`DELETE /account`、ADR 0016 の 5-1）。
    pub fn delete_account(&mut self, current_auth_key: &str) -> ApiResult<()> {
        #[derive(Serialize)]
        struct Req<'a> {
            current_auth_key: &'a str,
        }
        let body = serk_core::json::to_vec_zeroizing(&Req { current_auth_key })
            .map_err(|_| ApiError::Malformed("account"))?;
        self.send(Method::Delete, "/account", None, Some(&body))?;
        Ok(())
    }

    pub fn revisions(&mut self, vault_id: &str, item_id: &str) -> ApiResult<Vec<RevisionDto>> {
        let (_, body, _) = self.send(
            Method::Get,
            &format!("/vaults/{vault_id}/items/{item_id}/revisions"),
            None,
            None,
        )?;
        Ok(Self::json::<RevisionList>(&body, "revisions")?.revisions)
    }
}

#[cfg(test)]
thread_local! {
    /// テストだけ：`GET /account/master-kdf` を送った回数。
    pub(crate) static MASTER_KDF_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ID を持つ応答は、形の合わない ID が 1 つでもあれば、応答ごと断る。今までの ID は断らない。
    #[test]
    fn responses_with_an_unexpected_id_are_refused() {
        let vault = |id: &str| {
            serde_json::json!({"id": id, "encrypted_metadata": "", "wrapped_key": "",
                "generation": 1, "key_epoch": 1, "version": 1, "sync_cursor": 1})
        };
        let item = |id: &str, vault: &str| {
            serde_json::json!({"id": id, "vault_id": vault, "encrypted_payload": "", "version": 1,
                "revision": 1, "created_at": 0, "updated_at": 0})
        };
        let page = |name: &str, row: serde_json::Value| serde_json::json!({"cursor": 1, "has_more": false, name: [row]});
        let parses = |id: &str| {
            let mut with_key = vault("v");
            with_key["account_key_id"] = id.into();
            let sync = [
                page("vaults", vault(id)),
                page("vaults", with_key),
                page("items", item(id, "v")),
                page("items", item("i", id)),
                page(
                    "deleted",
                    serde_json::json!({"vault_id": id, "change_seq": 1}),
                ),
                page(
                    "deleted",
                    serde_json::json!({"vault_id": "v", "item_id": id, "change_seq": 1}),
                ),
            ];
            let mut results: Vec<bool> = sync
                .into_iter()
                .map(|page| serde_json::from_value::<SyncPage>(page).is_ok())
                .collect();
            let rotation = |rotation: &str, missing: &str| {
                serde_json::from_value::<RotationDto>(serde_json::json!({
                    "rotation_id": rotation, "key_epoch": 2, "wrapped_key": "",
                    "encrypted_metadata": "", "base_version": 1, "missing": [missing]}))
                .is_ok()
            };
            results.push(rotation(id, "i"));
            results.push(rotation("r", id));
            results.push(
                serde_json::from_value::<StageResult>(serde_json::json!({"stale": [id]})).is_ok(),
            );
            for name in ["account_key_id", "pending_account_key_id"] {
                let state = serde_json::json!({"master_key_generation": 1, name: id});
                results.push(serde_json::from_value::<MasterKdfState>(state).is_ok());
            }
            for name in ["signer_id", "service_id"] {
                let mut signer = serde_json::json!({"signer_id": "s", "service_id": "s",
                    "public_key": "", "revoked": false, "device_name": "", "registered_at": null,
                    "revoked_at": null, "vault_count": 0});
                signer[name] = id.into();
                results.push(serde_json::from_value::<CreatorSignerInfo>(signer).is_ok());
            }
            let account = serde_json::json!({"account_id": id, "email": "dev@example.com",
                "master_key_generation": 0, "passkeys": 0});
            results.push(serde_json::from_value::<AccountInfo>(account).is_ok());
            results
        };
        let longest = "x".repeat(128);
        for id in [
            "v",
            "vault_01-A",
            "-bCdEfGhIjKlMnOpQrStUv",
            "--dEfGhIjKlMnOpQrStU_w",
            &longest,
        ] {
            assert!(parses(id).iter().all(|ok| *ok), "{id}");
        }
        let too_long = "x".repeat(129);
        for id in [
            "",
            "a b",
            "a\nb",
            "a`b",
            "a\u{1b}[2J",
            "a/b",
            "a;b",
            "$(a)",
            "日本",
            &too_long,
        ] {
            assert!(parses(id).iter().all(|ok| !ok), "{id:?}");
        }
    }

    #[test]
    fn a_server_email_with_control_characters_is_refused() {
        let account = |email: &str| {
            serde_json::from_value::<AccountInfo>(serde_json::json!({"account_id": "a",
                "email": email, "master_key_generation": 0, "passkeys": 0}))
        };
        assert!(account("dev@example.com").is_ok());
        assert!(account("dev@example.com\u{1b}[2J").is_err());
    }

    /// `registration-params` に決まった応答を返すサーバを立てる。
    fn serve_registration_params(
        status: axum::http::StatusCode,
        body: &'static str,
    ) -> (tokio::runtime::Runtime, String) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let url = rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let app = axum::Router::new().fallback(move || async move { (status, body) });
            tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            format!("http://{addr}")
        });
        (rt, url)
    }

    /// Codex レビュー 1 回目 P2：第 2 段を知らない serk-server（`not_found` の 404）では、第 2 段なしで
    /// 登録する。#155：プロキシの 404（HTML）と、目標の欄が無い 200 は、登録できると確かめたことにしない。
    #[test]
    fn registration_params_distinguish_old_servers_from_broken_responses() {
        use axum::http::StatusCode;
        let (_rt, url) =
            serve_registration_params(StatusCode::NOT_FOUND, r#"{"error":"not_found"}"#);
        assert_eq!(Client::new(&url).registration_params().unwrap(), None);
        let (_rt, url) = serve_registration_params(StatusCode::OK, r#"{"master_kdf_target":null}"#);
        assert_eq!(Client::new(&url).registration_params().unwrap(), None);
        let (_rt, url) = serve_registration_params(StatusCode::NOT_FOUND, "<html>404</html>");
        assert!(Client::new(&url).registration_params().is_err());
        let (_rt, url) = serve_registration_params(StatusCode::OK, "[null]");
        assert!(Client::new(&url).registration_params().is_err());
        let (_rt, url) = serve_registration_params(StatusCode::OK, "{}");
        assert!(matches!(
            Client::new(&url).registration_params(),
            Err(ApiError::Malformed("registration-params"))
        ));
    }

    #[test]
    fn server_url_requires_tls_except_loopback() {
        assert_eq!(
            normalize_server("https://serk.example.com/").unwrap(),
            "https://serk.example.com"
        );
        assert_eq!(
            normalize_server("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize_server("http://localhost").is_ok());
        assert!(normalize_server("http://[::1]:9000/").is_ok());
        for bad in [
            "http://serk.example.com",
            "http://127.0.0.1.example.com",
            "ftp://serk.example.com",
            "serk.example.com",
            "https://user:pw@serk.example.com",
            "https://serk.example.com/?x=1",
            "https://",
        ] {
            assert!(normalize_server(bad).is_err(), "{bad}");
        }
    }
}
