//! `/api/v1` 配下の JSON API。

pub mod account;
pub(crate) mod account_encryption;
pub mod account_key;
pub mod auth;
mod cli_approval;
mod creator_registry;
mod extension_approval;
pub mod invites;
pub mod items;
pub(crate) mod local_transfer;
pub mod login;
mod page;
pub mod passkeys;
pub mod prf;
pub mod quota;
pub(crate) mod recovery;
pub mod rotation;
pub mod scope;
pub mod sync;
pub mod vaults;

use axum::extract::{DefaultBodyLimit, FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::AppState;
use crate::error::{ApiError, ApiResult};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/local-transfer", post(local_transfer::start))
        .route(
            "/local-transfer/{id}",
            get(local_transfer::offer).delete(local_transfer::remove),
        )
        .route(
            "/local-transfer/{id}/reply",
            get(local_transfer::poll).post(local_transfer::submit),
        )
        .route("/auth/register", post(auth::register))
        .route("/auth/kdf-params", post(auth::kdf_params))
        .route(
            "/auth/registration-params",
            get(auth::registration_params).post(invites::check_registration),
        )
        .route(
            "/account/master-kdf",
            get(account::get_master_kdf)
                .post(account::switch_master_kdf)
                .layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/master-kdf/staged-vaults",
            post(account::stage_vaults)
                .delete(account::clear_staged_vaults)
                .layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/key-hierarchy",
            post(account::switch_key_hierarchy)
                .layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/key-hierarchy/staged-vaults",
            post(account::stage_key_hierarchy_vaults)
                .delete(account::clear_key_hierarchy_staged_vaults)
                .layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/creator-keys/checkpoint",
            get(creator_registry::checkpoint),
        )
        .route(
            "/account/creator-keys/signers",
            get(creator_registry::signers),
        )
        .route(
            "/account/creator-keys",
            get(creator_registry::get).put(creator_registry::put),
        )
        .route(
            "/account/encryption-key",
            get(account_encryption::get).put(account_encryption::put),
        )
        .route(
            "/account/account-key/rotation",
            get(account_key::status)
                .post(account_key::begin)
                .delete(account_key::abort),
        )
        .route(
            "/account/account-key/rotation/finalize",
            post(account_key::finalize),
        )
        .route(
            "/account",
            get(account::get_account).delete(account::delete_account),
        )
        .route(
            "/account/recovery-key",
            get(recovery::status)
                .put(recovery::put)
                .delete(recovery::delete),
        )
        .route("/account/recovery-key/confirm", post(recovery::confirm))
        .route("/auth/recovery/start", post(recovery::start))
        .route(
            "/auth/recovery/second-factor/options",
            post(recovery::options),
        )
        .route(
            "/auth/recovery/second-factor",
            post(recovery::second_factor),
        )
        .route("/auth/recovery/params", post(recovery::params))
        .route("/auth/recovery/complete", post(recovery::complete))
        .route("/account/email", post(account::change_email))
        .route(
            "/account/password",
            post(account::change_password).layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/password/staged-vaults",
            post(account::stage_password_vaults)
                .delete(account::clear_password_staged_vaults)
                .layer(DefaultBodyLimit::max(account::SWITCH_BODY_LIMIT)),
        )
        .route(
            "/account/passkeys",
            get(passkeys::list).post(passkeys::register),
        )
        .route(
            "/account/passkeys/registration/options",
            post(passkeys::registration_options),
        )
        .route(
            "/account/passkeys/{id}",
            axum::routing::patch(passkeys::rename).delete(passkeys::delete),
        )
        .route(
            "/account/passkeys/{id}/prf/options",
            post(prf::enable_options),
        )
        .route(
            "/account/passkeys/{id}/prf",
            axum::routing::put(prf::enable).delete(prf::disable),
        )
        .route("/account/step-up/options", post(passkeys::step_up_options))
        .route("/account/step-up", post(passkeys::step_up))
        .route(
            "/account/recovery-codes",
            get(passkeys::recovery_codes_status).post(passkeys::regenerate_recovery_codes),
        )
        .route("/auth/login", post(auth::login))
        .route("/auth/cli-approval/start", post(cli_approval::start))
        .route("/auth/cli-approval/lookup", post(cli_approval::lookup))
        .route("/auth/cli-approval/options", post(cli_approval::options))
        .route("/auth/cli-approval/approve", post(cli_approval::approve))
        .route("/auth/cli-approval/deny", post(cli_approval::deny))
        .route("/auth/cli-approval/poll", post(cli_approval::poll))
        .route(
            "/auth/extension-approvals/start",
            post(extension_approval::start),
        )
        .route(
            "/auth/extension-approvals/scope-change",
            post(extension_approval::scope_change),
        )
        .route(
            "/auth/extension-approvals/lookup",
            post(extension_approval::lookup),
        )
        .route(
            "/auth/extension-approvals/options",
            post(extension_approval::options),
        )
        .route(
            "/auth/extension-approvals/approve",
            post(extension_approval::approve),
        )
        .route(
            "/auth/extension-approvals/deny",
            post(extension_approval::deny),
        )
        .route(
            "/auth/extension-approvals/poll",
            post(extension_approval::poll),
        )
        .route(
            "/auth/extension-approvals/cancel",
            post(extension_approval::cancel),
        )
        .route(
            "/auth/extension-session/shrink",
            post(extension_approval::shrink),
        )
        .route("/auth/login/passkey/options", post(login::passkey_options))
        .route("/auth/login/passkey", post(login::passkey_login))
        .route("/auth/login/recovery", post(login::recovery_login))
        .route("/auth/passkey-unlock/options", post(prf::unlock_options))
        .route("/auth/passkey-unlock", post(prf::unlock))
        .route("/auth/login/poll", post(login::poll))
        .route("/auth/login/approvals/lookup", post(login::approval_lookup))
        .route(
            "/auth/login/approvals/approve",
            post(login::approval_approve),
        )
        .route("/auth/login/approvals/deny", post(login::approval_deny))
        .route(
            "/auth/login/approvals/options",
            post(login::approval_options),
        )
        .route("/auth/refresh", post(auth::refresh))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/sessions", get(auth::list_sessions))
        .route(
            "/auth/extension-sessions",
            post(auth::issue_extension_session),
        )
        .route(
            "/auth/sessions/{session_id}",
            axum::routing::delete(auth::revoke_session),
        )
        .route(
            "/account/vault-creation",
            get(vaults::creation_capabilities),
        )
        .route("/vaults", get(vaults::list).post(vaults::create))
        .route(
            "/vaults/{vault_id}/creation-receipt",
            get(vaults::creation_receipt),
        )
        .route(
            "/vaults/{vault_id}",
            get(vaults::get_one)
                .patch(vaults::update)
                .delete(vaults::delete),
        )
        .route(
            "/vaults/{vault_id}/rotation",
            get(rotation::get_one)
                .post(rotation::begin)
                .delete(rotation::abort),
        )
        .route(
            "/vaults/{vault_id}/rotation/items",
            axum::routing::put(rotation::stage)
                .layer(DefaultBodyLimit::max(items::UPDATE_BODY_LIMIT)),
        )
        .route("/vaults/{vault_id}/rotation/commit", post(rotation::commit))
        .route(
            "/vaults/{vault_id}/items",
            get(items::list)
                .post(items::create)
                .layer(DefaultBodyLimit::max(items::CREATE_BODY_LIMIT)),
        )
        .route(
            "/vaults/{vault_id}/items/{item_id}",
            get(items::get_one)
                .put(items::update)
                .delete(items::delete)
                .layer(DefaultBodyLimit::max(items::UPDATE_BODY_LIMIT)),
        )
        .route(
            "/vaults/{vault_id}/items/{item_id}/restore",
            post(items::restore),
        )
        .route(
            "/vaults/{vault_id}/items/{item_id}/revisions",
            get(items::revisions),
        )
        .route("/sync", get(sync::sync))
        .fallback(not_found)
}

/// `GET /api/v1/health` の応答。
#[derive(Debug, Serialize)]
pub struct Health {
    pub status: &'static str,
    pub version: &'static str,
    pub database: &'static str,
}

/// サーバと DB の疎通を返す。DB に届かなければ 503 を返す。
async fn health(State(state): State<AppState>) -> (StatusCode, Json<Health>) {
    let db_ok = crate::db::ping(&state.pool).await.is_ok();
    let (code, status, database) = if db_ok {
        (StatusCode::OK, "ok", "ok")
    } else {
        tracing::warn!("health: データベースに接続できません");
        (StatusCode::SERVICE_UNAVAILABLE, "degraded", "unavailable")
    };
    (
        code,
        Json(Health {
            status,
            version: env!("CARGO_PKG_VERSION"),
            database,
        }),
    )
}

/// 未定義の API は SPA にフォールバックさせず、JSON の 404 を返す。
async fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({ "error": "not_found" })),
    )
}

/// JSON の本文。読めなかったときに serde のエラー文（入力の断片を含みうる）を返さない。
pub struct ApiJson<T>(pub T);

impl<S, T> FromRequest<S> for ApiJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let Json(value) = Json::<T>::from_request(req, state).await?;
        Ok(Self(value))
    }
}

/// 秘密の値（Auth Key・リフレッシュトークン）を含む認証リクエストの本文の上限（既定）。
pub const SECRET_BODY_LIMIT: usize = 64 * 1024;

/// 秘密の値を含む JSON の本文（登録・ログイン・トークン更新）。
///
/// [`ApiJson`]（axum の `Json`）は本文を通常のバッファに集めてから解析し、そのまま解放する。
/// こちらは本文を最初から上限ぶん確保したゼロ化バッファ（再確保しないので途中のコピーも
/// 残らない）に読み込み、解析に成功しても失敗してもドロップ時に消す。受け取ったフレームの
/// バッファも、ほかから参照されていなければその場でゼロ化する（hyper の受信バッファと共有
/// されているものは消せない）。
///
/// 秘密のフィールド（Auth Key・リフレッシュトークン）は `serk_core::json::secret_zeroizing_string`
/// で読む。`serde_json` の作業用バッファを使わずに本文から借用して展開するので、エスケープを
/// 含む表記でも、ゼロ化されないコピーは残らない。
///
/// `LIMIT` は本文の上限（バイト）。既定は [`SECRET_BODY_LIMIT`]。全 Vault のラップを載せる
/// パスワードの変更のように大きな本文を受けるときだけ、上げる（上限ぶんを最初に確保するので、
/// 認証の前に受ける要求では上げない）。
pub struct SecretJson<T, const LIMIT: usize = SECRET_BODY_LIMIT>(pub T);

impl<S, T, const LIMIT: usize> FromRequest<S> for SecretJson<T, LIMIT>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, _state: &S) -> Result<Self, Self::Rejection> {
        use http_body_util::BodyExt as _;
        use zeroize::{Zeroize as _, Zeroizing};

        if !is_json(req.headers()) {
            return Err(ApiError::UnsupportedMediaType);
        }
        let mut body = req.into_body();
        let mut buf = Zeroizing::new(Vec::with_capacity(LIMIT));
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| ApiError::BadRequest("invalid_body"))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let fits = buf.len() + data.len() <= LIMIT;
            if fits {
                buf.extend_from_slice(&data);
            }
            if let Ok(mut owned) = data.try_into_mut() {
                owned.as_mut().zeroize();
            }
            if !fits {
                return Err(ApiError::PayloadTooLarge);
            }
        }
        // serde のエラー文は入力の断片を含みうるので返さない。
        let value =
            serde_json::from_slice(&buf).map_err(|_| ApiError::BadRequest("invalid_json"))?;
        Ok(Self(value))
    }
}

/// 本文が空なら `None`、あれば [`SecretJson`] と同じく読む（本文を付けない古いクライアントの要求を
/// 通しつつ、パスキーだけで始めたセッションの Auth Key を受け取るため。ADR 0017 の 4）。
pub struct OptionalSecretJson<T>(pub Option<T>);

impl<S, T> FromRequest<S> for OptionalSecretJson<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        let empty = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim() == "0")
            || (!req.headers().contains_key(header::CONTENT_TYPE)
                && !req.headers().contains_key(header::TRANSFER_ENCODING)
                && !req.headers().contains_key(header::CONTENT_LENGTH));
        if empty {
            return Ok(Self(None));
        }
        let SecretJson(value) = SecretJson::<T>::from_request(req, state).await?;
        Ok(Self(Some(value)))
    }
}

/// クライアントから受け取る WebAuthn のクレデンシャル（登録とアサーション）。
///
/// クライアントの拡張の結果（`clientExtensionResults`）に PRF の値（`prf.results`）が入っていれば、
/// 読まずに断る（400 `invalid_json`。ログにも残さない）。PRF の値はサーバに送らない決まりで（ADR 0017 の
/// 6）、クライアントの誤りを早く見つけるため。webauthn-rs の型は知らない拡張を黙って捨てるので、
/// 型に読む前に確かめる。
///
/// 確かめるときに PRF の値を写さないよう、クレデンシャルの JSON は本文のバッファから借りたまま
/// （`RawValue`）読み、値は読み飛ばす（`IgnoredAny`）。本文から借りるので、[`SecretJson`]（ゼロ化する
/// バッファから `from_slice` で読む）の中でだけ使う。
pub struct ClientCredential<T>(pub T);

impl<T> std::ops::Deref for ClientCredential<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

impl<'de, T: DeserializeOwned> serde::Deserialize<'de> for ClientCredential<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::{Error as _, IgnoredAny};

        #[derive(serde::Deserialize)]
        struct Prf {
            #[serde(default)]
            results: Option<IgnoredAny>,
        }
        #[derive(serde::Deserialize)]
        struct Extensions {
            #[serde(default)]
            prf: Option<Prf>,
        }
        #[derive(serde::Deserialize)]
        struct Probe {
            #[serde(default, rename = "clientExtensionResults")]
            client: Option<Extensions>,
            #[serde(default)]
            extensions: Option<Extensions>,
        }

        let raw: &'de serde_json::value::RawValue = serde::Deserialize::deserialize(d)?;
        let probe: Probe =
            serde_json::from_str(raw.get()).map_err(|_| D::Error::custom("invalid_credential"))?;
        let has_prf_results = [probe.client, probe.extensions]
            .into_iter()
            .flatten()
            .filter_map(|e| e.prf)
            .any(|p| p.results.is_some());
        if has_prf_results {
            return Err(D::Error::custom("prf_results"));
        }
        serde_json::from_str(raw.get())
            .map(Self)
            .map_err(|_| D::Error::custom("invalid_credential"))
    }
}

/// 秘密の値（アクセストークン・リフレッシュトークン）を含む JSON の応答。
///
/// axum の `Json` は、拡張しながら書くバッファに応答を作り、送ったあとゼロ化せずに解放する。
/// こちらは [`serk_core::json::to_vec_zeroizing`] で大きさを数えてから一度で書き、そのバッファを
/// 所有者にした `Bytes` を本文にする。hyper が本文を送り終えて最後の参照を手放すと、バッファは
/// ゼロ化されてから解放される。
pub struct SecretJsonResponse<T>(pub T);

/// ドロップ時にゼロ化される、応答の本文のバッファ（`Bytes::from_owner` の所有者）。
struct ZeroizingBody(zeroize::Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for ZeroizingBody {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl<T: Serialize> IntoResponse for SecretJsonResponse<T> {
    fn into_response(self) -> Response {
        match serk_core::json::to_vec_zeroizing(&self.0) {
            Ok(buf) => (
                [(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                )],
                axum::body::Body::from(axum::body::Bytes::from_owner(ZeroizingBody(buf))),
            )
                .into_response(),
            Err(_) => ApiError::internal("応答の JSON を作れませんでした").into_response(),
        }
    }
}

/// `Content-Type` が JSON（`application/json` か `+json`）か。
fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .map(|v| v.trim().to_ascii_lowercase())
        .is_some_and(|mime| {
            mime == "application/json"
                || (mime.starts_with("application/") && mime.ends_with("+json"))
        })
}

/// `If-Match` の期待する版を読む。無ければ 428、読めなければ 400。
///
/// `"3"`・`3`・`W/"3"` のどれも受け付ける。
pub fn if_match(headers: &HeaderMap) -> ApiResult<i64> {
    let value = headers
        .get(header::IF_MATCH)
        .ok_or(ApiError::PreconditionRequired)?
        .to_str()
        .map_err(|_| ApiError::BadRequest("invalid_if_match"))?
        .trim();
    let value = value.strip_prefix("W/").unwrap_or(value).trim_matches('"');
    value
        .parse::<i64>()
        .ok()
        .filter(|v| *v >= 1)
        .ok_or(ApiError::BadRequest("invalid_if_match"))
}

/// 版を `ETag` ヘッダにして応答に付ける。
pub fn with_etag(version: i64, status: StatusCode, body: impl Serialize) -> Response {
    let mut res = (status, Json(body)).into_response();
    if let Ok(v) = HeaderValue::from_str(&format!("\"{version}\"")) {
        res.headers_mut().insert(header::ETAG, v);
    }
    res
}

/// クライアントが決める ID（Vault / Item）の書式を確かめる。
///
/// AAD に入る値なので、1〜128 文字の英数字・`-`・`_` に限る。
pub fn validate_id(id: &str) -> ApiResult<()> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(ApiError::BadRequest("invalid_id"))
    }
}

/// 暗号文が serk の暗号エンベロープの形かを確かめる。
///
/// サーバは復号できないが、平文を誤って送ってきた場合に保存せずに断る。
pub fn validate_envelope(value: &str) -> ApiResult<()> {
    value
        .parse::<serk_core::Envelope>()
        .map(|_| ())
        .map_err(|_| ApiError::BadRequest("invalid_envelope"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn if_match_accepts_common_forms() {
        for (raw, expected) in [("\"3\"", 3), ("3", 3), ("W/\"7\"", 7)] {
            let mut h = HeaderMap::new();
            h.insert(header::IF_MATCH, HeaderValue::from_static(raw));
            assert_eq!(if_match(&h).ok(), Some(expected), "{raw}");
        }
        assert!(matches!(
            if_match(&HeaderMap::new()),
            Err(ApiError::PreconditionRequired)
        ));
        let mut h = HeaderMap::new();
        h.insert(header::IF_MATCH, HeaderValue::from_static("*"));
        assert!(matches!(if_match(&h), Err(ApiError::BadRequest(_))));
    }

    #[test]
    fn validate_id_rejects_odd_characters() {
        assert!(validate_id("vault_01-A").is_ok());
        for bad in ["", "a/b", "a b", "日本", &"x".repeat(129)] {
            assert!(validate_id(bad).is_err(), "{bad}");
        }
    }
}
