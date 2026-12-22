//! 拡張用のセッションの範囲の照合（ADR 0014 の 2、#109）。
//!
//! 拡張用のセッションで通す route を [`EXTENSION_ROUTES`] の一覧だけにし、照合はここ 1 か所で行う。
//! [`AuthUser`](crate::api::auth::AuthUser) の extractor が、セッションを引いたあとに
//! [`authorize`] を呼ぶ。一覧に無い route（あとから足した route も含む）は 403 で断る。
//!
//! 通すもの：
//! - 範囲の Vault の行とラップ済み鍵（`GET /vaults/{vault_id}`）
//! - 範囲の Vault に絞った差分同期（`GET /sync?vault_ids=...`。`vault_ids` は必須で、範囲に
//!   含まれる ID だけ）
//! - 第 2 段の鍵導出のパラメータ（`GET /account/master-kdf`）。鍵の階層の版 2（ADR 0017 の 1）では、
//!   Master Key で包んだ Account Key（暗号文）と Account Key の ID も含む。開くには Master Key（マスター
//!   パスワードと Secret Key）が要る。拡張だけで解錠するときは、解錠のあいだだけ Master Key と Account Key を
//!   持ち、範囲の Vault Key を開いたら捨てる（ADR 0014 の 2）。範囲の外の Vault のラップは、拡張用の
//!   セッションでは取れない。ただし、パスキーの承認で発行したセッション（`login_method =
//!   extension_approval`）では断る（ADR 0014 の 9-4）
//! - 範囲の変更の要求の開始（`POST /auth/extension-approvals/scope-change`。ADR 0014 の 9-4）
//! - 自分の範囲を縮める（`POST /auth/extension-session/shrink`。広げることはできない。ADR 0014 の 9-4）
//! - 自分のログアウト（`POST /auth/logout`）。リフレッシュは `AuthUser` を使わず、
//!   リフレッシュトークンで同じセッションの行を更新するので、範囲はそのまま引き継がれる

use axum::extract::{FromRequestParts as _, MatchedPath, Query, RawPathParams};
use axum::http::Method;
use axum::http::request::Parts;
use sqlx::SqlitePool;

use crate::api::sync::{SyncQuery, VaultFilter};
use crate::error::{ApiError, ApiResult};

/// 拡張用のセッションの範囲に入れられる Vault の数の上限（差分同期の絞りの上限と同じ）。
pub const MAX_SCOPE_VAULTS: usize = crate::api::sync::MAX_VAULT_FILTER;

/// API の route の前置き（`lib::router` が `/api/v1` に入れ子にしている）。
const API_PREFIX: &str = "/api/v1";

/// 範囲の Vault の 1 件（Vault の ID と、発行したときの `generation`）。
#[derive(Debug, Clone, PartialEq, Eq, sqlx::FromRow)]
pub struct ScopedVault {
    pub vault_id: String,
    pub generation: i64,
}

/// route ごとの通し方。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// 範囲に関係なく通す（秘密を含まない読み取りと、自分のログアウト）。
    Always,
    /// マスターパスワード由来のセッションだけ通す。パスキーの承認で発行したセッション
    /// （`login_method = extension_approval`）は断る（ADR 0014 の 9-4）。
    MasterKdf,
    /// パスの `{vault_id}` が範囲の Vault で、同じ `generation` のときだけ通す。
    VaultInScope,
    /// クエリの `vault_ids` があり、どれも範囲の Vault のときだけ通す。
    SyncInScope,
}

/// 拡張用のセッションで通す route（メソッド、`/api/v1` から下のパス、通し方）。
///
/// ここに無い route は断る。route を足すときは、拡張用のセッションに許すかを ADR 0014 の 2 に
/// 照らして決め、許すものだけをここに足す。
const EXTENSION_ROUTES: &[(Method, &str, Rule)] = &[
    (Method::GET, "/vaults/{vault_id}", Rule::VaultInScope),
    (Method::GET, "/sync", Rule::SyncInScope),
    (Method::GET, "/account/master-kdf", Rule::MasterKdf),
    (
        Method::GET,
        "/account/creator-keys/checkpoint",
        Rule::Always,
    ),
    (
        Method::POST,
        "/auth/extension-approvals/scope-change",
        Rule::Always,
    ),
    (Method::POST, "/auth/extension-session/shrink", Rule::Always),
    (Method::POST, "/auth/logout", Rule::Always),
];

fn rule_for(method: &Method, matched: &str) -> Option<Rule> {
    let path = matched.strip_prefix(API_PREFIX)?;
    EXTENSION_ROUTES
        .iter()
        .find(|(m, p, _)| m == method && *p == path)
        .map(|(_, _, rule)| *rule)
}

/// 一覧のルールのうち、セッションの種類だけで決まる判定（範囲の Vault を見ないもの）。
fn check_rule(rule: Rule, extension_approval: bool) -> ApiResult<()> {
    match rule {
        // マスターパスワード由来のセッションだけが、Master Key を作る値を取れる（ADR 0014 の 9-4）。
        Rule::MasterKdf if extension_approval => Err(ApiError::Forbidden("out_of_scope")),
        _ => Ok(()),
    }
}

/// 拡張用のセッションでこの要求を通してよいかを確かめる。だめなら 403 `out_of_scope`。
pub(crate) async fn authorize(
    parts: &mut Parts,
    pool: &SqlitePool,
    user_id: i64,
    scope: &[ScopedVault],
    extension_approval: bool,
) -> ApiResult<()> {
    let forbidden = ApiError::Forbidden("out_of_scope");
    let matched = parts
        .extensions
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned());
    let Some(rule) = matched.and_then(|m| rule_for(&parts.method, &m)) else {
        return Err(forbidden);
    };
    check_rule(rule, extension_approval)?;
    match rule {
        Rule::Always | Rule::MasterKdf => Ok(()),
        Rule::VaultInScope => {
            let params = RawPathParams::from_request_parts(parts, &())
                .await
                .map_err(|_| ApiError::Forbidden("out_of_scope"))?;
            let vault_id = params
                .iter()
                .find(|(k, _)| *k == "vault_id")
                .map(|(_, v)| v.to_owned());
            let Some(scoped) =
                vault_id.and_then(|id| scope.iter().find(|s| s.vault_id == id).cloned())
            else {
                return Err(ApiError::Forbidden("out_of_scope"));
            };
            // 範囲の Vault を消して同じ ID で作り直したものは、範囲に入れない（無いものとして扱う）。
            let current: Option<i64> =
                sqlx::query_scalar("SELECT generation FROM vaults WHERE user_id = ? AND id = ?")
                    .bind(user_id)
                    .bind(&scoped.vault_id)
                    .fetch_optional(pool)
                    .await?;
            match current {
                Some(generation) if generation != scoped.generation => Err(ApiError::NotFound),
                _ => Ok(()),
            }
        }
        Rule::SyncInScope => {
            let Query(q) = Query::<SyncQuery>::try_from_uri(&parts.uri)
                .map_err(|_| ApiError::BadRequest("invalid_query"))?;
            let filter = VaultFilter::parse(q.vault_ids.as_deref())?.ok_or(forbidden)?;
            if filter
                .ids()
                .iter()
                .all(|id| scope.iter().any(|s| &s.vault_id == id))
            {
                Ok(())
            } else {
                Err(ApiError::Forbidden("out_of_scope"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_routes_are_denied_by_default() {
        assert_eq!(
            rule_for(&Method::GET, "/api/v1/vaults/{vault_id}"),
            Some(Rule::VaultInScope)
        );
        assert_eq!(
            rule_for(&Method::GET, "/api/v1/sync"),
            Some(Rule::SyncInScope)
        );
        for (method, path) in [
            (Method::DELETE, "/api/v1/vaults/{vault_id}"),
            (Method::PATCH, "/api/v1/vaults/{vault_id}"),
            (Method::HEAD, "/api/v1/vaults/{vault_id}"),
            (Method::GET, "/api/v1/vaults"),
            (Method::GET, "/api/v1/vaults/{vault_id}/items"),
            (Method::POST, "/api/v1/account/master-kdf"),
            (Method::GET, "/api/v1/auth/sessions"),
            (Method::POST, "/api/v1/auth/extension-sessions"),
            (Method::GET, "/vaults/{vault_id}"),
            (Method::GET, "/api/v1/new-route"),
        ] {
            assert_eq!(rule_for(&method, path), None, "{method} {path}");
        }
    }

    #[test]
    fn scope_change_is_allowed_for_extension_sessions() {
        assert_eq!(
            rule_for(
                &Method::POST,
                "/api/v1/auth/extension-approvals/scope-change"
            ),
            Some(Rule::Always)
        );
    }

    #[test]
    fn shrinking_the_scope_is_allowed_for_extension_sessions() {
        assert_eq!(
            rule_for(&Method::POST, "/api/v1/auth/extension-session/shrink"),
            Some(Rule::Always)
        );
    }

    #[test]
    fn master_kdf_is_denied_for_extension_approval_sessions() {
        let rule = rule_for(&Method::GET, "/api/v1/account/master-kdf").unwrap();
        assert_eq!(rule, Rule::MasterKdf);
        // パスキーの承認で発行したセッションは、Master Key を作る値を取れない（ADR 0014 の 9-4）。
        assert!(matches!(
            check_rule(rule, true),
            Err(ApiError::Forbidden("out_of_scope"))
        ));
        // マスターパスワードで始めた拡張のセッションは、これまでどおり通す。
        check_rule(rule, false).unwrap();
    }
}
