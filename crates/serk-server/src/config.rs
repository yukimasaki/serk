//! 環境変数からの設定読み込み。

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::Context as _;
use serk_core::kdf::{BASE_COST_RANGE, KdfCost, KdfCostRange, MASTER_COST_RANGE};
use webauthn_rs::prelude::Url;

/// 既定の待ち受けアドレス（ローカルホストのみ）。
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
/// 既定の DB（カレントディレクトリの SQLite ファイル。無ければ作る）。
pub const DEFAULT_DATABASE_URL: &str = "sqlite://serk.db?mode=rwc";
/// アイテムごとに保持する履歴の既定の世代数（ADR 0008）。
pub const DEFAULT_ITEM_REVISION_LIMIT: u32 = 20;

/// ゴミ箱の既定の保持期間（ADR 0008）。
pub const DEFAULT_TRASH_RETENTION_DAYS: u64 = 30;
/// アカウントごとのアイテムの数の上限の既定（#192）。ほかのパスワードマネージャから数千件を
/// 取り込んでも十分に余る数にしてある。
pub const DEFAULT_ACCOUNT_ITEM_LIMIT: u64 = 100_000;
/// アカウントごとに保存できる暗号文の大きさの上限の既定（MiB、#192）。ログインのアイテムの暗号文は
/// 1 件数 KB なので、1 万件のアイテムに履歴を 20 世代ずつ持っても収まる。
pub const DEFAULT_ACCOUNT_STORAGE_LIMIT_MIB: u64 = 1024;

/// 差分同期の削除記録の既定の保持期間（ADR 0009）。
pub const DEFAULT_TOMBSTONE_RETENTION_DAYS: u64 = 90;

const DAY_SECS: u64 = 24 * 60 * 60;

/// 日数の環境変数を読む。`0` なら `None`（消さない）。
fn days_or_never(name: &str, value: &str) -> anyhow::Result<Option<Duration>> {
    let days: u64 = value
        .parse()
        .with_context(|| format!("{name} の値が不正です: {value}"))?;
    Ok((days > 0).then(|| Duration::from_secs(days.saturating_mul(DAY_SECS))))
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub database_url: String,
    /// TLS 終端プロキシの背後に置いているか（`SERK_BEHIND_TLS_PROXY`）。
    pub behind_tls_proxy: bool,
    pub settings: Settings,
}

impl Config {
    /// 環境変数から読む。未設定なら既定値。
    ///
    /// - `SERK_BIND`・`SERK_DATABASE_URL`
    /// - `SERK_BEHIND_TLS_PROXY`：`1` / `true` なら、ループバック以外での待ち受けを許す
    /// - `SERK_ITEM_REVISION_LIMIT`：アイテムごとの履歴の世代数（既定 20）
    /// - `SERK_TRASH_RETENTION_DAYS`：ゴミ箱の保持日数（既定 30、`0` で自動削除しない）
    /// - `SERK_ACCOUNT_ITEM_LIMIT`：アカウントごとのアイテムの数の上限（ゴミ箱のものを含む。
    ///   既定 100000、`0` で上限なし）
    /// - `SERK_ACCOUNT_STORAGE_LIMIT_MIB`：アカウントごとに保存できる暗号文の大きさの上限（MiB。
    ///   Vault・アイテム・ゴミ箱・履歴の合計。既定 1024、`0` で上限なし）
    /// - `SERK_TOMBSTONE_RETENTION_DAYS`：差分同期の削除記録の保持日数（既定 90、`0` で消さない）
    /// - `SERK_MAX_CONCURRENT_KDF`：登録・ログインの鍵検証を同時に計算する数（既定 4）
    /// - `SERK_KDF_MEMORY_BUDGET_MIB`：登録・ログインの鍵検証の作業領域に使ってよいメモリの合計
    ///   （既定 1024 MiB）。同時に計算する数をこれに収まるまで下げる
    /// - `SERK_KDF_TARGET`：鍵導出の第 2 段と検証子の目標のコスト（ADR 0012）。
    ///   `<メモリ（KiB）>,<反復回数>,<並列度>` の形（例 `262144,3,1`）。無ければ作り直さない
    /// - `SERK_SIGNUPS_ALLOWED`：`false` / `0` / `no` で、アカウントの登録を断る（既定は受け付ける）。
    ///   使う人のアカウントを作ったあとで閉じる。`invite` なら、招待コード（`serk-server invite create`）を
    ///   持つ人だけを登録させる（ADR 0016 の 1-2）
    /// - `SERK_PASSKEY_UNLOCK`：`true` / `1` / `yes` で、パスキーの PRF で開く操作（PRF の有効化と解錠の
    ///   ログイン。ADR 0017 の 2・4）を受け付ける（既定は受け付けない）。同じ DB を使う**すべてのサーバの
    ///   プロセスをこの版に上げてから**有効にする。古い版のサーバは `sessions.login_method` を見ないので、
    ///   パスキーだけで始めたセッションに Auth Key を求められない。`SERK_KEY_HIERARCHY_V2` も要る
    /// - `SERK_KEY_HIERARCHY_V2`：`true` / `1` / `yes` で、鍵の階層の版 2（Account Key を挟む形。
    ///   ADR 0017 の 1）への切り替えの確定を受け付ける（既定は受け付けない）。**Account Key の作り直し
    ///   （ADR 0017 の 1-1）が入るまで有効にしない**。版 2 では、古いパスワードと Secret Key と古い
    ///   バックアップが漏れたときに、パスワードの変更と Vault の鍵のローテーションでは守り直せなくなる。
    ///   また、そのサーバを使うすべてのクライアントを、版 2 を読める版に上げてから有効にする
    /// - `SERK_PUBLIC_URL`：WebUI の公開の URL（例 `https://serk.example.com`）。パスキーの
    ///   オリジンにする（ADR 0015 の 2-1）。無ければ、ループバックで待ち受けるときは
    ///   `http://localhost:<ポート>` にし、TLS 終端プロキシの背後ではパスキーを使えなくする
    /// - `SERK_WEBAUTHN_RP_ID`：パスキーの RP ID（任意）。既定は `SERK_PUBLIC_URL` のホスト名。
    ///   親のドメイン（`example.com`）を指定できる
    /// - `SERK_ALLOWED_EXTENSION_IDS`：承認を受け付ける拡張の ID（カンマ区切り）。既定は serk の
    ///   拡張の ID（`hnfmbjiopnedcjldcldgicgjefldoilo`）
    pub fn from_env() -> anyhow::Result<Self> {
        // UTF-8 として読めない値は、未設定とみなさず、不正な値として起動を断る
        // （`SERK_SIGNUPS_ALLOWED` が読めずに、登録を開いたまま起動しないように）。
        Self::from_lookup(|key| match std::env::var(key) {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => Some("\u{fffd}".to_owned()),
        })
    }

    /// 値の取り出し方を渡して読む（テスト用）。
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let bind = get("SERK_BIND").unwrap_or_else(|| DEFAULT_BIND.to_owned());
        let bind: SocketAddr = bind
            .parse()
            .with_context(|| format!("SERK_BIND の値が不正です: {bind}"))?;
        let database_url =
            get("SERK_DATABASE_URL").unwrap_or_else(|| DEFAULT_DATABASE_URL.to_owned());
        let behind_tls_proxy = get("SERK_BEHIND_TLS_PROXY").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });

        // 登録・ログイン・トークン更新は Auth Key とトークンを本文で受け取る。平文の HTTP で
        // 外へ公開しないよう、ループバック以外で待ち受けるのは TLS 終端プロキシの背後に限る。
        if !bind.ip().is_loopback() && !behind_tls_proxy {
            anyhow::bail!(
                "SERK_BIND（{bind}）がループバック以外です。serk-server は TLS を終端しないので、\
                 TLS 終端プロキシの背後に置き、SERK_BEHIND_TLS_PROXY=1 を設定してください"
            );
        }

        let mut settings = Settings::default();
        if let Some(limit) = get("SERK_ITEM_REVISION_LIMIT") {
            settings.item_revision_limit = limit
                .parse()
                .with_context(|| format!("SERK_ITEM_REVISION_LIMIT の値が不正です: {limit}"))?;
        }
        if let Some(days) = get("SERK_TRASH_RETENTION_DAYS") {
            settings.trash_retention = days_or_never("SERK_TRASH_RETENTION_DAYS", &days)?;
        }
        if let Some(n) = get("SERK_ACCOUNT_ITEM_LIMIT") {
            settings.account_item_limit = n
                .trim()
                .parse()
                .with_context(|| format!("SERK_ACCOUNT_ITEM_LIMIT の値が不正です: {n}"))?;
        }
        if let Some(mib) = get("SERK_ACCOUNT_STORAGE_LIMIT_MIB") {
            settings.account_storage_limit_bytes = mib
                .trim()
                .parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(1024 * 1024))
                .filter(|n| i64::try_from(*n).is_ok())
                .with_context(|| format!("SERK_ACCOUNT_STORAGE_LIMIT_MIB の値が不正です: {mib}"))?;
        }
        if let Some(days) = get("SERK_TOMBSTONE_RETENTION_DAYS") {
            settings.tombstone_retention = days_or_never("SERK_TOMBSTONE_RETENTION_DAYS", &days)?;
        }
        if let Some(n) = get("SERK_MAX_CONCURRENT_KDF") {
            settings.max_concurrent_kdf = n
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .with_context(|| format!("SERK_MAX_CONCURRENT_KDF の値が不正です: {n}"))?;
        }
        if let Some(mib) = get("SERK_KDF_MEMORY_BUDGET_MIB") {
            settings.kdf_memory_budget_kib = mib
                .parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .and_then(|n| n.checked_mul(1024))
                .with_context(|| format!("SERK_KDF_MEMORY_BUDGET_MIB の値が不正です: {mib}"))?;
        }
        if let Some(value) = get("SERK_SIGNUPS_ALLOWED") {
            if value.trim().eq_ignore_ascii_case("invite") {
                settings.signups_allowed = true;
                settings.invite_only = true;
            } else {
                settings.signups_allowed = parse_bool(&value).with_context(|| {
                    format!("SERK_SIGNUPS_ALLOWED の値が不正です（true、false か invite）: {value}")
                })?;
            }
        }
        if let Some(value) = get("SERK_PASSKEY_UNLOCK") {
            settings.passkey_unlock = parse_bool(&value).with_context(|| {
                format!("SERK_PASSKEY_UNLOCK の値が不正です（true か false）: {value}")
            })?;
        }
        if let Some(value) = get("SERK_KEY_HIERARCHY_V2") {
            settings.key_hierarchy_v2 = parse_bool(&value).with_context(|| {
                format!("SERK_KEY_HIERARCHY_V2 の値が不正です（true か false）: {value}")
            })?;
        }
        if let Some(value) = get("SERK_PUBLIC_VAULT_WRAP") {
            settings.public_vault_wrap = parse_bool(&value).with_context(|| {
                format!("SERK_PUBLIC_VAULT_WRAP の値が不正です（true か false）: {value}")
            })?;
        }
        if let Some(value) = get("SERK_ALLOWED_EXTENSION_IDS") {
            let ids: Vec<String> = value
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
                .collect();
            // 未設定・空なら既定（serk の拡張の ID）のまま。
            if !ids.is_empty() {
                settings.allowed_extension_ids = ids;
            }
        }
        if let Some(target) = get("SERK_KDF_TARGET").filter(|v| !v.trim().is_empty()) {
            settings.kdf_target = Some(parse_cost(&target).with_context(|| {
                format!(
                    "SERK_KDF_TARGET の値が不正です（`<メモリ（KiB）>,<反復回数>,<並列度>` の形で書きます）: {target}"
                )
            })?);
        }
        settings.trust_forwarded_for = behind_tls_proxy;
        settings.webauthn = webauthn_settings(
            bind,
            behind_tls_proxy,
            get("SERK_PUBLIC_URL").filter(|v| !v.trim().is_empty()),
            get("SERK_WEBAUTHN_RP_ID").filter(|v| !v.trim().is_empty()),
        )?;
        Ok(Self {
            bind,
            database_url,
            behind_tls_proxy,
            settings,
        })
    }
}

/// `true` / `false` の形の値を読む（`1`・`0`・`yes`・`no` も受け付ける）。
fn parse_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// パスキーのオリジンと RP ID を決める（ADR 0015 の 2-1）。
///
/// エラーの文に設定の値を入れない（URL にトークンなどを貼ってしまっても、標準エラーに出さない）。
fn webauthn_settings(
    bind: SocketAddr,
    behind_tls_proxy: bool,
    public_url: Option<String>,
    rp_id: Option<String>,
) -> anyhow::Result<Option<WebauthnSettings>> {
    let Some(public_url) = public_url else {
        if rp_id.is_some() {
            anyhow::bail!("SERK_WEBAUTHN_RP_ID を使うには、SERK_PUBLIC_URL も設定してください");
        }
        // TLS 終端プロキシの背後では、ループバックで待ち受けていても公開のオリジンが分からない。
        if behind_tls_proxy || !bind.ip().is_loopback() {
            return Ok(None);
        }
        let origin = Url::parse(&format!("http://localhost:{}", bind.port()))
            .context("パスキーの既定のオリジンを作れません")?;
        return Ok(Some(WebauthnSettings::new(origin, "localhost".to_owned())?));
    };
    let invalid = || anyhow::anyhow!("SERK_PUBLIC_URL の値が URL として読めません");
    let url = Url::parse(public_url.trim()).map_err(|_| invalid())?;
    let host = url
        .domain()
        .context("SERK_PUBLIC_URL のホストには、IP アドレスではなくドメイン名を書いてください")?
        .to_owned();
    let secure = url.scheme() == "https" || (url.scheme() == "http" && host == "localhost");
    if !secure {
        anyhow::bail!("SERK_PUBLIC_URL は https で書いてください（http は localhost だけ）");
    }
    if !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        anyhow::bail!(
            "SERK_PUBLIC_URL には、スキーム・ホスト・ポートだけを書いてください（パス・クエリ・ユーザー名を付けない）"
        );
    }
    let origin = Url::parse(&url.origin().ascii_serialization()).map_err(|_| invalid())?;
    let rp_id = rp_id.map_or(host, |v| v.trim().to_ascii_lowercase());
    Ok(Some(WebauthnSettings::new(origin, rp_id)?))
}

/// パスキー（WebAuthn）の RP の設定（ADR 0015 の 2-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebauthnSettings {
    /// 受け付けるオリジン（WebUI のオリジン）。承認の画面の URL もここから作る。
    pub origin: Url,
    /// RP ID。`origin` のホスト名か、その親のドメイン。
    pub rp_id: String,
}

impl WebauthnSettings {
    /// 組み合わせを確かめて作る（RP ID が、オリジンのホスト名かその親のドメインでなければ断る）。
    ///
    /// RP ID が公開サフィックス（`com`、`co.jp` など）なら断る（ブラウザが登録を断るため、
    /// 利用者が登録するまで設定の誤りに気づけない）。`localhost` は認める。
    pub fn new(origin: Url, rp_id: String) -> anyhow::Result<Self> {
        let settings = Self { origin, rp_id };
        let registrable = settings.rp_id == "localhost"
            || serk_core::registrable_domain(&settings.rp_id)
                .is_some_and(|d| settings.rp_id == d || settings.rp_id.ends_with(&format!(".{d}")));
        if !registrable {
            anyhow::bail!(
                "SERK_WEBAUTHN_RP_ID が公開サフィックス（com など）です。登録できるドメイン（example.com など）か、そのサブドメインを書いてください"
            );
        }
        settings.build().context(
            "SERK_WEBAUTHN_RP_ID が、SERK_PUBLIC_URL のホスト名か、その親のドメインではありません",
        )?;
        Ok(settings)
    }

    /// `webauthn-rs` の RP を作る。
    pub fn build(&self) -> anyhow::Result<webauthn_rs::Webauthn> {
        webauthn_rs::WebauthnBuilder::new(&self.rp_id, &self.origin)
            .and_then(|b| b.rp_name("serk").build())
            .map_err(|e| anyhow::anyhow!("パスキーの設定を作れません: {e:?}"))
    }

    /// テスト用（`http://localhost:8080`、RP ID は `localhost`）。
    pub fn for_tests() -> Self {
        Self {
            origin: Url::parse("http://localhost:8080").unwrap_or_else(|_| unreachable!()),
            rp_id: "localhost".to_owned(),
        }
    }
}

/// `<メモリ（KiB）>,<反復回数>,<並列度>` を読む。
fn parse_cost(value: &str) -> Option<Argon2Cost> {
    let mut fields = value.split(',').map(|v| v.trim().parse::<u32>().ok());
    let cost = Argon2Cost {
        memory_kib: fields.next()??,
        iterations: fields.next()??,
        parallelism: fields.next()??,
    };
    fields.next().is_none().then_some(cost)
}

/// Argon2id のパラメータ（ソルトを除く）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Cost {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Argon2Cost {
    /// `serk-core` のコストの型にする（範囲の検査に使う）。
    pub fn to_core(self) -> KdfCost {
        KdfCost {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
        }
    }

    /// メモリ・反復回数・並列度のどれも `other` 以上である。
    pub fn at_least(&self, other: &Argon2Cost) -> bool {
        self.to_core().at_least(&other.to_core())
    }
}

/// API の動作設定。
#[derive(Debug, Clone)]
pub struct Settings {
    /// Auth Key から検証子を作るサーバ側 Argon2id のコスト。
    pub verifier_cost: Argon2Cost,
    /// クライアントの Argon2id のコスト。登録はこの値だけを受け付け、存在しないアカウントにも
    /// `kdf-params` でこの値を返す（応答の値でアカウントの有無が分からないように）。
    ///
    /// 新しい DB では、最初の起動でこの値を DB に記録し、以後は DB の値を使う（[`crate::AppState::new`]）。
    /// コードの既定を後から変えても、既存の DB の応答は変わらない。
    pub default_client_kdf: Argon2Cost,
    /// 鍵導出の第 2 段と検証子の目標のコスト（`SERK_KDF_TARGET`、ADR 0012）。`None` なら
    /// 第 2 段を作り直さず、検証子に層を重ねない。
    pub kdf_target: Option<Argon2Cost>,
    /// 第 1 段のコストの範囲（`serk-core` の `BASE_COST_RANGE`）。この DB の第 1 段の既定が
    /// 範囲の外なら起動しない（クライアントが認証の前に断るため）。
    pub base_cost_range: KdfCostRange,
    /// 第 2 段のコストの範囲（`serk-core` の `MASTER_COST_RANGE`）。目標が範囲の外なら起動しない。
    pub master_cost_range: KdfCostRange,
    /// アイテムごとに保持する履歴の世代数。
    pub item_revision_limit: u32,
    /// アカウントごとのアイテムの数の上限（ゴミ箱のものを含む）。`0` なら上限なし（`api::quota`）。
    pub account_item_limit: u64,
    /// アカウントごとに保存できる暗号文のバイト数の上限。`0` なら上限なし（`api::quota`）。
    pub account_storage_limit_bytes: u64,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    /// 連続でログインに失敗してよい回数。超えたら `login_lockout` のあいだ 429 を返す。
    pub login_max_failures: u32,
    pub login_lockout: Duration,
    /// 登録・ログインで Argon2id を同時に計算する数の上限。超えたら計算の前に 503 を返す。
    /// 起動のときに、メモリの予算（`kdf_memory_budget_kib`）に収まるまで下げる。
    pub max_concurrent_kdf: usize,
    /// 登録・ログインの鍵検証の作業領域に使ってよいメモリの合計（KiB、`SERK_KDF_MEMORY_BUDGET_MIB`）。
    pub kdf_memory_budget_kib: u32,
    /// ゴミ箱のアイテムを自動で完全削除するまでの期間。`None` なら自動では消さない。
    pub trash_retention: Option<Duration>,
    /// 差分同期の削除記録を消すまでの期間。`None` なら消さない。消した範囲より前のカーソルの
    /// 差分同期には 410 を返し、全件を取り直させる。
    pub tombstone_retention: Option<Duration>,
    /// ゴミ箱の掃除などの定期処理の間隔。
    pub maintenance_interval: Duration,
    /// 差分同期とアイテム一覧の 1 回の応答に入れる変更（Vault・アイテム・削除記録）の件数の上限。
    pub page_max_changes: usize,
    /// アカウントの登録（`/auth/register` と `/auth/registration-params`）を受け付けるか
    /// （`SERK_SIGNUPS_ALLOWED`）。`false` なら 403 `registration_closed` を返す。
    pub signups_allowed: bool,
    /// 招待コードを持つ人だけを登録させるか（`SERK_SIGNUPS_ALLOWED=invite`、ADR 0016 の 1-2）。
    /// 真なら `signups_allowed` も真。`GET /auth/registration-params` は 403 `invite_required` を返す。
    pub invite_only: bool,
    /// 送り元ごとに、無効な招待コード（`invite_invalid`）を `invite_failure_window` のあいだに許す回数。
    /// 超えたら 429。
    pub invite_failures_per_source: u32,
    pub invite_failure_window: Duration,
    /// 使った招待と期限が切れた招待を、消すまで残す期間。
    pub invite_retention: Duration,
    /// 鍵の階層の版 2 への切り替えの確定を受け付けるか（`SERK_KEY_HIERARCHY_V2`、ADR 0017 の 1）。
    /// `false` なら `POST /account/key-hierarchy` と一時保存を 409 `key_hierarchy_disabled` で断る。
    /// すでに版 2 のアカウントの扱い（照合と置き換え）は、この設定によらず続ける。
    pub key_hierarchy_v2: bool,
    /// 公開鍵ラップで新規 Vault を作成できるか（`SERK_PUBLIC_VAULT_WRAP`、ADR 0020）。
    /// 読み手を配布してから有効にする。登録と同期はこの設定によらず受け付ける。
    pub public_vault_wrap: bool,
    /// パスキーの PRF で開く操作を受け付けるか（`SERK_PASSKEY_UNLOCK`、ADR 0017 の 2・4）。`false` なら、
    /// PRF の有効化を 409 `passkey_unlock_disabled`、解錠のログインを 503 `passkey_unlock_disabled` で断る。
    /// PRF の無効化と、パスキーだけで始めたセッションへの Auth Key の要求は、この設定によらず続ける。
    pub passkey_unlock: bool,
    /// 差分同期と一覧の 1 回の応答の本文のバイト数の上限。暗号文の大きさと、行と応答の外側に
    /// 見込む上限（`api::page`）から決めるので超えない。1 件だけで超えるときはその 1 件だけを
    /// 返す（アイテムの暗号文は 1 つ 1.5 MiB まで）。
    pub page_max_bytes: usize,
    /// パスキーの RP の設定（ADR 0015 の 2-1）。`None` ならパスキーを登録できない。
    pub webauthn: Option<WebauthnSettings>,
    /// 承認を受け付ける拡張の ID（`SERK_ALLOWED_EXTENSION_IDS`、カンマ区切り）。既定は serk の
    /// 拡張の ID（[`Settings::DEFAULT_EXTENSION_ID`]）。知らない ID の要求は 400 `unknown_extension_id` で断る
    /// （ADR 0014 の 9-5 の 27）。申告を裏付ける手段が無いので、取り違えを早く断るためで、守りには数えない。
    pub allowed_extension_ids: Vec<String>,
    /// 2 つ目の要素（パスキー・復旧コード）の失敗を、アカウントごとに数える上限（ADR 0015 の 4）。
    pub second_factor_max_failures: u32,
    /// 上の上限を超えたときに断る時間。
    pub second_factor_lockout: Duration,
    /// パスキーの追加・削除、復旧コードの作り直しに要る、2 つ目の要素を確かめてからの時間（step-up）。
    pub step_up_window: Duration,
    /// 登録と step-up の challenge の有効期間。
    pub webauthn_challenge_ttl: Duration,
    /// 保留中のログインの有効期間（ADR 0015 の 2）。
    pub pending_login_ttl: Duration,
    /// 保留中のログインごとの、2 つ目の要素の失敗の上限。超えたら保留中のログインを消す。
    pub pending_login_max_failures: u32,
    /// アカウントごとに持つ保留中のログインの上限。超えたら古いものから消す。
    pub pending_login_max_per_user: u32,
    /// CLI と拡張のポーリングの間隔。これより短い間隔は 429 `slow_down`。
    pub pending_login_poll_interval: Duration,
    /// 承認の画面のコードの照会の失敗を、サーバ全体で 1 分に何回まで許すか。
    pub approval_lookup_failures_per_minute: u32,
    /// 1 つの送り元の、承認のコードの照会の失敗の 1 分あたりの上限（#193）。
    pub approval_lookup_failures_per_source: u32,
    /// PRF の解錠のログイン（ADR 0017 の 4）の challenge を、1 つの送り元に 1 分に何回まで出すか。
    pub passkey_unlock_options_per_source: u32,
    /// PRF の解錠のログインの、まだ使われていない challenge の数の上限（サーバ全体）。
    pub passkey_unlock_max_challenges: i64,
    /// PRF の解錠のログインの失敗の、1 つのクレデンシャルあたりの 1 分の上限。
    pub passkey_unlock_failures_per_credential: u32,
    /// PRF の解錠のログインの失敗の、サーバ全体の 1 分の上限。
    pub passkey_unlock_failures_per_minute: u32,
    /// 送り元を `X-Forwarded-For` のいちばん右の値で決める（`SERK_BEHIND_TLS_PROXY` のとき。#190）。
    /// 前に置いた 1 台のプロキシが、そのプロキシへの接続元を右に足す前提。
    pub trust_forwarded_for: bool,
    /// 1 つの送り元が同時に鍵を確かめてよい数（ログイン・登録。#190）。
    pub source_max_in_flight: u32,
    /// 1 つの送り元が `source_window` のあいだに失敗してよいログインの数。
    pub source_max_failures: u32,
    pub source_window: Duration,
    /// 1 つの送り元が `register_window` のあいだに試してよい登録の数（成功も数える。ADR 0016 の 1-3）。
    pub register_max_attempts: u32,
    pub register_window: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            // OWASP の推奨（19 MiB・2 回・並列度 1）。
            verifier_cost: Argon2Cost {
                memory_kib: 19 * 1024,
                iterations: 2,
                parallelism: 1,
            },
            // serk-core の `KdfParams::recommended` と同じ値。
            default_client_kdf: Argon2Cost {
                memory_kib: 64 * 1024,
                iterations: 3,
                parallelism: 1,
            },
            kdf_target: None,
            base_cost_range: BASE_COST_RANGE,
            master_cost_range: MASTER_COST_RANGE,
            item_revision_limit: DEFAULT_ITEM_REVISION_LIMIT,
            account_item_limit: DEFAULT_ACCOUNT_ITEM_LIMIT,
            account_storage_limit_bytes: DEFAULT_ACCOUNT_STORAGE_LIMIT_MIB * 1024 * 1024,
            access_token_ttl: Duration::from_secs(15 * 60),
            refresh_token_ttl: Duration::from_secs(30 * 24 * 60 * 60),
            login_max_failures: 5,
            login_lockout: Duration::from_secs(60),
            max_concurrent_kdf: 4,
            kdf_memory_budget_kib: 1024 * 1024,
            trash_retention: Some(Duration::from_secs(DEFAULT_TRASH_RETENTION_DAYS * DAY_SECS)),
            tombstone_retention: Some(Duration::from_secs(
                DEFAULT_TOMBSTONE_RETENTION_DAYS * DAY_SECS,
            )),
            maintenance_interval: Duration::from_secs(60 * 60),
            page_max_changes: 500,
            page_max_bytes: 8 * 1024 * 1024,
            signups_allowed: true,
            invite_only: false,
            invite_failures_per_source: 10,
            invite_failure_window: Duration::from_secs(15 * 60),
            invite_retention: Duration::from_secs(30 * DAY_SECS),
            key_hierarchy_v2: false,
            public_vault_wrap: false,
            passkey_unlock: false,
            webauthn: None,
            allowed_extension_ids: vec![Self::DEFAULT_EXTENSION_ID.to_owned()],
            second_factor_max_failures: 10,
            second_factor_lockout: Duration::from_secs(15 * 60),
            step_up_window: Duration::from_secs(5 * 60),
            webauthn_challenge_ttl: Duration::from_secs(5 * 60),
            pending_login_ttl: Duration::from_secs(10 * 60),
            pending_login_max_failures: 5,
            pending_login_max_per_user: 5,
            pending_login_poll_interval: Duration::from_secs(3),
            approval_lookup_failures_per_minute: 1000,
            approval_lookup_failures_per_source: 20,
            passkey_unlock_options_per_source: 30,
            passkey_unlock_max_challenges: 10_000,
            passkey_unlock_failures_per_credential: 10,
            passkey_unlock_failures_per_minute: 1000,
            trust_forwarded_for: false,
            source_max_in_flight: 1,
            source_max_failures: 30,
            source_window: Duration::from_secs(60),
            register_max_attempts: 10,
            register_window: Duration::from_secs(60 * 60),
        }
    }
}

/// テストで使う最小のコスト。
const TEST_COST_MIN: KdfCost = KdfCost {
    memory_kib: 8,
    iterations: 1,
    parallelism: 1,
};

impl Settings {
    /// 既定で承認を受け付ける拡張の ID（Chrome の拡張）。`extension/wxt.config.ts` の `key` で
    /// この ID に固定している（ADR 0014 の 6）。
    pub const DEFAULT_EXTENSION_ID: &str = "hnfmbjiopnedcjldcldgicgjefldoilo";

    /// 送り元ごとの制限（#190）。
    pub fn source_limits(&self) -> crate::source::SourceLimits {
        crate::source::SourceLimits {
            max_in_flight: self.source_max_in_flight.max(1),
            max_failures: self.source_max_failures.max(1),
            window: self.source_window,
        }
    }

    /// 送り元ごとの、無効な招待コードの制限（ADR 0016 の 1-2）。
    pub fn invite_limits(&self) -> crate::source::SourceLimits {
        crate::source::SourceLimits {
            max_in_flight: self.source_max_in_flight.max(1),
            max_failures: self.invite_failures_per_source.max(1),
            window: self.invite_failure_window,
        }
    }

    /// 送り元ごとの、登録の制限（ADR 0016 の 1-3）。
    pub fn register_limits(&self) -> crate::source::SourceLimits {
        crate::source::SourceLimits {
            max_in_flight: self.source_max_in_flight.max(1),
            max_failures: self.register_max_attempts.max(1),
            window: self.register_window,
        }
    }

    /// テスト用（Argon2id を最小コストにして速くする）。
    ///
    /// コストの範囲の下限も最小にする（本番の下限の 64 MiB では、デバッグビルドのテストが遅いため）。
    /// 上限は本番と同じ。
    pub fn for_tests() -> Self {
        Self {
            verifier_cost: Argon2Cost {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            default_client_kdf: Argon2Cost {
                memory_kib: 64,
                iterations: 1,
                parallelism: 1,
            },
            base_cost_range: KdfCostRange {
                min: TEST_COST_MIN,
                ..BASE_COST_RANGE
            },
            master_cost_range: KdfCostRange {
                min: TEST_COST_MIN,
                ..MASTER_COST_RANGE
            },
            webauthn: Some(WebauthnSettings::for_tests()),
            allowed_extension_ids: vec![Self::DEFAULT_EXTENSION_ID.to_owned()],
            ..Self::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key| pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.clone())
    }

    #[test]
    fn loopback_bind_is_allowed_by_default() {
        let config = Config::from_lookup(lookup(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert!(config.bind.ip().is_loopback());
        assert_eq!(config.settings.item_revision_limit, 20);
        assert!(config.settings.trash_retention.is_some());
        assert_eq!(
            config.settings.tombstone_retention,
            Some(Duration::from_secs(90 * DAY_SECS))
        );
        let config = Config::from_lookup(lookup(&[("SERK_BIND", "[::1]:9000")]));
        assert!(config.is_ok());
    }

    #[test]
    fn public_bind_requires_tls_proxy() {
        let err = Config::from_lookup(lookup(&[("SERK_BIND", "0.0.0.0:8080")]));
        assert!(err.is_err());
        let ok = Config::from_lookup(lookup(&[
            ("SERK_BIND", "0.0.0.0:8080"),
            ("SERK_BEHIND_TLS_PROXY", "1"),
        ]));
        assert!(ok.is_ok_and(|c| c.behind_tls_proxy));
    }

    #[test]
    fn signups_are_open_unless_closed() {
        let open = Config::from_lookup(lookup(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert!(open.settings.signups_allowed);
        for closed in ["false", "0", "no", " FALSE "] {
            let config = Config::from_lookup(lookup(&[("SERK_SIGNUPS_ALLOWED", closed)]));
            assert!(
                config.is_ok_and(|c| !c.settings.signups_allowed),
                "{closed}"
            );
        }
        let config = Config::from_lookup(lookup(&[("SERK_SIGNUPS_ALLOWED", "true")]));
        assert!(config.is_ok_and(|c| c.settings.signups_allowed));
        assert!(Config::from_lookup(lookup(&[("SERK_SIGNUPS_ALLOWED", "closed")])).is_err());
        let invite = Config::from_lookup(lookup(&[("SERK_SIGNUPS_ALLOWED", "Invite")]));
        assert!(invite.is_ok_and(|c| c.settings.signups_allowed && c.settings.invite_only));
    }

    #[test]
    fn reads_tunables() {
        let config = Config::from_lookup(lookup(&[
            ("SERK_ITEM_REVISION_LIMIT", "5"),
            ("SERK_TRASH_RETENTION_DAYS", "0"),
            ("SERK_MAX_CONCURRENT_KDF", "2"),
            ("SERK_TOMBSTONE_RETENTION_DAYS", "7"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            config.settings.tombstone_retention,
            Some(Duration::from_secs(7 * DAY_SECS))
        );
        let never = Config::from_lookup(lookup(&[("SERK_TOMBSTONE_RETENTION_DAYS", "0")]));
        assert!(never.is_ok_and(|c| c.settings.tombstone_retention.is_none()));
        assert!(Config::from_lookup(lookup(&[("SERK_TOMBSTONE_RETENTION_DAYS", "x")])).is_err());
        assert_eq!(config.settings.item_revision_limit, 5);
        assert_eq!(config.settings.trash_retention, None);
        assert_eq!(config.settings.max_concurrent_kdf, 2);
        assert_eq!(config.settings.kdf_memory_budget_kib, 1024 * 1024);
        let config = Config::from_lookup(lookup(&[("SERK_KDF_MEMORY_BUDGET_MIB", "256")]));
        assert!(config.is_ok_and(|c| c.settings.kdf_memory_budget_kib == 256 * 1024));
        for bad in ["0", "x", "4194304"] {
            assert!(
                Config::from_lookup(lookup(&[("SERK_KDF_MEMORY_BUDGET_MIB", bad)])).is_err(),
                "{bad}"
            );
        }
        assert!(Config::from_lookup(lookup(&[("SERK_MAX_CONCURRENT_KDF", "0")])).is_err());
    }

    #[test]
    fn reads_account_limits() {
        let config = Config::from_lookup(lookup(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.settings.account_item_limit, 100_000);
        assert_eq!(
            config.settings.account_storage_limit_bytes,
            1024 * 1024 * 1024
        );
        let config = Config::from_lookup(lookup(&[
            ("SERK_ACCOUNT_ITEM_LIMIT", "500"),
            ("SERK_ACCOUNT_STORAGE_LIMIT_MIB", "64"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.settings.account_item_limit, 500);
        assert_eq!(
            config.settings.account_storage_limit_bytes,
            64 * 1024 * 1024
        );
        let config = Config::from_lookup(lookup(&[
            ("SERK_ACCOUNT_ITEM_LIMIT", "0"),
            ("SERK_ACCOUNT_STORAGE_LIMIT_MIB", "0"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.settings.account_item_limit, 0);
        assert_eq!(config.settings.account_storage_limit_bytes, 0);
        for (key, bad) in [
            ("SERK_ACCOUNT_ITEM_LIMIT", "-1"),
            ("SERK_ACCOUNT_ITEM_LIMIT", "x"),
            ("SERK_ACCOUNT_STORAGE_LIMIT_MIB", "1.5"),
            ("SERK_ACCOUNT_STORAGE_LIMIT_MIB", "18446744073709551615"),
        ] {
            assert!(
                Config::from_lookup(lookup(&[(key, bad)])).is_err(),
                "{key}={bad}"
            );
        }
    }

    #[test]
    fn reads_allowed_extension_ids() {
        let config = Config::from_lookup(lookup(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            config.settings.allowed_extension_ids,
            vec![Settings::DEFAULT_EXTENSION_ID.to_owned()]
        );
        let config = Config::from_lookup(lookup(&[(
            "SERK_ALLOWED_EXTENSION_IDS",
            " hnfmbjiopnedcjldcldgicgjefldoilo , abc ,, ",
        )]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            config.settings.allowed_extension_ids,
            vec![Settings::DEFAULT_EXTENSION_ID.to_owned(), "abc".to_owned()]
        );
        // 空なら既定のまま。
        let config = Config::from_lookup(lookup(&[("SERK_ALLOWED_EXTENSION_IDS", " , ")]))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            config.settings.allowed_extension_ids,
            vec![Settings::DEFAULT_EXTENSION_ID.to_owned()]
        );
    }

    #[test]
    fn reads_webauthn_settings() {
        // ループバックで設定が無ければ localhost。
        let c = Config::from_lookup(lookup(&[("SERK_BIND", "127.0.0.1:9000")]))
            .unwrap_or_else(|e| panic!("{e}"));
        let w = c
            .settings
            .webauthn
            .unwrap_or_else(|| panic!("localhost の既定が無い"));
        assert_eq!(w.origin.as_str(), "http://localhost:9000/");
        assert_eq!(w.rp_id, "localhost");

        // TLS 終端プロキシの背後で設定が無ければ、パスキーを使えない。
        let c = Config::from_lookup(lookup(&[
            ("SERK_BIND", "0.0.0.0:8080"),
            ("SERK_BEHIND_TLS_PROXY", "1"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.settings.webauthn.is_none());

        // 公開の URL から、オリジンと RP ID を作る。親のドメインも指定できる。
        let c = Config::from_lookup(lookup(&[("SERK_PUBLIC_URL", "https://serk.example.com/")]))
            .unwrap_or_else(|e| panic!("{e}"));
        let w = c.settings.webauthn.unwrap_or_else(|| panic!("設定が無い"));
        assert_eq!(w.origin.as_str(), "https://serk.example.com/");
        assert_eq!(w.rp_id, "serk.example.com");
        let c = Config::from_lookup(lookup(&[
            ("SERK_PUBLIC_URL", "https://serk.example.com"),
            ("SERK_WEBAUTHN_RP_ID", "example.com"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            c.settings.webauthn.map(|w| w.rp_id).as_deref(),
            Some("example.com")
        );

        for bad in [
            &[("SERK_PUBLIC_URL", "http://serk.example.com")][..],
            &[("SERK_PUBLIC_URL", "https://serk.example.com/app")],
            &[("SERK_PUBLIC_URL", "https://192.0.2.1")],
            &[("SERK_PUBLIC_URL", "not a url")],
            &[("SERK_WEBAUTHN_RP_ID", "example.com")],
            &[
                ("SERK_PUBLIC_URL", "https://serk.example.com"),
                ("SERK_WEBAUTHN_RP_ID", "other.example"),
            ],
            &[
                ("SERK_PUBLIC_URL", "https://serk.example.com"),
                ("SERK_WEBAUTHN_RP_ID", "com"),
            ],
            &[
                ("SERK_PUBLIC_URL", "https://serk.example.co.jp"),
                ("SERK_WEBAUTHN_RP_ID", "co.jp"),
            ],
            &[("SERK_PUBLIC_URL", "https://serk.example.com/?token=secret")],
            &[("SERK_PUBLIC_URL", "https://user:pass@serk.example.com")],
        ] {
            match Config::from_lookup(lookup(bad)) {
                Ok(_) => panic!("{bad:?}"),
                // 設定の値をエラーの文に出さない。
                Err(e) => assert!(!format!("{e:#}").contains("secret"), "{e:#}"),
            }
        }

        // TLS 終端プロキシの背後なら、ループバックで待ち受けていても localhost にしない。
        let c = Config::from_lookup(lookup(&[
            ("SERK_BIND", "127.0.0.1:8080"),
            ("SERK_BEHIND_TLS_PROXY", "1"),
        ]))
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.settings.webauthn.is_none());
    }

    #[test]
    fn reads_kdf_target() {
        let config = Config::from_lookup(lookup(&[])).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(config.settings.kdf_target, None);
        assert_eq!(config.settings.master_cost_range, MASTER_COST_RANGE);
        assert_eq!(config.settings.base_cost_range, BASE_COST_RANGE);

        let config = Config::from_lookup(lookup(&[("SERK_KDF_TARGET", " 262144, 4 ,1 ")]))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            config.settings.kdf_target,
            Some(Argon2Cost {
                memory_kib: 262_144,
                iterations: 4,
                parallelism: 1,
            })
        );
        // 空なら設定していないのと同じ。
        let config = Config::from_lookup(lookup(&[("SERK_KDF_TARGET", "")]));
        assert!(config.is_ok_and(|c| c.settings.kdf_target.is_none()));
        for bad in [
            "262144,3",
            "262144,3,1,1",
            "a,3,1",
            "262144,-3,1",
            "262144;3;1",
        ] {
            assert!(
                Config::from_lookup(lookup(&[("SERK_KDF_TARGET", bad)])).is_err(),
                "{bad}"
            );
        }
    }
}
