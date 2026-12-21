//! serk の HTTP API サーバ。
//!
//! ゼロ知識の境界（ADR 0003）を守るため、このクレートは暗号文と同期メタデータだけを扱う。
//! 平文や復号鍵を受け取る API・ログ・キャッシュを作らない。

pub mod api;
pub mod config;
pub mod db;
pub mod error;
pub mod security_headers;
pub mod source;
pub mod verifier;
pub mod web;

use std::sync::Arc;

use axum::Router;
use sqlx::SqlitePool;
use zeroize::Zeroizing;

use crate::api::auth::LoginLimiter;
use crate::config::{Argon2Cost, Settings};

/// ハンドラから参照する共有状態。
#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub settings: Arc<Settings>,
    /// 存在しないアカウント向けのダミー値を作るための、サーバ固有の秘密。
    pub server_secret: Arc<Zeroizing<[u8; 32]>>,
    pub login_limiter: Arc<LoginLimiter>,
    /// 送り元ごとの、鍵の確かめの制限（#190）。
    pub source_limiter: Arc<source::SourceLimiter>,
    /// 送り元ごとの、登録の試みの制限（ADR 0016 の 1-3）。
    pub register_limiter: Arc<source::SourceLimiter>,
    /// 登録・ログインの Argon2id を同時に計算できる数。
    pub kdf_slots: Arc<tokio::sync::Semaphore>,
    /// 検証子の計算の枠のうち、登録が同時に使える数（ADR 0016 の 1-2）。枠が 2 つ以上なら半分にし、残りを
    /// ログインのために空けておく。枠が 1 つなら `None`（取り置けないので、上限を置かない）。
    pub registration_slots: Option<Arc<tokio::sync::Semaphore>>,
    /// 送り元ごとの、無効な招待コードの数（ADR 0016 の 1-2。送り元は [`source::ClientSource`]）。
    pub invite_limiter: Arc<source::SourceLimiter>,
    /// 検証子の層のコストの並び（ADR 0012 の 2-1。DB に記録した値）。空ではない。
    pub verifier_layers: Arc<Vec<Argon2Cost>>,
    /// パスキーの RP（ADR 0015）。設定が無ければ `None`（パスキーを登録できない）。
    pub webauthn: Option<Arc<webauthn_rs::Webauthn>>,
    pub(crate) local_transfer: Arc<api::local_transfer::Relay>,
}

impl AppState {
    /// DB からサーバ固有の秘密を読み（無ければ作り）、状態を組み立てる。
    ///
    /// クライアントの KDF の既定（`Settings::default_client_kdf`）は、DB に記録した値を使う
    /// （[`db::pinned_client_kdf`]）。
    ///
    /// 鍵導出の目標（`Settings::kdf_target`、ADR 0012）について、次を確かめてから返す。
    /// - 第 1 段の既定と目標が、`serk-core` のコストの範囲に収まる（収まらなければ起動しない）
    /// - 目標が、この DB で使った最も高い目標より低くない（[`db::pinned_verifier_layers`]）
    /// - 全アカウントの検証子に、記録した層をすべて重ねた（[`db::apply_verifier_layers`]）。
    ///   終わるまで返らないので、そのあいだ要求を受け付けない
    pub async fn new(pool: SqlitePool, mut settings: Settings) -> anyhow::Result<Self> {
        let webauthn = match &settings.webauthn {
            Some(w) => Some(Arc::new(w.build()?)),
            None => None,
        };
        let secret = db::server_secret(&pool).await?;
        // 0009 の migration より前からある行に、アカウントの外向きの ID を入れる（ADR 0016 の 3-3）。
        let filled = db::backfill_public_ids(&pool, &secret).await?;
        if filled > 0 {
            tracing::info!(filled, "アカウントの外向きの ID（public_id）を入れました");
        }
        settings.default_client_kdf =
            db::pinned_client_kdf(&pool, settings.default_client_kdf).await?;
        if !settings
            .base_cost_range
            .contains(&settings.default_client_kdf.to_core())
        {
            anyhow::bail!(
                "この DB の第 1 段の KDF のコスト（{:?}）が、クライアントが受け付ける範囲の外です",
                settings.default_client_kdf
            );
        }
        if let Some(target) = settings.kdf_target
            && !settings.master_cost_range.contains(&target.to_core())
        {
            anyhow::bail!(
                "SERK_KDF_TARGET（{target:?}）が、すべてのクライアントが導出できるコストの範囲（{:?}）の外です",
                settings.master_cost_range
            );
        }
        // 目標を記録する前に、メモリの予算に収まるかを確かめる（記録すると下げられないため）。
        let budget = settings.kdf_memory_budget_kib;
        if let Some(target) = settings.kdf_target.filter(|t| t.memory_kib > budget) {
            anyhow::bail!(
                "SERK_KDF_TARGET のメモリ（{} KiB）が、鍵の検証に使うメモリの予算（SERK_KDF_MEMORY_BUDGET_MIB、{budget} KiB）を超えています",
                target.memory_kib
            );
        }
        let layers =
            db::pinned_verifier_layers(&pool, settings.verifier_cost, settings.kdf_target).await?;
        let kdf_slots = kdf_concurrency(&settings, &layers)?;
        db::apply_verifier_layers(&pool, &layers, None).await?;
        db::vacuum_if_needed(&pool).await?;
        // 前のプロセスが、旧い値を置き換えたあと切り詰める前に止まっていれば、ここで切り詰める。
        db::checkpoint_if_pending(&pool, "起動", db::CheckpointMode::Startup, false).await?;
        Ok(Self {
            pool,
            kdf_slots: Arc::new(tokio::sync::Semaphore::new(kdf_slots)),
            registration_slots: (kdf_slots >= 2)
                .then(|| Arc::new(tokio::sync::Semaphore::new(kdf_slots / 2))),
            invite_limiter: Arc::new(source::SourceLimiter::default()),
            settings: Arc::new(settings),
            server_secret: Arc::new(Zeroizing::new(secret)),
            login_limiter: Arc::new(LoginLimiter::default()),
            source_limiter: Arc::new(source::SourceLimiter::default()),
            register_limiter: Arc::new(source::SourceLimiter::default()),
            verifier_layers: Arc::new(layers),
            webauthn,
            local_transfer: Arc::default(),
        })
    }
}

/// 登録・ログインで検証子を同時に計算してよい数（ADR 0012 の 2-1）。
///
/// 1 回の計算は層を順に当てるので、作業領域の大きさは層のうち最もメモリの大きいもの。
/// 同時に計算する数 × その大きさが、メモリの予算（`Settings::kdf_memory_budget_kib`）に収まるよう、
/// `Settings::max_concurrent_kdf` から下げる。1 つでも予算を超えるなら起動しない。
pub fn kdf_concurrency(settings: &Settings, layers: &[Argon2Cost]) -> anyhow::Result<usize> {
    let largest = layers
        .iter()
        .map(|c| c.memory_kib)
        .max()
        .unwrap_or(0)
        .max(1);
    let budget = settings.kdf_memory_budget_kib;
    let fits = usize::try_from(budget / largest).unwrap_or(usize::MAX);
    if fits == 0 {
        anyhow::bail!(
            "検証子の層のメモリ（{largest} KiB）が、鍵の検証に使うメモリの予算（SERK_KDF_MEMORY_BUDGET_MIB、{budget} KiB）を超えています"
        );
    }
    let slots = settings.max_concurrent_kdf.min(fits);
    if slots < settings.max_concurrent_kdf {
        tracing::warn!(
            slots,
            configured = settings.max_concurrent_kdf,
            "メモリの予算に収めるため、鍵の検証を同時に計算する数を下げます"
        );
    }
    Ok(slots)
}

/// 失効理由をオフライン端末にも返せるように記録を残す期間（ADR 0018 の 6）。
const SESSION_REVOCATION_NOTICE_RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// 定期処理を 1 回流す：保持期限を過ぎたゴミ箱のアイテムの完全削除、保持期間を過ぎた
/// 差分同期の削除記録の削除、アカウントごとの上限を超えた削除記録の整理、期限切れの継続トークンの削除、期限切れのセッション・使用済みリフレッシュトークンの記録の削除。
///
/// 手順は 1 つずつ実行する。1 つ失敗しても [tracing::error!] で記録して後ろの手順を続け
/// （1 つの掃除の失敗で、セッションの掃除などが止まらないように）、最後にまとめてエラーを返す。
pub async fn run_maintenance(state: &AppState) -> anyhow::Result<()> {
    let mut failed = 0usize;
    if let Some(retention) = state.settings.trash_retention {
        let purged = maintenance_step(
            "ゴミ箱の掃除",
            api::items::purge_expired_trash(
                &state.pool,
                retention,
                state.settings.account_item_limit,
            ),
            &mut failed,
        )
        .await;
        if let Some(purged) = purged
            && purged > 0
        {
            tracing::info!(purged, "保持期限を過ぎたゴミ箱のアイテムを完全削除しました");
        }
    }
    if let Some(retention) = state.settings.tombstone_retention {
        let purged = maintenance_step(
            "削除記録の掃除",
            api::sync::purge_expired_tombstones(&state.pool, retention),
            &mut failed,
        )
        .await;
        if let Some(purged) = purged
            && purged > 0
        {
            tracing::info!(purged, "保持期間を過ぎた差分同期の削除記録を消しました");
        }
    }
    let capped = maintenance_step(
        "削除記録の整理",
        api::quota::cap_all_tombstones(&state.pool, state.settings.account_item_limit),
        &mut failed,
    )
    .await;
    if let Some(capped) = capped
        && capped > 0
    {
        tracing::info!(
            capped,
            "削除記録が上限を超えたアカウントの、古い削除記録を消しました"
        );
    }
    maintenance_step(
        "継続トークンの掃除",
        api::sync::purge_sync_bookkeeping(&state.pool),
        &mut failed,
    )
    .await;
    maintenance_step(
        "一時保存の Vault の掃除",
        api::account::purge_stale_staged_vaults(&state.pool),
        &mut failed,
    )
    .await;
    maintenance_step(
        "期限切れの復旧データの掃除",
        api::recovery::purge_expired(state),
        &mut failed,
    )
    .await;
    // 層の足りない検証子（目標を上げたあとに、層を知らない旧い版のプロセスが登録したもの）に、
    // 層を重ねる。登録・ログインと同じ同時実行の枠を取って計算する（ADR 0012 の 2-1）。
    // 旧い検証子を DB ファイルから消す作り直しは、次の起動で行う。
    let layered = maintenance_step(
        "検証子の層の適用",
        db::apply_verifier_layers(&state.pool, &state.verifier_layers, Some(&state.kdf_slots)),
        &mut failed,
    )
    .await
    .unwrap_or(0);
    // 旧い値が WAL に残っているかもしれないとき（印があるか、いま層を重ねたとき）だけ、1 回だけ
    // 切り詰める（ADR 0012 の 8 節）。
    maintenance_step(
        "WAL の切り詰め",
        db::checkpoint_if_pending(
            &state.pool,
            "定期処理",
            db::CheckpointMode::Running,
            layered > 0,
        ),
        &mut failed,
    )
    .await;
    maintenance_step(
        "期限切れのパスキーの challenge の掃除",
        api::passkeys::purge_expired_challenges(&state.pool),
        &mut failed,
    )
    .await;
    maintenance_step(
        "期限切れのログインの試みの掃除",
        api::login::purge_expired(&state.pool),
        &mut failed,
    )
    .await;
    maintenance_step(
        "期限切れの招待の掃除",
        api::invites::purge(&state.pool, state.settings.invite_retention),
        &mut failed,
    )
    .await;
    let now = db::now_ms();
    maintenance_step(
        "使用済みリフレッシュトークンの削除",
        async {
            sqlx::query("DELETE FROM used_refresh_tokens WHERE expires_at <= ?")
                .bind(now)
                .execute(&state.pool)
                .await
                .map(|_| ())
        },
        &mut failed,
    )
    .await;
    maintenance_step(
        "期限切れのセッションの削除",
        async {
            sqlx::query(
                "DELETE FROM sessions
                 WHERE (revoked_reason IS NULL AND (refresh_expires_at <= ? OR revoked_at IS NOT NULL))
                    OR (revoked_reason IS NOT NULL AND revoked_at <= ?)
                    OR (pending_confirm_expires_at IS NOT NULL AND pending_confirm_expires_at <= ?)",
            )
            .bind(now)
            .bind(now.saturating_sub(SESSION_REVOCATION_NOTICE_RETENTION_MS))
            .bind(now)
            .execute(&state.pool)
            .await
            .map(|_| ())
        },
        &mut failed,
    )
    .await;
    if failed > 0 {
        anyhow::bail!("定期処理の {failed} 個の手順が失敗しました");
    }
    Ok(())
}

/// 定期処理の 1 つの手順を実行する。失敗しても記録して数えるだけで、後ろの手順は続ける。
async fn maintenance_step<T, E, F>(name: &'static str, step: F, failed: &mut usize) -> Option<T>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: std::fmt::Debug,
{
    match step.await {
        Ok(value) => Some(value),
        Err(err) => {
            tracing::error!(error = ?err, step = name, "定期処理の手順に失敗しました");
            *failed += 1;
            None
        }
    }
}

/// ルーター全体を組み立てる。
///
/// - `/api/v1/*`：JSON API
/// - それ以外：埋め込んだ WebUI（`web/dist`）の静的配信と SPA フォールバック
///
/// すべての応答に CSP などのセキュリティヘッダーを付ける（[`security_headers`]）。
pub fn router(state: AppState) -> Router {
    Router::new()
        .nest("/api/v1", api::router())
        .fallback(web::serve)
        .with_state(state)
        .layer(axum::middleware::from_fn(security_headers::add))
        .layer(axum::middleware::from_fn(error::trace_request))
}
