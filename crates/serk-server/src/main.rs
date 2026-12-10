//! `serk-server` の起動と、管理者のサブコマンド。

use anyhow::Context as _;
use base64::Engine as _;
use clap::{Parser, Subcommand};
use serk_server::{AppState, config::Config, db, router};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "serk-server", version, about = "serk のサーバ")]
struct Cli {
    /// 省くと、サーバを起動する。
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// アカウントを管理する（DB に直接書く。サーバを止めずに使える）。
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    /// アカウントとすべてのデータを削除する（マスターパスワードを忘れた利用者のため。ADR 0016 の 4-2）。
    Delete {
        /// 削除するアカウントのメールアドレス。
        #[arg(long)]
        email: String,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config = Config::from_env()?;
    match cli.command {
        None => {
            let pool = db::connect(&config.database_url)
                .await
                .context("データベースに接続できません")?;
            serve(config, pool).await
        }
        Some(Command::Account {
            action: AccountAction::Delete { email },
        }) => {
            // 管理のコマンドは、DB を作らず、migration も当てない（`db::connect_existing`）。
            let pool = db::connect_existing(&config.database_url)
                .await
                .context("データベースを開けません")?;
            delete_account(&config, &pool, &email).await
        }
    }
}

async fn serve(config: Config, pool: sqlx::SqlitePool) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("{} で待ち受けできません", config.bind))?;
    tracing::info!(addr = %config.bind, "serk-server を起動しました");

    let state = AppState::new(pool, config.settings)
        .await
        .context("サーバの初期化に失敗しました")?;
    let maintenance = state.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(maintenance.settings.maintenance_interval);
        loop {
            ticker.tick().await;
            if let Err(err) = serk_server::run_maintenance(&maintenance).await {
                tracing::warn!(error = %err, "定期処理に失敗しました");
            }
        }
    });
    // 送り元ごとの制限（#190）のため、接続元のアドレスを要求に付ける。
    axum::serve(
        listener,
        router(state).into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("サーバが異常終了しました")
}

/// `serk-server account delete --email <アドレス>`（ADR 0016 の 4-2）。
///
/// 消す前に、対象のアカウントと、作り直せるか（登録の設定）を出し、メールアドレスをもう一度打たせて
/// 確かめる。削除は、確かめたときの `id`・`public_id`・メールアドレスが今の行と同じときだけ行う。
async fn delete_account(
    config: &Config,
    pool: &sqlx::SqlitePool,
    email: &str,
) -> anyhow::Result<()> {
    let email = serk_server::api::auth::normalize_email(email)
        .map_err(|_| anyhow::anyhow!("メールアドレスの形が正しくありません"))?;
    let Some(account) = db::find_account(pool, &email).await? else {
        anyhow::bail!("{email} のアカウントはありません");
    };
    let account_id = account.public_id.as_deref().map_or_else(
        || "（未設定）".to_owned(),
        |id| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(id),
    );
    println!("削除するアカウント");
    println!("  メールアドレス：{}", account.email);
    println!("  account_id：{account_id}");
    println!("  users.id：{}", account.id);
    println!();
    println!(
        "アカウントと、すべての Vault・アイテム・履歴を削除します。元に戻せません。ロックしていない端末が残っていれば、消す前にそこで要るアイテムを控えてください。"
    );
    println!(
        "登録の設定は、このコマンドを実行した環境の SERK_SIGNUPS_ALLOWED で見ています。サーバと同じ環境変数で実行してください。"
    );
    if !config.settings.signups_allowed {
        println!(
            "このサーバは登録を閉じている（SERK_SIGNUPS_ALLOWED=false）ので、このままでは同じメールアドレスで作り直せません。"
        );
    }
    println!(
        "動いているサーバのログインの制限（メモリの記録）は消せません。消す前にログインに失敗し続けていた場合、作り直した直後のログインが最長 {} 秒断られます。",
        config.settings.login_lockout.as_secs()
    );
    print!("確認のため、メールアドレスをもう一度入力してください：");
    std::io::Write::flush(&mut std::io::stdout())?;
    let mut typed = String::new();
    std::io::stdin()
        .read_line(&mut typed)
        .context("入力を読めませんでした")?;
    let typed = serk_server::api::auth::normalize_email(&typed).unwrap_or_default();
    if typed != account.email {
        anyhow::bail!("メールアドレスが一致しないので、削除しませんでした");
    }
    if !db::delete_confirmed_account(pool, &account).await? {
        anyhow::bail!(
            "確認のあいだにアカウントが変わったので、削除しませんでした。もう一度実行してください"
        );
    }
    println!("{} のアカウントを削除しました。", account.email);
    Ok(())
}

async fn shutdown_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        tracing::warn!("Ctrl+C の待ち受けに失敗しました");
        std::future::pending::<()>().await;
    }
}
