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
    /// 招待コードを管理する（`SERK_SIGNUPS_ALLOWED=invite` のサーバ。DB に直接書く。ADR 0016 の 1-2）。
    Invite {
        #[command(subcommand)]
        action: InviteAction,
    },
    /// セッションを管理する（DB に直接書く。ADR 0007 の 2-2）。
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
}

#[derive(Subcommand)]
enum SessionAction {
    /// すべてのアカウントのセッションを失効させ、済んでいないログインを取り消す。DB をバックアップから
    /// 復元したあと、サーバを起動する前に実行する。
    RevokeAll {
        /// 確認せずに実行する。
        #[arg(long)]
        yes: bool,
        /// 足りない migration を先に当てる（古い版のバックアップを復元したとき）。サーバを止めて使う。
        #[arg(long)]
        apply_migrations: bool,
    },
}

#[derive(Subcommand)]
enum InviteAction {
    /// 招待コードを発行する。コードはこのときに一度だけ表示する。
    Create {
        /// このメールアドレスでだけ使える招待にする。
        #[arg(long)]
        email: Option<String>,
        /// 有効期限（`7d`・`12h`・`30m`）。既定は 7 日。
        #[arg(long, default_value = "7d", value_parser = parse_expires)]
        expires: std::time::Duration,
    },
    /// 招待の一覧（コードは出さない）。
    List,
    /// 未使用の招待を取り消す。
    Revoke {
        /// `invite list` の ID。
        id: i64,
    },
}

/// `7d`・`12h`・`30m` の形の期間を読む。
fn parse_expires(value: &str) -> Result<std::time::Duration, String> {
    let value = value.trim();
    let bad = || format!("期間の形が正しくありません（例 7d・12h・30m）: {value}");
    let (num, unit_secs) = [("d", 24 * 60 * 60), ("h", 60 * 60), ("m", 60)]
        .into_iter()
        .find_map(|(suffix, secs)| value.strip_suffix(suffix).map(|n| (n, secs)))
        .ok_or_else(bad)?;
    let n: u64 = num.parse().map_err(|_| bad())?;
    let secs = n
        .checked_mul(unit_secs)
        .filter(|s| *s > 0)
        .ok_or_else(bad)?;
    Ok(std::time::Duration::from_secs(secs))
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
        Some(Command::Invite { action }) => {
            let pool = db::connect_existing(&config.database_url)
                .await
                .context("データベースを開けません")?;
            invite(&config, &pool, action).await
        }
        Some(Command::Session {
            action:
                SessionAction::RevokeAll {
                    yes,
                    apply_migrations,
                },
        }) => {
            let url = &config.database_url;
            let pool = if apply_migrations {
                db::connect_restored(url).await
            } else {
                db::connect_existing(url).await
            }
            .context(
                "データベースを開けません（古い版のバックアップを復元したときは、サーバを止めて --apply-migrations を付けてください）",
            )?;
            revoke_all_sessions(&pool, yes, apply_migrations).await
        }
    }
}

/// `serk-server session revoke-all`（ADR 0007 の 2-2）。
async fn revoke_all_sessions(
    pool: &sqlx::SqlitePool,
    yes: bool,
    apply_migrations: bool,
) -> anyhow::Result<()> {
    let active = db::count_active_sessions(pool).await?;
    println!("失効していないセッション：{active}");
    if !yes {
        if apply_migrations {
            println!(
                "足りない migration を当てます。当てると、前の版の serk-server では起動できません。"
            );
        }
        print!(
            "すべてのアカウントのセッションを失効させます。全員がログインし直しになります。続けますか？ [y/N]："
        );
        std::io::Write::flush(&mut std::io::stdout())?;
        let mut typed = String::new();
        std::io::stdin()
            .read_line(&mut typed)
            .context("入力を読めませんでした")?;
        if !matches!(typed.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            anyhow::bail!("取りやめました。何も変えていません");
        }
    }
    if apply_migrations {
        db::migrate(pool)
            .await
            .context("migration を当てられません")?;
    }
    let revoked = db::revoke_all_sessions(pool).await?;
    println!("失効させたセッション：{}", revoked.sessions);
    println!("取り消したログイン・承認・復旧：{}", revoked.pending);
    println!();
    println!("復元したときは、次も復元の時点に戻っています。利用者に見直しを案内してください。");
    println!("  パスキーと復旧コード（削除・使用したもの）、復旧キー、マスターパスワード");
    let now = db::now_ms();
    match serk_server::api::invites::list(pool).await {
        Ok(rows) => {
            let unused = rows
                .iter()
                .filter(|row| row.used_at.is_none() && row.expires_at > now)
                .count();
            println!("  未使用の招待：{unused}（serk-server invite list で確かめてください）");
        }
        // 失効は済んでいるので、失敗にしない。
        Err(err) => eprintln!("招待の一覧を読めませんでした：{err}"),
    }
    Ok(())
}

/// `serk-server invite create|list|revoke`（ADR 0016 の 1-2）。
async fn invite(
    config: &Config,
    pool: &sqlx::SqlitePool,
    action: InviteAction,
) -> anyhow::Result<()> {
    match action {
        InviteAction::Create { email, expires } => {
            if !config.settings.invite_only {
                eprintln!(
                    "SERK_SIGNUPS_ALLOWED が invite ではありません。招待コードは登録で使われません"
                );
            }
            let (id, code) =
                serk_server::api::invites::create(pool, email.as_deref(), expires).await?;
            println!("ID {id}");
            println!("{}", code.as_str());
        }
        InviteAction::List => {
            let now = db::now_ms();
            for row in serk_server::api::invites::list(pool).await? {
                let state = if row.used_at.is_some() {
                    "使用済み"
                } else if row.expires_at <= now {
                    "期限切れ"
                } else {
                    "未使用"
                };
                println!(
                    "{}\t{}\t{}\t期限 {}",
                    row.id,
                    state,
                    row.email.as_deref().unwrap_or("-"),
                    format_ms(row.expires_at),
                );
            }
        }
        InviteAction::Revoke { id } => {
            if !serk_server::api::invites::revoke(pool, id).await? {
                anyhow::bail!("ID {id} の未使用の招待はありません");
            }
            println!("ID {id} の招待を取り消しました");
        }
    }
    Ok(())
}

/// ミリ秒の時刻を UTC の `YYYY-MM-DD HH:MM` で表す。
fn format_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // 1970-01-01 からの日数を暦の日付にする（Howard Hinnant の civil_from_days）。
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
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
    } else if config.settings.invite_only {
        println!(
            "このサーバは招待制（SERK_SIGNUPS_ALLOWED=invite）なので、作り直すには新しい招待コード（serk-server invite create）が要ります。"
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

#[cfg(test)]
mod tests {
    use super::parse_expires;

    #[test]
    fn expires_accepts_days_hours_minutes_and_rejects_others() {
        assert_eq!(parse_expires("7d").unwrap().as_secs(), 7 * 24 * 60 * 60);
        assert_eq!(parse_expires("12h").unwrap().as_secs(), 12 * 60 * 60);
        assert_eq!(parse_expires(" 30m ").unwrap().as_secs(), 30 * 60);
        for bad in ["7日", "0d", "d", "7", "x7d", ""] {
            assert!(parse_expires(bad).is_err(), "{bad}");
        }
    }
}
