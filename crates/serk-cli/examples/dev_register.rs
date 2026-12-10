//! 開発用のサーバに、試す用のアカウントを登録する（`scripts/dev-server.sh` の seed から使う）。
//!
//! `serk register` と同じ処理（`session::register`）を、端末の代わりに決まった答えを返す
//! [`Prompter`] で動かす。マスターパスワードは標準入力の 1 行目から読み、登録のときに作られた
//! Secret Key は `--secret-key-out` のファイル（所有者だけが読める 0600、既にあれば止まる）に書く。
//! 開発用のダミーのアカウントを作るための道具で、配布する CLI には入らない（cargo の example）。
//!
//! ```sh
//! SERK_HOME=<開発用の CLI の状態> cargo run --release -p serk-cli --example dev_register -- \
//!   --server http://127.0.0.1:8185 --email dev@example.com --secret-key-out <path> < <パスワードのファイル>
//! ```

use std::cell::RefCell;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Context as _;
use serk_cli::agent::Caller;
use serk_cli::prompt::{MAX_INPUT, PromptError, Prompter};
use serk_cli::secret_key;
use serk_cli::session::{self, Ctx, DEFAULT_UNLOCK_SECS, LoginArgs};
use serk_cli::state::Home;
use zeroize::Zeroizing;

/// 決まった答えを返す。Secret Key は、表示された文から読み取ってファイルに書き、確認の入力に返す。
struct Scripted {
    password: Zeroizing<String>,
    secret_key_out: PathBuf,
    secret_key: RefCell<Option<Zeroizing<String>>>,
}

impl Prompter for Scripted {
    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>, PromptError> {
        if prompt.starts_with("マスターパスワード") {
            return Ok(self.password.clone());
        }
        if prompt.contains("Secret Key") {
            return self
                .secret_key
                .borrow()
                .clone()
                .ok_or(PromptError::Cancelled);
        }
        Err(PromptError::NoTty)
    }

    fn visible(&self, _prompt: &str) -> Result<String, PromptError> {
        Err(PromptError::NoTty)
    }

    fn show_secret(&self, text: &str) -> Result<(), PromptError> {
        let shown = text
            .lines()
            .map(str::trim)
            .find(|line| secret_key::parse(line).is_some())
            .ok_or(PromptError::Cancelled)?;
        // 登録の API を呼ぶ前に書く。書けなければ `register` は登録せずに止まる。
        write_secret_key(&self.secret_key_out, shown)
            .map_err(|e| PromptError::Io(std::io::Error::other(format!("{e:#}"))))?;
        *self.secret_key.borrow_mut() = Some(Zeroizing::new(shown.to_owned()));
        Ok(())
    }
}

struct Args {
    server: String,
    email: String,
    secret_key_out: PathBuf,
}

fn parse_args() -> anyhow::Result<Args> {
    let mut server = None;
    let mut email = None;
    let mut out = None;
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let value = it
            .next()
            .with_context(|| format!("{arg} の値がありません"))?;
        match arg.as_str() {
            "--server" => server = Some(value),
            "--email" => email = Some(value),
            "--secret-key-out" => out = Some(PathBuf::from(value)),
            _ => anyhow::bail!("知らない引数です: {arg}"),
        }
    }
    Ok(Args {
        server: server.context("--server を指定してください")?,
        email: email.context("--email を指定してください")?,
        secret_key_out: out.context("--secret-key-out を指定してください")?,
    })
}

/// 標準入力の 1 行目（マスターパスワード）を読む。
fn read_password() -> anyhow::Result<Zeroizing<String>> {
    let mut buf = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
    std::io::stdin()
        .lock()
        .take(MAX_INPUT as u64 + 1)
        .read_to_end(&mut buf)
        .context("標準入力を読めません")?;
    anyhow::ensure!(buf.len() <= MAX_INPUT, "マスターパスワードが長すぎます");
    let text = std::str::from_utf8(&buf).context("マスターパスワードが UTF-8 ではありません")?;
    let line = text.lines().next().unwrap_or_default();
    anyhow::ensure!(!line.is_empty(), "標準入力にマスターパスワードがありません");
    Ok(Zeroizing::new(line.to_owned()))
}

/// Secret Key を所有者だけが読めるファイルに書く。既にあれば上書きしない。
fn write_secret_key(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(path).with_context(|| {
        format!(
            "{} を作れません（既にあれば消してから実行します）",
            path.display()
        )
    })?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn run() -> anyhow::Result<()> {
    let args = parse_args()?;
    // パスワードを読む前に確かめる（書くのは Secret Key が作られたとき）。
    anyhow::ensure!(
        !args.secret_key_out.exists(),
        "{} が既にあります。作り直すときは消してから実行します",
        args.secret_key_out.display()
    );
    let prompter = Scripted {
        password: read_password()?,
        secret_key_out: args.secret_key_out,
        secret_key: RefCell::new(None),
    };
    let ctx = Ctx {
        home: Home::from_env()?,
        caller: Caller {
            command: "serk register".to_owned(),
            intent: None,
            grant_secs: None,
        },
        no_sync: false,
        prompter: Box::new(prompter),
    };
    session::register(
        &ctx,
        LoginArgs {
            server: args.server,
            email: Some(args.email),
            device_name: Some("serk-dev-seed".to_owned()),
            no_agent: true,
            timeout: DEFAULT_UNLOCK_SECS,
            recovery_code: false,
        },
    )?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
