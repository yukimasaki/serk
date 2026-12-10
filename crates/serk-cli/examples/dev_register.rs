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
///
/// `std::io::stdin()` は読んだ内容をゼロ化されない共有のバッファに写すので、標準入力の fd を
/// 写した `File` から、大きさを決めたゼロ化するバッファへ直接読む。
fn read_password() -> anyhow::Result<Zeroizing<String>> {
    #[cfg(unix)]
    let owned = {
        use std::os::fd::AsFd as _;
        std::io::stdin().as_fd().try_clone_to_owned()
    };
    #[cfg(windows)]
    let owned = {
        use std::os::windows::io::AsHandle as _;
        std::io::stdin().as_handle().try_clone_to_owned()
    };
    let mut file = std::fs::File::from(owned.context("標準入力を読めません")?);
    let mut buf = Zeroizing::new([0u8; MAX_INPUT + 1]);
    let mut len = 0;
    loop {
        let n = file.read(&mut buf[len..]).context("標準入力を読めません")?;
        if n == 0 {
            break;
        }
        len += n;
        if buf[..len].contains(&b'\n') || len == buf.len() {
            break;
        }
    }
    let line = buf[..len].split(|b| *b == b'\n').next().unwrap_or_default();
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    anyhow::ensure!(line.len() <= MAX_INPUT, "マスターパスワードが長すぎます");
    anyhow::ensure!(!line.is_empty(), "標準入力にマスターパスワードがありません");
    let text = std::str::from_utf8(line).context("マスターパスワードが UTF-8 ではありません")?;
    let mut out = Zeroizing::new(String::with_capacity(text.len()));
    out.push_str(text);
    Ok(out)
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
    // Secret Key のファイルを所有者だけが読める権限（0600）で作れるのは Unix だけ。ほかでは登録しない。
    #[cfg(not(unix))]
    anyhow::bail!("この道具は Linux（WSL2 を含む）で実行してください");
    #[cfg(unix)]
    run_unix()
}

#[cfg(unix)]
fn run_unix() -> anyhow::Result<()> {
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
