//! 秘密を含む内容の出力先：権限を絞ったファイルと、外部コマンドの標準入力。
//!
//! 値はコマンドライン引数・環境変数には載せない。

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("{path} に書き出せません")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("コマンド `{program}` を実行できません")]
    Spawn {
        program: String,
        #[source]
        source: io::Error,
    },
    #[error("コマンド `{program}` が失敗しました（{status}）")]
    Failed { program: String, status: ExitStatus },
    #[error("コマンド `{program}` の標準入力へ渡しきれませんでした")]
    Stdin {
        program: String,
        #[source]
        source: io::Error,
    },
}

/// 同じディレクトリの一時ファイルに書いてから rename する。
///
/// 一時ファイルは `0600` で作り、書き込んだあとに `mode` を設定する（Unix）。
/// 途中で失敗した場合、既存のファイルは変わらない。
pub fn write_secret_file(path: &Path, content: &[u8], mode: u32) -> Result<(), OutputError> {
    let fail = |source| OutputError::Write {
        path: path.to_owned(),
        source,
    };
    let (temp, file) = create_temp(path).map_err(fail)?;
    let result = fill(file, content, mode).and_then(|()| fs::rename(&temp, path));
    result.map_err(|source| {
        // 元のエラーを返すので、後始末の失敗は無視する。
        let _ = fs::remove_file(&temp);
        fail(source)
    })
}

fn create_temp(path: &Path) -> io::Result<(PathBuf, File)> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ファイル名がありません"))?;
    loop {
        let mut temp_name = OsString::from(".");
        temp_name.push(name);
        temp_name.push(format!(
            ".serk-tmp-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let temp = path.with_file_name(temp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        match options.open(&temp) {
            Ok(file) => return Ok((temp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
}

fn fill(mut file: File, content: &[u8], mode: u32) -> io::Result<()> {
    file.write_all(content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    file.sync_all()
}

/// `argv` をシェルを介さずに実行し、`input` を標準入力へ渡す。
pub fn pipe_to_command(argv: &[String], cwd: &Path, input: &[u8]) -> Result<(), OutputError> {
    let program = argv.first().cloned().unwrap_or_default();
    let spawn_error = |source| OutputError::Spawn {
        program: program.clone(),
        source,
    };
    let mut child = Command::new(&program)
        .args(argv.iter().skip(1))
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .spawn()
        .map_err(spawn_error)?;
    // 書き終えたら閉じて、相手に入力の終わりを伝える。
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(input),
        None => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
    };
    let status = child.wait().map_err(spawn_error)?;
    if !status.success() {
        return Err(OutputError::Failed { program, status });
    }
    written.map_err(|source| OutputError::Stdin { program, source })
}
