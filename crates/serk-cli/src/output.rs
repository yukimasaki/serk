//! 秘密を含む内容の出力先：権限を絞ったファイルと、外部コマンドの標準入力。
//!
//! 値はコマンドライン引数・環境変数には載せない。
//!
//! ファイル出力は Linux だけに対応する。名前の無いファイル（`O_TMPFILE`）に書いてから確定するので、
//! 書き込みの途中で強制終了しても平文のファイルは残らない。権限や `O_TMPFILE` を保証できない
//! OS・ファイルシステムでは、平文を書く前に拒否する。

use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum OutputError {
    #[error("{path} を読めません")]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{path} に書き出せません")]
    Write {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(
        "{0} には書き出せません。所有者限定の権限と安全な書き込みを保証できない OS かファイルシステムです"
    )]
    Unsupported(PathBuf),
    #[error("{0} が処理中に変更されたため中止しました。計画からやり直してください")]
    Changed(PathBuf),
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

/// 書き込みの時点で、出力先がどうなっているはずか。
#[derive(Debug, Clone, Copy)]
pub enum Expect<'a> {
    /// 何でもよい。
    Any,
    /// まだ無い。
    Absent,
    /// この内容のまま。
    Content(&'a [u8]),
}

/// ファイルの内容を返す。無ければ `None`。
pub fn read_secret_file(path: &Path) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err),
    };
    // 再確保で平文の写しがヒープに残らないよう、先に容量を取る。
    let capacity = usize::try_from(file.metadata()?.len()).unwrap_or(0) + 1;
    let mut content = Zeroizing::new(Vec::with_capacity(capacity));
    file.read_to_end(&mut content)?;
    Ok(Some(content))
}

#[cfg(target_os = "linux")]
mod file {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Write as _};
    use std::os::fd::{AsRawFd as _, OwnedFd};
    use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
    use std::path::{Path, PathBuf};

    use rustix::fs::{
        AtFlags, CWD, Dir, FlockOperation, Mode, OFlags, fchmod, flock, fstat, linkat, open,
        openat, renameat, unlinkat,
    };
    use rustix::io::Errno;

    use super::{Expect, OutputError, read_secret_file};

    const TEMP_MARK: &str = ".serk-tmp-";

    /// 排他ロックを取った出力先。落とすとロックが外れる。
    ///
    /// ロックは出力先のディレクトリに取るので、ロック用のファイルは作らない。
    pub struct SecretFile {
        path: PathBuf,
        name: OsString,
        dir: OwnedFd,
    }

    impl SecretFile {
        pub fn lock(path: &Path) -> Result<Self, OutputError> {
            let fail = |source: io::Error| OutputError::Write {
                path: path.to_owned(),
                source,
            };
            let name = path
                .file_name()
                .ok_or_else(|| fail(io::ErrorKind::InvalidInput.into()))?
                .to_owned();
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let dir = open(parent, flags, Mode::empty()).map_err(|e| fail(e.into()))?;
            flock(&dir, FlockOperation::LockExclusive).map_err(|e| fail(e.into()))?;
            let file = Self {
                path: path.to_owned(),
                name,
                dir,
            };
            file.remove_stale().map_err(|e| fail(e.into()))?;
            Ok(file)
        }

        fn temp_prefix(&self) -> Vec<u8> {
            let mut prefix = b".".to_vec();
            prefix.extend_from_slice(self.name.as_bytes());
            prefix.extend_from_slice(TEMP_MARK.as_bytes());
            prefix
        }

        /// 名前を付けてから rename するまでの間に強制終了した場合の残りを消す。
        /// ロックを持っているので、ほかの serk が使用中の名前ではない。
        fn remove_stale(&self) -> rustix::io::Result<()> {
            let prefix = self.temp_prefix();
            for entry in Dir::read_from(&self.dir)? {
                let entry = entry?;
                let name = entry.file_name().to_bytes();
                let ours = name
                    .strip_prefix(prefix.as_slice())
                    .is_some_and(|pid| !pid.is_empty() && pid.iter().all(u8::is_ascii_digit));
                if ours {
                    unlinkat(&self.dir, OsStr::from_bytes(name), AtFlags::empty())?;
                }
            }
            Ok(())
        }

        /// 中身を `content` に置き換える。`expect` と違っていれば何も変えない。
        pub fn replace(
            &self,
            content: &[u8],
            mode: u32,
            expect: Expect<'_>,
        ) -> Result<(), OutputError> {
            let staged = self.stage(content, mode)?;
            let current = match expect {
                Expect::Any => None,
                _ => Some(
                    read_secret_file(&self.path).map_err(|source| OutputError::Read {
                        path: self.path.clone(),
                        source,
                    })?,
                ),
            };
            let unchanged = match (expect, &current) {
                (Expect::Any, _) => true,
                (Expect::Absent, Some(None)) => true,
                (Expect::Content(old), Some(Some(now))) => old == now.as_slice(),
                _ => false,
            };
            if !unchanged {
                return Err(OutputError::Changed(self.path.clone()));
            }
            self.commit(&staged, matches!(expect, Expect::Absent))
        }

        /// 名前の無いファイルを作り、権限を確かめてから内容を書く。
        fn stage(&self, content: &[u8], mode: u32) -> Result<File, OutputError> {
            let fail = |errno: Errno| {
                if matches!(errno, Errno::OPNOTSUPP | Errno::ISDIR | Errno::PERM) {
                    OutputError::Unsupported(self.path.clone())
                } else {
                    OutputError::Write {
                        path: self.path.clone(),
                        source: errno.into(),
                    }
                }
            };
            let flags = OFlags::TMPFILE | OFlags::WRONLY | OFlags::CLOEXEC;
            let fd = openat(&self.dir, ".", flags, Mode::RUSR | Mode::WUSR).map_err(fail)?;
            let wanted = Mode::from_raw_mode(mode);
            fchmod(&fd, wanted).map_err(fail)?;
            // 権限の変更を黙って無視するファイルシステムがある。
            if fstat(&fd).map_err(fail)?.st_mode & 0o7777 != mode {
                return Err(OutputError::Unsupported(self.path.clone()));
            }
            let mut file = File::from(fd);
            file.write_all(content)
                .and_then(|()| file.sync_all())
                .map_err(|source| OutputError::Write {
                    path: self.path.clone(),
                    source,
                })?;
            Ok(file)
        }

        fn link(&self, file: &File, name: &OsStr) -> rustix::io::Result<()> {
            let source = format!("/proc/self/fd/{}", file.as_raw_fd());
            linkat(CWD, source, &self.dir, name, AtFlags::SYMLINK_FOLLOW)
        }

        fn commit(&self, staged: &File, must_be_new: bool) -> Result<(), OutputError> {
            let fail = |errno: Errno| OutputError::Write {
                path: self.path.clone(),
                source: errno.into(),
            };
            // 出力先が無ければ、一時的な名前を使わずにそのまま確定できる。
            match self.link(staged, &self.name) {
                Ok(()) => return Ok(()),
                Err(Errno::EXIST) if must_be_new => {
                    return Err(OutputError::Changed(self.path.clone()));
                }
                Err(Errno::EXIST) => {}
                Err(errno) => return Err(fail(errno)),
            }
            // 既存のファイルは rename でしか原子的に置き換えられない。内容を書き終えたあとの
            // この 2 回のシステムコールの間だけ、一時的な名前が付く。
            let mut temp = self.temp_prefix();
            temp.extend_from_slice(std::process::id().to_string().as_bytes());
            let temp = OsString::from_vec(temp);
            self.link(staged, &temp).map_err(fail)?;
            renameat(&self.dir, &temp, &self.dir, &self.name).map_err(|errno| {
                // 元のエラーを返すので、後始末の失敗は無視する（次の書き込みで消える）。
                let _ = unlinkat(&self.dir, &temp, AtFlags::empty());
                fail(errno)
            })
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod file {
    use std::path::Path;

    use super::{Expect, OutputError};

    /// 所有者限定の権限を保証できないので、作れない。
    pub enum SecretFile {}

    impl SecretFile {
        pub fn lock(path: &Path) -> Result<Self, OutputError> {
            Err(OutputError::Unsupported(path.to_owned()))
        }

        pub fn replace(&self, _: &[u8], _: u32, _: Expect<'_>) -> Result<(), OutputError> {
            match *self {}
        }
    }
}

pub use file::SecretFile;

/// 出力先の今の内容にかかわらず、`content` を所有者限定の権限で書き出す。
pub fn write_secret_file(path: &Path, content: &[u8], mode: u32) -> Result<(), OutputError> {
    SecretFile::lock(path)?.replace(content, mode, Expect::Any)
}

/// `argv` をシェルを介さずに実行し、`input` を標準入力へ渡す。
///
/// 相手が入力をそのまま診断に出すことがあるので、標準出力と標準エラーは捨てる。
/// 失敗は終了ステータスだけを返す。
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
        .stdout(Stdio::null())
        .stderr(Stdio::null())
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    #[test]
    fn replace_refuses_when_destination_changed() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        let file = SecretFile::lock(&path).unwrap();
        std::fs::write(&path, "added by someone").unwrap();
        for expect in [Expect::Absent, Expect::Content(b"old")] {
            let err = file.replace(b"new", 0o600, expect).unwrap_err();
            assert!(matches!(err, OutputError::Changed(_)), "{err}");
        }
        assert_eq!(dir.read(".env"), "added by someone");
        file.replace(b"new", 0o600, Expect::Content(b"added by someone"))
            .unwrap();
        assert_eq!(dir.read(".env"), "new");
        assert_eq!(dir.names(), [".env"]);
    }

    #[test]
    fn next_write_removes_leftover_temp_files() {
        let dir = TempDir::new();
        let leftover = dir.path().join("..env.serk-tmp-12345");
        std::fs::write(&leftover, "left").unwrap();
        std::fs::write(dir.path().join("..env.serk-tmp-notes"), "keep").unwrap();
        write_secret_file(&dir.path().join(".env"), b"new", 0o600).unwrap();
        assert_eq!(dir.names(), ["..env.serk-tmp-notes", ".env"]);
    }

    #[test]
    fn child_output_is_discarded() {
        let dir = TempDir::new();
        let argv = [
            "sh",
            "-c",
            // 先に読んでから書く（リダイレクト中はシェル自身の fd が差し替わる）。
            "o=$(readlink /proc/$$/fd/1); e=$(readlink /proc/$$/fd/2); \
             echo \"$o $e\" > fds.txt; cat >&2; exit 3",
        ]
        .map(String::from);
        let err = pipe_to_command(&argv, dir.path(), b"SECRETVALUE").unwrap_err();
        assert!(matches!(err, OutputError::Failed { .. }));
        assert!(!format!("{err} {err:?}").contains("SECRETVALUE"));
        assert_eq!(dir.read("fds.txt"), "/dev/null /dev/null\n");
    }
}
