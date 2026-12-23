//! 秘密を含む内容の出力先：権限を絞ったファイルと、外部コマンドの標準入力。
//!
//! 値はコマンドライン引数・環境変数には載せない。
//!
//! ファイル出力は Linux だけに対応する。名前の無いファイル（`O_TMPFILE`）に書いてから確定するので、
//! 書き込みの途中で強制終了しても平文のファイルは残らない。権限や `O_TMPFILE` を保証できない
//! OS・ファイルシステムでは、平文を書く前に拒否する。所有者以外に権限を与えるモードも、
//! 呼び出し側の指定にかかわらず拒否する。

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
    #[error(
        "{0} はシンボリックリンクなので書き出しません。リンク先のファイルのパスを出力先に指定してください"
    )]
    Symlink(PathBuf),
    #[error(
        "{0} はファイルの出力先として使えません。末尾が `/` や `.` で終わらないパスにしてください"
    )]
    InvalidPath(PathBuf),
    #[error("{0} は通常のファイルではないので書き換えません")]
    NotRegular(PathBuf),
    #[error("{0} はほかのユーザーのファイルなので書き換えません")]
    NotOwned(PathBuf),
    #[error("{0} にはハードリンクがあるので書き換えません（置き換えるとリンクが外れます）")]
    HardLink(PathBuf),
    #[error(
        "{path} には権限 {mode:04o} で書き出せません。所有者だけの権限（0700 の範囲）にしてください"
    )]
    InsecureMode { path: PathBuf, mode: u32 },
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
    match std::fs::File::open(path) {
        Ok(file) => read_all(file).map(Some),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

fn read_all(mut file: std::fs::File) -> io::Result<Zeroizing<Vec<u8>>> {
    // 再確保で平文の写しがヒープに残らないよう、先に容量を取る。
    let capacity = usize::try_from(file.metadata()?.len()).unwrap_or(0) + 1;
    let mut content = Zeroizing::new(Vec::with_capacity(capacity));
    file.read_to_end(&mut content)?;
    Ok(content)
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
        AtFlags, CWD, Dir, FileType, FlockOperation, Mode, OFlags, Stat, fchmod, flock, fstat,
        linkat, open, openat, renameat, statat, unlinkat,
    };
    use rustix::io::Errno;
    use rustix::process::geteuid;
    use zeroize::Zeroizing;

    use super::{Expect, OutputError, read_all};

    const TEMP_MARK: &str = ".serk-tmp-";

    /// 秘密のファイルに許す権限のビット。所有者以外へのビットと、setuid などの特殊なビットは許さない。
    const ALLOWED_MODE: u32 = 0o700;

    fn check_mode(path: &Path, mode: u32) -> Result<(), OutputError> {
        if mode & !ALLOWED_MODE == 0 {
            Ok(())
        } else {
            Err(OutputError::InsecureMode {
                path: path.to_owned(),
                mode,
            })
        }
    }

    /// 照合したときの出力先の内容と属性。
    type Current = (Zeroizing<Vec<u8>>, Stat);

    /// 既にあるファイルの中身と、読んだときの属性（[`SecretFile::replace_existing`] で使う）。
    pub struct Existing {
        pub content: Zeroizing<Vec<u8>>,
        stat: Stat,
    }

    /// 排他ロックを取った出力先。落とすとロックが外れる。
    ///
    /// ロックは出力先のディレクトリに取るので、ロック用のファイルは作らない。
    pub struct SecretFile {
        path: PathBuf,
        name: OsString,
        /// 設定されたパスの親。照合と確定の前に開き直し、`dir` と同じかを確かめる。
        parent: PathBuf,
        dir: OwnedFd,
        /// ロックを取ったディレクトリの属性。
        dir_stat: Stat,
    }

    impl SecretFile {
        pub fn lock(path: &Path) -> Result<Self, OutputError> {
            let fail = |source: io::Error| OutputError::Write {
                path: path.to_owned(),
                source,
            };
            let invalid = || OutputError::InvalidPath(path.to_owned());
            let name = path.file_name().ok_or_else(invalid)?.to_owned();
            // `file_name` は末尾の `/` や `/.` を読み飛ばすので、書いたパスがファイル名で終わるかを
            // 確かめる（`a/.env/` を `a/.env` として扱わない）。
            if !path.as_os_str().as_bytes().ends_with(name.as_bytes()) {
                return Err(invalid());
            }
            let parent = match path.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let dir = open(parent, flags, Mode::empty()).map_err(|e| fail(e.into()))?;
            flock(&dir, FlockOperation::LockExclusive).map_err(|e| fail(e.into()))?;
            let dir_stat = fstat(&dir).map_err(|e| fail(e.into()))?;
            let file = Self {
                path: path.to_owned(),
                name,
                parent: parent.to_owned(),
                dir,
                dir_stat,
            };
            file.remove_stale().map_err(|e| fail(e.into()))?;
            file.refuse_symlink()?;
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
            self.replace_with(content, mode, expect, || {})
        }

        /// [`Self::replace`] の本体。`before_commit` は照合のあと、確定の前に呼ぶ（テスト用）。
        pub(super) fn replace_with(
            &self,
            content: &[u8],
            mode: u32,
            expect: Expect<'_>,
            before_commit: impl FnOnce(),
        ) -> Result<(), OutputError> {
            let staged = self.stage(content, mode)?;
            if !matches!(expect, Expect::Any) {
                self.check_parent()?;
            }
            let target = match expect {
                Expect::Any => Target::Any,
                Expect::Absent => match self.read_current()? {
                    None => Target::Absent,
                    Some(_) => return Err(self.changed()),
                },
                Expect::Content(old) => match self.read_current()? {
                    Some((now, stat)) if old == now.as_slice() => Target::Verified(stat, old),
                    _ => return Err(self.changed()),
                },
            };
            before_commit();
            self.commit(&staged, target)
        }

        /// 既にあるファイルを読む。無ければ `None`。
        ///
        /// 中身を置き換えたあとも同じ持ち主・同じ権限のファイルになるものだけを受け付ける（通常の
        /// ファイルで、自分が持ち主で、ハードリンクが無いもの）。シンボリックリンクはたどらない。
        pub fn read_existing(&self) -> Result<Option<Existing>, OutputError> {
            self.check_parent()?;
            let stat = match statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(Errno::NOENT) => return Ok(None),
                Err(errno) => {
                    return Err(OutputError::Read {
                        path: self.path.clone(),
                        source: errno.into(),
                    });
                }
            };
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => {}
                FileType::Symlink => return Err(OutputError::Symlink(self.path.clone())),
                _ => return Err(OutputError::NotRegular(self.path.clone())),
            }
            let Some((content, stat)) = self.read_current()? else {
                return Err(self.changed());
            };
            check_existing(&self.path, &stat)?;
            Ok(Some(Existing { content, stat }))
        }

        /// [`Self::read_existing`] で読んだファイルを、同じ権限のまま `content` に置き換える。
        /// 読んだあとに変わっていれば何も変えない。
        pub fn replace_existing(&self, content: &[u8], old: &Existing) -> Result<(), OutputError> {
            let staged = self.stage(content, old.stat.st_mode & 0o7777)?;
            self.check_parent()?;
            self.commit(&staged, Target::Verified(old.stat, &old.content))
        }

        fn changed(&self) -> OutputError {
            OutputError::Changed(self.path.clone())
        }

        /// 出力先がシンボリックリンクなら断る。rename はリンク自体を置き換えるので、
        /// リンクをたどって照合した内容と、置き換えるものが食い違う。
        fn refuse_symlink(&self) -> Result<(), OutputError> {
            match statat(&self.dir, &self.name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink => {
                    Err(OutputError::Symlink(self.path.clone()))
                }
                Ok(_) | Err(Errno::NOENT) => Ok(()),
                Err(errno) => Err(OutputError::Read {
                    path: self.path.clone(),
                    source: errno.into(),
                }),
            }
        }

        /// 設定されたパスの親が、今もロックを取ったディレクトリかを確かめる。
        ///
        /// 親が差し替わっていると、照合も確定も古いディレクトリに対して行われ、
        /// 設定されたパスを更新しないまま成功を返してしまう。
        fn check_parent(&self) -> Result<(), OutputError> {
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let now = match open(&self.parent, flags, Mode::empty()).and_then(|fd| fstat(&fd)) {
                Ok(now) => now,
                Err(Errno::NOENT | Errno::NOTDIR) => return Err(self.changed()),
                Err(errno) => {
                    return Err(OutputError::Write {
                        path: self.path.clone(),
                        source: errno.into(),
                    });
                }
            };
            if now.st_dev == self.dir_stat.st_dev && now.st_ino == self.dir_stat.st_ino {
                Ok(())
            } else {
                Err(self.changed())
            }
        }

        /// 出力先の今の内容と、照合に使った時点の属性を返す。無ければ `None`。
        ///
        /// 開いたファイルから読むので、属性と内容は同じファイルのもの。
        fn read_current(&self) -> Result<Option<Current>, OutputError> {
            let fail = |source: io::Error| OutputError::Read {
                path: self.path.clone(),
                source,
            };
            // リンクはたどらない（`refuse_symlink` のあとに差し替えられた場合も断る）。名前付き
            // パイプに差し替えられていても、書き手を待って止まらない。
            let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
            let fd = match openat(&self.dir, &self.name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::LOOP) => return Err(OutputError::Symlink(self.path.clone())),
                Err(errno) => return Err(fail(errno.into())),
            };
            let stat = fstat(&fd).map_err(|e| fail(e.into()))?;
            let content = read_all(File::from(fd)).map_err(fail)?;
            Ok(Some((content, stat)))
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
            // 呼び出し側の検査に頼らず、平文を書く前にもう一度確かめる。
            check_mode(&self.path, mode)?;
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

        fn commit(&self, staged: &File, target: Target<'_>) -> Result<(), OutputError> {
            let fail = |errno: Errno| OutputError::Write {
                path: self.path.clone(),
                source: errno.into(),
            };
            self.check_parent()?;
            match target {
                // 出力先が無ければ、一時的な名前を使わずにそのまま確定できる。
                // linkat は既存の名前を上書きしないので、照合のあとに作られたファイルも残る。
                Target::Absent => {
                    return self.link(staged, &self.name).map_err(|errno| match errno {
                        Errno::EXIST => self.changed(),
                        errno => fail(errno),
                    });
                }
                Target::Any => match self.link(staged, &self.name) {
                    Ok(()) => return Ok(()),
                    Err(Errno::EXIST) => self.refuse_symlink()?,
                    Err(errno) => return Err(fail(errno)),
                },
                // 照合したときのファイルのままかを、置き換えの直前に属性と中身でもう一度確かめる
                // （時刻の粒度が粗いと、同じ大きさの書き換えで属性が変わらないことがある）。
                // 消えていた場合も、利用者の変更（削除）を黙って上書きしないよう中止する。
                Target::Verified(verified, old) => match self.read_current()? {
                    Some((now, stat)) if same_file(&verified, &stat) && old == now.as_slice() => {}
                    _ => return Err(self.changed()),
                },
            }
            // 既存のファイルは rename でしか原子的に置き換えられない。内容を書き終えたあとの
            // この 2 回のシステムコールの間だけ、一時的な名前が付く。ここで強制終了したときの
            // 残りは、次にロックを取ったときに消す（`remove_stale`）。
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

    /// 書き換えてよい既存のファイルか：通常のファイルで、自分が持ち主で、ハードリンクが無く、
    /// 所有者だけの権限（秘密の値が残っていることがあるので、ほかの出力と同じ規則にする）。
    fn check_existing(path: &Path, stat: &Stat) -> Result<(), OutputError> {
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(OutputError::NotRegular(path.to_owned()));
        }
        if stat.st_uid != geteuid().as_raw() {
            return Err(OutputError::NotOwned(path.to_owned()));
        }
        if stat.st_nlink > 1 {
            return Err(OutputError::HardLink(path.to_owned()));
        }
        check_mode(path, stat.st_mode & 0o7777)
    }

    /// 既にあるファイルを、ロックも後片付けもせずに読む（書き換えない確かめ用）。検査は
    /// [`SecretFile::read_existing`] と同じ。無ければ `None`。
    pub fn read_existing_unlocked(path: &Path) -> Result<Option<Existing>, OutputError> {
        let fail = |source: io::Error| OutputError::Read {
            path: path.to_owned(),
            source,
        };
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let fd = match open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::LOOP) => return Err(OutputError::Symlink(path.to_owned())),
            Err(errno) => return Err(fail(errno.into())),
        };
        let stat = fstat(&fd).map_err(|e| fail(e.into()))?;
        check_existing(path, &stat)?;
        let content = read_all(File::from(fd)).map_err(fail)?;
        Ok(Some(Existing { content, stat }))
    }

    /// 確定の時点で、出力先がどうなっているはずか。
    enum Target<'a> {
        /// 何でもよい。
        Any,
        /// まだ無い。
        Absent,
        /// 照合したときの属性と中身のまま。
        Verified(Stat, &'a [u8]),
    }

    /// 同じファイルが、内容を変えられずに残っているか。
    ///
    /// 書き込みと権限の変更は ctime を、置き換えは inode を変える。
    fn same_file(a: &Stat, b: &Stat) -> bool {
        a.st_dev == b.st_dev
            && a.st_ino == b.st_ino
            && a.st_size == b.st_size
            && a.st_mtime == b.st_mtime
            && a.st_mtime_nsec == b.st_mtime_nsec
            && a.st_ctime == b.st_ctime
            && a.st_ctime_nsec == b.st_ctime_nsec
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::testing::TempDir;

        /// 時刻の粒度が粗く、同じ大きさの書き換えで属性が変わらなかった場合を、書き換えたあとの
        /// 属性を照合時の属性として渡して再現する（ctime は利用者のプロセスから戻せない）。
        #[test]
        fn commit_compares_content_even_if_attributes_match() {
            let dir = TempDir::new();
            let path = dir.path().join(".env");
            std::fs::write(&path, "old").unwrap();
            let file = SecretFile::lock(&path).unwrap();
            let staged = file.stage(b"new", 0o600).unwrap();
            std::fs::write(&path, "OLD").unwrap();
            let (_, stat) = file.read_current().unwrap().unwrap();
            let err = file
                .commit(&staged, Target::Verified(stat, b"old"))
                .unwrap_err();
            assert!(matches!(err, OutputError::Changed(_)), "{err}");
            assert_eq!(dir.read(".env"), "OLD");
            assert_eq!(dir.names(), [".env"]);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod file {
    use std::path::Path;

    use zeroize::Zeroizing;

    use super::{Expect, OutputError};

    /// 所有者限定の権限を保証できないので、作れない。
    pub enum SecretFile {}

    /// 既にあるファイルの中身（作れない）。
    pub struct Existing {
        pub content: Zeroizing<Vec<u8>>,
    }

    impl SecretFile {
        pub fn lock(path: &Path) -> Result<Self, OutputError> {
            Err(OutputError::Unsupported(path.to_owned()))
        }

        pub fn replace(&self, _: &[u8], _: u32, _: Expect<'_>) -> Result<(), OutputError> {
            match *self {}
        }

        pub fn read_existing(&self) -> Result<Option<Existing>, OutputError> {
            match *self {}
        }

        pub fn replace_existing(&self, _: &[u8], _: &Existing) -> Result<(), OutputError> {
            match *self {}
        }
    }

    pub fn read_existing_unlocked(path: &Path) -> Result<Option<Existing>, OutputError> {
        Err(OutputError::Unsupported(path.to_owned()))
    }
}

pub use file::{Existing, SecretFile, read_existing_unlocked};

/// `path` を置くフォルダが `dir` か。シンボリックリンクや相対パスで書いてあっても、同じフォルダなら真。
///
/// [`SecretFile::lock`] は置き場所のフォルダをロックするので、ロックしたまま `dir` に書く処理の前に確かめる
/// （自分のロックを待って終わらなくなる）。
#[cfg(unix)]
pub fn is_placed_in(path: &Path, dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match (std::fs::metadata(parent), std::fs::metadata(dir)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

/// [`SecretFile`] を作れない OS では、ロックもしない。
#[cfg(not(unix))]
pub fn is_placed_in(_: &Path, _: &Path) -> bool {
    false
}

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

    /// ファイル名だけのパスは、今のフォルダに置く。
    #[test]
    fn a_bare_file_name_is_placed_in_the_current_folder() {
        let here = std::env::current_dir().unwrap();
        assert!(is_placed_in(Path::new("refs.tsv"), &here));
        assert!(is_placed_in(Path::new("./refs.tsv"), &here));
        assert!(!is_placed_in(Path::new("../refs.tsv"), &here));
        assert!(!is_placed_in(Path::new("missing/refs.tsv"), &here));
    }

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
    fn refuses_modes_that_grant_others() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        for mode in [
            0o644, 0o640, 0o604, 0o610, 0o601, 0o4600, 0o2600, 0o1600, 0o10600,
        ] {
            let err = write_secret_file(&path, b"SECRETVALUE", mode).unwrap_err();
            assert!(
                matches!(err, OutputError::InsecureMode { .. }),
                "{mode:o}: {err}"
            );
        }
        assert!(dir.names().is_empty());
        for mode in [0o600, 0o400] {
            write_secret_file(&path, b"ok", mode).unwrap();
            let actual = std::fs::metadata(&path).unwrap().permissions();
            assert_eq!(
                std::os::unix::fs::PermissionsExt::mode(&actual) & 0o7777,
                mode
            );
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn replace_refuses_changes_after_verification() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        let same_content_new_file = |path: &Path| {
            let other = path.with_file_name("other");
            std::fs::write(&other, "old").unwrap();
            std::fs::rename(other, path).unwrap();
        };
        let touched = |path: &Path| {
            let file = std::fs::File::options().write(true).open(path).unwrap();
            let past = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
            file.set_modified(past).unwrap();
        };
        // 同じ大きさの書き換えは、時刻の粒度が粗いと検知できないことがある（大きさで見る）。
        let rewritten_in_place = |path: &Path| std::fs::write(path, "older").unwrap();
        let removed = |path: &Path| std::fs::remove_file(path).unwrap();
        let changes: [&dyn Fn(&Path); 4] = [
            &same_content_new_file,
            &touched,
            &rewritten_in_place,
            &removed,
        ];
        for change in changes {
            std::fs::write(&path, "old").unwrap();
            let file = SecretFile::lock(&path).unwrap();
            let err = file
                .replace_with(b"new", 0o600, Expect::Content(b"old"), || change(&path))
                .unwrap_err();
            assert!(matches!(err, OutputError::Changed(_)), "{err}");
            assert_ne!(std::fs::read(&path).ok().as_deref(), Some(&b"new"[..]));
            let names = dir.names();
            assert!(names.iter().all(|n| n == ".env"), "{names:?}");
            drop(file);
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn replace_refuses_file_created_after_verification() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        let file = SecretFile::lock(&path).unwrap();
        let err = file
            .replace_with(b"new", 0o600, Expect::Absent, || {
                std::fs::write(&path, "theirs").unwrap();
            })
            .unwrap_err();
        assert!(matches!(err, OutputError::Changed(_)), "{err}");
        assert_eq!(dir.read(".env"), "theirs");
        assert_eq!(dir.names(), [".env"]);
    }

    #[test]
    fn replace_refuses_when_parent_directory_is_swapped() {
        let dir = TempDir::new();
        let sub = dir.path().join("app");
        let path = sub.join(".env");
        let swap = |theirs: &str| {
            std::fs::rename(&sub, dir.path().join("app-old")).unwrap();
            std::fs::create_dir(&sub).unwrap();
            std::fs::write(&path, theirs).unwrap();
        };
        let reset = || {
            let _ = std::fs::remove_dir_all(&sub);
            let _ = std::fs::remove_dir_all(dir.path().join("app-old"));
            std::fs::create_dir(&sub).unwrap();
            std::fs::write(&path, "old").unwrap();
        };
        // 照合の前に差し替わる（新しい親の `.env` は中身が違う）。
        reset();
        let file = SecretFile::lock(&path).unwrap();
        swap("theirs");
        let err = file
            .replace(b"new", 0o600, Expect::Content(b"old"))
            .unwrap_err();
        assert!(matches!(err, OutputError::Changed(_)), "{err}");
        drop(file);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "theirs");
        assert_eq!(dir.read("app-old/.env"), "old");
        // 照合のあと、確定の前に差し替わる（新しい親の `.env` も同じ中身）。
        for expect in [Expect::Content(b"old"), Expect::Any] {
            reset();
            let file = SecretFile::lock(&path).unwrap();
            let err = file
                .replace_with(b"new", 0o600, expect, || swap("old"))
                .unwrap_err();
            assert!(matches!(err, OutputError::Changed(_)), "{err}");
            drop(file);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
            assert_eq!(dir.read("app-old/.env"), "old");
        }
        // 親が消えた。
        reset();
        let file = SecretFile::lock(&path).unwrap();
        std::fs::rename(&sub, dir.path().join("app-old")).unwrap();
        let err = file
            .replace(b"new", 0o600, Expect::Content(b"old"))
            .unwrap_err();
        assert!(matches!(err, OutputError::Changed(_)), "{err}");
    }

    #[test]
    fn replace_refuses_same_size_edit_with_restored_mtime() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        std::fs::write(&path, "old").unwrap();
        let file = SecretFile::lock(&path).unwrap();
        let err = file
            .replace_with(b"new", 0o600, Expect::Content(b"old"), || {
                let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
                std::fs::write(&path, "OLD").unwrap();
                let edited = std::fs::File::options().write(true).open(&path).unwrap();
                edited.set_modified(mtime).unwrap();
            })
            .unwrap_err();
        assert!(matches!(err, OutputError::Changed(_)), "{err}");
        assert_eq!(dir.read(".env"), "OLD");
        assert_eq!(dir.names(), [".env"]);
    }

    #[test]
    fn refuses_symlink_destinations() {
        let dir = TempDir::new();
        let path = dir.path().join(".env");
        let real = dir.path().join("real.env");
        std::fs::write(&real, "old").unwrap();
        let make_link = || {
            let _ = std::fs::remove_file(&path);
            std::os::unix::fs::symlink("real.env", &path).unwrap();
        };
        // 初めからリンク。
        make_link();
        let err = SecretFile::lock(&path).err().unwrap();
        assert!(matches!(err, OutputError::Symlink(_)), "{err}");
        assert!(write_secret_file(&path, b"new", 0o600).is_err());
        // ロックのあと、照合の前にリンクへ差し替わる。
        for expect in [Expect::Content(b"old"), Expect::Any] {
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, "old").unwrap();
            let file = SecretFile::lock(&path).unwrap();
            make_link();
            let err = file.replace(b"new", 0o600, expect).unwrap_err();
            assert!(matches!(err, OutputError::Symlink(_)), "{err}");
        }
        // 照合のあと、確定の前にリンクへ差し替わる。
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "old").unwrap();
        let file = SecretFile::lock(&path).unwrap();
        let err = file
            .replace_with(b"new", 0o600, Expect::Content(b"old"), make_link)
            .unwrap_err();
        assert!(
            matches!(err, OutputError::Symlink(_) | OutputError::Changed(_)),
            "{err}"
        );
        drop(file);
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(dir.read("real.env"), "old");
        assert_eq!(dir.names(), [".env", "real.env"]);
    }

    #[test]
    fn refuses_paths_that_do_not_end_with_a_file_name() {
        let dir = TempDir::new();
        std::fs::write(dir.path().join(".env"), "old").unwrap();
        for suffix in [".env/", ".env/.", ".env//", "."] {
            let path = PathBuf::from(format!("{}/{suffix}", dir.path().display()));
            let err = SecretFile::lock(&path).err().unwrap();
            assert!(
                matches!(err, OutputError::InvalidPath(_)),
                "{suffix}: {err}"
            );
        }
        assert_eq!(dir.read(".env"), "old");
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
