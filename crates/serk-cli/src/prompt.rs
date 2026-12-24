//! 端末からの入力。
//!
//! マスターパスワードと Secret Key は、制御端末（`/dev/tty`）から画面に出さずに読む。
//! 標準入力・引数・環境変数からは受け取らない（シェルの履歴、`ps`、ログに残さないため）。
//! 入力はドロップ時にゼロ化されるバッファへ 1 バイトずつ読み、確保し直さない。

use zeroize::Zeroizing;

/// 1 行の入力の上限（バイト）。
pub const MAX_INPUT: usize = 1024;

/// 入力の失敗。入力した文字は含めない。
#[derive(Debug, thiserror::Error)]
pub enum PromptError {
    #[error(
        "ターミナル（/dev/tty）を開けません。パスワードは対話できるターミナルから入力してください"
    )]
    NoTty,
    #[error("入力を中止しました")]
    Cancelled,
    #[error("入力が長すぎます（{MAX_INPUT} バイトまで）")]
    TooLong,
    #[error("入力が UTF-8 ではありません")]
    NotUtf8,
    #[error("ターミナルの入出力に失敗しました: {0}")]
    Io(#[from] std::io::Error),
}

/// 利用者との対話。既定は制御端末（[`Tty`]）。テストでは差し替える。
pub trait Prompter {
    /// 画面に出さずに 1 行読む。
    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>, PromptError>;
    /// 画面に出して 1 行読む（メールアドレスなど秘密でない値）。
    fn visible(&self, prompt: &str) -> Result<String, PromptError>;
    /// 秘密の値（Secret Key）を制御端末だけに出す。標準出力・標準エラーには書かない。
    /// 書けなかったらエラーを返す（利用者が控えられないまま先へ進まないため）。
    fn show_secret(&self, text: &str) -> Result<(), PromptError>;
}

/// 制御端末（`/dev/tty`）との対話。
#[derive(Debug, Default, Clone, Copy)]
pub struct Tty;

impl Prompter for Tty {
    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>, PromptError> {
        imp::hidden(prompt)
    }

    fn visible(&self, prompt: &str) -> Result<String, PromptError> {
        imp::visible(prompt)
    }

    fn show_secret(&self, text: &str) -> Result<(), PromptError> {
        imp::show_secret(text)
    }
}

/// 入力を行の文字列にする。末尾の改行は含めない。
#[cfg(target_os = "linux")]
fn finish(buf: Zeroizing<Vec<u8>>) -> Result<Zeroizing<String>, PromptError> {
    let mut out = Zeroizing::new(String::with_capacity(buf.len()));
    out.push_str(std::str::from_utf8(&buf).map_err(|_| PromptError::NotUtf8)?);
    Ok(out)
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs::{File, OpenOptions};
    use std::io::{Read as _, Write as _};

    use rustix::termios::{LocalModes, OptionalActions, SpecialCodeIndex, tcgetattr, tcsetattr};
    use zeroize::Zeroizing;

    use super::{MAX_INPUT, PromptError, finish};

    fn tty() -> Result<File, PromptError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|_| PromptError::NoTty)
    }

    pub fn show_secret(text: &str) -> Result<(), PromptError> {
        let mut t = tty()?;
        writeln!(t, "{text}")?;
        t.flush()?;
        Ok(())
    }

    pub fn visible(prompt: &str) -> Result<String, PromptError> {
        let mut tty = tty()?;
        write!(tty, "{prompt}")?;
        tty.flush()?;
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            if tty.read(&mut byte)? == 0 {
                return Err(PromptError::Cancelled);
            }
            match byte[0] {
                b'\n' | b'\r' => break,
                b => line.push(b),
            }
            if line.len() > MAX_INPUT {
                return Err(PromptError::TooLong);
            }
        }
        String::from_utf8(line).map_err(|_| PromptError::NotUtf8)
    }

    /// 端末の設定を戻すための守り。
    struct Restore<'a> {
        tty: &'a File,
        saved: rustix::termios::Termios,
    }

    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            let _ = tcsetattr(self.tty, OptionalActions::Flush, &self.saved);
        }
    }

    pub fn hidden(prompt: &str) -> Result<Zeroizing<String>, PromptError> {
        let mut tty = tty()?;
        write!(tty, "{prompt}")?;
        tty.flush()?;
        let saved = tcgetattr(&tty).map_err(|e| PromptError::Io(e.into()))?;
        let mut raw = saved.clone();
        // 1 バイトずつ受け取り、エコーしない。Ctrl+C はシグナルにせず、ここで取りやめにする
        // （シグナルで終わると、エコーを切ったまま端末が残るため）。
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(&tty, OptionalActions::Flush, &raw).map_err(|e| PromptError::Io(e.into()))?;
        let guard = Restore { tty: &tty, saved };

        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
        let mut byte = Zeroizing::new([0u8; 1]);
        let result = loop {
            match (&*guard.tty).read(byte.as_mut()) {
                Ok(0) => break Err(PromptError::Cancelled),
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e.into()),
            }
            match byte[0] {
                b'\n' | b'\r' => break Ok(()),
                // Ctrl+C、Ctrl+D（空のとき）
                0x03 => break Err(PromptError::Cancelled),
                0x04 if buf.is_empty() => break Err(PromptError::Cancelled),
                // Backspace / Delete：UTF-8 の 1 文字ぶん戻す。
                0x7f | 0x08 => {
                    while let Some(b) = buf.pop() {
                        if b & 0xc0 != 0x80 {
                            break;
                        }
                    }
                }
                // Ctrl+U：行を消す。
                0x15 => buf.iter_mut().for_each(|b| *b = 0),
                b => {
                    if buf.len() >= MAX_INPUT {
                        break Err(PromptError::TooLong);
                    }
                    buf.push(b);
                }
            }
            if byte[0] == 0x15 {
                buf.clear();
            }
        };
        drop(guard);
        let _ = writeln!(tty);
        result?;
        finish(buf)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use zeroize::Zeroizing;

    use super::PromptError;

    pub fn show_secret(_text: &str) -> Result<(), PromptError> {
        Err(PromptError::NoTty)
    }

    pub fn visible(_prompt: &str) -> Result<String, PromptError> {
        Err(PromptError::NoTty)
    }

    pub fn hidden(_prompt: &str) -> Result<Zeroizing<String>, PromptError> {
        Err(PromptError::NoTty)
    }
}
