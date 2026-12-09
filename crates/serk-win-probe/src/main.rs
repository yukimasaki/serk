//! `serk-win-probe`：ADR 0011 の「8. 実装の段取り」の 1（調査）を、Windows の実機で確かめる道具。
//!
//! 仮想アカウント（`NT SERVICE\serk-probe`）で動く一時的なサービスを登録し、利用者のプロセスから
//! パイプとプロセスを開いて、ADR 0011 が前提にした Windows の動きを確かめる。結果は、実行ファイルと
//! 同じフォルダの `serk-probe-results.txt` に追記する（秘密の値は書かない）。
//! 手順は `docs/windows-probe.md` にある。
//!
//! 本番のエージェント（`serk-win-agent`）とは名前（サービス・パイプ・Windows Hello の鍵）を分けていて、
//! 本番のデータには触らない。

mod certs;
mod report;

// Win32 / WinRT の呼び出しには unsafe が要る。unsafe はこのモジュールの中だけに閉じる。
#[cfg(windows)]
#[allow(unsafe_code)]
mod win;

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-win-probe は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    win::main()
}
