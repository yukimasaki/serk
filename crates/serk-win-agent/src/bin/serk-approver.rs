//! `serk-approver`：サービスモードの承認ヘルパー（ADR 0011 の 3）。
//!
//! ブリッジ（`serk-wsl-bridge.exe`）が、サービスの `approval_required` を受けたときに起動する。
//! 確認のウィンドウに承認の要求の中身を出し、Windows Hello で正規化した要求に署名させる。
//!
//! 使い方：`serk-approver.exe [--self-check | --public-key]`（詳しくは `win::approver`）

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-approver は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    serk_win_agent::win::approver::main()
}
