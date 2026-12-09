//! `serk-wsl-bridge`：WSL2 interop から起動し、stdin / stdout をエージェントの Named Pipe に中継する。
//!
//! 使い方：
//! - `echo '{"v":1,"cmd":"ping"}' | serk-wsl-bridge.exe [--pipe <name>]`（user モード）
//! - `echo '{"v":2,"cmd":"ping"}' | serk-wsl-bridge.exe --service`（サービスモード。`%ProgramFiles%\serk` に
//!   置いたブリッジだけが動く）
//! - `serk-wsl-bridge.exe --show-sddl`：接続したパイプの所有者と DACL を SDDL で出す（診断用）
//!
//! 終了コード：0 正常、1 入出力の失敗、2 引数の誤り、3 エージェントが動いていない、
//! 4 パイプの所有者が現在ユーザー（`--service` ではサービス）ではない、
//! 5 `--service` で、ブリッジの置き場所かサービスの登録を確かめられない

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-wsl-bridge は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    serk_win_agent::win::bridge::main()
}
