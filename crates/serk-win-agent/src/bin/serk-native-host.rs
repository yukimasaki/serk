//! `serk-native-host`：ブラウザ拡張（Chrome）のネイティブメッセージングのホスト（ADR 0014 の 6）。
//!
//! Chrome が拡張の `chrome.runtime.connectNative("serk.agent")` で起動する。MSI が `%ProgramFiles%\serk` に
//! 置き、`HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\serk.agent` にマニフェスト
//! （`serk-native-host.json`）を登録する。サービスモードの常駐エージェントにだけつなぐ。
//!
//! 終了コード：0 拡張がつなぎを閉じた、1 置き場所・サービス・パイプの確かめか、入出力に失敗した

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("serk-native-host は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::ExitCode::from(2)
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    serk_win_agent::win::native_host::main()
}
