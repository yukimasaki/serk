//! serk の Windows 常駐エージェントと、WSL2 側 CLI との IPC（ADR 0004）。
//!
//! OS に依存しない層（Linux ホストでも `cargo test` で検証できる）：
//!
//! - [`protocol`]：版付き NDJSON のリクエストとレスポンス
//! - [`framing`]：1 行の上限つきの読み取り（伸ばすときに古い領域をゼロ化する）と、消費済みの領域をゼロ化する読み取りバッファ
//! - [`policy`]：Vault 単位の段階承認ポリシーの設定
//! - [`engine`]：解錠状態・タイムアウトでの自動ロック・グラント・承認ダイアログの文面
//! - [`sealed`]：アンロック鍵と、それで封印した鍵のファイル
//! - [`service`]：1 行のリクエストを処理する層（OS ごとの処理は [`service::Platform`] の向こう）
//! - [`pipe`]：Named Pipe の名前と DACL（SDDL）
//! - [`connwatch`]：サービスモードの接続の上限と、行を待つ期限の見張り
//! - [`approval`]：サービスモードの承認の要求・保留・署名の検証（ADR 0011）
//! - [`approval_chrome`]：承認の窓のタイトルバーの配色とアイコンの画素（#289）
//! - [`users`]：サービスモードで、Windows の利用者（SID）ごとに状態を分ける表
//! - [`svcdata`]：サービスモードのデータのフォルダの規則（所有者・DACL）と、そこに置くファイルの形式
//! - [`installer`]：インストーラーの規則（仮想アカウントの SID の計算、配置先の中身、`enroll` の状態の扱い）
//! - [`approver`]：承認ヘルパー（`serk-approver.exe`）とブリッジのあいだの受け渡し（ADR 0011）
//! - [`confirm_text`]：承認ウィンドウの中身の構造データ（#414）
//! - [`vault_names`]：承認ウィンドウに出す、保存した Vault の名前（#414）
//! - [`webview`]：承認と解錠の画面を WebView2 で出すときの規則（オリジン・CSP・要求とナビゲーションの判定。#67）
//! - [`native_host`]：ブラウザ拡張のネイティブメッセージングのホスト（`serk-native-host.exe`）の枠・要求・状態の知らせ（ADR 0014 の 6）
//! - [`svcpath`]：サービスモードのブリッジとヘルパーの置き場所の規則（`ImagePath` のフォルダ、`%ProgramFiles%\serk`）
//!
//! Windows だけの層は `win`（Named Pipe・Windows Hello・DPAPI）。
//! 実行ファイルは `serk-win-agent.exe`（常駐エージェント）、`serk-wsl-bridge.exe`
//! （WSL2 interop から起動し、stdin / stdout を Named Pipe に中継する）、`serk-approver.exe`
//! （サービスモードの承認ヘルパー。確認のウィンドウを出し、Windows Hello で承認の要求に署名する）。

// 承認を自動で通す部品（feature `test-support`）を、配布物に入れない。配布物は Windows 向けの release ビルドで、
// どちらか一方でも当たれば止める。
#[cfg(all(feature = "test-support", any(windows, not(debug_assertions))))]
compile_error!("feature `test-support` は、Linux でのテスト用の debug ビルドでだけ使えます");

pub mod approval;
pub mod approval_chrome;
pub mod approver;
pub mod confirm_text;
pub mod connwatch;
pub mod creator_checkpoint_source;
pub mod creator_key_states;
pub mod engine;
pub mod framing;
pub mod installer;
pub mod key_records;
pub mod native_host;
pub mod pairing_numbers;
pub mod pipe;
pub mod policy;
pub mod protocol;
pub mod sealed;
pub mod service;
pub mod svcdata;
pub mod svcpath;
pub mod users;
pub mod vault_names;
pub mod webview;

// Win32 / WinRT の呼び出しには unsafe が要る。unsafe はこのモジュールの中だけに閉じる。
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;
