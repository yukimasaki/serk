//! `serk` CLI（ADR 0004 / 0005 / 0009 / 0010）。
//!
//! - [`session`]：ログイン・解錠・ロック・同期・ログアウト・端末の消去
//! - [`items`]：Vault とアイテムの読み書き（汎用の読み書き、ADR 0005 の 1）
//! - [`exec`]：`read`・`run`・`inject`・`check`・`apply`（テンプレート配布エンジン、ADR 0010）
//! - [`state`]・[`sync`]：暗号化ローカルキャッシュと差分同期（ADR 0009）
//! - [`agent`]・[`keyring`]・[`keys`]：鍵の持ち方（WSL2 は Windows のエージェント、Linux は鍵束）
//!
//! 秘密の値をコマンドライン引数で受け取らない（値は端末・標準入力・生成・Vault から得る）。

pub mod account;
pub mod agent;
pub mod api;
pub mod dotenv;
pub mod engine;
pub mod exec;
pub mod hyphen_ids;
pub mod import;
pub mod inject;
pub mod items;
pub mod json;
pub mod key_hierarchy;
pub mod keyring;
pub mod keys;
mod local_transfer;
pub mod manifest;
pub mod masterkdf;
pub mod output;
pub mod policy_marks;
pub mod prompt;
pub mod resolver;
pub mod secret_key;
pub mod session;
pub mod state;
pub mod store;
pub mod sync;
mod transfer;
pub mod uri;
mod vault_creation;

#[cfg(test)]
mod account_key_tests;
#[cfg(test)]
mod account_tests;
#[cfg(test)]
mod creator_key_tests;
#[cfg(test)]
mod flow_tests;
#[cfg(test)]
mod kdf_tests;
#[cfg(test)]
mod key_hierarchy_tests;
#[cfg(test)]
mod local_transfer_tests;
#[cfg(test)]
mod second_factor_tests;
#[cfg(test)]
mod testing;

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

use crate::agent::Caller;
use crate::items::{EditOptions, FieldSpec, GenerateSpec, GetOptions};
use crate::manifest::Manifest;
use crate::resolver::SecretResolver;
use crate::session::{Ctx, DEFAULT_UNLOCK_SECS, LoginArgs};
use crate::state::Home;

/// 開発者向けのゼロ知識シークレットマネージャー。
#[derive(Debug, Parser)]
#[command(name = "serk", version, about, long_about = None)]
pub struct Cli {
    /// 承認ウィンドウに出す、この操作の理由（Windows サービスを使うとき）。
    #[arg(long, global = true, value_name = "TEXT")]
    pub intent: Option<String>,
    /// 承認ウィンドウで「時間付きで許可」を選べるようにする秒数（Windows サービスを使うとき）。
    #[arg(long, global = true, value_name = "SECS")]
    pub grant: Option<u64>,
    /// 読み取りの前に同期しない（ローカルのキャッシュだけを使う）。
    #[arg(long, global = true)]
    pub no_sync: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// アカウントを作り、Secret Key を表示してログインする。
    Register {
        /// サーバの URL（https://。ループバックだけ http:// も可）。
        #[arg(long)]
        server: String,
        #[command(flatten)]
        options: LoginOpts,
    },
    /// サーバにログインする。
    Login {
        /// サーバの URL（省略時はこのデバイスで前に使ったサーバ）。
        #[arg(long)]
        server: Option<String>,
        #[command(flatten)]
        options: LoginOpts,
        /// WebUI でログインを承認する（WSL2 の Windows サービス方式）。
        #[arg(long, conflicts_with_all = ["no_agent", "recovery_code"])]
        approval: bool,
    },
    /// サーバのセッションを失効させ、このデバイスをロックする。ログインし直すまでロックを解除できない。
    Logout,
    /// ロックを解除する（Linux は鍵束に期限付きで鍵を置く、WSL2 は Windows サービスでロックを解除する）。
    Unlock(UnlockArgs),
    /// ロックする。
    Lock,
    /// サーバとローカルの暗号化キャッシュを同期する。
    Sync,
    /// ログイン・ロック解除・キャッシュの状態を表示する。
    Status(JsonArgs),
    /// Vault を一覧・作成する。
    #[command(subcommand)]
    Vault(VaultCommand),
    /// アイテムを取得・一覧・作成・編集・削除する。
    #[command(subcommand)]
    Item(ItemCommand),
    /// `serk://<vault>/<item>/<field>` の値を 1 つ取り出す。
    Read(ReadArgs),
    /// 秘密の値を子プロセスの環境変数に渡してコマンドを実行する（ディスクに書かない）。
    Run(RunArgs),
    /// テンプレート中の参照を展開して出力する。
    Inject(InjectArgs),
    /// マニフェスト（`serk.toml`）の必須キーがそろっているかを、値を出さずに確認する。
    Check(CheckArgs),
    /// マニフェスト（`serk.toml`）のターゲットへ配布する。
    Apply(ApplyArgs),
    /// ほかのパスワードマネージャーの書き出しから、アイテムをまとめて作成する。
    #[command(subcommand)]
    Import(ImportCommand),
    /// Windows サービスの状態を見る・ポリシーを承認する。
    #[command(subcommand)]
    Agent(AgentCommand),
    /// 信頼済みデバイスから受け取った署名鍵一覧のチェックポイントを取り込む。
    TrustCreatorCheckpoint {
        #[arg(required_unless_present = "local", conflicts_with = "local")]
        file: Option<std::path::PathBuf>,
        /// このデバイスの WebUI から Windows サービス経由で取り込む。
        #[arg(long)]
        local: bool,
    },
    /// 確認済みの署名鍵一覧のバージョンを出力する。
    ShowCreatorCheckpoint,
    /// このデバイスのローカルキャッシュ・設定・セッションと、保存した鍵を消去する。
    Purge(PurgeArgs),
    /// アカウント（マスターパスワード・メールアドレス・削除）
    #[command(subcommand)]
    Account(AccountCommand),
}

#[derive(Debug, Args)]
pub struct LoginOpts {
    /// メールアドレス（省略時はターミナルで入力する）。
    #[arg(long)]
    pub email: Option<String>,
    /// サーバに登録するデバイスの名前。
    #[arg(long)]
    pub device_name: Option<String>,
    /// WSL2 でも Windows サービスを使わず、このデバイスの鍵束でロックを解除する。
    #[arg(long)]
    pub no_agent: bool,
    /// 鍵束でロックを解除したときの有効時間（秒）。
    #[arg(long, default_value_t = DEFAULT_UNLOCK_SECS)]
    pub timeout: u64,
    /// 2 段階認証を、パスキーの代わりに復旧コードで通す（コードはターミナルで入力する）。
    #[arg(long)]
    pub recovery_code: bool,
}

#[derive(Debug, Args)]
pub struct UnlockArgs {
    /// 鍵束でロックを解除したときの有効時間（秒）。
    #[arg(long, default_value_t = DEFAULT_UNLOCK_SECS)]
    pub timeout: u64,
    /// Secret Key も聞き直し、Windows サービスにすべての Vault の鍵を保存し直す。
    #[arg(long)]
    pub rekey: bool,
}

#[derive(Debug, Args)]
pub struct JsonArgs {
    /// 結果を JSON で出す。
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Subcommand)]
pub enum AccountCommand {
    /// マスターパスワードを変更
    Password,
    /// メールアドレスを変更
    Email {
        /// 新しいメールアドレス
        new_email: String,
    },
    /// アカウントとすべてのデータを削除
    Delete,
    /// Windows サービスの署名公開鍵を登録
    RegisterCreatorKey {
        /// 最初の署名鍵一覧を作成
        #[arg(long)]
        initialize: bool,
    },
    /// Windows サービスへ Vault 作成用の受取先公開鍵と署名鍵を登録
    RegisterVaultCreator {
        /// 最初の署名鍵一覧を作成
        #[arg(long)]
        initialize: bool,
    },
    /// 署名鍵を失効
    RevokeCreatorKey {
        signer_id: String,
        /// 鍵が漏れたときだけ使用：この鍵で作成した Vault が残っていても失効（その Vault は開けなくなる）
        #[arg(long)]
        force: bool,
    },
    /// サーバを復元したあと、復元の前の署名鍵一覧を戻す
    RestoreVaultCreators {
        /// 同時に失効する署名鍵（複数回指定可）
        #[arg(long, value_name = "SIGNER_ID")]
        revoke: Vec<String>,
        /// 鍵が漏れたときだけ使用：失効した鍵で作成した Vault が残っていても戻す（その Vault は開けなくなる）
        #[arg(long)]
        force: bool,
    },
    /// 登録済みの署名鍵を、デバイスの名前・日時・Vault の数と一緒に一覧する
    ListVaultCreators(JsonArgs),
    /// アカウントの鍵を再生成する
    RotateKey {
        /// 途中の再生成を中止する
        #[arg(long)]
        abort: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum VaultCommand {
    /// Vault を一覧する。
    List(JsonArgs),
    /// Vault を作成する。
    Create {
        /// Vault の名前。
        name: String,
        /// 説明。
        #[arg(long, default_value = "")]
        description: String,
        /// 高機密に設定する（表示と、`serk agent set-policy --from-marks` でポリシーを作る元）。
        #[arg(long)]
        sensitive: bool,
        /// Windows Hello による作成が使えなければ終了する。
        #[arg(long)]
        require_windows_hello: bool,
    },
    /// Vault の名前と高機密の設定を変える。
    Edit {
        /// Vault の ID か名前。
        vault: String,
        /// 新しい名前。
        #[arg(long)]
        name: Option<String>,
        /// 高機密に設定する。
        #[arg(long, conflicts_with = "no_sensitive")]
        sensitive: bool,
        /// 高機密の設定を解除する。
        #[arg(long)]
        no_sensitive: bool,
    },
    /// Vault の名前と高機密の設定を確認し直す（CLI が Vault を名前で見つけられないとき）。
    Refresh {
        /// Vault の ID か名前。
        vault: String,
    },
    /// Vault Key を新しい鍵に替え、中のアイテムと履歴を暗号化し直す。
    ///
    /// 途中で止まっていれば続きから行う。
    RotateKey {
        /// Vault の ID か名前。
        vault: String,
        /// 途中で止まったローテーションを中止する。
        #[arg(long)]
        abort: bool,
    },
    /// ある Vault のアイテムを、まとめて別の Vault へコピーする。
    ///
    /// 元の Vault は変えない。アイテムは元と同じ ID で作るので、再実行すると移し済みのものはスキップする
    /// （途中で止まっても続きから）。
    CopyItems {
        /// コピー元の Vault の ID か名前。
        from: String,
        /// コピー先の Vault の ID か名前。
        to: String,
        /// 書き込まずに、することを表示する。
        #[arg(long)]
        dry_run: bool,
        /// ゴミ箱のアイテムも移す（移行先のゴミ箱に入れる）。
        #[arg(long)]
        include_trash: bool,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
    /// ある Vault のアイテムを、まとめて別の Vault へ移す（コピーしてから元をゴミ箱へ）。
    ///
    /// 移行先にあることを確認できたアイテムだけ、元のアイテムをゴミ箱へ移す
    /// （完全削除はしない。移せなかったものは元に残る）。途中で止まっても、再実行すれば続きから移す。
    MoveItems {
        /// 移す元の Vault の ID か名前。
        from: String,
        /// 移す先の Vault の ID か名前。
        to: String,
        /// 書き込まずに、することを表示する。
        #[arg(long)]
        dry_run: bool,
        /// ゴミ箱のアイテムも移す（移行先のゴミ箱に入れる。元の Vault のゴミ箱には残る）。
        #[arg(long)]
        include_trash: bool,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentCommand {
    /// この Windows サービスに WebUI を登録する。
    ///
    /// 既定では WebUI をブラウザで開き、WebUI と Windows Hello の承認だけで終える。
    PairWeb {
        /// 古い WebUI の接続を解除して登録し直す。
        #[arg(long)]
        replace: bool,
        /// 結果を JSON（`{"paired":true}`）で標準出力に出す。URL と案内は標準エラーに出す。
        #[arg(long, conflicts_with = "manual")]
        json: bool,
        /// ペアリングコードを打つ今の形で行う（Chrome 拡張機能を使えないとき）。
        #[arg(long, conflicts_with = "json")]
        manual: bool,
    },
    /// WebUI で開いた Vault の鍵をこの Windows サービスに保存する。
    DepositVault {
        /// WebUI で保存する Vault の ID。
        vault_id: String,
    },
    /// Windows サービスか user モードのエージェントが動いているかを確認する。
    Ping,
    /// Windows サービスか user モードのエージェントの状態を表示する。
    Status,
    /// user モードのエージェントのポリシー（policy.json）の承認を求める（承認のダイアログが出る）。
    ApprovePolicy,
    /// Windows サービスのポリシーを、指定した policy.json に変える（承認ウィンドウで要約を確認し、
    /// Windows Hello で承認する）。
    ///
    /// `--from-marks` だけなら、サービスの現行ポリシーで高機密の Vault を毎回の承認にする。
    /// ファイルも指定した場合は、そのファイルを元にポリシー全体を作り直す。
    SetPolicy {
        /// 新しいポリシー（policy.json）のパス。64 KiB まで。`--from-marks` では元にするファイル。
        #[arg(required_unless_present = "from_marks")]
        path: Option<std::path::PathBuf>,
        /// 現行ポリシーに反映する Vault の名前または ID。複数指定できる。
        #[arg(long, requires = "from_marks", conflicts_with = "path")]
        vault: Vec<String>,
        /// 新しいバージョン番号。省略すると、現在のバージョン + 1。
        #[arg(long)]
        version: Option<u64>,
        /// このアカウントの Vault の毎回の承認を、高機密の設定から作る。
        #[arg(long)]
        from_marks: bool,
        /// `--from-marks` で作ったポリシーを標準出力に出すだけで、送らない。
        #[arg(long, requires = "from_marks")]
        dry_run: bool,
        /// `--from-marks` で、高機密に設定していない Vault の毎回の承認を外す変更も送る（付けなければ、外す変更があれば送らない）。
        #[arg(long, requires = "from_marks")]
        allow_downgrade: bool,
    },
    /// 指定した識別子のアカウントの鍵を、Windows サービスから削除する（`serk logout` か `serk purge` で残ったとき）。
    Forget {
        /// `serk logout` か `serk purge` が表示したアカウントの識別子。`--user-mode` では、省略するとこのデバイスのアカウント。
        tag: Option<String>,
        /// サービスではなく、サービスモードに移る前の user モードのエージェントから削除する。
        #[arg(long)]
        user_mode: bool,
        /// この ID の Vault の鍵だけを、サービスから削除する。どの WebUI や CLI の設定で保存した鍵かは問わない。
        /// 削除したあとは `serk agent deposit-vault` で保存し直す。
        #[arg(long, value_name = "VAULT_ID", conflicts_with_all = ["tag", "user_mode"])]
        vault: Option<String>,
    },
    /// user モードのエージェントに保存した鍵とポリシーを、Windows サービス（サービスモード）へ移す。
    ///
    /// 鍵はマスターパスワードと Secret Key から作り直してサービスに保存し、サービスが持っていることを
    /// 確認してから、user モードのエージェントの鍵を削除する。
    Migrate {
        /// 移すポリシー（policy.json）のパス。省略すると、user モードのエージェントのもの
        /// （%LOCALAPPDATA%\serk\agent\policy.json）を、サービスにまだポリシーが無いときだけ移す。
        #[arg(long, conflicts_with = "no_policy")]
        policy: Option<std::path::PathBuf>,
        /// ポリシーを移さない。
        #[arg(long)]
        no_policy: bool,
    },
    /// Chrome 拡張機能に鍵を渡す Vault を変える（サービスモードだけ。承認ウィンドウで要約を確認し、
    /// Windows Hello で承認する）。
    ExtensionVaults {
        /// 拡張機能で使う Vault（名前または ID）。ログイン中のサーバとアカウントの拡張機能だけで使える。複数回指定できる。
        #[arg(long, value_name = "VAULT")]
        add: Vec<String>,
        /// 拡張機能で使わない Vault（名前または ID）。どのサーバとアカウントの拡張機能でも使えなくなる。複数回指定できる。
        #[arg(long, value_name = "VAULT")]
        remove: Vec<String>,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ItemCommand {
    /// アイテムを 1 件取得する（隠したフィールドの値は --reveal か --field で表示する）。
    Get {
        #[command(flatten)]
        target: ItemRef,
        /// このフィールドの値だけを出力する。
        #[arg(long)]
        field: Option<String>,
        /// 隠したフィールドの値も表示する。
        #[arg(long)]
        reveal: bool,
        /// フィールド名だけを出力する。
        #[arg(long, conflicts_with_all = ["field", "reveal", "otp"])]
        field_names: bool,
        /// ワンタイムパスワード（totp）のフィールドの、今のコードだけを出力する（フィールドが複数あれば --field で選ぶ）。
        #[arg(long, conflicts_with = "reveal")]
        otp: bool,
        /// ゴミ箱のアイテムも対象にする。
        #[arg(long)]
        include_deleted: bool,
    },
    /// アイテムを一覧する。
    List {
        /// 対象の Vault。
        #[arg(long)]
        vault: Option<String>,
        /// ゴミ箱のアイテムを一覧する。
        #[arg(long)]
        trash: bool,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
    /// アイテムを作成する（値はターミナルで入力するか、標準入力から読む）。
    Create {
        #[command(flatten)]
        target: ItemRef,
        #[command(flatten)]
        edit: EditArgs,
    },
    /// アイテムを編集する。
    Edit {
        #[command(flatten)]
        target: ItemRef,
        #[command(flatten)]
        edit: EditArgs,
        /// フィールドを削除する。
        #[arg(long, value_name = "NAME")]
        remove: Vec<String>,
        /// タイトルを変える。
        #[arg(long)]
        title: Option<String>,
    },
    /// アイテムをゴミ箱へ移す（--purge で完全に削除する）。
    Delete {
        #[command(flatten)]
        target: ItemRef,
        /// 履歴ごと完全に削除する（元に戻せない）。
        #[arg(long)]
        purge: bool,
    },
    /// アイテムの履歴（過去のバージョン）を一覧する。値は表示しない。
    History(ItemRef),
    /// ゴミ箱から戻す。--revision を付けると、そのバージョンの中身に戻す。
    Restore {
        #[command(flatten)]
        target: ItemRef,
        /// 戻すバージョンの番号（`serk item history` で確認する）。
        #[arg(long)]
        revision: Option<i64>,
    },
}

#[derive(Debug, Subcommand)]
pub enum ImportCommand {
    /// `.env` の形のファイルから、変数ごとに hidden のフィールドを持つアイテムを 1 つ作る。
    Env {
        /// `.env` の形のファイル（省略か `-` で標準入力）。
        file: Option<PathBuf>,
        /// アイテムのタイトル。
        #[arg(long)]
        title: String,
        /// 取り込む先の Vault（名前または ID。Vault が 1 つだけなら省略できる）。
        #[arg(long)]
        vault: Option<String>,
        /// 取り込まない元ファイルの行番号（1 から。繰り返し指定できる）。
        #[arg(long, value_name = "行番号")]
        skip_line: Vec<std::num::NonZeroUsize>,
    },
    /// Bitwarden の書き出し（暗号化なしの .json。`bw export --format json`）から取り込む。
    Bitwarden {
        /// 書き出したファイル。
        file: PathBuf,
        /// 取り込む先の Vault（名前または ID。Vault が 1 つだけなら省略できる）。
        #[arg(long)]
        vault: Option<String>,
        /// Bitwarden の既定の照合方式（設定の「既定の URI 一致検出」）。ドメインのままなら domain。
        /// 指定しなければ other（URL を自動入力の候補に使わない）。
        #[arg(long, value_enum, default_value_t = import::DefaultMatch::Other)]
        default_match: import::DefaultMatch,
    },
    /// 1Password から取り込む（サインイン済みの `op`、または 1PUX の書き出し）。
    #[command(name = "1password")]
    OnePassword {
        /// 1Password の書き出し（.1pux）。省略すると `op`（1Password CLI）から読む。
        file: Option<PathBuf>,
        /// 呼ぶ 1Password CLI。省略すると PATH の `op`、`op.exe`（WSL では `op.exe` が先）。
        #[arg(long, value_name = "パス", conflicts_with = "file")]
        op: Option<PathBuf>,
        /// 保管庫ごとのアイテム数と、取り込めない種類の数を出す（取り込まない）。
        #[arg(long, conflicts_with_all = ["map", "ref_map", "default_match"])]
        list: bool,
        /// 取り込む保管庫と入れる先の Vault（`<1Password の保管庫>=<serk の Vault>`、名前か ID）。繰り返せる。
        #[arg(long, value_name = "保管庫=VAULT")]
        map: Vec<import::onepassword::VaultMap>,
        /// `op://` の参照と `serk://` の参照の対応表を書き出すファイル。
        #[arg(long, value_name = "ファイル")]
        ref_map: Option<PathBuf>,
        /// URL ごとの照合方式が無い URL（`op` と、1PUX の mode が default の URL）の扱い。
        /// 1Password の既定の照合方式がドメインのままなら domain。指定しなければ other。
        #[arg(long, value_enum)]
        default_match: Option<import::DefaultMatch>,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
    /// ファイルの `op://` の参照を、対応表（`--ref-map`）の `serk://` の参照に置き換える。
    ///
    /// `.env` の値と、テンプレートの `{{ op://… }}` のうち、対応表と同じ参照だけを置き換える。
    /// JSON では、残った行の番号と置き換え候補の参照も出す。
    #[command(name = "rewrite-refs")]
    RewriteRefs {
        /// 書き換えるファイル（`.env`、テンプレートなど）。
        #[arg(required = true, value_name = "ファイル")]
        files: Vec<PathBuf>,
        /// 対応表（`serk import 1password --ref-map` で書き出したファイル）。
        #[arg(long, value_name = "ファイル")]
        ref_map: Option<PathBuf>,
        /// 対応表に足す参照の組（繰り返し指定できる）。
        #[arg(
            long,
            value_name = "op://…=serk://…",
            required_unless_present_any = ["ref_map", "dry_run"]
        )]
        replace: Vec<String>,
        /// 書き換えずに、件数と残る行だけを出す。
        #[arg(long)]
        dry_run: bool,
        /// 結果を JSON で出す。
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct ItemRef {
    /// アイテムのタイトルまたは ID。
    pub item: String,
    /// 対象の Vault（名前または ID。Vault が 1 つだけなら省略できる）。
    #[arg(long)]
    pub vault: Option<String>,
}

#[derive(Debug, Args)]
pub struct EditArgs {
    /// 値を入力するフィールド（`NAME` か `NAME:TYPE`。型の既定は hidden）。値はターミナルで入力するか、標準入力から読む。
    #[arg(long = "field", value_name = "NAME[:TYPE]")]
    pub fields: Vec<FieldSpec>,
    /// ランダムな値を生成して保存するフィールド（`NAME` か `NAME:LEN`。既定 32 文字）。
    #[arg(long, value_name = "NAME[:LEN]")]
    pub generate: Vec<GenerateSpec>,
    /// アイテムの種別（既定 secret_bundle。サイトのログイン情報は login。`item create` をターミナルで実行し、--field と --generate のどちらも付けないと、ユーザー名・パスワード・URL を聞く）。
    #[arg(long)]
    pub kind: Option<String>,
    /// タグ（カンマ区切り）。
    #[arg(long, value_delimiter = ',')]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Args)]
pub struct ReadArgs {
    /// 参照（例：`serk://dev/api/token`）。
    pub reference: String,
    /// 末尾に改行を付けない。
    #[arg(short = 'n', long)]
    pub no_newline: bool,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// 環境変数の参照を書いたファイル（`KEY=serk://...`）。
    #[arg(long)]
    pub env_file: Option<PathBuf>,
    /// 実行するコマンド（`--` のあとに書く）。
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InjectArgs {
    /// 入力のテンプレート（省略時は標準入力）。
    #[arg(long = "in-file", short = 'i')]
    pub in_file: Option<PathBuf>,
    /// 出力先（省略時は標準出力）。所有者だけが読める権限で書く。
    #[arg(long = "out-file", short = 'o')]
    pub out_file: Option<PathBuf>,
    /// 出力先のファイルの権限（8 進数。グループとその他には与えられない）。
    #[arg(long, default_value = "0600", value_parser = parse_mode)]
    pub file_mode: u32,
}

fn parse_mode(s: &str) -> Result<u32, String> {
    u32::from_str_radix(s, 8).map_err(|_| "権限は 8 進数で書いてください（例：0600）".to_owned())
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// マニフェストのパス。
    #[arg(long, default_value = "serk.toml")]
    pub config: PathBuf,
    /// 確認するターゲット。
    #[arg(long)]
    pub target: Option<String>,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// 配布するターゲット。
    pub target: String,
    /// マニフェストのパス。
    #[arg(long, default_value = "serk.toml")]
    pub config: PathBuf,
    /// 配布せず、出力先・変数名・参照・状態だけを表示する（値は出さない）。
    #[arg(long)]
    pub dry_run: bool,
    /// 配布する変数を絞る（`A,B`）。
    #[arg(long)]
    pub only: Option<String>,
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    /// 確認を省略する。
    #[arg(long)]
    pub yes: bool,
}

/// `serk check` の本体。必須の参照が欠けていればエラー（終了コード 1）を返す。
pub fn check_command(
    args: &CheckArgs,
    resolver: &dyn SecretResolver,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let manifest = Manifest::load(&args.config)?;
    let report = engine::check(&manifest, args.target.as_deref(), resolver)?;
    write!(out, "{report}")?;
    anyhow::ensure!(report.is_ok(), "必須の参照が不足しています");
    Ok(())
}

/// 承認画面に出す文字列の上限（文字数）。ダイアログの 1 行に収まる長さ。
const APPROVAL_TEXT_CHARS: usize = 200;

/// エージェントのプロトコルが `declared_caller.command` に受け付ける上限（バイト数。
/// `serk-win-agent` の `MAX_TEXT_LEN` と同じ値）。これを超えると要求ごと断られる。
const APPROVAL_TEXT_BYTES: usize = 512;

/// 切り詰めたことを示す末尾（15 バイト）。
const APPROVAL_ELLIPSIS: &str = "…（省略）";

/// Unicode の General_Category=Cf（書式文字）の範囲（Unicode 16 の UnicodeData.txt）。
/// 双方向の制御（Bidi）やゼロ幅文字など、目に見えないのに並びや見た目を変える文字がここに入る。
const FORMAT_CHARS: &[(u32, u32)] = &[
    (0x00AD, 0x00AD),   // SOFT HYPHEN
    (0x0600, 0x0605),   // ARABIC NUMBER SIGN など
    (0x061C, 0x061C),   // ARABIC LETTER MARK
    (0x06DD, 0x06DD),   // ARABIC END OF AYAH
    (0x070F, 0x070F),   // SYRIAC ABBREVIATION MARK
    (0x0890, 0x0891),   // ARABIC POUND MARK ABOVE など
    (0x08E2, 0x08E2),   // ARABIC DISPUTED END OF AYAH
    (0x180E, 0x180E),   // MONGOLIAN VOWEL SEPARATOR
    (0x200B, 0x200F),   // ZERO WIDTH SPACE 〜 RIGHT-TO-LEFT MARK
    (0x202A, 0x202E),   // LEFT-TO-RIGHT EMBEDDING 〜 RIGHT-TO-LEFT OVERRIDE
    (0x2060, 0x2064),   // WORD JOINER 〜 INVISIBLE ARROW
    (0x2066, 0x206F),   // LEFT-TO-RIGHT ISOLATE 〜 NOMINAL DIGIT SHAPES
    (0xFEFF, 0xFEFF),   // ZERO WIDTH NO-BREAK SPACE
    (0xFFF9, 0xFFFB),   // INTERLINEAR ANNOTATION ANCHOR など
    (0x110BD, 0x110BD), // KAITHI NUMBER SIGN
    (0x110CD, 0x110CD), // KAITHI NUMBER SIGN ABOVE
    (0x13430, 0x1343F), // EGYPTIAN HIEROGLYPH FORMAT CONTROLS
    (0x1BCA0, 0x1BCA3), // SHORTHAND FORMAT LETTER OVERLAP など
    (0x1D173, 0x1D17A), // MUSICAL SYMBOL BEGIN BEAM など
    (0xE0001, 0xE0001), // LANGUAGE TAG
    (0xE0020, 0xE007F), // TAG SPACE 〜 CANCEL TAG
];

/// 承認画面に出すと見えない・並びや行を変える文字か（制御文字・書式文字・行区切り）。
fn is_invisible(c: char) -> bool {
    let n = u32::from(c);
    // U+2028（LINE SEPARATOR）と U+2029（PARAGRAPH SEPARATOR）は Cc でも Cf でもないが、
    // 改行として描く画面では 1 行の表示が崩れる。
    matches!(c, '\u{2028}' | '\u{2029}')
        || c.is_control()
        || FORMAT_CHARS.iter().any(|&(a, b)| (a..=b).contains(&n))
}

/// 承認画面に出す文字列から、見えない・並びや行を変える文字を除く。
fn sanitize_for_approval(s: &str) -> String {
    s.chars().filter(|&c| !is_invisible(c)).collect()
}

/// 承認画面の 1 行に収まる長さに切り詰める。文字数と、プロトコルのバイト数の両方に収める。
/// 切り詰めたときは、末尾の `…（省略）` で明示する。
fn truncate_for_approval(s: &str) -> String {
    // 末尾の印を入れる分を先に引く。
    let max_bytes = APPROVAL_TEXT_BYTES - APPROVAL_ELLIPSIS.len();
    let mut out = String::new();
    let mut bytes = 0;
    for (chars, c) in s.chars().enumerate() {
        if chars == APPROVAL_TEXT_CHARS || bytes + c.len_utf8() > max_bytes {
            out.push_str(APPROVAL_ELLIPSIS);
            break;
        }
        bytes += c.len_utf8();
        out.push(c);
    }
    out
}

/// 承認画面に出すコマンドの説明（秘密の値は入らない。参照と名前だけ）。
fn describe(cmd: &Command) -> String {
    let s = match cmd {
        Command::Register { .. } => "register".to_owned(),
        Command::Login { .. } => "login".to_owned(),
        Command::Logout => "logout".to_owned(),
        Command::Unlock(_) => "unlock".to_owned(),
        Command::Lock => "lock".to_owned(),
        Command::Sync => "sync".to_owned(),
        Command::Status(_) => "status".to_owned(),
        Command::Vault(VaultCommand::List(_)) => "vault list".to_owned(),
        Command::Vault(VaultCommand::Create { name, .. }) => format!("vault create {name}"),
        Command::Vault(VaultCommand::Edit { vault, .. }) => format!("vault edit {vault}"),
        Command::Vault(VaultCommand::Refresh { vault }) => format!("vault refresh {vault}"),
        Command::Vault(VaultCommand::RotateKey { vault, .. }) => {
            format!("vault rotate-key {vault}")
        }
        Command::Vault(VaultCommand::CopyItems { from, to, .. }) => {
            format!("vault copy-items {from} {to}")
        }
        Command::Vault(VaultCommand::MoveItems { from, to, .. }) => {
            format!("vault move-items {from} {to}（元をゴミ箱へ）")
        }
        Command::Item(c) => match c {
            ItemCommand::Get { target, .. } => format!("item get {}", target.item),
            ItemCommand::List { .. } => "item list".to_owned(),
            ItemCommand::Create { target, .. } => format!("item create {}", target.item),
            ItemCommand::Edit { target, .. } => format!("item edit {}", target.item),
            ItemCommand::Delete { target, .. } => format!("item delete {}", target.item),
            ItemCommand::History(t) => format!("item history {}", t.item),
            ItemCommand::Restore { target, .. } => format!("item restore {}", target.item),
        },
        Command::Import(ImportCommand::Env { title, .. }) => format!("import env {title}"),
        Command::Import(ImportCommand::Bitwarden { .. }) => "import bitwarden".to_owned(),
        Command::Import(ImportCommand::OnePassword { .. }) => "import 1password".to_owned(),
        Command::Import(ImportCommand::RewriteRefs { .. }) => "import rewrite-refs".to_owned(),
        Command::Read(a) => format!("read {}", a.reference),
        Command::Run(a) => {
            // 子のコマンドの引数には何が入るか分からないので、プログラム名だけを出す。
            let program = a
                .command
                .first()
                .map(|p| p.rsplit('/').next().unwrap_or(p).to_owned())
                .unwrap_or_default();
            format!("run -- {program}")
        }
        Command::Inject(_) => "inject".to_owned(),
        Command::Check(_) => "check".to_owned(),
        Command::ShowCreatorCheckpoint => "show-creator-checkpoint".to_owned(),
        Command::TrustCreatorCheckpoint { .. } => "trust-creator-checkpoint".to_owned(),
        Command::Apply(a) => format!("apply {}", a.target),
        Command::Agent(AgentCommand::Migrate { .. }) => "agent migrate".to_owned(),
        Command::Agent(AgentCommand::ExtensionVaults { .. }) => "agent extension-vaults".to_owned(),
        Command::Agent(_) => "agent".to_owned(),
        Command::Purge(_) => "purge".to_owned(),
        Command::Account(AccountCommand::Password) => "account password".to_owned(),
        Command::Account(AccountCommand::Email { .. }) => "account email".to_owned(),
        Command::Account(AccountCommand::Delete) => "account delete".to_owned(),
        Command::Account(AccountCommand::RegisterCreatorKey { .. }) => {
            "account register-creator-key".to_owned()
        }
        Command::Account(AccountCommand::RegisterVaultCreator { .. }) => {
            "account register-vault-creator".to_owned()
        }
        Command::Account(AccountCommand::RevokeCreatorKey { .. }) => {
            "account revoke-creator-key".to_owned()
        }
        Command::Account(AccountCommand::RestoreVaultCreators { .. }) => {
            "account restore-vault-creators".to_owned()
        }
        Command::Account(AccountCommand::ListVaultCreators(_)) => {
            "account list-vault-creators".to_owned()
        }
        Command::Account(AccountCommand::RotateKey { .. }) => "account rotate-key".to_owned(),
    };
    let s = format!("serk {s}");
    // 承認画面の 1 行に収まる長さにし、見えない文字・並びを変える文字を除く。
    truncate_for_approval(&sanitize_for_approval(&s))
}

/// コマンドを実行する。
pub fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    let ctx = Ctx {
        home: Home::from_env()?,
        caller: Caller {
            command: describe(&cli.command),
            // 理由も承認画面に出るので、コマンドの説明と同じく無害化する（Bidi の上書きなどで
            // 別の項目に見せかけられないように）。長さはプロトコルの上限に任せる。
            intent: cli.intent.as_deref().map(sanitize_for_approval),
            grant_secs: cli.grant,
        },
        no_sync: cli.no_sync,
        prompter: Box::new(prompt::Tty),
    };
    let login = |server, o: LoginOpts| LoginArgs {
        server,
        email: o.email,
        device_name: o.device_name,
        no_agent: o.no_agent,
        timeout: o.timeout,
        recovery_code: o.recovery_code,
    };
    match cli.command {
        Command::Register { server, options } => session::register(&ctx, login(server, options))?,
        Command::Account(AccountCommand::Password) => account::password(&ctx)?,
        Command::Account(AccountCommand::Email { new_email }) => {
            account::email(&ctx, &new_email)?;
        }
        Command::Account(AccountCommand::Delete) => account::delete(&ctx)?,
        Command::Account(AccountCommand::RegisterCreatorKey { initialize }) => {
            account::register_creator(&ctx, initialize)?
        }
        Command::Account(AccountCommand::RegisterVaultCreator { initialize }) => {
            local_transfer::register_vault_creator(&ctx, initialize)?
        }
        Command::Account(AccountCommand::RevokeCreatorKey { signer_id, force }) => {
            account::revoke_creator(&ctx, &signer_id, force)?
        }
        Command::Account(AccountCommand::RestoreVaultCreators { revoke, force }) => {
            account::restore_vault_creators(&ctx, &revoke, force)?
        }
        Command::Account(AccountCommand::ListVaultCreators(a)) => {
            account::list_creator_keys(&ctx, a.json)?
        }
        Command::Account(AccountCommand::RotateKey { abort }) => account::rotate_key(&ctx, abort)?,
        Command::Login {
            server,
            options,
            approval,
        } => {
            let server = match server {
                Some(url) => url,
                None => ctx.home.load_account()?.map(|a| a.server).ok_or_else(|| {
                    anyhow::anyhow!("初回は --server にサーバの URL を指定してください")
                })?,
            };
            if approval {
                session::login_with_approval(&ctx, login(server, options))?;
            } else {
                session::login(&ctx, login(server, options))?;
            }
        }
        Command::Logout => session::logout(&ctx)?,
        Command::Unlock(a) => session::unlock(&ctx, a.timeout, a.rekey)?,
        Command::Lock => session::lock(&ctx)?,
        Command::ShowCreatorCheckpoint => session::show_creator_checkpoint(&ctx)?,
        Command::TrustCreatorCheckpoint {
            file: Some(file), ..
        } => session::trust_creator_checkpoint(&ctx, &file)?,
        Command::TrustCreatorCheckpoint { file: None, .. } => {
            local_transfer::trust_local_creator_checkpoint(&ctx)?
        }
        Command::Sync => session::sync_command(&ctx)?,
        Command::Status(a) => session::status(&ctx, a.json)?,
        Command::Vault(VaultCommand::List(a)) => items::vault_list(&ctx, a.json)?,
        Command::Vault(VaultCommand::Create {
            name,
            description,
            sensitive,
            require_windows_hello,
        }) => {
            items::vault_create_with_approval(
                &ctx,
                &name,
                &description,
                sensitive,
                require_windows_hello,
            )?;
        }
        Command::Vault(VaultCommand::Edit {
            vault,
            name,
            sensitive,
            no_sensitive,
        }) => {
            let mark = match (sensitive, no_sensitive) {
                (true, _) => Some(true),
                (_, true) => Some(false),
                _ => None,
            };
            items::vault_edit(&ctx, &vault, name.as_deref(), mark)?;
        }
        Command::Vault(VaultCommand::Refresh { vault }) => items::vault_refresh(&ctx, &vault)?,
        Command::Vault(VaultCommand::RotateKey { vault, abort }) => {
            items::vault_rotate_key(&ctx, &vault, abort)?;
        }
        Command::Vault(VaultCommand::CopyItems {
            from,
            to,
            dry_run,
            include_trash,
            json,
        }) => {
            let summary = transfer::vault_transfer(
                &ctx,
                &from,
                &to,
                transfer::TransferOptions {
                    dry_run,
                    include_trash,
                },
                false,
            )?;
            print_transfer(summary, json)?;
        }
        Command::Vault(VaultCommand::MoveItems {
            from,
            to,
            dry_run,
            include_trash,
            json,
        }) => {
            let summary = transfer::vault_transfer(
                &ctx,
                &from,
                &to,
                transfer::TransferOptions {
                    dry_run,
                    include_trash,
                },
                true,
            )?;
            print_transfer(summary, json)?;
        }
        Command::Item(c) => item(&ctx, c)?,
        Command::Import(ImportCommand::Env {
            file,
            title,
            vault,
            skip_line,
        }) => {
            items::import_env(&ctx, vault.as_deref(), &title, file.as_deref(), &skip_line)?;
        }
        Command::Import(ImportCommand::Bitwarden {
            file,
            vault,
            default_match,
        }) => import::bitwarden(&ctx, &file, vault.as_deref(), default_match)?,
        Command::Import(ImportCommand::OnePassword {
            file,
            op,
            list,
            map,
            ref_map,
            default_match,
            json,
        }) => import::onepassword::onepassword(
            &ctx,
            file.as_deref(),
            op.as_deref(),
            list,
            &map,
            ref_map.as_deref(),
            default_match,
            json,
        )?,
        Command::Import(ImportCommand::RewriteRefs {
            files,
            ref_map,
            replace,
            dry_run,
            json,
        }) => import::rewrite::rewrite_refs(&files, ref_map.as_deref(), &replace, dry_run, json)?,
        Command::Read(a) => exec::read(&ctx, &a.reference, a.no_newline)?,
        Command::Run(a) => return exec::run(&ctx, a.env_file.as_deref(), &a.command),
        Command::Inject(a) => exec::inject(
            &ctx,
            a.in_file.as_deref(),
            a.out_file.as_deref(),
            a.file_mode,
        )?,
        Command::Check(a) => exec::check(&ctx, &a)?,
        Command::Apply(a) => exec::apply(&ctx, &a.config, &a.target, a.only.as_deref(), a.dry_run)?,
        Command::Agent(AgentCommand::PairWeb {
            replace,
            json,
            manual,
        }) => local_transfer::pair_web(&ctx, replace, json, manual)?,
        Command::Agent(AgentCommand::DepositVault { vault_id }) => {
            local_transfer::deposit_vault(&ctx, &vault_id)?
        }
        Command::Agent(AgentCommand::Forget {
            vault: Some(vault), ..
        }) => local_transfer::forget_vault(&ctx, &vault)?,
        Command::Agent(AgentCommand::Forget { tag, user_mode, .. }) => {
            session::agent_forget(&ctx, tag.as_deref(), user_mode)?
        }
        Command::Agent(AgentCommand::Migrate { policy, no_policy }) => {
            session::agent_migrate(&ctx, policy.as_deref(), no_policy)?
        }
        Command::Agent(AgentCommand::ExtensionVaults { add, remove, json }) => {
            session::agent_set_extension_vaults(&ctx, &add, &remove, json)?
        }
        Command::Agent(AgentCommand::SetPolicy {
            path: Some(path),
            version,
            from_marks: false,
            ..
        }) => session::agent_set_policy(&ctx, &path, version)?,
        Command::Agent(AgentCommand::SetPolicy {
            path: Some(path),
            version,
            from_marks: true,
            dry_run,
            allow_downgrade,
            ..
        }) => session::agent_set_policy_from_marks(&ctx, &path, version, dry_run, allow_downgrade)?,
        Command::Agent(AgentCommand::SetPolicy {
            path: None,
            from_marks: true,
            vault,
            version,
            dry_run,
            allow_downgrade,
        }) => {
            anyhow::ensure!(
                version.is_none() && !dry_run && !allow_downgrade,
                "--version・--dry-run・--allow-downgrade を使うにはポリシーのファイルを指定してください"
            );
            session::agent_apply_policy_marks(&ctx, &vault)?;
        }
        Command::Agent(a) => session::agent_command(
            &ctx,
            match a {
                AgentCommand::PairWeb { .. } => "pair-web",
                AgentCommand::DepositVault { .. } => "deposit-vault",
                AgentCommand::Ping => "ping",
                AgentCommand::Status => "status",
                AgentCommand::ApprovePolicy => "approve-policy",
                AgentCommand::Forget { .. } => "forget",
                AgentCommand::SetPolicy { .. } => "set-policy",
                AgentCommand::Migrate { .. } => "migrate",
                // 引数を使うので、上の ExtensionVaults の分岐で扱う。
                AgentCommand::ExtensionVaults { .. } => unreachable!(),
            },
        )?,
        Command::Purge(a) => session::purge(&ctx, a.yes)?,
    }
    Ok(ExitCode::SUCCESS)
}

/// 移行の結果を出し、止まった原因か移せなかった件数をエラーにする。
fn print_transfer(summary: transfer::TransferSummary, json: bool) -> anyhow::Result<()> {
    let failed = summary.failed.len();
    summary.print(json);
    if let Some(e) = summary.failure {
        return Err(e);
    }
    anyhow::ensure!(
        failed == 0,
        "{failed} 件を移せませんでした。再実行すると、移したものはスキップして残りを移します"
    );
    Ok(())
}

fn item(ctx: &Ctx, c: ItemCommand) -> anyhow::Result<()> {
    let edit = |e: EditArgs, remove: Vec<String>, title: Option<String>| EditOptions {
        fields: e.fields,
        generate: e.generate,
        remove,
        title,
        kind: e.kind,
        tags: e.tags,
    };
    match c {
        ItemCommand::Get {
            target,
            field,
            reveal,
            field_names,
            otp,
            include_deleted,
        } => items::item_get(
            ctx,
            target.vault.as_deref(),
            &target.item,
            &GetOptions {
                field,
                reveal,
                field_names,
                include_deleted,
                otp,
            },
        ),
        ItemCommand::List { vault, trash, json } => {
            items::item_list(ctx, vault.as_deref(), trash, json)
        }
        ItemCommand::Create { target, edit: e } => items::item_create(
            ctx,
            target.vault.as_deref(),
            &target.item,
            &edit(e, vec![], None),
        ),
        ItemCommand::Edit {
            target,
            edit: e,
            remove,
            title,
        } => items::item_edit(
            ctx,
            target.vault.as_deref(),
            &target.item,
            &edit(e, remove, title),
        ),
        ItemCommand::Delete { target, purge } => {
            items::item_delete(ctx, target.vault.as_deref(), &target.item, purge)
        }
        ItemCommand::History(t) => items::item_history(ctx, t.vault.as_deref(), &t.item),
        ItemCommand::Restore { target, revision } => {
            items::item_restore(ctx, target.vault.as_deref(), &target.item, revision)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_lists_all_subcommands() {
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Usage: serk"));
        for sub in [
            "register", "login", "logout", "unlock", "lock", "sync", "status", "vault", "item",
            "import", "read", "run", "inject", "check", "apply", "agent", "purge",
        ] {
            assert!(help.contains(sub), "--help に {sub} がありません:\n{help}");
        }
    }

    #[test]
    fn help_flag_and_version_flag_are_handled_by_clap() {
        let err = Cli::try_parse_from(["serk", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);

        let err = Cli::try_parse_from(["serk", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn item_help_lists_operations() {
        let mut cmd = Cli::command();
        let help = cmd
            .find_subcommand_mut("item")
            .unwrap()
            .render_help()
            .to_string();
        for op in [
            "get", "list", "create", "edit", "delete", "history", "restore",
        ] {
            assert!(help.contains(op), "{op}");
        }
    }

    #[test]
    fn extension_vaults_takes_add_and_remove_repeatedly() {
        let cli = Cli::try_parse_from([
            "serk",
            "agent",
            "extension-vaults",
            "--add",
            "prod",
            "--add",
            "dev",
            "--remove",
            "old",
            "--json",
        ])
        .unwrap();
        let Command::Agent(AgentCommand::ExtensionVaults { add, remove, json }) = cli.command
        else {
            panic!("agent extension-vaults として解釈されていません");
        };
        assert_eq!(add, ["prod", "dev"]);
        assert_eq!(remove, ["old"]);
        assert!(json);
    }

    #[test]
    fn run_takes_command_after_double_dash() {
        let cli = Cli::try_parse_from(["serk", "run", "--", "env", "-0"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("run として解釈されていません");
        };
        assert_eq!(args.command, ["env", "-0"]);
    }

    #[test]
    fn caller_description_has_no_child_arguments() {
        let cli = Cli::try_parse_from(["serk", "run", "--", "/usr/bin/env", "TOKEN=SECRETVALUE"])
            .unwrap();
        assert_eq!(describe(&cli.command), "serk run -- env");
        let cli = Cli::try_parse_from(["serk", "read", "serk://dev/api/token"]).unwrap();
        assert_eq!(describe(&cli.command), "serk read serk://dev/api/token");
    }

    /// #313（#156 の監査 P2）：承認画面に出す説明から、Bidi の制御・ゼロ幅文字・制御文字を除き、
    /// 切り詰めたときは末尾に明示する。`--intent` の理由にも同じ無害化を当てる。
    #[test]
    fn approval_text_drops_invisible_characters_and_marks_truncation() {
        // RLO（U+202E）で並びを逆に見せかけても、文字は残らない。
        let cli = Cli::try_parse_from(["serk", "vault", "create", "\u{202E}gpj.exe"]).unwrap();
        assert_eq!(describe(&cli.command), "serk vault create gpj.exe");
        // ゼロ幅文字・BOM・制御文字も除く。
        assert_eq!(
            sanitize_for_approval("a\u{200B}b\u{200D}c\u{FEFF}d\u{1b}e"),
            "abcde"
        );
        // ARABIC LETTER MARK と、分離（LRI・PDI）も除く。
        assert_eq!(sanitize_for_approval("\u{061C}x\u{2066}y\u{2069}"), "xy");
        // 行区切りも除く（改行として描く画面では 1 行の表示が崩れる）。
        assert_eq!(sanitize_for_approval("a\u{2028}b\u{2029}c"), "abc");
        // 200 文字で、バイト数も足りれば、そのまま。
        let ascii = "a".repeat(APPROVAL_TEXT_CHARS);
        assert_eq!(truncate_for_approval(&ascii), ascii);
        // 201 文字からは切り詰めて明示する。
        let shown = truncate_for_approval(&format!("{ascii}b"));
        assert!(shown.ends_with(APPROVAL_ELLIPSIS));
        assert_eq!(
            shown.chars().count(),
            APPROVAL_TEXT_CHARS + APPROVAL_ELLIPSIS.chars().count()
        );
        // 200 文字でも、プロトコルのバイト数の上限を超えるなら、バイト数に収まるまで切る
        // （日本語は 1 文字 3 バイト）。
        let jp = "あ".repeat(APPROVAL_TEXT_CHARS);
        let shown = truncate_for_approval(&jp);
        assert!(shown.ends_with(APPROVAL_ELLIPSIS));
        assert!(shown.len() <= APPROVAL_TEXT_BYTES, "{}", shown.len());
        assert!(shown.chars().count() < APPROVAL_TEXT_CHARS);
        // --intent の理由は、無害化する（長さの上限はエージェントのプロトコルに任せる）。
        let cli =
            Cli::try_parse_from(["serk", "sync", "--intent", "\u{202E}deploy\u{200B}"]).unwrap();
        assert_eq!(
            sanitize_for_approval(cli.intent.as_deref().unwrap()),
            "deploy"
        );
    }

    /// 除く範囲の端の文字が、どれも書式文字として除かれる。
    #[test]
    fn every_format_range_is_removed() {
        for &(a, b) in FORMAT_CHARS {
            for n in [a, b] {
                let c = char::from_u32(n).unwrap();
                assert!(is_invisible(c), "U+{n:04X}");
                assert_eq!(sanitize_for_approval(&c.to_string()), "", "U+{n:04X}");
            }
        }
    }

    #[test]
    fn global_options_and_field_specs_parse() {
        let cli = Cli::try_parse_from([
            "serk",
            "item",
            "create",
            "api",
            "--vault",
            "dev",
            "--field",
            "token",
            "--field",
            "url:url",
            "--generate",
            "pw:40",
            "--intent",
            "setup",
            "--grant",
            "60",
        ])
        .unwrap();
        assert_eq!(cli.intent.as_deref(), Some("setup"));
        assert_eq!(cli.grant, Some(60));
        let Command::Item(ItemCommand::Create { edit, .. }) = cli.command else {
            panic!("item create として解釈されていません");
        };
        assert_eq!(edit.fields.len(), 2);
        assert_eq!(edit.generate[0].len, 40);
        assert!(
            Cli::try_parse_from(["serk", "item", "create", "api", "--field", "a:bad"]).is_err()
        );
    }

    #[test]
    fn import_cli_accepts_multiple_replacements_and_skip_lines() {
        let cli = Cli::try_parse_from([
            "serk",
            "import",
            "rewrite-refs",
            ".env",
            "--replace",
            "op://v/i/f=serk://v/i/f",
            "--replace",
            "op://v/i/g=serk://v/i/g",
        ])
        .unwrap();
        let Command::Import(ImportCommand::RewriteRefs {
            ref_map, replace, ..
        }) = cli.command
        else {
            panic!("rewrite-refs として解釈されていません");
        };
        assert!(ref_map.is_none());
        assert_eq!(replace.len(), 2);
        assert!(
            Cli::try_parse_from(["serk", "import", "rewrite-refs", ".env", "--dry-run"]).is_ok()
        );
        assert!(Cli::try_parse_from(["serk", "import", "rewrite-refs", ".env"]).is_err());
        let cli = Cli::try_parse_from([
            "serk",
            "import",
            "env",
            ".env",
            "--title",
            "app",
            "--skip-line",
            "4",
            "--skip-line",
            "7",
        ])
        .unwrap();
        let Command::Import(ImportCommand::Env { skip_line, .. }) = cli.command else {
            panic!("import env として解釈されていません");
        };
        assert_eq!(
            skip_line.iter().map(|line| line.get()).collect::<Vec<_>>(),
            [4, 7]
        );
        assert!(
            Cli::try_parse_from([
                "serk",
                "import",
                "env",
                ".env",
                "--title",
                "app",
                "--skip-line",
                "0"
            ])
            .is_err()
        );
    }

    #[test]
    fn import_env_takes_a_file_or_stdin() {
        let cli = Cli::try_parse_from(["serk", "import", "env", ".env", "--title", "app"]).unwrap();
        let Command::Import(ImportCommand::Env {
            file, title, vault, ..
        }) = cli.command
        else {
            panic!("import env として解釈されていません");
        };
        assert_eq!(file.as_deref(), Some(std::path::Path::new(".env")));
        assert_eq!((title.as_str(), vault), ("app", None));
        let cli = Cli::try_parse_from(["serk", "import", "env", "--title", "app"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Import(ImportCommand::Env { file: None, .. })
        ));
        assert!(Cli::try_parse_from(["serk", "import", "env", ".env"]).is_err());
    }

    #[test]
    fn onepassword_default_match_parses_and_conflicts() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(std::iter::once("serk").chain(args.iter().copied()))
        };
        let cli = parse(&["import", "1password", "--default-match", "domain"]).unwrap();
        let Command::Import(ImportCommand::OnePassword { default_match, .. }) = cli.command else {
            panic!("import 1password として解釈されていません");
        };
        assert_eq!(default_match, Some(import::DefaultMatch::Domain));
        // 指定しなければなし（op から読むときは other と同じ扱い）。
        let cli = parse(&["import", "1password"]).unwrap();
        let Command::Import(ImportCommand::OnePassword { default_match, .. }) = cli.command else {
            panic!("import 1password として解釈されていません");
        };
        assert_eq!(default_match, None);
        assert!(parse(&["import", "1password", "--list", "--default-match", "domain"]).is_err());
        // 1PUX のファイルと一緒に使える（URL ごとの mode が無い URL に当てる）。
        assert!(
            parse(&[
                "import",
                "1password",
                "export.1pux",
                "--default-match",
                "other"
            ])
            .is_ok()
        );
        assert!(parse(&["import", "1password", "--default-match", "exact"]).is_err());
        // Bitwarden の既定は安全側の other。domain は明示したときだけ。
        let cli = parse(&["import", "bitwarden", "bw.json"]).unwrap();
        let Command::Import(ImportCommand::Bitwarden { default_match, .. }) = cli.command else {
            panic!("import bitwarden として解釈されていません");
        };
        assert_eq!(default_match, import::DefaultMatch::Other);
        let cli = parse(&[
            "import",
            "bitwarden",
            "bw.json",
            "--default-match",
            "domain",
        ])
        .unwrap();
        let Command::Import(ImportCommand::Bitwarden { default_match, .. }) = cli.command else {
            panic!("import bitwarden として解釈されていません");
        };
        assert_eq!(default_match, import::DefaultMatch::Domain);
    }

    #[test]
    fn item_get_otp_parses_and_conflicts_with_reveal() {
        let cli = Cli::try_parse_from(["serk", "item", "get", "site", "--otp", "--field", "otp"])
            .unwrap();
        let Command::Item(ItemCommand::Get { otp, field, .. }) = cli.command else {
            panic!("item get として解釈されていません");
        };
        assert!(otp);
        assert_eq!(field.as_deref(), Some("otp"));
        assert!(Cli::try_parse_from(["serk", "item", "get", "site", "--otp", "--reveal"]).is_err());
    }

    #[test]
    fn item_get_field_names_conflicts_with_value_output() {
        let args = ["serk", "item", "get", "example", "--field-names"];
        assert!(Cli::try_parse_from(args).is_ok());
        for extra in [&["--reveal"][..], &["--otp"], &["--field", "username"]] {
            assert!(Cli::try_parse_from(args.into_iter().chain(extra.iter().copied())).is_err());
        }
    }

    #[test]
    fn check_command_fails_when_required_reference_is_missing() {
        let dir = testing::TempDir::new();
        let config = dir.path().join("serk.toml");
        std::fs::write(
            &config,
            "schema = 1\n[targets.t]\nformat = \"dotenv\"\noutput = \".env\"\n\
             [targets.t.vars]\nA = { ref = \"serk://v/i/a\" }\n",
        )
        .unwrap();
        let config = config.to_str().unwrap();
        let cli = Cli::try_parse_from(["serk", "check", "--config", config]).unwrap();
        let Command::Check(args) = cli.command else {
            panic!("check として解釈されていません");
        };

        let mut out = Vec::new();
        let empty = testing::MockResolver::default();
        assert!(check_command(&args, &empty, &mut out).is_err());
        assert!(String::from_utf8(out).unwrap().contains("missing-required"));

        let full = testing::MockResolver::new(&[("serk://v/i/a", "SECRETVALUE")]);
        let mut out = Vec::new();
        check_command(&args, &full, &mut out).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("SECRETVALUE"));
    }
}
