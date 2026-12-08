# 0004. Windows Hello × WSL2 IPC 連携と段階承認ポリシー

- 状態: 決定
- 日付: 2026-12-08

## 背景

開発作業の主戦場は WSL2 上のシェルや AI エージェントであるが、生体認証（Windows Hello）と OS の鍵保護（TPM / DPAPI）は Windows 側に存在する。1Password のような快適な WSL 連携をセルフホスト OSS で実現しつつ、AI エージェントが本番シークレットを無断で読み取るリスクを防ぐ仕組みが求められる。

2026-12-08 の先行調査（[oss-landscape-2026-12.md](../research/oss-landscape-2026-12.md)）から、以下の技術的制約と先行知見が得られた。

1. **WSL2 からは Windows の `AF_UNIX` ソケットに直接接続できない**
2. **Windows 11 24H2 / 25H2 の `KeyCredentialManager::RequestCreateAsync` に `FailIfExists` を渡すとエラー `0x80098044` が返る不具合**がある（先に `OpenAsync` で存在確認して回避する必要がある）
3. **Smart App Control 有効環境では未署名 `.exe` の実行がブロックされる**
4. `bwssh` や `touchenv` のように、Windows Hello を「初回解錠 1 回」だけでなく「使うたびの承認（呼び出し元プロセス表示・回数や期限付き許可）」に使う設計が AI エージェント時代に有効

## 決定

### 1. Windows 常駐エージェント + WSL2 interop ブリッジ

- **Windows 側に軽量な Rust 常駐エージェント（`serk-win-agent`）を置く**
  - ロック解除時に Windows Hello（WinRT API）で本人確認し、DPAPI / TPM で保護されたアンロック鍵を復号してメモリ上に保持する（タイムアウトで自動ゼロ化＆再ロック）
  - ローカル IPC は Windows Named Pipe（適切な ACL で現在ユーザーのみ許可）で待ち受ける
- **WSL2 側の CLI（`serk`）からは、薄い Windows 側ブリッジ `.exe` を WSL interop で起動し、stdin / stdout 経由で Named Pipe へ中継する**
  - `npiperelay`（2023 年で更新停止）など外部ツールへの依存を無くし、`serk` 自身の単一パッケージで完結させる
  - WSL2 側には平文のマスター鍵や Secret Key を置かず、解錠・承認・復号の境界を Windows 側エージェントに閉じる
- **Linux ネイティブ / macOS 環境**：同じ IPC プロトコルを Unix Domain Socket（`rbw-agent` 型）で提供する設計とし、OS 固有の認証レイヤー（Windows Hello / Touch ID / pinentry）だけを差し替えられるようにする

### 2. Vault・操作単位の段階承認ポリシー

- **通常 Vault（開発環境など）**：Windows Hello で一度解錠すれば、設定したタイムアウト（例：15〜60 分）のあいだメモリキャッシュから高速に復号して返す
- **高機密 Vault（本番環境・リカバリ鍵など）**：タイムアウト中であっても、読み取りや書き込みのたびに Windows Hello による都度承認を必須にできるポリシーを Vault 単位で設定可能にする
- **承認画面のコンテキスト表示**：承認ダイアログには、要求された Vault / Item 名・操作種別・（取得可能な範囲で）呼び出し元のコマンドや理由（`--intent`）を表示し、「今回のみ許可 / N 分間許可」を選べるようにする

### 3. 既知の落とし穴への対策

- `KeyCredentialManager` の初期化時は必ず `OpenAsync` で既存鍵の有無を確認してから作成し、Windows 11 24H2 / 25H2 の `0x80098044` エラーを回避する
- 将来の一般配布（Smart App Control 対応）を見据え、CI / リリース設計の段階から Windows バイナリのコード署名を前提に組み込む

## 却下した案

- **都度 Windows 側 `.exe` を起動して毎回単独処理する（常駐エージェントなし）**：ロック解除状態のキャッシュや段階承認のポリシー管理を WSL 側の別デーモンに逃がす必要が出て、鍵の境界が曖昧になるため却下
- **WSL2 から Windows の `AF_UNIX` ソケットへ直接接続する**：WSL2 の VM 境界を越えられないため却下
- **解錠の時間キャッシュのみ（段階承認なし）**：AI エージェントが同一セッション内で本番シークレットを無断取得するのを止められないため却下
