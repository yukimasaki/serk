# セキュリティポリシー

## 脆弱性の報告

脆弱性を見つけたときは、公開の Issue に書かず、GitHub の Private vulnerability reporting（リポジトリの「Security」タブ →「Report a vulnerability」）で報告してください。

報告には、再現の手順、影響を受ける版、想定される影響を書いてください。

## 脅威モデルの要約

serk はゼロ知識（E2EE）の設計で、サーバは暗号文と同期のメタデータだけを扱います。詳しい設計は `docs/adr/` にあります。

### 守るもの

- サーバ、またはサーバの DB が漏れても、マスターパスワードと Secret Key が無ければ Vault の中身は読めない（[ADR 0003](docs/adr/0003-zero-knowledge-crypto-and-key-derivation.md)、[ADR 0007](docs/adr/0007-server-auth-derived-auth-key.md)）
- serk の CLI やブリッジを通して秘密を読もうとする AI エージェントは、高機密の Vault を読むたびに Windows Hello の承認を求められる（[ADR 0004](docs/adr/0004-windows-hello-wsl-ipc-and-approval.md)）

### 守らないもの（既知の限界）

- 利用者と同じ OS ユーザーの権限で、serk を通さずに直接動く攻撃コード。そうしたコードは、解錠中のプロセスのメモリを読めるほか、偽の Windows 常駐エージェントを立てたり、承認済みのポリシーファイルを古い版に戻したりできる（[ADR 0004](docs/adr/0004-windows-hello-wsl-ipc-and-approval.md) の「守る範囲と既知の限界」）
- 管理者権限を持つ攻撃者、端末に物理的に触れられる攻撃者
- `serk-server` のプロセスのメモリ、OS のソケットバッファ、TLS を終端するプロキシに残る Auth Key とトークン。サーバのコードは使い終わった値を消していますが、HTTP のライブラリやカーネル、プロキシのバッファは消せません。残りうる場所と、サーバを動かす人ができる対策は [サーバのメモリとバッファに残る秘密](docs/server-memory-residue.md) に書いています

AI エージェントが自分でコードを書いて動かす使い方で高機密の Vault を守りたいときは、AI エージェントを sandbox（別のユーザー、コンテナなど）で動かしてください。

これらの限界の報告は、脆弱性としては扱いません。設計の改善案は Issue で歓迎します。
