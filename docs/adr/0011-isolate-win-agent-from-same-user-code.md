# 0011. Windows 常駐エージェントを、同じユーザーの権限で動くコードから隔離する

- 状態: 決定
- 日付: 2026-12-09（同日、#39 の実機の結果に合わせて改訂。#68。末尾の「改訂の記録」）
- 関連: [ADR 0004](0004-windows-hello-wsl-ipc-and-approval.md)、#12、#7

## 背景

ADR 0004 の「守る範囲と既知の限界」は、利用者と同じ Windows ユーザーの権限で、serk を通さずに直接動く攻撃コードを守らない相手とした。今の `serk-win-agent.exe` は利用者のユーザーで動くので、同じユーザーのプロセスは次のことができる。

1. 解錠中のエージェントのプロセスのメモリを読む（`OpenProcess` + `ReadProcessMemory`）
2. `%LOCALAPPDATA%\serk\agent\` の `policy.json` と `policy.mac` を、前に承認した版のコピーに戻す
3. エージェントが止まっているあいだに同じ名前の Named Pipe で待ち受ける。動いているあいだも、パイプの DACL が利用者に `GA`（`FILE_CREATE_PIPE_INSTANCE` を含む）を与えているので、同じ名前のインスタンスを足せる

AI エージェントが自分でコードを書いて動かす使い方では、AI エージェントがこの「同じユーザーのコード」に当たる。#12 のビジネス目標は、利用者が sandbox を用意しなくても、次の 3 つを満たすこと。

- **G1**：利用者の Windows ユーザーで動くプロセスから、解錠中のエージェントのメモリを読めない
- **G2**：利用者の Windows ユーザーで動くプロセスから、承認済みのポリシーを古い版に戻せない
- **G3**：WSL 側のブリッジが、接続先が正規のエージェントであることを確かめてから鍵を送る

管理者権限を持つ攻撃者と、端末に物理的に触れられる攻撃者は、ADR 0004 と同じく範囲の外に置く。Microsoft も Administrator-to-kernel を security boundary として扱っていない（[Microsoft Security Servicing Criteria for Windows](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)）。

## 比べた案

| 案 | G1 メモリ | G2 巻き戻し | G3 偽のエージェント | インストールの手間 | 管理者権限 | WSL2 からのつなぎ方 |
|---|---|---|---|---|---|---|
| A. Windows サービス（仮想アカウント `NT SERVICE\serk-agent`）＋利用者のセッションの承認ヘルパー | ◯ | ◯ | ◯ | インストーラーを 1 回 | インストールのときだけ要る | 今と同じ（interop のブリッジ → Named Pipe）。ブリッジがパイプの所有者を照合する |
| B. Windows サービス（LocalSystem） | ◯ | ◯ | ◯ | A と同じ | インストールのときだけ要る | A と同じ |
| C. 別の Windows ユーザー（専用のローカルユーザー）で動かす | ◯ | ◯ | ◯ | ユーザーの作成、パスワードの管理、起動の登録 | 要る（ユーザーの作成） | A と同じ（所有者をその専用ユーザーで照合する） |
| D. 同じユーザーで昇格して動かす（High integrity） | △ | △ | △ | タスク スケジューラーの「最上位の特権で実行する」 | 利用者が管理者であること | 照合の手段が弱い |
| E. VBS enclave に鍵を置く（同じユーザーのプロセスのまま） | ◯（enclave の中だけ） | ✕ | ✕ | 今と同じ | 要らない | 今と同じ |
| F. Windows Hello の鍵の性質だけで守る（操作ごとに TPM の鍵で署名） | ✕ | ✕ | ✕ | 今と同じ | 要らない | 今と同じ |
| （基準）今のまま。AI エージェントを sandbox で動かすよう勧める | sandbox の中の AI エージェントに対してだけ ◯ | 同左 | 同左 | 利用者が sandbox を用意する | 方法による | 今と同じ |

◯ は満たす、△ は条件付きで一部、✕ は満たさない。

### A. Windows サービス（仮想アカウント）＋承認ヘルパー

鍵・解錠状態・ポリシーを持つ本体を、仮想アカウント `NT SERVICE\serk-agent` で動く Windows サービスにする。Windows Hello のダイアログは利用者のセッションでしか出せないので、承認だけを利用者のセッションで動くヘルパーに任せ、サービスはヘルパーが返した署名を公開鍵で確かめる。

- **G1**：利用者のプロセスとサービスのプロセスは別のアカウントなので、利用者は `PROCESS_VM_READ` でサービスのプロセスを開けない。Microsoft は process boundary と user boundary を security boundary として扱い、破られたら修正する対象にしている（[Security Servicing Criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)）。サービスのプロセスの既定の DACL が利用者に読み取りを与えないことは、#39 の実機（Windows 11 26H2）で確かめた。利用者は `PROCESS_VM_READ`・`PROCESS_VM_WRITE | PROCESS_VM_OPERATION`・`PROCESS_DUP_HANDLE`・`PROCESS_CREATE_THREAD` のどれでも、`PROCESS_QUERY_LIMITED_INFORMATION` でも、サービスのプロセスを開けなかった（アクセス拒否）
- **G2**：ポリシーと封印した鍵は `%ProgramData%\serk\agent\<利用者の SID>\` に置き、DACL はサービスの SID と `SY`（と、アンインストールのための `BA`）だけにする。利用者はファイルを読むことも戻すこともできない。ポリシーの変更は IPC の `set_policy` で受け、Windows Hello の署名と単調に増える版番号を求める（下の「決定」の 4）
- **G3**：サービスが作るパイプの所有者はサービスの SID になる。利用者は、自分のトークンに無い SID を所有者にしたオブジェクトを作れないので、ブリッジは「所有者が `NT SERVICE\serk-agent` の SID であること」を照合すれば偽のエージェントを見分けられる。パイプの DACL から利用者の `FILE_CREATE_PIPE_INSTANCE` を外すと、サービスが動いているあいだに同じ名前のインスタンスを足すこともできない（[Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) に「`FILE_GENERIC_WRITE` はパイプの作成も許すので、個別の権利を使う」とある）。#39 の実機で、パイプの所有者がサービスの SID になること、利用者が同じ名前のインスタンスを作れないこと（アクセス拒否）を確かめた
- **手間と権限**：サービスの登録と `Program Files` への配置に、インストールの 1 回だけ管理者権限が要る。仮想アカウントは、サービスの実行アカウントを `NT SERVICE\<サービス名>` にするだけで使え、パスワードの管理が要らない（[Service Accounts in Windows Server: Virtual accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts#virtual-accounts)）。サービスの SID はプロセスのトークンに `SE_GROUP_OWNER` 付きで入る（[SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)）
- **WSL2 から**：今と同じく、WSL の `serk` が interop で `serk-wsl-bridge.exe` を起動し、ブリッジが Named Pipe へ中継する。WSL 側の CLI は、サービスがあるときは `Program Files` に置いたブリッジだけを起動するように変える（決定の 2）。あわせて、承認ヘルパーを起動するための応答を扱う
- **実例**
  - Win32-OpenSSH の `ssh-agent` は Windows サービスとして動く（既定は無効で、管理者の PowerShell で `Set-Service ssh-agent -StartupType Automatic` を流す。[Key-based authentication in OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement)）。パイプ `\\.\pipe\openssh-ssh-agent` の SDDL は `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)` で、コメントに「`FILE_GENERIC_READ/WRITE` から `FILE_CREATE_PIPE_INSTANCE` を除く」とある。鍵は利用者のレジストリの下に置くが、キーの SDDL は `D:P(A;; GA;;; SY)(A;; GA;;; BA)` で、中身は接続してきた利用者に成りすまして DPAPI で暗号化する（[agent.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/ssh-agent/agent.c)、[keyagent-request.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/ssh-agent/keyagent-request.c)、[install-sshd.ps1](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/openssh/install-sshd.ps1)。実行アカウントは `New-Service` の既定の LocalSystem）
  - Chrome の App-Bound Encryption（Chrome 127）は、同じユーザーで動く infostealer から cookie を守るために、system 権限で動くサービスに呼び出し元のアプリの確認を任せる。ブログは「DPAPI は、ログオン中のユーザーとしてコードを動かせる悪意のあるアプリからは守らない」「マルウェアは system 権限を得るか Chrome にコードを注入する必要がある」と書いている（[Improving the security of Chrome cookies on Windows](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html)）
- **残る弱み**：承認ヘルパーは利用者のユーザーで動くので、同じユーザーのコードはヘルパーを差し替えたり、ダイアログの文面を偽ったりできる。ヘルパーを通さずに、承認の鍵（`serk-approval-v1`）へ直接署名を頼むこともできる（#39 で、昇格していないプロセスが、昇格したプロセスの作った鍵を開いて署名できると確かめた）。それでも承認を出すときには Windows Hello の本人の操作が要る。ただし時間付きの許可（`grant_secs`）を出したあいだは、同じ Vault・操作の要求が、別の接続からも本人の操作なしで通る（ADR 0004 の 2 と同じ）。文面の偽装は「決定」の 6 で扱う

### B. Windows サービス（LocalSystem）

A と同じ作りで、実行アカウントだけを LocalSystem にする。Win32-OpenSSH の `ssh-agent` と Chrome の App-Bound Encryption はこちら。

- G1〜G3 は A と同じく満たす。G3 の照合は、所有者が `SY` であることを見る
- サービスに脆弱性があると、利用者のどのプロセスからでも SYSTEM の権限が取られる。serk のサービスは利用者のセッションのトークンを取る（`WTSQueryUserToken`）などの SYSTEM の権限を要しないので、権限を最小にする A を選ぶ
- 所有者が `SY` のパイプは、ほかの SYSTEM のサービスも作れる。A のサービスの SID なら、serk のサービスに絞れる

### C. 別の Windows ユーザーで動かす

インストーラーが専用のローカルユーザー（例：`serk-agent`）を作り、エージェントをそのユーザーで動かす。

- G1〜G3 は A と同じ理由で満たす
- ユーザーの作成に管理者権限が要り、パスワードを誰かが持って回す（期限切れ、ロックアウト、サインイン画面に出さない設定）手間が残る。サービスとして動かすなら、仮想アカウント（A）がパスワードの管理を OS に任せられるので、こちらを選ぶ理由が無い
- この形の OSS や製品の実例は確かめていない

### D. 同じユーザーで昇格して動かす

タスク スケジューラーの「最上位の特権で実行する」でエージェントを High integrity で動かし、データのフォルダに High の integrity label を付ける。

- 低い integrity のプロセスは高い integrity のオブジェクトに書けない（`NO_WRITE_UP` は既定）。読み取りを止める `NO_READ_UP` は label に付ける方針で、プロセスのオブジェクトに既定で付くかは確かめていない（[Mandatory Integrity Control](https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control)）
- UAC（昇格）は Security Servicing Criteria の security boundary の表に無く、同じ文書は「名前を挙げたもの以外は boundary とみなさない」と書いている。同じユーザーの攻撃コードが昇格のダイアログを出して利用者に許可させれば、G1〜G3 はすべて破れる
- 利用者が管理者のアカウントであることが前提で、標準ユーザーでは使えない
- パイプの所有者は利用者のままなので、G3 の照合はパイプの integrity label か、サーバーのプロセスの integrity を見ることになり、A の所有者の照合より手間がかかる

### E. VBS enclave に鍵を置く

Virtualization-based Security の enclave に Vault 鍵と復号を閉じ込め、ホストのプロセスは今のまま利用者のユーザーで動かす。

- enclave の中のデータは、enclave の外のコードからは読めない。Microsoft はこれを VBS boundary として修正の対象にしている（[Security Servicing Criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)）。G1 は enclave の中の鍵に限って満たす。ただし復号した平文はホストのプロセスを通って WSL へ返るので、そのあいだは同じユーザーから読める
- ホストは利用者のユーザーで動くので、攻撃コードはホストを差し替えて enclave の関数を好きに呼べる。enclave が Windows Hello の署名を自分で確かめない限り、承認を飛ばした復号を頼める。封印したデータを古い版に戻すことも止められない（G2 ✕）。パイプは今と同じなので G3 ✕
- 動かせる OS は Windows 11 Build 26100.2314 以降か Windows Server 2025 以降で、VBS/HVCI が有効であること。本番の署名は Trusted Signing の「VBS enclave certificate profile」に限られ、開発には MSVC（`/ENCLAVE` リンカー）と Trusted Signing のアカウントが要る（[VBS Enclaves](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves)、[VBS Enclaves Development Guide](https://learn.microsoft.com/en-us/windows/win32/trusted-execution/vbs-enclaves-dev-guide)）。利用者が自分でビルドしたバイナリは、テスト署名を有効にしないと動かない。OSS として配るときの障壁が大きい
- Rust の `windows-enclave` crate がある（VBS Enclaves の文書の Development resources に載っている）
- 単独では目標を満たさないので採らない。A のサービスの中で、管理者権限の攻撃者への備えとして後から重ねる候補として残す

### F. Windows Hello の鍵の性質だけで守る

今のエージェントのまま、高機密の Vault の操作ごとに `KeyCredential::RequestSignAsync` の署名を求める（PoC では署名の時点でダイアログが出ることを確かめた。[win-hello-wsl-poc.md](../research/win-hello-wsl-poc.md)）。

- 署名の鍵は TPM の中にあって取り出せないが、署名を確かめるのも、復号した Vault 鍵を持つのも利用者のユーザーのプロセスなので、G1〜G3 のどれも満たさない
- 1Password、Bitwarden、KeePassXC はこの形に近い（エージェントや Windows Hello の解錠を、利用者のユーザーで動くデスクトップアプリが持つ）
  - 1Password の SSH Agent は、すべてのアプリを許す設定のときの制限を「エージェントのソケットか Named Pipe のファイルの権限だけ」と書いている（[About 1Password SSH Agent security](https://developer.1password.com/docs/ssh/agent/security/)）。1Password のセキュリティの白書は、十分な権限を得たマルウェアからは原理的にほかのプロセスを守れないと書いている（ADR 0004 で引用済み）
  - Bitwarden の SSH Agent はデスクトップアプリが持ち、Windows では「OpenSSH Authentication Agent」のサービスを無効にしてから使う（[Bitwarden SSH Agent](https://bitwarden.com/help/ssh-agent/)）
  - KeePassXC の Quick Unlock は Windows Hello で資格情報を守り、次からの解錠に使う（[KeePassXC のユーザーガイドの原文](https://github.com/keepassxreboot/keepassxc/blob/develop/docs/topics/DatabaseOperations.adoc)）
  - Bitwarden と KeePassXC が同じユーザーの攻撃コードをどう扱うかの公式の記述は、確かめていない

## 決定

**A（仮想アカウントの Windows サービス＋利用者のセッションの承認ヘルパー）を採る。** G1〜G3 を OS が修正の対象にしている boundary（user boundary、process boundary、Windows Resource Access Control）だけで満たし、WSL2 からのつなぎ方を変えずに済む。管理者権限はインストールの 1 回だけで、Win32-OpenSSH の `ssh-agent` と同じ負担に収まる。B より権限が小さく、C よりパスワードの管理が要らない。

利用者に影響する点は、次のとおり決めた。

- インストールに管理者権限を求める（インストールの 1 回だけ）
- 管理者権限の無い端末のために、今の利用者のユーザーで動くエージェントを user モードとして残す（7）
- 解錠は、新しいノンスへの Windows Hello の署名をサービスが確かめる形に変え、既存の利用者は `serk agent migrate` で移す（5、7）
- 承認ダイアログの文面の偽装は、SECURITY.md の「守らないもの」に書く（6）
- 配布の形は、WiX v6 の MSI を正本にし、1 回の昇格で MSI と `serk-win-agent.exe enroll --setup`（`%ProgramFiles%\serk` に置いたもの）を続けて流す `serk-setup.exe`（MSI を埋め込む）を入口にする（#47、#44）。コード署名は、公開して最初のリリースを出したあとに申し込む（#51）。winget は、署名つきの最初のリリースのあとにする

### 1. 構成

```text
WSL2 の serk ─stdin/stdout─▶ serk-wsl-bridge.exe（利用者）─Named Pipe─▶ serk-agent サービス（NT SERVICE\serk-agent）
                                   │                                         │ 鍵・解錠状態・ポリシー・封印した鍵
                                   └─起動─▶ serk-approver.exe（利用者）─▶ Windows Hello で署名
```

- **`serk-agent` サービス**：今の `engine`・`policy`・`sealed`・`service` を動かす。データは `%ProgramData%\serk\agent\<利用者の SID>\`
- **データのフォルダの作り方と確かめ方**：`%ProgramData%` には標準ユーザーもフォルダを作れるので、同じユーザーのコードが `%ProgramData%\serk\` を先に作っておけば、所有者として DACL を書き換えられる。そこで次のようにする
  - インストーラー（昇格）が `%ProgramData%\serk\` と `agent\` を作るとき、所有者を `BA` か `SY`（作るプロセスのトークンの既定の所有者。MSI のカスタムアクションは SYSTEM で動く）にし、継承を切った明示の DACL（サービスの SID・`SY`・`BA` だけ）を付ける。利用者の SID ごとのフォルダはサービスが作り、所有者をサービスの SID にする
  - 既にあるパスを使うとき（インストーラーとサービスの起動のたび）は、`%ProgramData%\serk\` から利用者ごとのフォルダまでの各段について、所有者がサービスの SID・`SY`・`BA`・`TrustedInstaller` のどれかであること、DACL がそれ以外に書き込み・`WRITE_DAC`・`WRITE_OWNER`・削除を与えていないこと、リパースポイント（ジャンクション・シンボリックリンク）でないことを確かめる。どれかが違えば、インストーラーは止まり、サービスは起動しない（中身は消さず、管理者に知らせる）
  - フォルダの中のファイルは `FILE_FLAG_OPEN_REPARSE_POINT` で開き、リパースポイントなら使わない
- **パイプ**：名前は 1 つ（`\\.\pipe\serk-agent`）にし、接続ごとに `GetNamedPipeClientProcessId` と `ImpersonateNamedPipeClient` で相手のユーザーの SID を取り、SID ごとに状態を分ける（1 台を複数の Windows ユーザーで使う場合のため）。DACL は、サービスの SID に `GA`、`SY` に `GA`、`AU`（認証済みのユーザー）に `FILE_CREATE_PIPE_INSTANCE` を除いた読み書き（`ssh-agent` と同じ `0x12019b`）。`PIPE_REJECT_REMOTE_CLIENTS` と `FILE_FLAG_FIRST_PIPE_INSTANCE` は今のまま
- **自動起動**：サービスは自動起動にし、利用者のログオンより前にパイプを作る。止まっているあいだに利用者がパイプの名前を先に取っても、ブリッジの照合で弾かれ、起きるのはサービスが起動できないこと（サービス拒否）だけになる
- **配置**：サービス、ブリッジ、承認ヘルパーは `Program Files\serk\` に置く。利用者が書き換えられる場所に置くと、同じユーザーのコードがブリッジを差し替え、正規の CLI が送る鍵を受け取れる。同じフォルダに、WebView2 のローダー（`WebView2Loader.dll`。承認と解錠の画面、#67）と第三者ライセンスの一覧（`THIRD-PARTY-NOTICES.txt`）も置く。どの実行ファイルもローダーを import せず、エージェントとヘルパーが画面を出すときだけ、自分の実行ファイルと同じフォルダから絶対パスで読み込む（サービスのプロセスは画面を出さないので読み込まない）。インストーラーの確かめ（`installer prepare`・`verify`）は、この 5 つのほかのファイルを断る

### 2. ブリッジの照合（G3）

- **サービスモードかどうかの判定**：WSL の CLI は、管理者だけが書ける情報で判定する。具体的には、サービスの登録（`HKLM\SYSTEM\CurrentControlSet\Services\serk-agent` の `ImagePath`）を、Windows のシステムのフォルダの `sc.exe`（`sc.exe qc serk-agent`）で SCM から読む。`sc.exe` が「サービスが無い」（エラー 1060）と答え、`reg.exe` でもサービスのキーが無いときだけ登録されていないとみなし、ほかの失敗では判定できないとして断る。`%ProgramFiles%` などの環境変数、`SERK_AGENT_BRIDGE`、ファイルの有無では判定しない（同じユーザーのコードが変えられるため）
- **起動するブリッジ**：サービスが登録されていれば、`ImagePath` と同じフォルダの `serk-wsl-bridge.exe` だけを起動する。そのブリッジが無い、起動できない、パイプが無い、所有者の照合に失敗した、のどれでも断り、user モードには切り替えない。`SERK_AGENT_BRIDGE` の指定と、`%LOCALAPPDATA%\serk\bin\` へ写したブリッジ（今の `install_bridge`）は、サービスが登録されていないとき（user モード）だけ使う。サービスが登録されているのに `SERK_AGENT_BRIDGE` が指定されていれば、指定を無視したことを知らせる。インストーラーは `%ProgramFiles%\serk\` の DACL を、利用者が書き込めない既定（`SY`・`BA`・`TrustedInstaller` が書け、`BU` は読み取りと実行だけ）のままにする。利用者が書き換えられる場所のブリッジを起動すると、同じユーザーのコードが差し替えたブリッジに、正規の CLI が鍵を渡してしまうため
- **ブリッジ自身の確かめ**：ブリッジは、自分の実行ファイルのパスが SCM（`QueryServiceConfigW`）から得たサービスのフォルダと同じであることを確かめてから接続する
- **承認ヘルパー**：ブリッジは、自分と同じ `%ProgramFiles%\serk\` にある `serk-approver.exe` だけを起動する
- **パイプの開き方**：サービスのパイプは、`FILE_GENERIC_READ`（所有者の取得に要る `READ_CONTROL` を含む）と `FILE_WRITE_DATA` だけを求めて開く。`SECURITY_IDENTIFICATION` は今のまま付け、サービスには相手の識別だけを許す
  - 今の `connect` の読み書き（`GENERIC_READ | GENERIC_WRITE`）でも、1 の DACL で開ける（#39 の 4-5）。クライアントの側から既にあるパイプを開くときは、名前付きパイプのファイルシステムが、求めた権利から `FILE_CREATE_PIPE_INSTANCE`（`FILE_APPEND_DATA` と同じ値 `0x4`）を外して照合するため。Microsoft の文書はこの扱いを書いていない（[Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) は、サーバーの側でインスタンスを作るときに `FILE_CREATE_PIPE_INSTANCE` を求めることだけを書く）。根拠は、#39 の実機の結果、NPFS を作り直した ReactOS のソース（`drivers/filesystems/npfs/create.c` の、クライアントの側の `SeAccessCheck` が `DesiredAccess & ~4`、サーバーの側が `DesiredAccess | 4`）、Win32-OpenSSH のクライアントが同じ DACL（`0x12019b`）の `ssh-agent` のパイプを `GENERIC_READ | GENERIC_WRITE` で開いていること（[fileio.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/fileio.c) の `fileio_connect`）
  - それでも個別の権利で開くのは、要らない権利を求めないため（`FILE_WRITE_ATTRIBUTES`・`FILE_WRITE_EA` は使わない）と、文書に無い扱いに頼らないため。`GENERIC_WRITE` で開いても、利用者が同じ名前のインスタンスを作れないこと（3-3）は変わらない。インスタンスを作る側の照合は `FILE_CREATE_PIPE_INSTANCE` を求め、1 の DACL は `AU` にこれを与えないため
- 接続したら、何も送る前に、`GetSecurityInfo` でパイプの所有者を取り、`LookupAccountNameW("NT SERVICE\serk-agent")` で引いた SID と一致することを確かめる。一致しなければ、何も書かずに閉じる（今の `owner_is_current_user` を置き換える）
- 応答の `ping` に、サービスの版と、どちらの動き方（サービスか利用者のユーザーか。下の 7）かを入れ、CLI が表示できるようにする

### 3. 承認（Windows Hello）

- サービスはセッション 0 で動くので、Windows Hello のダイアログを出せず、利用者の `KeyCredentialManager` の鍵も使えない。#39 の実機で、サービスの中の `KeyCredentialManager::IsSupportedAsync` は `false` を返した
- **承認の画面は、承認ヘルパーだけが出す。** 仮想アカウントのサービスは、利用者のセッションに画面を出せない（#39 の 8-2。サービスからの `WTSSendMessageW` は `0x80070005`、アクセス拒否）。サービスの側から画面を出す経路は設けない。ヘルパーは、#61 で作った確認のウィンドウ（`crates/serk-win-agent/src/win/confirm.rs`。何の承認か・対象・操作・申告・接続元と、許可の範囲のボタンを出し、ボタンを押したあとにそのウィンドウを親にして Windows Hello を開く）を使う。配る実行ファイルでは、確認のウィンドウの中身を WebView2 で描く（#67。`win/confirm_webview.rs`）。窓・前に出す仕組み・時間切れと、承認・拒否の判断は Rust の側に置き、画面からは押したボタンの種類（とガードの世代）だけを受ける。署名の対象（正規化した要求と `choice`）も Rust の側だけで組み立て、検証はサービスがする。ほかのアプリに打ったキーで押されないための入力ガード（#88）は、Rust の側と画面の側で分けて持つ：出た直後・前面になった直後の時間とガードの世代は Rust が見て、世代の違う・ガードの中の選択を捨てる。どのキーがいつ押されたか（ガードの中で押し始めたキー、押し続けたキーのリピート、押し始めたボタンからフォーカスが外れたキー）は画面の側（`web/src/approval/keys.ts`）が見て捨てる。TaskDialog ではどちらも Rust の側（メッセージのフック）が見る。入力ガードは打ち間違いを防ぐためのもので、守り（署名の対象と範囲。6）とは分けて考える。WebView2 が使えない・本人確認を始める前に使えなくなったときは、TaskDialog の確認のウィンドウに戻す（ADR 0002 の 4）。利用者がヘルパーの画面を偽の画面と見分けられることには頼らない（6）
- 高機密の Vault の操作、解錠、ポリシーの変更では、サービスは承認の要求（利用者の SID、操作、Vault・アイテムの ID、`grant_secs`、ノンス、期限）を作り、その正規化した表現を応答で返す。ブリッジは `serk-approver.exe` を起動して要求を渡す。ヘルパーは内容をダイアログに出し、Windows Hello の鍵（`serk-approval-v1`）で要求の SHA-256 に署名させる。署名の対象は、サービスが実行する内容をすべて含む正規化した要求とし、サービスは署名を確かめたあと、署名の対象に書かれた値だけで実行する（署名と一緒に送られた、署名の対象に無い値は使わない）。ブリッジは署名を応答に添えて CLI に返し、CLI が署名を付けて同じ要求を送り直す。サービスは登録済みの公開鍵で署名を確かめてから実行する
- **利用者が選んだ許可の範囲**：要求に時間付きの許可を含めてよいときは、サービスは提示する選択肢（例：`once`、`grant:900`。秒数は `max_grant_secs` と解錠の期限で切り詰めた値）を要求に入れる。ヘルパーは選択肢をダイアログに出し、利用者が選んだもの（`choice`）を、要求の SHA-256 と一緒に署名させる（署名の対象は、正規化した要求と `choice` を合わせたもの）。サービスは、`choice` が提示した選択肢のどれかと完全に一致するときだけ受け付け、その範囲で許可を作る。選択肢に無い値、秒数の書き換えは断る。利用者が［キャンセル］を選んだら、ヘルパーは署名させずに `denied` を返す
- **高機密の Vault の選択肢（サービスモード）**：高機密の Vault（`require_prompt_every_time: true`）の要求では、サービスは既定で `once` だけを提示し、確認のウィンドウには［今回のみ承認］［拒否］だけが出る。ポリシーでその Vault に時間付きの許可を許したとき（Vault ごとの設定 `allow_timed_grant: true`）だけ、`grant:<秒数>` も提示し、［N 分間承認］が出る。秒数の上限は、ほかの Vault と同じく `max_grant_secs` と解錠の期限で切り詰めた値。許す設定はポリシーの一部なので、変えるには 4 のポリシーの承認（Windows Hello の署名）を通る。高機密でない Vault の選択肢は今のまま。user モードも今のまま（`allow_timed_grant` は見ず、`max_grant_secs` の範囲で高機密の Vault にも時間付きの許可を出す）。理由は 6 の「時間付きの許可の範囲」
- **ロックとの競合**：サービスは承認の要求を出すとき、その利用者のロックの世代番号（今の `lock_epoch`）を要求に入れて控える。`lock` を受けたら、その利用者の保留中の要求（解錠と、鍵を使う操作の両方）をすべて無効にする。署名を受け取ったときも、控えた世代番号が今の世代番号と一致することを確かめ、違えば `locked` を返す。今の `unlock` が、ダイアログのあいだに `lock` が来たら取りやめる動き（`crates/serk-win-agent/src/service.rs` の `lock_epoch` の照合）を、新しいプロトコルでも保つ
- ノンスは 1 回だけ使え、期限（例：2 分）を過ぎたら断る。同じ署名の使い回しはできない
- **公開鍵の初回登録は、管理者が認可した SID と鍵に限る**：パイプの `AU` から届く登録の要求は受け付けない。同じユーザーのコードが、自分で作ったソフトウェアの鍵を先に登録すると、以後の承認を自分で出せてしまうため
  - **利用者が自分のアカウントで昇格できるとき（既定）**：`serk-agent enroll` を昇格して流す。昇格したプロセスが、その利用者の `KeyCredentialManager` で鍵 `serk-approval-v1` を自分で作り（既にあれば `OpenAsync` で開いて、作り直すかを聞く）、SID と公開鍵をサービスのフォルダの `enrollment.json` に書く。鍵の出所は「昇格したプロセスが自分で作った」ことで担保する。昇格には UAC の確認が要り、昇格していない同じユーザーのコードは、サービスのフォルダに書けない
  - **管理者が別のアカウントのとき（標準ユーザーの端末）**：昇格したプロセスは管理者のアカウントで動くので、利用者の Windows Hello の鍵を作れず、利用者のセッションで作った鍵がその利用者のものだとも確かめられない（attestation が示すのは TPM の中の Windows Hello の鍵であることで、どの利用者の鍵かではない。利用者のセッションに出した鍵の指紋は、同じユーザーのコードが偽れる）。そこで、この端末の利用者は、サービスモードに登録しない。SID と公開鍵の結び付きを管理者かサービスが確かめる手段が見つかったときに、この経路を足す（#39 では、管理者が別のアカウントの端末が無く、確かめていない）。それまでは user モードで使い、`serk agent status` にその理由を出す
  - **attestation は確かめない**：既定の経路では、昇格したプロセスが利用者自身（同じ SID）として鍵を作るので、SID と鍵の結び付きはそのプロセスが担保する。鍵が TPM の中にあることは、登録を認めるかどうかに使わない。そこで、attestation は取らず、`enrollment.json` にも `serk agent status` にも出さない。#39 の実機で、attestation の証明書の並び（末端 → TPM の製造元の中間 → Microsoft TPM Root Certificate Authority 2014）は、Windows の信頼する証明書につながらなかった（`CERT_TRUST_IS_UNTRUSTED_ROOT`）。確かめるには、serk がこのルートの証明書を持って照合し、さらに TPM の構造（`TPMS_ATTEST`）の署名と、その中の鍵の名前が登録する公開鍵と一致することを確かめる処理を書く必要がある。それでも分かるのは「この TPM の中の鍵」であって、どの Windows ユーザーの鍵かではない（標準ユーザーの端末の経路の助けにならない）。確かめずに結果だけを出すと、利用者が確かめた結果と読み違えるので、出さない。鍵の出所を判断に使う経路を足すときに、照合の方法とあわせて決め直す
  - **登録し直す**：利用者が自分のアカウントで昇格した `serk-agent enroll --recreate`（インストーラーからは `--setup`）で、鍵を作り直して `enrollment.json` を書き直す。初回の登録と同じく、鍵の出所は昇格したプロセスが自分で作ったことで担保し、昇格には UAC の確認が要る。前の鍵の署名は求めない（鍵を消したあとの入れ直しでは、前の鍵が無い）。封印した鍵とポリシーは残す。昇格できる人は管理者として範囲の外にいて、同じユーザーのコードは、もともと承認の鍵に直接署名を頼める（6）ので、鍵を作り直させても、それ以上のことはできない。別の Windows ユーザーの登録を消す道具（`reset-user`）は作らず、管理者がサービスを止めてその利用者のフォルダを消す手順を README に書く

### 4. ポリシー（G2）

- ポリシーはサービスのフォルダに置き、利用者は直接書けない。変更は 2 回の往復で行う。1 回目の `set_policy` でポリシーの本文を送ると、サービスは本文を解釈して要約を作り、ノンスに結び付けて本文を保持したうえで、承認の要求（利用者の SID、本文の SHA-256、新しい版番号（今の版 + 1）、要約、ノンス、期限）を返す。2 回目に署名を送ると、サービスは署名を確かめ、保持していた本文の SHA-256 と版番号が署名の対象と一致するときだけ適用する。2 回目に本文が送られてきても使わない。版番号は、今の版より大きいときだけ受け付ける。前に承認した `set_policy` の要求をそのまま送り直しても、ノンスと版番号で断る
- 今の `policy.mac`（アンロック鍵で作る MAC）は、ファイルを利用者が書けなくなるので要らなくなる。多層防御として残すかは実装の段で決める
- 承認ダイアログには、ポリシーの要約を今と同じ規則（承認を省く Vault を全件、20 件まで）で出す。あわせて、時間付きの許可を許した高機密の Vault（`allow_timed_grant: true`）を全件出す。利用者が、偽の画面に応じたときに漏れる範囲を広げる設定であることを、承認の画面で確かめられるようにするため

- 高機密の印の反映（`set_policy_from_marks`、#236）は、サービスが現行ポリシーから対象 Vault の都度承認を有効にし、時間付きの許可を無効にする。元の版、次の版、変更後の本文のダイジェスト、対象の鍵の ID の一覧を署名に結び付け、承認時にも同じ条件であることを確かめる（鍵の値は署名に入れず、値の食い違いは承認のあとにもう一度確かめる）。応答には適用結果と版番号を返す。対象は、パスワードで預けた鍵（`:v:`）、WebUI から預けた鍵（`:w:`）、Windows Hello で作った鍵（`:c:`）の Vault（#364）。今の世代の鍵を預かっていないとき、鍵の値が食い違うとき、同じ ID の Vault が別のアカウントにもあるとき、今の世代の鍵を復元できないときは断り、Vault の ID と理由を返す。印は CLI の申告で、サービスは確かめない。この要求でできるのは、毎回の承認を付け、時間付きの許可を外すことだけなので、偽の申告でも守りは弱くならない

### 5. 鍵の保管（G1・G2）

- アンロック鍵は、サービスのアカウントの DPAPI（`CryptProtectData`、`CRYPTPROTECT_LOCAL_MACHINE` を付けない）で守り、サービスのフォルダに置く。`CRYPTPROTECT_LOCAL_MACHINE` を付けると同じ端末のどのユーザーでも復号できるので使わない。仮想アカウントで `CryptProtectData` と `CryptUnprotectData` が使えることは、#39 の実機で確かめた（サービスのプロファイルは `%SystemRoot%\ServiceProfiles\<サービス名>`）
- 解錠は、3 の承認で新しいノンスへの署名を確かめてから、アンロック鍵を DPAPI で取り出す。今の「固定のチャレンジへの署名を DPAPI のエントロピーにする」作りはやめる（署名が決まった値になるので、1 回の本人の操作で得た署名を攻撃コードが取っておけば、後から何度でも使えるため。サービスの形では、DPAPI の暗号文に利用者が触れられないことが守りになる）
- サービスのクラッシュダンプ（Windows Error Reporting）が、利用者の読める場所に出ないことを確かめる

### 6. 残る弱みと、利用者への説明

- **承認ダイアログの文面の偽装**：同じユーザーのコードは、「開発の Vault の読み取り」と見せながら、本番の Vault の要求に署名させられる。経路は 2 つある
  - ヘルパーを差し替えるか、確認のウィンドウに似せた画面を出す
  - ヘルパーを通さずに、承認の鍵（`serk-approval-v1`）へ直接署名を頼む。`KeyCredentialManager` の鍵は、同じユーザーのどのプロセスからも開いて署名を頼める（#39 の 5-4〜5-6）。Windows Hello のダイアログには署名の対象が出ず、`RequestSignAsync` には文面を渡す引数も無いので、利用者は Windows Hello の画面でも見分けられない
- **利用者が serk の画面だと見分けられることには頼らない。** ヘルパーも偽の画面も、同じユーザー・同じデスクトップで動くので、タイトル・アイコン・前面に出ること・タスクバーのボタンは真似られる（#39 の 8-1 で、道具が出した偽の画面は前に出て、［はい］が押された）。利用者のユーザーで作る別のデスクトップ（`CreateDesktop`・`SwitchDesktop`）も、同じユーザーのコードが作って切り替えられる
- **サービスの側から画面を出す形は採らない。** 仮想アカウントのサービスは画面を出せない（3）。出せる権限（LocalSystem で利用者のセッションにプロセスを作る、`WTSSendMessageW` を呼ぶ）を足しても、上の 2 つ目の経路があるので、承認に「サービスの画面での操作」を必須にしないかぎり偽装は防げない。必須にしても、見た目を真似た画面や、本物の画面の上に重ねた画面は防げない。そのために B で避けた SYSTEM の権限を持ち込むことはしない
- **守りは、署名の対象と範囲で置く。** 署名は、正規化した 1 つの要求（利用者の SID、操作、Vault・アイテムの ID、`choice`、ノンス、期限、ロックの世代番号）にしか効かない（3）。偽の画面に 1 回応じても、漏れるのはその要求の範囲に限られる。ただし時間付きの許可（`grant_secs`）を選ばされたときは、その Vault・操作の要求が、その秒数のあいだ別の接続からも本人の操作なしで通る（ADR 0004 の 2 と同じ）。WSL の `serk` はコマンドごとにブリッジを起動して新しい接続になるので、許可を接続ごとに限ることはできない
- **時間付きの許可の範囲（#68 の判断）**：サービスモードでは、高機密の Vault に既定で時間付きの許可を出さず、ポリシーで Vault ごとに許したときだけ出す（3 の「高機密の Vault の選択肢」）。偽の画面に 1 回応じたときに漏れる範囲を、ふだんは 1 件の要求に絞り、本番の Vault をまとめて読む日だけ、利用者がポリシーの承認を通して広げられるようにするため。高機密の Vault に時間付きの許可を一律に出さない案は、AI エージェントが本番の Vault を続けて読む作業で 1 回ごとに Windows Hello が要るので採らなかった。一律に出す（今の user モードと同じ）案は、偽の画面で 1 回選ばされると本番の Vault が N 分間読めるので採らなかった
- この経路と、時間付きの許可のあいだの例外は、SECURITY.md の「守らないもの」に書いたまま残す（#39 で、サービスの側から防ぐ手段は無いと分かったため、外さない）
- **ロック中の鍵の削除**：同じユーザーのコードは、ロック中に高機密の Vault の封印した鍵を消せる（`forget_keys`。値は読めない。起きるのは預け直しが要る状態になること）。ログアウトのたびに Windows Hello を求める手間に見合わないので、署名を求めない（#40）
- **WSL 側**：WSL の中の CLI は利用者のユーザーで動く。ログインと新しい Vault の鍵を預けるあいだ、Master Key と Secret Key が CLI のプロセスのメモリに入ることは ADR 0004 と変わらない
- **管理者**：管理者はサービスのメモリもフォルダも読める。範囲の外とする
- **WebView2 の実行環境のプロセス（#67）**：承認ヘルパーと user モードのエージェントは、確認の窓を出すときに、利用者のユーザーで動く WebView2 の実行環境のプロセス（`msedgewebview2.exe`）を起動する。確認の文面（Vault・アイテム・申告の名前。申告は復号した値のことがある）は、描画のプロセスのメモリに入り、そこでは消去できない。プロセスが落ちたときのクラッシュダンプにも入り得る。どちらも利用者のユーザーで動くので、同じユーザーのコードからは守らないという上の範囲に入り、守りの考え方は変わらない。今の TaskDialog でも、文面は serk のプロセスのメモリとそのダンプに入る。広がりを抑えるため、次をする
  - 画面は InPrivate で作り、キャッシュ・Cookie・ストレージをディスクに書かない。外の物を読まない（ADR 0002 の 4）
  - クラッシュのデータを Microsoft に送らせない（環境のオプション `IsCustomCrashReportingEnabled`）。ディスクに書くことを止める API は無いので、確認の窓を閉じたあとに、ダンプのフォルダ（`FailureReportFolderPath`）の中身を消す。消すのは、そのフォルダが serk の WebView2 のユーザーデータのフォルダ（`%LOCALAPPDATA%\serk\webview2`）の下にあるときだけで、消せないファイル（使用中など）があっても確認は続ける。**消すことは保証しない。** 消せなかったダンプには、確認の文面が残り得る（次に確認の窓を閉じたときに、また消す）。文書化されていないブラウザの引数（`--disable-breakpad` など）は、効くかの保証が無いので使わない
  - ローダーは実行ファイルと同じフォルダからだけ読み込む。`Program Files\serk\` は管理者だけが書ける。MSI を使わない user モードで利用者が書けるフォルダに置いたときは、同じユーザーのコードが差し替えられるが、user モードはもともと同じユーザーのコードから守らない

### 7. 移行（今の同じユーザーで動くエージェントから）

- **2 つの動き方を残す**：管理者権限の無い端末では、今の利用者のユーザーで動くエージェントを「user モード」として残す。どちらで動くかは、WSL の CLI がサービスの登録（2）で決める。登録されていればサービスモードで、`ImagePath` と同じフォルダのブリッジがサービスのパイプを開き、所有者の照合が通ればそちらを使う。照合の通ったサービスが「この SID は登録されていない」（3 の標準ユーザーの端末など）と応答したときだけ、CLI は user モードに切り替える。この応答は正規のサービスからのものなので、切り替えても偽のエージェントの経路は開かない。無ければ user モードで、今のブリッジの選び方のまま今のパイプ（`serk-agent-<利用者の SID>`）につなぎ、CLI は「同じユーザーのコードから守られていない」ことを `serk agent status` で出す。サービスモードでは、照合に失敗したとき（パイプはあるが所有者が違う）も、サービスが止まっていてパイプが無いときも、user モードに落とさずに断る（落とすと、同じユーザーのコードが user モードのパイプで待ち受けて鍵を受け取れるため）
- **データの引っ越し**：インストーラーと `enroll` のあと、利用者が `serk agent migrate` を流す。CLI は、user モードのエージェントのポリシー（`policy.json`）を読み、サービスにまだポリシーが無ければ（`status` の `policy_present`。`enroll --policy` で置いたものも、あるとみなす）`set_policy` で送る。鍵は、`serk unlock --rekey` と同じく、CLI がマスターパスワードと Secret Key から作り直してサービスに `store_key`（`persist: true`）で預け、Secret Key と Vault の名前の一覧をサービスの端末鍵で封印し直す。Secret Key は、user モードのエージェントの端末鍵で今までの `decrypt` を使って戻し、戻せなければ利用者に聞く。user モードのエージェントから Vault 鍵を取り出す API は作らない。移し終えたら、user モードのエージェントから、このアカウントの鍵（`<識別子>:` で始まる鍵）を `forget_keys` で消し、`account.json` の `agent.user_mode_keys` を `false` にする。消せなかったときは、あとから `serk agent forget --user-mode` で消す
- **移行元の確かめ**：CLI は、サービスの登録から作ったサービスモードの接続（2 と同じブリッジの確かめ。所有者が `NT SERVICE\serk-agent` の SID であること）で `ping` し、サービスがこの利用者を登録していると答えたときだけ進む。移行のあいだは、サービスが `not_enrolled` を返しても user モードに切り替えない。確かめに失敗したら（サービスが止まっていてパイプが無いときを含む）、鍵もポリシーも送らずに止まる。ポリシーのファイルの形と、作り直した鍵（キャッシュの鍵と照らす）は、サービスに何かを送る前に確かめる。user モードの鍵は、サービスで封印し直した Secret Key をサービスで戻して一致を確かめ、サービスの `status` で鍵の数を確かめたあとにだけ消す。それより前に失敗したら、user モードの鍵も `account.json` も変えない
- **ロールバック**：サービスをアンインストールすると、ブリッジは user モードに戻る。サービスのフォルダの鍵は戻さないので、利用者はログインし直して鍵を預け直す

### 8. 実装の段取り（Issue の分け方）

1. **調査（#39、済み）**：Windows 11 26H2 の実機で確かめた。前提どおりだったのは、仮想アカウントのサービスで `CryptProtectData` が使えること、サービスのプロセスを利用者が `PROCESS_VM_READ` などで開けないこと、サービスのパイプの所有者がサービスの SID になること、利用者が同じ名前のインスタンスを作れないこと、`FILE_GENERIC_READ` と `FILE_WRITE_DATA` だけで開いたパイプで送受信と所有者の取得ができること、昇格したプロセスから利用者の `KeyCredentialManager` の鍵を作れ、昇格していないプロセスがその鍵で署名できること。前提と違ったのは 3 つで、この ADR を改訂した（末尾の「改訂の記録」）。標準ユーザーの端末で SID と公開鍵の結び付きを確かめる手段は、確かめていない（3）
2. **サービスの本体**：`serk-win-agent` にサービスとして動く入口（`service_main`）を足し、データのフォルダと SID ごとの状態の分け方を入れる。`Platform` トレイトの Windows Hello の呼び出しを、署名の検証に置き換える。そのために、サービスの側のプロトコル v2（`"v":2`）もここで入れる。承認の要求（正規化した要求とノンス）を返すこと、署名つきで送り直された要求を確かめること（登録した公開鍵での署名の検証、ノンスの使い捨てと期限、`choice` が提示した選択肢にあること、ロックの世代番号の照合、送り直された要求の中身が承認の要求と一致すること）。高機密の Vault には、段取り 5 の `allow_timed_grant` ができるまで今回のみの許可だけを提示する。あわせて、昇格した `serk-agent enroll`（鍵を作り `enrollment.json` を書く）、開発用のサービスの登録と削除、承認ヘルパーとブリッジの代わりに署名して流れを確かめる自己テストも入れ、段取り 3・4 の前に実機で確かめられるようにする。user モードは変えない
3. **承認ヘルパー**：`serk-approver.exe` と、承認の要求・署名の受け渡し（ブリッジがヘルパーを起動して要求を渡し、CLI が署名を付けて送り直す）。要求の形と署名の対象は段取り 2 で決めたものに合わせる。画面は #61 の確認のウィンドウ（`win/confirm.rs`）を使い、提示された選択肢から利用者が選んだ許可の範囲（`choice`）を署名させる
4. **ブリッジと WSL 側の CLI**：サービスの登録（`HKLM` の `ImagePath`）でのモードの判定、`ImagePath` と同じフォルダのブリッジだけを使う選び方（`install_bridge` と `SERK_AGENT_BRIDGE` を user モードに限る）、個別のアクセス権でパイプを開くこと、所有者の照合、ブリッジ自身のパスの確かめ、同じフォルダのヘルパーの起動。サービスが登録されていれば、どの失敗でも user モードに切り替えない
5. **ポリシーの変更**：`set_policy` と版番号。Vault ごとの `allow_timed_grant` と、その要約の表示
6. **インストーラー**：配布の形（MSI か winget か、コード署名）と、インストールの流れ。サービスの登録（`sc.exe create serk-agent obj= "NT SERVICE\serk-agent"` に当たる処理）、`%ProgramData%\serk\` の作成（所有者と明示の DACL）と既にあるパスの所有者・DACL・リパースポイントの確かめ、`serk-agent enroll` の処理は段取り 2 で作ったものを呼ぶ。ここで足すのは、`Program Files` に置いたあとの DACL の確かめ、アップグレード、アンインストールの片付け、インストールの最後に昇格した `enroll` を流すこと、登録し直し（昇格した `enroll --recreate`。3）
7. **移行**：`serk agent migrate` と `serk agent forget --user-mode`（移行元でもパイプの所有者を確かめ、失敗したら何も送らず、user モードのデータも消さない）
8. **文書**：ADR 0004 の「守る範囲と既知の限界」と SECURITY.md の書き換え

## 却下した案

- **B. LocalSystem のサービス**：G1〜G3 は満たすが、serk のサービスは SYSTEM の権限を要しない。脆弱性があったときの影響を小さくするため、仮想アカウント（A）を選ぶ
- **C. 別の Windows ユーザー**：A と同じ守りに、ユーザーの作成とパスワードの管理が加わるだけなので却下
- **D. 同じユーザーで昇格**：UAC は security boundary ではなく、利用者が管理者であることも前提になるため却下
- **E. VBS enclave だけ**：G2・G3 を満たさず、本番の署名に Trusted Signing が要るため、単独では却下。A の上に重ねる候補として残す
- **F. Windows Hello の鍵の性質だけ**：G1〜G3 のどれも満たさないため却下

## 改訂の記録

### 2026-12-09：#39 の実機の結果に合わせる（#68）

| 崩れた前提 | #39 の結果 | 変えた決定 |
|---|---|---|
| サービスの側から承認の文面を出せば、偽の画面と見分けられるかもしれない | 8-2：仮想アカウントのサービスからの `WTSSendMessageW` はアクセス拒否 | 3 に「承認の画面はヘルパーだけが出す」を足した。6 を、見分けに頼らず、署名の対象と範囲で守る形に書き直した。サービスに画面を出す権限を足しても、同じユーザーのコードが承認の鍵へ直接署名を頼めるので防げないと書いた |
| 1 のパイプの DACL では、`GENERIC_WRITE` で開くとアクセス拒否になる | 4-5：`GENERIC_READ \| GENERIC_WRITE` でも開けた | 2 の「パイプの開き方」の理由を直した。クライアントの側の照合は `FILE_CREATE_PIPE_INSTANCE` を外して行われる。個別の権利で開く決定は変えない |
| attestation が取れれば、確かめた結果として残せる | 6-4：証明書の並びのルート（Microsoft TPM Root Certificate Authority 2014）が Windows の信頼する証明書に無い | 3 の「鍵の出所を確かめられないとき」を「attestation は確かめない」に変えた。登録の判断に使わないので、取らず、出さない |

あわせて、#68 の判断で、サービスモードの高機密の Vault に時間付きの許可を出すのは、ポリシーで Vault ごとに許したときだけにした（3 の「高機密の Vault の選択肢」、4、6 の「時間付きの許可の範囲」）。

前提どおりだった項目は、該当する箇所に #39 で確かめたことを書き足した（A の G1・G3、3 のサービスの中の `KeyCredentialManager`、5 の DPAPI、8 の 1）。

### 2026-12-09：段取りの境目を動かす（#40）

段取り 2（#40）の設計で、サービスの中で署名を確かめるには、承認の要求を返して署名つきで受け直す往復（プロトコル v2）が要ると分かった。段取り 3 に置いたままだと、段取り 2 のサービスは解錠もできず、段取り 2 だけで実機を確かめられない。そこで、8 の 2・3・6 を次のように変えた。決定の 1〜7 は変えていない。

| 段取り | 移したもの |
|---|---|
| 2 サービスの本体 | 段取り 3 から、サービスの側のプロトコル v2（承認の要求の発行、署名の検証、`choice` とロックの世代番号の照合）。段取り 6 から、`serk-agent enroll` と、サービスの登録・フォルダの作成と確かめの処理。開発用の自己テストを足した |
| 3 承認ヘルパー | ヘルパーの画面と署名、ブリッジと CLI での受け渡しだけにした |
| 6 インストーラー | 配布の形と、インストールの流れ（段取り 2 の処理を呼ぶ）、アップグレード、アンインストール、登録し直しにした |

### 2026-12-09：送り直すのは CLI（#41）

3 の本文は「ブリッジが署名を付けて要求を送り直す」、8 の 3 は「CLI が署名を付けて送り直す」と書いていた。#41 で 8 の 3 に合わせ、3 の本文を直した。ブリッジは要求の行（Vault 鍵や平文が載る）を書き換えずに中継するだけにし、ヘルパーの署名は `approval_required` の応答に添えて CLI に返す。

### 2026-12-09：登録を読む道具を `sc.exe` にする（#42）

2 の「サービスモードかどうかの判定」は `reg.exe` で読むとしていた。`reg.exe query` は、キーが無いときも、ほかの理由で読めないときも終了コード 1 を返し、理由の文は表示の言語に合わせて訳される（日本語の Windows では Shift_JIS の日本語）。キーが無いことだけを確かに見分けられないので、同じ登録を SCM から読む `sc.exe qc` に変えた。`sc.exe` は、サービスが無いときに終了コード 1060（`ERROR_SERVICE_DOES_NOT_EXIST`）を返し、`ImagePath` を `BINARY_PATH_NAME` の欄（言語によらず英語）に出す。WSL の interop は終了コードを 8 ビットに切り詰める（1060 は 36）ので、ほかのエラーと重なる見込みに備えて、`reg.exe query` でサービスのキーが無いこと（終了コード 1、出力なし）も確かめ、両方が合うときだけ登録されていないとみなす。管理者だけが書ける登録から読むこと、システムのフォルダの実行ファイルを使うことは変えていない。

### 2026-12-09：ポリシーの変更を実装する（#43）

段取り 5 を実装するときに、4 に書いていない次のことを決めた。決定の 1〜7 は変えていない。

- 版番号は、利用者のフォルダの `policy.version`（10 進の数字）に置く。`set_policy` は `policy.version`、`policy.json` の順に書く。間で止まっても版番号が本文より先に進むだけで、版番号は戻らない。読めない `policy.version` を 0 とみなさない（その利用者の要求には `internal` を返す）。書き込みに失敗したときは、ポリシーは差し替えず、版番号だけを進めたものとして扱う（`policy.version` だけを書けたときに、それより小さい版を受け付けないため）
- 2 回目の `set_policy` には、1 回目と同じ本文を付けて送り直す（ほかの承認の往復と同じ形）。サービスは、送り直された本文の SHA-256 と版番号を承認の要求のものと比べ、違えば適用しない。サービスは本文を保持せず、SHA-256 で結び付ける
- `set_policy` は、ロック中でも受け付ける。ポリシーの変更に、アンロック鍵は要らないため（2026-12-18 追記：拡張に出す Vault を増やす変更だけは、ロック中に断るように改めた。末尾の #271 の記録）
- 適用したら、前のポリシーで作った時間付きの許可と、保留中の承認の要求（解錠のものを除く）を捨て、解錠の期限をいまから新しい有効時間までに縮める。前のポリシーで許した時間付きの許可を、新しいポリシーのもとで使わせないため。あわせて解錠の世代を進め、前のポリシーで判定した承認と許可（保留中の承認の要求、判定してから実行するまでの復号・暗号化・鍵の保存・削除）を、解錠の世代の照合で断る（並んで進んだ承認が、捨てたあとに作られても使わせない）。解錠の承認は世代を持たないので、ポリシーを変えても通る
- 時間付きの許可を許した高機密の Vault が 20 件を超えるポリシーは、承認の画面に全件を出せないので受け付けない（承認なしの Vault と同じ規則）

### 2026-12-09：登録し直しの決まりを変える（#44）

インストーラーを作るときに、3 の「登録し直す」と、8 の段取り 6 を改めた。

- 登録し直しに、前の鍵の署名を求めない。昇格した `enroll --recreate`（インストーラーからは `--setup`）で作り直す。アンインストールのあとで利用者が鍵を消してから入れ直すと、前の鍵が無く、署名を求めると入れ直せないため。初回の登録と同じく、昇格したプロセスが自分で鍵を作ることで出所を担保する
- 登録し直しても、封印した鍵とポリシーは消さない。昇格できる人は範囲の外にいて、同じユーザーのコードは承認の鍵に直接署名を頼める（6）ので、消しても守りは増えず、預け直しの手間だけが増えるため
- `serk-agent reset-user <SID>` は作らない。1 台を複数の Windows ユーザーで使う予定が今は無いため。管理者がサービスを止めて利用者のフォルダを消す手順を README に書く

### 2026-12-09：移行の鍵を、CLI が作り直して預ける（#45）

7 の「データの引っ越し」は、user モードのエージェントに「サービスへ直接預ける」コマンドを足し、鍵を CLI に渡さずにエージェントどうしで移すとしていた。#45 で、CLI がマスターパスワードと Secret Key から鍵を作り直して預ける形（`serk unlock --rekey` と同じ）に変えた。

| 前の決定 | 変えた理由 |
|---|---|
| エージェントどうしで鍵を移す | サービスの `store_key` は、承認ヘルパーの署名（3）を求める。user モードのエージェントがサービスに直接預けるには、承認ヘルパーを起動して署名を受け取り、サービスのクライアントとして送り直す処理を、エージェントの側にもう 1 つ作ることになる。user モードのエージェントは同じユーザーのコードから守られていない（この ADR の前提）ので、鍵を中継させても、CLI が預ける場合より守りは強くならない。CLI のメモリに Vault 鍵が入るのは、`serk unlock` で鍵を預けるときと同じ（6 の「WSL 側」） |
| Vault 鍵はエージェントの外に出さない | 変えていない。user モードのエージェントから鍵を取り出す API は作らない。CLI は鍵をサーバの暗号文から作り直す。Secret Key は、今までの解錠と同じく端末鍵の `decrypt` で戻す |
| user モードの `keys.json`・`unlock-key.dpapi`・`policy.mac` を消す | 消すのは、移したアカウントの鍵（`forget_keys`）だけにした。user モードのエージェントは Windows ユーザーごとで、ほかの serk のアカウントの鍵とアンロック鍵を持っていることがあるため。フォルダごとの片付けは、段取り 6 のアンインストールの片付けで扱う |

### 2026-12-09：インストーラーの形と流れを決める（#44）

インストーラー（段取り 6）を作るときに、「決定」の配布の形と、1 のフォルダの所有者の文を改め、本文に書いていない次のことを決めた。

- **配布の形**：#47 で、WiX v6 の MSI を正本にすると決めた。MSI の必須の段に `enroll` は置けない（winget は MSI を silent で流す）ので、1 回の昇格で `msiexec` と `serk-win-agent.exe enroll --setup` を続けて流し、置いたブリッジでサービスにつないで確かめる `serk-setup.exe`（MSI を埋め込む）を入口にする。MSI だけを入れた利用者は、あとで自分のアカウントのまま昇格して `serk-win-agent.exe enroll` を流す（別の管理者の資格情報で昇格すると、その管理者が登録され、利用者は未登録のまま。3 の登録の要件）（この ADR のほかの節の `serk-agent enroll` は、このコマンドを指す）
- **フォルダの DACL は MSI の `LockPermissions`・`MsiLockPermissionsEx` で付けない**：どちらも既にあるフォルダにも DACL を当てるので、同じユーザーのコードが先に作ったフォルダを「直して使う」ことになり、1 の「止まる」と食い違う。代わりに、MSI の SYSTEM のカスタムアクションで 2 つの確かめを流す。ファイルを置く前に `installer prepare` が `%ProgramFiles%\serk` と `%ProgramData%\serk\agent` を作るか確かめ（知らないファイルがある、所有者・DACL・リパースポイントが規則に合わない、MSI の置き場所が `%ProgramFiles%\serk` でない、のどれかなら止まる）、置いたあとサービスを登録して起動する前に `installer verify` が置き場所とファイルの DACL を確かめる（段取り 6 の「置いたあとの DACL の確かめ」）。止まれば MSI は巻き戻す。巻き戻したあとも、`installer prepare` が作った空のフォルダ（`%ProgramFiles%\serk`・`%ProgramData%\serk\agent`）は残る（消す巻き戻しのカスタムアクションは置かない。次のインストールで `installer prepare` が確かめ直す）。アンインストールでは、確定したあと（commit の SYSTEM のカスタムアクション）に `installer cleanup` を流し、`%ProgramFiles%\serk` が空なら消す（確定の前に消すと、途中で巻き戻ったときに MSI がフォルダを継いだ DACL で作り直すため。巻き戻しを無効にするポリシー（`DisableRollback` など）のもとでは commit のカスタムアクションが流れず、空のフォルダが残る。`installer prepare` が作ったフォルダは MSI が作ったものとして扱われず、そのままでは残るため。MSI の `RemoveFolder` は、アンインストールのときに上書きされた `INSTALLFOLDER` を消す先にするので使わず、置き場所を既知のフォルダから求める。#102）。`%ProgramData%\serk` は残す
- **サービスの SID を名前から計算する**：`installer prepare` はサービスを登録する前に流れるので、`LookupAccountName` で仮想アカウントの SID を引けない。仮想アカウントの SID は名前から決まるので、計算で出す（`sc.exe showsid` と同じ値。`serk-win-agent` の `installer::virtual_account_sid`）。ハッシュするのはサービスの名前（`serk-agent`。`NT SERVICE\` は付けない）を大文字にして UTF-16LE にしたもので、その SHA-1 の 20 バイトをリトルエンディアンの 32 ビットの符号なし整数 5 つに分け、10 進で `S-1-5-80-` のあとにハイフンでつなぐ。`installer prepare` は、`LookupAccountName` で名前を引けたとき（アップグレードのときなど）だけ、引いた SID が計算と同じかも確かめる。サービスが登録されているかは判定しない
- **サービスが登録されているかは SCM（`OpenServiceW`）で確かめる**（`serk-win-agent.exe enroll` と、開発用の `selftest delete-keys`）：仮想アカウントの名前は、サービスを消したあとも引けることがある（#44 の実機の片付けで、`sc query` が 1060 を返し、レジストリのキーも無いのに引けた）。名前を引けるかで決めると、消したサービスを登録されているものとして扱う。`enroll` は、登録されていなければ止まる
- **アップグレードは、新しい版を入れてから古い版を外す**（MSI の `afterInstallExecute`）：古い版を先に外すと、そのあいだサービスの登録が無くなり、CLI が「サービスが無い」と見て user モードに切り替える（7）ため。新しい版を入れるあいだは、サービスは止まっているがパイプが無いだけなので、CLI は断るだけで user モードに落ちない
- **#45 の記録の最後の行を改める**：アンインストールは、user モードのデータ（`%LOCALAPPDATA%\serk`）に触らない。MSI は SYSTEM で動き、利用者ごとのフォルダに届かない。フォルダには同じ Windows ユーザーで使うすべての serk のアカウントの鍵があり、移していないアカウントの鍵も消すことになる。消すときは、README の手順で利用者が消す（アカウントごとに `serk agent migrate` してから）
- **1 のフォルダの所有者**：MSI のカスタムアクションは SYSTEM で動くので、`installer prepare` が作るフォルダの所有者は `BA` か `SY` になる。確かめの規則（所有者はサービスの SID・`SY`・`BA`・`TrustedInstaller` のどれか）には合うので、守りは変わらない

### 2026-12-09：承認と解錠の画面の描画を WebView2 にする（#92）

ADR 0002 の「決定」の 4 で、承認と解錠の画面を、WebView2 で WebUI と同じ部品（React・shadcn-m3e）の画面にすると決めた（#67 で作る）。3 の「ヘルパーは確認のウィンドウ（`confirm.rs`）をそのまま使う」は、置き換えるまでの今の形を指す。user モード（7）で常駐エージェント自身が出す同じ確認のウィンドウも、同じ画面に置き換える（2 つのモードで同じ部品を使う）。今の確認のウィンドウは TaskDialog が本文とボタンごと作るので、TaskDialog を、WebView2 を載せる Win32 のホストのウィンドウに置き換える。画面（何の承認か・対象・操作・申告・接続元と、許可の範囲のボタン）は WebView2 で描き、前に出す仕組みと通知（#61・#88）はこのホストのウィンドウで使い直し、Windows Hello の親もこのホストのウィンドウにする。次は変えない。

- サービスモードでは、承認の画面は承認ヘルパーだけが出す（サービスの側から画面を出す経路は設けない）
- 前に出す仕組み（#61・#88）は、今の Win32 のウィンドウのまま使う。ボタンが押されたあとに、そのウィンドウを親にして Windows Hello を開く
- 承認の結果（選んだ `choice`）と Windows Hello の署名は、Rust の側で扱う。画面のファイルは exe に埋め込み、外の物を読まない
- 入力ガード（#88）：ウィンドウが出た直後と、キーボードや切り替えで前面になった直後の短いあいだは、ボタンを受け付けない。ほかのアプリで押し続けていた Enter・Esc・スペースのリピートでも押されない。ほかのアプリに打った Enter で、承認や拒否にならないようにするため
- 既定のボタンは［拒否］にする（Enter で承認しない。承認のボタンは利用者が選んで押す）

### 2026-12-09：WebView2 の確認の窓を実装に合わせる（#67）

#67 の実装（設計は `docs/design/67-webview2-approval.md`）で、上の #92 の記録の置き換えを作った。決定の 1・3・6 を次のように改めた。決定の 2・4・5・7・8 は変えていない。

- 1（配置）：`Program Files\serk\` に `WebView2Loader.dll` と `THIRD-PARTY-NOTICES.txt` を足した。ローダーは動的に読み込み、サービスのプロセスでは読み込まない
- 3（承認）：本文の「確認のウィンドウをそのまま使う」を、「中身を WebView2 で描き、使えなければ TaskDialog に戻す」に改めた（#92 の記録の「置き換えるまでの今の形」が済んだ）。承認・拒否・時間切れ・入力ガードは Rust の側で決め、画面からはボタンの種類だけを受ける。TaskDialog に戻す主なきっかけは、実行環境・ローダー・窓のスレッド（STA）・窓・タイマー・環境・コントローラーを作れない、5 秒で画面の準備ができない、外を読まないための応答を設定できない、最初のページを読めない、ブラウザかメインフレームの描画のプロセスが落ちた・応答しない、画面に文面・ガード（`guard`・`armed`）を送れない（文面の写しのバッファを取り直したときを含む）。網羅は実装（`win/confirm_webview.rs`）にある。本人確認を始めたあとは戻さない。戻したことは、承認ヘルパーの標準エラー（ブリッジは捨てる）と `%LOCALAPPDATA%\serk\confirm-fallback.log` に、文面を書かずに 1 行残す
- 6（残る弱み）：WebView2 の実行環境のプロセスと、確認の文面がそのメモリとクラッシュダンプに入ることを足した。守る範囲は変わらない

### 2026-12-09：ブラウザ拡張の解錠の承認を足す（#112）

ADR 0014 の 6 のつなぐ形を作るときに、サービスモードのプロトコル v2 に `extension_status` と `extension_unlock` を足した。決定の 1〜8 は変えていない。

- `extension_unlock` の承認の要求は、形の名前（`serk-extension-unlock-request/v1`）と署名の区切り（`serk-extension-unlock/v1\n`）を、3 の承認の要求と分けた。承認ヘルパーは形の名前で区切りを選ぶ。鍵をサービスの外（拡張）へ渡す承認なので、ほかの承認の署名を流用させないため
- ロック中の `extension_unlock` は、同じ署名で解錠もする（5 の解錠と同じく、新しいノンスへの署名を確かめてからアンロック鍵を取り出す）
- ポリシーの Vault ごとの `expose_to_extension` を足した。4 のポリシーの承認の画面に、拡張に出す Vault を全件出す
- ブラウザ拡張のホスト（`serk-native-host.exe`）を 1 の配置（`Program Files\serk\`）に足した。2 のブリッジと同じく、置き場所とパイプの所有者を確かめてから中継する

### 2026-12-18：拡張に出す Vault を増やす変更は、ロック中に断る（#271）

[ADR 0014 の 9-3](0014-browser-extension-scope-and-threat-model.md#9-3-拡張に出す-vault-の変更を-cli-から頼む) で、拡張に出す Vault が増えるポリシーの変更では、承認の画面に、増える Vault の名前を常駐サービスが復号して出すと決めた。#43 の記録の「`set_policy` は、ロック中でも受け付ける」を、次のように改める。決定の 1〜8 は変えていない。

- **増やす変更は、ロック中に断り、解錠を案内する。** 名前の復号と、その Vault の鍵を拡張に渡せるかの確かめに、アンロック鍵が要るため
- 拡張に出す Vault が増えない変更（減らす変更と、ほかの設定の変更）は、今までどおりロック中でも受け付ける。守りを強める変更を、解錠を待たずにできるようにしておくため
