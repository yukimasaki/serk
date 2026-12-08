# 0011. Windows 常駐エージェントを、同じユーザーの権限で動くコードから隔離する

- 状態: 決定
- 日付: 2026-12-09
- 関連: [ADR 0004](0004-windows-hello-wsl-ipc-and-approval.md)、[#12](https://github.com/yukimasaki/serk/issues/12)、[#7](https://github.com/yukimasaki/serk/issues/7)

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

- **G1**：利用者のプロセスとサービスのプロセスは別のアカウントなので、利用者は `PROCESS_VM_READ` でサービスのプロセスを開けない。Microsoft は process boundary と user boundary を security boundary として扱い、破られたら修正する対象にしている（[Security Servicing Criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)）。サービスのプロセスの既定の DACL が利用者に読み取りを与えないことは、実装の最初に実機で確かめる
- **G2**：ポリシーと封印した鍵は `%ProgramData%\serk\agent\<利用者の SID>\` に置き、DACL はサービスの SID と `SY`（と、アンインストールのための `BA`）だけにする。利用者はファイルを読むことも戻すこともできない。ポリシーの変更は IPC の `set_policy` で受け、Windows Hello の署名と単調に増える版番号を求める（下の「決定」の 4）
- **G3**：サービスが作るパイプの所有者はサービスの SID になる。利用者は、自分のトークンに無い SID を所有者にしたオブジェクトを作れないので、ブリッジは「所有者が `NT SERVICE\serk-agent` の SID であること」を照合すれば偽のエージェントを見分けられる。パイプの DACL から利用者の `FILE_CREATE_PIPE_INSTANCE` を外すと、サービスが動いているあいだに同じ名前のインスタンスを足すこともできない（[Named Pipe Security and Access Rights](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) に「`FILE_GENERIC_WRITE` はパイプの作成も許すので、個別の権利を使う」とある）
- **手間と権限**：サービスの登録と `Program Files` への配置に、インストールの 1 回だけ管理者権限が要る。仮想アカウントは、サービスの実行アカウントを `NT SERVICE\<サービス名>` にするだけで使え、パスワードの管理が要らない（[Service Accounts in Windows Server: Virtual accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts#virtual-accounts)）。サービスの SID はプロセスのトークンに `SE_GROUP_OWNER` 付きで入る（[SERVICE_SID_INFO](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_sid_info)）
- **WSL2 から**：今と同じく、WSL の `serk` が interop で `serk-wsl-bridge.exe` を起動し、ブリッジが Named Pipe へ中継する。WSL 側の変更は、承認ヘルパーを起動するための応答を扱うことだけ
- **実例**
  - Win32-OpenSSH の `ssh-agent` は Windows サービスとして動く（既定は無効で、管理者の PowerShell で `Set-Service ssh-agent -StartupType Automatic` を流す。[Key-based authentication in OpenSSH for Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_keymanagement)）。パイプ `\\.\pipe\openssh-ssh-agent` の SDDL は `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;AU)` で、コメントに「`FILE_GENERIC_READ/WRITE` から `FILE_CREATE_PIPE_INSTANCE` を除く」とある。鍵は利用者のレジストリの下に置くが、キーの SDDL は `D:P(A;; GA;;; SY)(A;; GA;;; BA)` で、中身は接続してきた利用者に成りすまして DPAPI で暗号化する（[agent.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/ssh-agent/agent.c)、[keyagent-request.c](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/ssh-agent/keyagent-request.c)、[install-sshd.ps1](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/openssh/install-sshd.ps1)。実行アカウントは `New-Service` の既定の LocalSystem）
  - Chrome の App-Bound Encryption（Chrome 127）は、同じユーザーで動く infostealer から cookie を守るために、system 権限で動くサービスに呼び出し元のアプリの確認を任せる。ブログは「DPAPI は、ログオン中のユーザーとしてコードを動かせる悪意のあるアプリからは守らない」「マルウェアは system 権限を得るか Chrome にコードを注入する必要がある」と書いている（[Improving the security of Chrome cookies on Windows](https://security.googleblog.com/2024/07/improving-security-of-chrome-cookies-on.html)）
- **残る弱み**：承認ヘルパーは利用者のユーザーで動くので、同じユーザーのコードはヘルパーを差し替えたり、ダイアログの文面を偽ったりできる。それでも Windows Hello の署名には本人の操作が要るので、利用者が何も操作しないまま高機密の Vault が読まれることは無い。文面の偽装は「決定」の 6 で扱う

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
- 配布の形（MSI か winget か、コード署名）は別の Issue で決める

### 1. 構成

```text
WSL2 の serk ─stdin/stdout─▶ serk-wsl-bridge.exe（利用者）─Named Pipe─▶ serk-agent サービス（NT SERVICE\serk-agent）
                                   │                                         │ 鍵・解錠状態・ポリシー・封印した鍵
                                   └─起動─▶ serk-approver.exe（利用者）─▶ Windows Hello で署名
```

- **`serk-agent` サービス**：今の `engine`・`policy`・`sealed`・`service` を動かす。データは `%ProgramData%\serk\agent\<利用者の SID>\`。DACL はサービスの SID・`SY`・`BA` だけ
- **パイプ**：名前は 1 つ（`\\.\pipe\serk-agent`）にし、接続ごとに `GetNamedPipeClientProcessId` と `ImpersonateNamedPipeClient` で相手のユーザーの SID を取り、SID ごとに状態を分ける（1 台を複数の Windows ユーザーで使う場合のため）。DACL は、サービスの SID に `GA`、`SY` に `GA`、`AU`（認証済みのユーザー）に `FILE_CREATE_PIPE_INSTANCE` を除いた読み書き（`ssh-agent` と同じ `0x12019b`）。`PIPE_REJECT_REMOTE_CLIENTS` と `FILE_FLAG_FIRST_PIPE_INSTANCE` は今のまま
- **自動起動**：サービスは自動起動にし、利用者のログオンより前にパイプを作る。止まっているあいだに利用者がパイプの名前を先に取っても、ブリッジの照合で弾かれ、起きるのはサービスが起動できないこと（サービス拒否）だけになる
- **配置**：サービス、ブリッジ、承認ヘルパーは `Program Files\serk\` に置く。利用者が書き換えられる場所に置くと、同じユーザーのコードがブリッジを差し替え、正規の CLI が送る鍵を受け取れる

### 2. ブリッジの照合（G3）

- 接続したら、何も送る前に、`GetSecurityInfo` でパイプの所有者を取り、`LookupAccountNameW("NT SERVICE\serk-agent")` で引いた SID と一致することを確かめる。一致しなければ、何も書かずに閉じる（今の `owner_is_current_user` を置き換える）
- 応答の `ping` に、サービスの版と、どちらの動き方（サービスか利用者のユーザーか。下の 7）かを入れ、CLI が表示できるようにする

### 3. 承認（Windows Hello）

- サービスはセッション 0 で動くので、Windows Hello のダイアログを出せず、利用者の `KeyCredentialManager` の鍵も使えない（サービスの中から呼べるかは確かめていない。呼べないものとして設計する）
- 高機密の Vault の操作、解錠、ポリシーの変更では、サービスは承認の要求（利用者の SID、操作、Vault・アイテムの ID、`grant_secs`、ノンス、期限）を作り、その正規化した表現を応答で返す。ブリッジは `serk-approver.exe` を起動して要求を渡す。ヘルパーは内容をダイアログに出し、Windows Hello の鍵（`serk-approval-v1`）で要求の SHA-256 に署名させる。ブリッジは署名を付けて要求を送り直し、サービスは登録済みの公開鍵で署名を確かめてから実行する
- ノンスは 1 回だけ使え、期限（例：2 分）を過ぎたら断る。同じ署名の使い回しはできない
- **公開鍵の登録**：インストールの直後、利用者ごとに 1 回、`enroll` で公開鍵をサービスに登録する。登録し直すには、前の鍵の署名か、管理者による初期化（`serk-agent reset-user <SID>`）を求める。同じユーザーのコードが自分で作ったソフトウェアの鍵を登録し直して、承認を自分で出せるようにするのを防ぐため。登録の前に攻撃コードが先に登録する経路（TOFU）は残るので、インストーラーの中で登録まで済ませる。`KeyCredential::GetAttestationAsync` で鍵が TPM の Windows Hello の鍵であることを確かめられるかは、実装の段で調べる

### 4. ポリシー（G2）

- ポリシーはサービスのフォルダに置き、利用者は直接書けない。変更は IPC の `set_policy` で、ポリシーの本文・新しい版番号・3 の署名を送る。サービスは、版番号が今の版より大きいときだけ受け付ける。前に承認した `set_policy` の要求をそのまま送り直しても、ノンスと版番号で断る
- 今の `policy.mac`（アンロック鍵で作る MAC）は、ファイルを利用者が書けなくなるので要らなくなる。多層防御として残すかは実装の段で決める
- 承認ダイアログには、ポリシーの要約を今と同じ規則（承認を省く Vault を全件、20 件まで）で出す

### 5. 鍵の保管（G1・G2）

- アンロック鍵は、サービスのアカウントの DPAPI（`CryptProtectData`、`CRYPTPROTECT_LOCAL_MACHINE` を付けない）で守り、サービスのフォルダに置く。`CRYPTPROTECT_LOCAL_MACHINE` を付けると同じ端末のどのユーザーでも復号できるので使わない。仮想アカウントで `CryptProtectData` が使えることは、実装の最初に確かめる
- 解錠は、3 の承認で新しいノンスへの署名を確かめてから、アンロック鍵を DPAPI で取り出す。今の「固定のチャレンジへの署名を DPAPI のエントロピーにする」作りはやめる（署名が決まった値になるので、1 回の本人の操作で得た署名を攻撃コードが取っておけば、後から何度でも使えるため。サービスの形では、DPAPI の暗号文に利用者が触れられないことが守りになる）
- サービスのクラッシュダンプ（Windows Error Reporting）が、利用者の読める場所に出ないことを確かめる

### 6. 残る弱みと、利用者への説明

- **承認ダイアログの文面の偽装**：承認ヘルパーは利用者のユーザーで動くので、同じユーザーのコードは、ヘルパーを差し替えて「開発の Vault の読み取り」と見せながら本番の Vault の要求に署名させられる。本人の操作は要るので、何も操作しないまま読まれることは無い。この経路は SECURITY.md の「守らないもの」に書く。文面をサービス側から出す手段（`WTSSendMessage` など）で偽装を防げるかは、8 の 1 の調査で確かめ、防げると分かれば SECURITY.md から外す
- **WSL 側**：WSL の中の CLI は利用者のユーザーで動く。ログインと新しい Vault の鍵を預けるあいだ、Master Key と Secret Key が CLI のプロセスのメモリに入ることは ADR 0004 と変わらない
- **管理者**：管理者はサービスのメモリもフォルダも読める。範囲の外とする

### 7. 移行（今の同じユーザーで動くエージェントから）

- **2 つの動き方を残す**：管理者権限の無い端末では、今の利用者のユーザーで動くエージェントを「user モード」として残す。ブリッジは、まずサービスのパイプを開き、所有者の照合が通ればそちらを使う。サービスが入っていなければ、今のパイプ（`serk-agent-<利用者の SID>`）につなぎ、CLI は「同じユーザーのコードから守られていない」ことを `serk agent status` で出す。照合に失敗したとき（パイプはあるが所有者が違う）は、user モードに落とさずに断る
- **データの引っ越し**：インストーラーのあと、利用者が `serk agent migrate` を流す。CLI は今のエージェントを解錠させ、ポリシーの本文と封印した鍵の一覧を読み、サービスに `enroll`・`set_policy`・`store_key`（`persist: true`）で預け直す。Vault 鍵はエージェントの外に出さない決まり（ADR 0004）を守るため、user モードのエージェントに「サービスへ直接預ける」コマンドを足し、鍵を CLI に渡さずにエージェントどうしで移す。移し終えたら、user モードのエージェントの `keys.json`・`unlock-key.dpapi`・`policy.mac` を消す
- **ロールバック**：サービスをアンインストールすると、ブリッジは user モードに戻る。サービスのフォルダの鍵は戻さないので、利用者はログインし直して鍵を預け直す

### 8. 実装の段取り（Issue の分け方）

1. **調査**：仮想アカウントのサービスで `CryptProtectData` が使えること、サービスのプロセスを利用者が `PROCESS_VM_READ` で開けないこと、サービスのパイプの所有者がサービスの SID になること、`KeyCredential` の attestation、サービス側から承認の文面を出して偽装を防げるか（`WTSSendMessage` など）を確かめる（Windows の実機）
2. **サービスの本体**：`serk-win-agent` にサービスとして動く入口（`service_main`）を足し、データのフォルダと SID ごとの状態の分け方を入れる。`Platform` トレイトの Windows Hello の呼び出しを、署名の検証に置き換える
3. **承認ヘルパー**：`serk-approver.exe` と、承認の要求・署名の受け渡し（プロトコルの版を `"v":2` に上げる）
4. **ブリッジ**：所有者の照合、ヘルパーの起動、user モードへの切り替え
5. **ポリシーの変更**：`set_policy` と版番号
6. **インストーラー**：サービスの登録（`sc.exe create serk-agent obj= "NT SERVICE\serk-agent"` に当たる処理）、`Program Files` への配置、`enroll`。配布の形（MSI か winget か、コード署名）は別の Issue で決める
7. **移行**：`serk agent migrate` と、エージェントどうしの鍵の受け渡し
8. **文書**：ADR 0004 の「守る範囲と既知の限界」と SECURITY.md の書き換え

## 却下した案

- **B. LocalSystem のサービス**：G1〜G3 は満たすが、serk のサービスは SYSTEM の権限を要しない。脆弱性があったときの影響を小さくするため、仮想アカウント（A）を選ぶ
- **C. 別の Windows ユーザー**：A と同じ守りに、ユーザーの作成とパスワードの管理が加わるだけなので却下
- **D. 同じユーザーで昇格**：UAC は security boundary ではなく、利用者が管理者であることも前提になるため却下
- **E. VBS enclave だけ**：G2・G3 を満たさず、本番の署名に Trusted Signing が要るため、単独では却下。A の上に重ねる候補として残す
- **F. Windows Hello の鍵の性質だけ**：G1〜G3 のどれも満たさないため却下
