//! Named Pipe の名前と DACL（SDDL）の組み立て（OS に依存しない）。

/// パイプ名の接頭辞。
pub const PIPE_PREFIX: &str = r"\\.\pipe\serk-agent-";

/// 現在ユーザーの SID 文字列からパイプ名を作る。
///
/// ユーザー名ではなく SID を使う。ユーザー名は空白や非 ASCII を含み得るうえ、
/// 改名やドメインの違いで同じ名前が別人を指すことがあるため。
pub fn pipe_name_for_sid(sid: &str) -> String {
    format!("{PIPE_PREFIX}{sid}")
}

/// ローカルの Named Pipe の名前（`\\.\pipe\<名前>`）だけを受け付ける。
///
/// `--pipe` に普通のファイルのパスや、`..` でパイプの名前空間の外へ出る名前を渡されると、
/// ブリッジがリクエスト（Vault 鍵を含み得る）をファイルに書いてしまうため。
/// `<名前>` は英数字と `-` `_` `.` だけにし、`.` や `..` だけの名前は断る。
pub fn is_local_pipe_name(name: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(head) = name.get(..PREFIX.len()) else {
        return false;
    };
    let rest = &name[PREFIX.len()..];
    head.eq_ignore_ascii_case(PREFIX)
        && !rest.is_empty()
        && rest.len() <= 200
        && rest != "."
        && rest != ".."
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// SID 文字列として妥当な形か（`S-1-...` の数字とハイフンだけ）を確かめる。
/// SDDL に埋め込む前に検査し、SDDL の注入を防ぐ。
pub fn is_valid_sid_string(sid: &str) -> bool {
    let Some(rest) = sid.strip_prefix("S-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    parts.len() >= 2
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// パイプに付ける SDDL。
///
/// - `O:<sid>`：所有者を現在ユーザーにする（ブリッジ側で所有者を照合する）
/// - `D:P`：保護された DACL（親からの継承を受けない）
/// - `(A;;GA;;;<sid>)`：現在ユーザーにだけフルアクセス
/// - `(A;;GA;;;SY)`：SYSTEM
///
/// Everyone・Authenticated Users・Anonymous・Builtin Users には何も与えない。
/// 既定の DACL では Everyone に読み取りが入るため、明示する。
pub fn pipe_sddl(sid: &str) -> Option<String> {
    is_valid_sid_string(sid).then(|| format!("O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)"))
}

/// サービスモード（ADR 0011）のサービスの名前。
pub const SERVICE_NAME: &str = "serk-agent";
/// サービスを動かす仮想アカウント。
pub const SERVICE_ACCOUNT: &str = r"NT SERVICE\serk-agent";
/// サービスモードのパイプの名前（1 つ。接続ごとに相手の SID で状態を分ける）。
pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\serk-agent";

/// サービスのパイプに付ける SDDL（ADR 0011 の 1）。`service_sid` は `NT SERVICE\serk-agent` の SID。
///
/// - 所有者（`O:`）は書かず、サービスのトークンの既定の所有者（サービスの SID）に任せる。
///   ブリッジは、所有者がサービスの SID であることを照合する
/// - `D:P`：保護された DACL（親からの継承を受けない）
/// - `(A;;GA;;;<サービスの SID>)`・`(A;;GA;;;SY)`：サービスと SYSTEM
/// - `(A;;0x12019b;;;AU)`：認証済みのユーザーに、`FILE_CREATE_PIPE_INSTANCE` を除いた読み書き
///   （`FILE_GENERIC_READ | FILE_GENERIC_WRITE` から `FILE_CREATE_PIPE_INSTANCE` を外した値。
///   Win32-OpenSSH の `ssh-agent` のパイプと同じ）。利用者は同じ名前のインスタンスを作れない
pub fn service_pipe_sddl(service_sid: &str) -> Option<String> {
    is_valid_sid_string(service_sid)
        .then(|| format!("D:P(A;;GA;;;{service_sid})(A;;GA;;;SY)(A;;0x12019b;;;AU)"))
}

/// パイプの名前を押さえ直す回数の上限（[`hold_with`]）。
pub const MAX_HOLD_TRIES: usize = 8;

/// 自分でつないだ結果（[`HoldOps::self_connect`]）。
pub enum SelfConnect<I, H> {
    /// 押さえられた。
    Held(H),
    /// 先にほかのクライアントがつながっていた。インスタンスを返す。
    Busy(I),
}

/// 先につながったクライアントの扱い（[`HoldOps::take_client`]）。
pub enum Taken<I, C> {
    /// 接続を受け取った（このインスタンスはその接続のものになる）。
    Conn(C),
    /// もう切れていた。インスタンスは待ち受けに戻したので、そのまま押さえ直しに使う。
    Gone(I),
}

/// [`hold_with`] が使う、パイプの操作（Windows の層が実装する。テストではモック）。
pub trait HoldOps {
    /// サーバーのインスタンス。
    type Inst;
    /// 押さえたもの（インスタンスと、自分でつないだクライアント）。
    type Held;
    /// 先につながったクライアントの接続。
    type Conn;
    /// インスタンスを作る。`first` なら `FILE_FLAG_FIRST_PIPE_INSTANCE` を付ける。
    fn create(&mut self, first: bool) -> Result<Self::Inst, String>;
    /// 自分でクライアントとしてつなぐ。
    fn self_connect(
        &mut self,
        inst: Self::Inst,
    ) -> Result<SelfConnect<Self::Inst, Self::Held>, String>;
    /// 先につながったクライアントの接続を受け取る。
    fn take_client(&mut self, inst: Self::Inst) -> Result<Taken<Self::Inst, Self::Conn>, String>;
}

/// パイプの最初のインスタンスを作り、自分でつないで名前を押さえる。
///
/// 作ってから自分でつなぐまでのあいだに、ほかのクライアント（再起動を待っていたブリッジなど）が先に
/// つながったら、その接続を受け取って返し（呼び出し側が処理する）、次のインスタンスを作って押さえ直す。
/// 受け取った接続が残っているので、そのあいだも名前は空かない。押さえ直しは `max_tries` 回まで。
pub fn hold_with<O: HoldOps>(
    ops: &mut O,
    max_tries: usize,
) -> Result<(O::Held, Vec<O::Conn>), String> {
    let mut inst = ops.create(true)?;
    let mut taken = Vec::new();
    for _ in 0..max_tries {
        match ops.self_connect(inst)? {
            SelfConnect::Held(h) => return Ok((h, taken)),
            SelfConnect::Busy(i) => match ops.take_client(i)? {
                Taken::Conn(c) => {
                    taken.push(c);
                    inst = ops.create(false)?;
                }
                Taken::Gone(i) => inst = i,
            },
        }
    }
    Err(format!(
        "パイプの名前を押さえられません（自分の接続が {max_tries} 回とも、先につながったクライアントに取られました）"
    ))
}

/// 鍵の作成を直列化する名前付き mutex の名前（同じログオンセッションの中で共有する）。
pub fn key_provision_mutex_name(sid: &str) -> String {
    format!(r"Local\serk-win-agent-key-provision-{sid}")
}

/// 解錠に使う Windows Hello の鍵の名前（既定は `serk-win-agent-unlock-v1`）として受け付ける形か。
///
/// `--hello-key-name` は、実機の確かめで普段使いの鍵と分けるための指定。ほかのアプリの鍵を
/// 使ったり作ったりしないよう、`serk-win-agent-` で始まり、英数字と `-` `_` `.` だけの 64 文字以内に限る。
pub fn is_hello_key_name(name: &str) -> bool {
    const PREFIX: &str = "serk-win-agent-";
    name.len() > PREFIX.len()
        && name.len() <= 64
        && name.starts_with(PREFIX)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    #[test]
    fn pipe_name_uses_sid() {
        assert_eq!(
            pipe_name_for_sid(SID),
            format!(r"\\.\pipe\serk-agent-{SID}")
        );
    }

    #[test]
    fn sddl_grants_only_user_and_system() {
        let sddl = pipe_sddl(SID).unwrap();
        assert!(sddl.starts_with(&format!("O:{SID}D:P")));
        assert!(sddl.contains(&format!("(A;;GA;;;{SID})")));
        assert!(sddl.contains("(A;;GA;;;SY)"));
        for broad in [";;;WD)", ";;;AU)", ";;;AN)", ";;;BU)"] {
            assert!(!sddl.contains(broad), "{broad} must not be granted");
        }
    }

    #[test]
    fn rejects_sddl_injection() {
        assert!(pipe_sddl("S-1-5-21)(A;;GA;;;WD").is_none());
        assert!(pipe_sddl("WD").is_none());
        assert!(pipe_sddl("S-1").is_none());
        assert!(pipe_sddl("S-1-5--1").is_none());
        assert!(pipe_sddl("S-1-5-18").is_some());
    }

    #[test]
    fn service_pipe_denies_instance_creation_to_users() {
        const SVC: &str = "S-1-5-80-2735047600-3948717911-204598915-3658855189-2808498730";
        let sddl = service_pipe_sddl(SVC).unwrap();
        assert_eq!(
            sddl,
            format!("D:P(A;;GA;;;{SVC})(A;;GA;;;SY)(A;;0x12019b;;;AU)")
        );
        // 所有者はサービスのトークンに任せる
        assert!(!sddl.contains("O:"));
        // AU の権利に FILE_CREATE_PIPE_INSTANCE（0x4）が入っていない
        assert_eq!(0x0012_019b_u32 & 0x4, 0);
        for broad in [";;;WD)", ";;;AN)", ";;;BU)"] {
            assert!(!sddl.contains(broad), "{broad} must not be granted");
        }
        assert!(service_pipe_sddl("S-1-5-80)(A;;GA;;;WD").is_none());
        assert!(is_local_pipe_name(SERVICE_PIPE_NAME));
        // user モードのパイプ（serk-agent-<SID>）とは別の名前
        assert!(!pipe_name_for_sid(SVC).eq_ignore_ascii_case(SERVICE_PIPE_NAME));
        assert_eq!(SERVICE_ACCOUNT, format!(r"NT SERVICE\{SERVICE_NAME}"));
    }

    /// インスタンスを番号で表すモック。`busy` の回数だけ、先にクライアントがつながる。
    struct MockOps {
        next: u32,
        busy: Vec<bool>,
        created: Vec<(u32, bool)>,
    }

    impl HoldOps for MockOps {
        type Inst = u32;
        type Held = u32;
        type Conn = u32;
        fn create(&mut self, first: bool) -> Result<u32, String> {
            self.next += 1;
            self.created.push((self.next, first));
            Ok(self.next)
        }
        fn self_connect(&mut self, inst: u32) -> Result<SelfConnect<u32, u32>, String> {
            if self.busy.is_empty() {
                Ok(SelfConnect::Held(inst))
            } else {
                Ok(SelfConnect::Busy(inst))
            }
        }
        fn take_client(&mut self, inst: u32) -> Result<Taken<u32, u32>, String> {
            // true：まだつながっている、false：もう切れていた
            if self.busy.remove(0) {
                Ok(Taken::Conn(inst))
            } else {
                Ok(Taken::Gone(inst))
            }
        }
    }

    fn ops(busy: &[bool]) -> MockOps {
        MockOps {
            next: 0,
            busy: busy.to_vec(),
            created: Vec::new(),
        }
    }

    #[test]
    fn hold_takes_over_clients_that_connected_first() {
        // 先につながったクライアントは無い
        let mut o = ops(&[]);
        let (held, taken) = hold_with(&mut o, MAX_HOLD_TRIES).unwrap();
        assert_eq!((held, taken.len()), (1, 0));
        assert_eq!(o.created, vec![(1, true)]);
        // 2 回先につながられ、1 回はもう切れていた
        let mut o = ops(&[true, false, true]);
        let (held, taken) = hold_with(&mut o, MAX_HOLD_TRIES).unwrap();
        assert_eq!(taken, vec![1, 2]);
        assert_eq!(held, 3);
        // FILE_FLAG_FIRST_PIPE_INSTANCE は最初のインスタンスだけ
        assert_eq!(o.created, vec![(1, true), (2, false), (3, false)]);
    }

    #[test]
    fn hold_gives_up_after_the_limit() {
        let mut o = ops(&[true; 20]);
        let e = hold_with(&mut o, 3).err().unwrap();
        assert!(e.contains("3 回"), "{e}");
        assert_eq!(o.created.len(), 4);
    }

    #[test]
    fn mutex_name_is_serk_specific() {
        assert_eq!(
            key_provision_mutex_name(SID),
            format!(r"Local\serk-win-agent-key-provision-{SID}")
        );
    }

    #[test]
    fn only_local_pipe_names_are_accepted() {
        assert!(is_local_pipe_name(&pipe_name_for_sid(SID)));
        assert!(is_local_pipe_name(r"\\.\PIPE\serk-agent-e2e-1_2.x"));
        for bad in [
            r"C:\Users\someone\keys.txt",
            r"\\.\pipe\",
            r"\\.\pipe\..",
            r"\\.\pipe\..\C:\x",
            r"\\.\pipe\a/b",
            r"\\server\pipe\serk-agent",
            r"\\?\pipe\serk-agent",
            r"\\.\pip",
            r"\\.\pipe\a b",
        ] {
            assert!(!is_local_pipe_name(bad), "{bad}");
        }
    }

    #[test]
    fn hello_key_names() {
        assert!(is_hello_key_name("serk-win-agent-unlock-v1"));
        assert!(is_hello_key_name("serk-win-agent-trial-v1"));
        assert!(!is_hello_key_name("serk-win-agent-"));
        assert!(!is_hello_key_name("other-app-key"));
        assert!(!is_hello_key_name("serk-win-agent-a b"));
        assert!(!is_hello_key_name("serk-win-agent-\\x"));
        assert!(!is_hello_key_name(&format!(
            "serk-win-agent-{}",
            "a".repeat(50)
        )));
    }
}
