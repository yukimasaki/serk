//! Linux ネイティブで鍵を置く場所：カーネルの鍵束（user keyring）。
//!
//! エージェントの無い環境では、`serk unlock` で導出した Master Key を、ディスクではなく
//! カーネルのメモリにある利用者の鍵束（`@u`）に、期限付き（既定 15 分）で置く。同じ利用者の
//! ほかの `serk` の実行から読め、期限が来るか `serk lock` で消える。再起動でも消える。
//!
//! Secret Key も同じ鍵束に置く（期限なし。`serk lock` では消さず、`logout` と `purge` で消す）。
//! 解錠のたびに 26 文字を打ち直さなくてよいようにするため。ディスクには書かない。
//!
//! 鍵には、所有者の利用者とその鍵を持つプロセスだけに権限を与える。同じ利用者の権限で動く
//! コードからは読める（エージェントの方式と同じく、ADR 0004 の守らない相手）。

use zeroize::Zeroizing;

/// 鍵束の失敗。鍵の中身は含めない。
#[derive(Debug, thiserror::Error)]
#[error("カーネルの鍵束を使えません（{0}）")]
pub struct KeyringError(pub String);

/// 鍵の名前（`serk:<アカウントの識別子>:<用途>`）。
pub fn name(tag: &str, what: &str) -> String {
    format!("serk:{tag}:{what}")
}

/// 鍵を置く。`timeout_secs` が `Some` なら、その秒数で消える。
pub fn put(name: &str, secret: &[u8], timeout_secs: Option<u64>) -> Result<(), KeyringError> {
    #[cfg(test)]
    let timeout_secs = test_cleanup::placed(name, timeout_secs);
    imp::put(name, secret, timeout_secs)
}

/// テストで置いた鍵を、テストが終わったら消す。
///
/// テストは利用者の本物の鍵束（`@u`）を使う。消さずに終わると、CI のランナーのように
/// カーネルがジョブをまたいで残る環境では、鍵が溜まって上限（`maxkeys`）に達する。
/// テストはそれぞれ自分のスレッドで動くので、置いた鍵の名前をスレッドごとに覚え、
/// スレッドが終わるとき（テストが失敗・panic したときも）に消す。
/// プロセスごと止められたときのために、期限の無い鍵にもテストのときだけ期限を付ける。
#[cfg(test)]
mod test_cleanup {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

    /// テストのときに、期限の無い鍵に付ける期限（秒）。
    const TEST_TIMEOUT_SECS: u64 = 3600;

    struct Placed(RefCell<BTreeSet<String>>);

    impl Drop for Placed {
        fn drop(&mut self) {
            for name in self.0.take() {
                let _ = super::imp::remove(&name);
            }
        }
    }

    thread_local! {
        static PLACED: Placed = const { Placed(RefCell::new(BTreeSet::new())) };
    }

    /// 置く鍵の名前を覚え、付ける期限を返す。
    pub(super) fn placed(name: &str, timeout: Option<u64>) -> Option<u64> {
        let _ = PLACED.try_with(|p| p.0.borrow_mut().insert(name.to_owned()));
        timeout.or(Some(TEST_TIMEOUT_SECS))
    }
}

/// 期限の秒数を確かめる。カーネルの期限は 32 ビットの秒数なので、0 と `u32::MAX` を超える値は断る。
pub fn check_timeout(timeout: Option<u64>) -> Result<Option<usize>, KeyringError> {
    match timeout {
        None => Ok(None),
        Some(secs) if (1..=u64::from(u32::MAX)).contains(&secs) => usize::try_from(secs)
            .map(Some)
            .map_err(|_| KeyringError("解錠の時間が大きすぎます".into())),
        Some(_) => Err(KeyringError(format!(
            "解錠の時間は 1〜{} 秒で指定してください",
            u32::MAX
        ))),
    }
}

/// 鍵を読む。無い・期限切れなら `None`。
pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
    imp::get(name)
}

/// 鍵を消す。無ければ何もしない。消したら真。
pub fn remove(name: &str) -> Result<bool, KeyringError> {
    imp::remove(name)
}

#[cfg(target_os = "linux")]
mod imp {
    use linux_keyutils::{
        Key, KeyError, KeyPermissionsBuilder, KeyRing, KeyRingIdentifier, Permission,
    };
    use zeroize::Zeroizing;

    use super::KeyringError;

    fn err(e: KeyError) -> KeyringError {
        let hint = match e {
            KeyError::AccessDenied => {
                "利用者の鍵束に届きません。`keyctl show @u` で確かめ、届かないときは、ログインのセッション\
                 （SSH や端末）から実行してください"
            }
            // ENOSYS（38）はカーネルに鍵束が無いとき。EPERM は seccomp で禁止されているとき。
            KeyError::OperationNotSupported
            | KeyError::PermissionDenied
            | KeyError::Unknown(38) => {
                "この環境ではカーネルの鍵束を使えません。コンテナでは keyctl のシステムコールが禁止されている\
                 ことがあります（Docker の既定の seccomp など）。鍵束を使えるホストで実行してください"
            }
            _ => "",
        };
        if hint.is_empty() {
            KeyringError(format!("{e:?}"))
        } else {
            KeyringError(format!("{e:?}。{hint}"))
        }
    }

    fn ring() -> Result<KeyRing, KeyringError> {
        KeyRing::from_special_id(KeyRingIdentifier::User, true).map_err(err)
    }

    fn missing(e: &KeyError) -> bool {
        matches!(
            e,
            KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
        )
    }

    pub fn put(name: &str, secret: &[u8], timeout: Option<u64>) -> Result<(), KeyringError> {
        let secs = super::check_timeout(timeout)?;
        put_with(name, secret, |key| {
            let perms = KeyPermissionsBuilder::builder()
                .posessor(Permission::ALL)
                .user(
                    Permission::VIEW
                        | Permission::READ
                        | Permission::WRITE
                        | Permission::SEARCH
                        | Permission::SETATTR,
                )
                .build();
            key.set_perms(perms).map_err(err)?;
            if let Some(secs) = secs {
                key.set_timeout(secs).map_err(err)?;
            }
            Ok(())
        })
    }

    /// 鍵を置き、`configure` で権限と期限を付ける。付けられなければ、置いた鍵を無効にする
    /// （期限の付かない鍵を残すと、ロックしないまま解錠済みとみなされるため）。
    ///
    /// 鍵は、まずこのプロセスの鍵束（`@p`。このプロセスが必ず「持っている」）に作って権限と
    /// 期限を付け、そのあと利用者の鍵束（`@u`）につなぎ替える。セッションの鍵束が利用者の鍵束に
    /// つながっていない環境（CI のランナー、`keyctl new_session` のあと、systemd の外で起動した
    /// サービスなど）では、`@u` に直接作った鍵をこのプロセスが持っていないことになり、作った
    /// 直後の既定の権限（利用者には表示だけ）のままでは、権限を付け直すことも読むこともできない。
    pub(super) fn put_with(
        name: &str,
        secret: &[u8],
        configure: impl FnOnce(&Key) -> Result<(), KeyringError>,
    ) -> Result<(), KeyringError> {
        let staging = KeyRing::from_special_id(KeyRingIdentifier::Process, true).map_err(err)?;
        let key = staging.add_key(name, secret).map_err(err)?;
        let moved = configure(&key).and_then(|()| {
            ring()?.link_key(key).map_err(err)?;
            let _ = staging.unlink_key(key);
            Ok(())
        });
        if let Err(e) = moved {
            let _ = key.invalidate();
            return Err(e);
        }
        Ok(())
    }

    pub fn get(name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        let key = match ring()?.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        // 鍵は小さい（32 バイト程度）。ゼロ化されるバッファへ直接読む。
        let mut buf = Zeroizing::new(vec![0u8; 256]);
        let len = match key.read(buf.as_mut_slice()) {
            Ok(n) => n,
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(err(e)),
        };
        if len > buf.len() {
            return Err(KeyringError("鍵が想定より大きいです".into()));
        }
        buf.truncate(len);
        Ok(Some(buf))
    }

    pub fn remove(name: &str) -> Result<bool, KeyringError> {
        let key = match ring()?.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(false),
            Err(e) => return Err(err(e)),
        };
        // invalidate は中身をすぐに捨てる（revoke は期限まで残る）。
        key.invalidate().map_err(err)?;
        Ok(true)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use zeroize::Zeroizing;

    use super::KeyringError;

    fn unsupported() -> KeyringError {
        KeyringError("この OS には対応していません".into())
    }

    pub fn put(_: &str, _: &[u8], _: Option<u64>) -> Result<(), KeyringError> {
        Err(unsupported())
    }

    pub fn get(_: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyringError> {
        Err(unsupported())
    }

    pub fn remove(_: &str) -> Result<bool, KeyringError> {
        Err(unsupported())
    }
}

#[cfg(all(test, target_os = "linux"))]
/// 鍵束のシステムコールそのものが使えない環境（コンテナの seccomp など）か。
/// そこでは鍵束の方式は動かないので、鍵束のテストは理由を出して飛ばす。
/// CI のランナー（セッションの鍵束が利用者の鍵束につながっていない）は、これに当たらない。
pub(crate) fn keyring_unavailable() -> bool {
    match put("serk:probe:available", b"x", Some(5)) {
        Ok(()) => {
            let _ = remove("serk:probe:available");
            false
        }
        Err(e) => {
            let unavailable = e.0.contains("この環境ではカーネルの鍵束を使えません");
            if !unavailable {
                panic!("鍵束に置けません: {e}");
            }
            eprintln!("鍵束のシステムコールが使えないので飛ばします: {e}");
            true
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn put_get_remove_round_trip() {
        if super::keyring_unavailable() {
            return;
        }
        let n = name(&format!("test{}", std::process::id()), "probe");
        put(&n, b"value-1", Some(60)).unwrap();
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"value-1"[..])
        );
        put(&n, b"value-2", Some(60)).unwrap();
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"value-2"[..])
        );
        assert!(remove(&n).unwrap());
        assert!(get(&n).unwrap().is_none());
        assert!(!remove(&n).unwrap());
    }

    #[test]
    fn out_of_range_timeouts_are_rejected_before_storing() {
        let n = name(&format!("test{}", std::process::id()), "timeout");
        for secs in [0, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(put(&n, b"v", Some(secs)).is_err(), "{secs}");
            assert!(get(&n).unwrap_or(None).is_none(), "{secs}");
        }
        assert!(check_timeout(Some(u64::from(u32::MAX))).is_ok());
        // 鍵束に置く前に断る（置いてから失敗させない）。
        for secs in [0, u64::from(u32::MAX) + 1, u64::MAX] {
            assert!(check_timeout(Some(secs)).is_err(), "{secs}");
        }
    }

    #[test]
    fn a_key_whose_attributes_cannot_be_set_is_invalidated() {
        let n = name(&format!("test{}", std::process::id()), "attrs");
        let r = imp::put_with(&n, b"v", |_| Err(KeyringError("失敗".into())));
        if r.is_ok() {
            panic!("設定の失敗が返っていません");
        }
        // 鍵束が使えない環境では add_key の時点で失敗する。どちらでも鍵は残らない。
        assert!(get(&n).unwrap_or(None).is_none());
    }
}
