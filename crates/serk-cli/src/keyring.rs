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
    imp::put(name, secret, timeout_secs)?;
    #[cfg(all(test, target_os = "linux"))]
    test_cleanup::placed(name);
    Ok(())
}

// テストスレッドが生きているあいだの使用量を抑える。プロセスごと終了したときは
// カーネルがテスト用の鍵束（`@p`）を回収する。
#[cfg(all(test, target_os = "linux"))]
mod test_cleanup {
    use std::cell::RefCell;
    use std::collections::BTreeSet;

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

    pub(super) fn placed(name: &str) {
        let _ = PLACED.try_with(|p| p.0.borrow_mut().insert(name.to_owned()));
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

    pub(super) fn ring() -> Result<KeyRing, KeyringError> {
        #[cfg(not(test))]
        let id = KeyRingIdentifier::User;
        #[cfg(test)]
        let id = KeyRingIdentifier::Process;
        KeyRing::from_special_id(id, true).map_err(err)
    }

    fn missing(e: &KeyError) -> bool {
        matches!(
            e,
            KeyError::KeyDoesNotExist | KeyError::KeyExpired | KeyError::KeyRevoked
        )
    }

    pub fn put(name: &str, secret: &[u8], timeout: Option<u64>) -> Result<(), KeyringError> {
        let secs = super::check_timeout(timeout)?;
        put_in(ring()?, name, secret, secs)
    }

    pub(super) fn put_in(
        destination: KeyRing,
        name: &str,
        secret: &[u8],
        secs: Option<usize>,
    ) -> Result<(), KeyringError> {
        put_with(destination, name, secret, |key| {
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

    // 鍵を作るスレッドが必ず所持している鍵束（`@t`）で、権限と期限を設定する。
    // 設定してからリンクすれば、`@u` を所持していないセッションでも使え、
    // 期限や権限を設定できなかった鍵が格納先から読める状態にならない。
    pub(super) fn put_with(
        destination: KeyRing,
        name: &str,
        secret: &[u8],
        configure: impl FnOnce(&Key) -> Result<(), KeyringError>,
    ) -> Result<(), KeyringError> {
        let staging = KeyRing::from_special_id(KeyRingIdentifier::Thread, true).map_err(err)?;
        let key = staging.add_key(name, secret).map_err(err)?;
        let replaced = configure(&key).and_then(|()| {
            let previous = match destination.search(name) {
                Ok(previous) => Some(previous),
                Err(e) if missing(&e) => None,
                Err(e) => return Err(err(e)),
            };
            // カーネルは同名のリンクを原子的に置き換える。古いリンクの使用量を
            // 引き継ぐので、期限切れ直後でリンクが残っている場合も増えない。
            destination.link_key(key).map_err(err)?;
            Ok(previous)
        });
        match replaced {
            Ok(previous) => {
                // 格納済みの鍵は有効なので、作業用リンクだけを外す。外せなければ
                // スレッドの終了時に作業用の鍵束ごと回収される。
                let _ = staging.unlink_key(key);
                if let Some(previous) = previous {
                    // リンクの置換は完了しているため、回収済みでも書き込みは成功。
                    let _ = previous.invalidate();
                }
                Ok(())
            }
            Err(e) => {
                let _ = staging.unlink_key(key);
                let _ = key.invalidate();
                Err(e)
            }
        }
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
        remove_from(ring()?, name)
    }

    pub(super) fn remove_from(destination: KeyRing, name: &str) -> Result<bool, KeyringError> {
        let key = match destination.search(name) {
            Ok(k) => k,
            Err(e) if missing(&e) => return Ok(false),
            Err(e) => return Err(err(e)),
        };
        // GC にリンクを掃除させると、そのリンクの使用量が鍵束に残る。
        // 鍵束への書き込み権限がない場合でも、鍵に対する権限で無効化を試みる。
        if destination
            .unlink_key(key)
            .is_err_and(|e| missing(&e) || e == KeyError::MissingFileOrDirectory)
        {
            return Ok(false);
        }
        match key.invalidate() {
            Ok(()) => Ok(true),
            Err(e) if missing(&e) => Ok(true),
            Err(e) => Err(err(e)),
        }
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
/// CI のランナー（セッションの鍵束が利用者の鍵束につながっていない）でも、鍵束のシステムコールは使える。
pub(crate) fn keyring_unavailable() -> bool {
    let probe = format!("serk:probe:{:?}", std::thread::current().id());
    match put(&probe, b"x", Some(5)) {
        Ok(()) => {
            let _ = remove(&probe);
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
    fn failed_configuration_preserves_the_previous_key() {
        let n = name(&format!("test{}", std::process::id()), "attrs");
        if keyring_unavailable() {
            return;
        }
        put(&n, b"old", None).unwrap();
        let r = imp::put_with(imp::ring().unwrap(), &n, b"new", |_| {
            Err(KeyringError("失敗".into()))
        });
        assert_eq!(r.unwrap_err().0, "失敗");
        assert_eq!(
            get(&n).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"old"[..])
        );
    }

    fn disable_thread_keyring_writes() -> Result<(), linux_keyutils::KeyError> {
        use linux_keyutils::{
            Key, KeyPermissionsBuilder, KeyRingIdentifier, KeySerialId, Permission,
        };

        let ring_key = Key::from_id(KeySerialId(KeyRingIdentifier::Thread as i32));
        let perms = KeyPermissionsBuilder::builder()
            .posessor(Permission::ALL & !Permission::WRITE)
            .build();
        ring_key.set_perms(perms)
    }

    #[test]
    fn removal_invalidates_the_key_if_unlink_is_denied() {
        use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};

        if keyring_unavailable() {
            return;
        }
        let ring = KeyRing::from_special_id(KeyRingIdentifier::Thread, true).unwrap();
        let name = "serk:test:deny-unlink";
        let key = ring.add_key(name, b"test").unwrap();
        disable_thread_keyring_writes().unwrap();
        assert_eq!(ring.unlink_key(key), Err(KeyError::AccessDenied));
        assert!(imp::remove_from(ring, name).unwrap());
        assert!(ring.search(&name).is_err());
    }

    #[test]
    fn put_succeeds_if_the_key_is_stored_but_staging_unlink_is_denied() {
        if keyring_unavailable() {
            return;
        }
        let name = "serk:test:deny-staging-unlink";
        imp::put_with(imp::ring().unwrap(), name, b"test", |_| {
            disable_thread_keyring_writes().unwrap();
            Ok(())
        })
        .unwrap();
        assert_eq!(
            get(name).unwrap().as_deref().map(Vec::as_slice),
            Some(&b"test"[..])
        );
        assert!(remove(name).unwrap());
    }

    #[test]
    fn user_keyring_unlinks_every_lock() {
        use linux_keyutils::{KeyError, KeyRing, KeyRingIdentifier};

        if keyring_unavailable() {
            return;
        }
        let ring = KeyRing::from_special_id(KeyRingIdentifier::User, true).unwrap();
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let name = name(&format!("{:032x}", u128::from_ne_bytes(nonce)), "test-lock");
        assert!(matches!(ring.search(&name), Err(KeyError::KeyDoesNotExist)));

        struct Cleanup(KeyRing, String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = imp::remove_from(self.0, &self.1);
            }
        }
        let cleanup = Cleanup(ring, name);
        imp::put_in(ring, &cleanup.1, b"before-replacement", Some(60)).unwrap();
        let previous = ring.search(&cleanup.1).unwrap();
        for _ in 0..100 {
            imp::put_in(ring, &cleanup.1, b"test", Some(60)).unwrap();
            let key = ring.search(&cleanup.1).unwrap();
            assert_ne!(key.get_id(), previous.get_id());
            assert!(imp::remove_from(ring, &cleanup.1).unwrap());
            assert!(matches!(
                ring.unlink_key(key),
                Err(KeyError::KeyDoesNotExist | KeyError::MissingFileOrDirectory)
            ));
            assert!(matches!(
                ring.search(&cleanup.1),
                Err(KeyError::KeyDoesNotExist)
            ));
        }
    }
}
