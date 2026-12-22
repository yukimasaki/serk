//! Account Key と、それを包む 3 つの鍵（ADR 0017 の 1・3、ADR 0018 の 1・2）。
//!
//! ```text
//! Master Key ─────────────────────────────┐
//! PRF Wrap Key（PRF の出力 + Secret Key）──┼─ ラップ ─▶ Account Key ─ ラップ ─▶ Vault Key
//! Recovery Wrap Key（復旧キー + Secret Key）┘
//! ```
//!
//! - Account Key はアカウントごとに 1 つの 32 バイトの乱数で、クライアントが作る
//! - ラップの AAD は `item_id` に何で包んだかを示す ID を入れる。Master Key のラップは Account Key の ID、
//!   PRF のラップはクレデンシャル ID（base64url、パディングなし）、復旧キーのラップは復旧キーの ID。
//!   別の ID のラップへの差し替えは復号に失敗する
//! - PRF と復旧キーのラップには 2 つの形式がある（[`AccountKeyWrapFormat`]）。新しく作るのは v2 だけで、
//!   AAD の `vault_id` に Account Key の ID を入れる。v1 は `vault_id` が空で、読むだけ
//! - PRF Wrap Key と復旧キーの鍵は、HKDF の salt に Secret Key を入れる（ADR 0017 の 3、ADR 0018 の 2）
//! - 復旧キーの表記は Secret Key と同じ base32 の前に `RK-` を付ける。読むときは `RK` を必須にする
//!
//! エラーには入力を含めない（入力は秘密の値そのもの）。
//!
//! Account Key を開く関数に渡す ID（`account_key_id`）は、サーバが返した `users.account_key_id` の値を
//! そのまま渡す。Master Key のラップと v2 のラップは、ID が違えば開けない。v1 のラップは ID を確かめられ
//! ないので、開いた鍵を ID の確かめられた鍵として扱わない（v2 のラップを作らない）。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::envelope::{Aad, Envelope, RecordKind, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::kdf::{expand, extract};
use crate::keys::{
    AccountKey, KEY_LEN, MasterKey, PrfOutput, RecoveryAuthKey, RecoveryKey, SecretKey,
    SymmetricKey,
};
pub use crate::secret_key::{RECOVERY_KEY_PREFIX, RECOVERY_KEY_TEXT_LEN};

/// PRF の入力（salt）を作るラベル。サービス全体で 1 つの定数（ADR 0017 の 3）。
pub const PRF_UNLOCK_LABEL: &[u8] = b"serk/v1/prf-unlock";
/// PRF Wrap Key の HKDF のラベル。後ろにクレデンシャル ID のバイト列を続ける。
pub const PRF_WRAP_KEY_LABEL: &[u8] = b"serk/v1/prf-wrap-key";
/// Recovery Wrap Key の HKDF のラベル（ADR 0018 の 2）。
pub const RECOVERY_WRAP_KEY_LABEL: &[u8] = b"serk/v1/recovery-wrap-key";
/// Recovery Auth Key の HKDF のラベル（ADR 0018 の 2）。
pub const RECOVERY_AUTH_KEY_LABEL: &[u8] = b"serk/v1/recovery-auth-key";

/// Account Key と復旧キーの ID のバイト数（16 バイトの乱数を小文字の 16 進にする）。
pub const KEY_ID_BYTES: usize = 16;
/// クレデンシャル ID の長さの上限（WebAuthn の credential ID は 1023 バイトまで）。
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// PRF と復旧キーのラップの形式。エンベロープの文字列には出ないので、開けた AAD で見分ける。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountKeyWrapFormat {
    /// AAD に Account Key の ID が入っていない。ID とラップの組を確かめられない。
    V1,
    /// AAD に Account Key の ID が入っている。
    V2,
}

impl AccountKeyWrapFormat {
    /// 形式の番号（API の `wrap_format`）。
    pub const fn number(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

/// 新しい Account Key を作る。
pub fn generate_account_key() -> Result<AccountKey> {
    AccountKey::generate()
}

/// Account Key・復旧キーの ID（16 バイトの乱数の小文字の 16 進、32 文字）を作る。
pub fn generate_key_id() -> Result<String> {
    let mut bytes = [0u8; KEY_ID_BYTES];
    getrandom::getrandom(&mut bytes).map_err(|_| Error::Random)?;
    let mut out = String::with_capacity(KEY_ID_BYTES * 2);
    for b in bytes {
        out.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        out.push(char::from(b"0123456789abcdef"[usize::from(b & 0x0f)]));
    }
    Ok(out)
}

/// ID が空でないことを確かめる（空の ID では、ラップをどの鍵にも結び付けられない）。
fn check_id(what: &'static str, id: &str) -> Result<()> {
    if id.is_empty() || id.len() > MAX_CREDENTIAL_ID_LEN * 2 {
        return Err(Error::LengthOutOfRange {
            what,
            min: 1,
            max: MAX_CREDENTIAL_ID_LEN * 2,
        });
    }
    Ok(())
}

fn check_credential_id(credential_id: &[u8]) -> Result<()> {
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(Error::LengthOutOfRange {
            what: "credential_id",
            min: 1,
            max: MAX_CREDENTIAL_ID_LEN,
        });
    }
    Ok(())
}

fn unwrap(key: &SymmetricKey, aad: &Aad, wrapped: &Envelope) -> Result<AccountKey> {
    let plaintext = decrypt(key, wrapped, aad)?;
    AccountKey::from_slice(plaintext.as_bytes())
}

/// v2 の AAD で開き、開けなければ v1 の AAD で開く。どちらで開けたかを返す（サーバの申告は使わない）。
fn unwrap_v2_or_v1(
    key: &SymmetricKey,
    v2: &Aad,
    v1: &Aad,
    wrapped: &Envelope,
) -> Result<(AccountKey, AccountKeyWrapFormat)> {
    match unwrap(key, v2, wrapped) {
        Ok(account_key) => Ok((account_key, AccountKeyWrapFormat::V2)),
        Err(Error::Decryption) => {
            unwrap(key, v1, wrapped).map(|account_key| (account_key, AccountKeyWrapFormat::V1))
        }
        Err(err) => Err(err),
    }
}

/// Account Key を Master Key で包む（`users.wrapped_account_key`）。`account_key_id` は Account Key の ID。
pub fn wrap_account_key_with_master(
    master_key: &MasterKey,
    account_key_id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    check_id("account_key_id", account_key_id)?;
    encrypt(
        &master_key.as_symmetric_key(),
        account_key.as_bytes(),
        &Aad::new("", account_key_id, RecordKind::AccountKeyWrap),
    )
}

/// Master Key で包んだ Account Key を取り出す。鍵・ID・暗号文のどれかが違えば [`Error::Decryption`]。
pub fn unwrap_account_key_with_master(
    master_key: &MasterKey,
    account_key_id: &str,
    wrapped: &Envelope,
) -> Result<AccountKey> {
    check_id("account_key_id", account_key_id)?;
    unwrap(
        &master_key.as_symmetric_key(),
        &Aad::new("", account_key_id, RecordKind::AccountKeyWrap),
        wrapped,
    )
}

/// PRF の入力（`SHA-256("serk/v1/prf-unlock")`）。`navigator.credentials.get()` の
/// `extensions.prf.eval.first` に渡す。秘密の値ではない。
pub fn prf_unlock_input() -> [u8; KEY_LEN] {
    Sha256::digest(PRF_UNLOCK_LABEL).into()
}

/// PRF Wrap Key を作る（ADR 0017 の 3）。
///
/// `HKDF-SHA256(IKM = prf_output, salt = Secret Key, info = "serk/v1/prf-wrap-key" ‖ クレデンシャル ID)`
pub fn derive_prf_wrap_key(
    prf_output: &PrfOutput,
    secret_key: &SecretKey,
    credential_id: &[u8],
) -> Result<SymmetricKey> {
    check_credential_id(credential_id)?;
    let prk = extract(secret_key, prf_output.as_bytes());
    let mut info = Vec::with_capacity(PRF_WRAP_KEY_LABEL.len() + credential_id.len());
    info.extend_from_slice(PRF_WRAP_KEY_LABEL);
    info.extend_from_slice(credential_id);
    Ok(SymmetricKey::from_array(&*expand(&prk, &info)?))
}

fn credential_item_id(credential_id: &[u8]) -> Result<String> {
    check_credential_id(credential_id)?;
    Ok(URL_SAFE_NO_PAD.encode(credential_id))
}

/// Account Key を PRF Wrap Key で包む（`webauthn_credentials.prf_wrapped_account_key`。形式は v2）。
///
/// `account_key` は、ID が `account_key_id` だと確かめた鍵に限る（v1 のラップから開いた鍵を渡さない）。
pub fn wrap_account_key_with_prf(
    prf_wrap_key: &SymmetricKey,
    credential_id: &[u8],
    account_key_id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    check_id("account_key_id", account_key_id)?;
    let item_id = credential_item_id(credential_id)?;
    encrypt(
        prf_wrap_key,
        account_key.as_bytes(),
        &Aad::new(account_key_id, item_id, RecordKind::AccountKeyPrfWrapV2),
    )
}

/// PRF Wrap Key で包んだ Account Key と、開けた形式を返す。v2 は、`account_key_id` が違えば開けない。
pub fn unwrap_account_key_with_prf(
    prf_wrap_key: &SymmetricKey,
    credential_id: &[u8],
    account_key_id: &str,
    wrapped: &Envelope,
) -> Result<(AccountKey, AccountKeyWrapFormat)> {
    check_id("account_key_id", account_key_id)?;
    let item_id = credential_item_id(credential_id)?;
    unwrap_v2_or_v1(
        prf_wrap_key,
        &Aad::new(account_key_id, &*item_id, RecordKind::AccountKeyPrfWrapV2),
        &Aad::new("", &*item_id, RecordKind::AccountKeyPrfWrap),
        wrapped,
    )
}

/// 復旧キーから作る 2 つの鍵（ADR 0018 の 2）。
pub struct RecoveryKeys {
    /// Account Key を包む鍵。サーバへ送らない。
    pub wrap_key: SymmetricKey,
    /// 復旧を始めるときにサーバへ示す値。
    pub auth_key: RecoveryAuthKey,
}

impl core::fmt::Debug for RecoveryKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryKeys(**redacted**)")
    }
}

/// 復旧キーと Secret Key から、Recovery Wrap Key と Recovery Auth Key を作る。
///
/// `prk_r = HKDF-Extract(salt = Secret Key, IKM = 復旧キー)` から、別のラベルで Expand する。
pub fn derive_recovery_keys(
    recovery_key: &RecoveryKey,
    secret_key: &SecretKey,
) -> Result<RecoveryKeys> {
    if recovery_key.as_bytes() == secret_key.as_bytes() {
        return Err(Error::RecoveryKeyMatchesSecretKey);
    }
    let prk = extract(secret_key, recovery_key.as_bytes());
    Ok(RecoveryKeys {
        wrap_key: SymmetricKey::from_array(&*expand(&prk, RECOVERY_WRAP_KEY_LABEL)?),
        auth_key: RecoveryAuthKey::from_array(&*expand(&prk, RECOVERY_AUTH_KEY_LABEL)?),
    })
}

/// Account Key を Recovery Wrap Key で包む（`users.recovery_wrapped_account_key`。形式は v2）。
///
/// `account_key` は、ID が `account_key_id` だと確かめた鍵に限る（v1 のラップから開いた鍵を渡さない）。
pub fn wrap_account_key_with_recovery(
    recovery_wrap_key: &SymmetricKey,
    recovery_key_id: &str,
    account_key_id: &str,
    account_key: &AccountKey,
) -> Result<Envelope> {
    check_id("recovery_key_id", recovery_key_id)?;
    check_id("account_key_id", account_key_id)?;
    encrypt(
        recovery_wrap_key,
        account_key.as_bytes(),
        &Aad::new(
            account_key_id,
            recovery_key_id,
            RecordKind::AccountKeyRecoveryWrapV2,
        ),
    )
}

/// Recovery Wrap Key で包んだ Account Key と、開けた形式を返す。v2 は、`account_key_id` が違えば開けない。
pub fn unwrap_account_key_with_recovery(
    recovery_wrap_key: &SymmetricKey,
    recovery_key_id: &str,
    account_key_id: &str,
    wrapped: &Envelope,
) -> Result<(AccountKey, AccountKeyWrapFormat)> {
    check_id("recovery_key_id", recovery_key_id)?;
    check_id("account_key_id", account_key_id)?;
    unwrap_v2_or_v1(
        recovery_wrap_key,
        &Aad::new(
            account_key_id,
            recovery_key_id,
            RecordKind::AccountKeyRecoveryWrapV2,
        ),
        &Aad::new("", recovery_key_id, RecordKind::AccountKeyRecoveryWrap),
        wrapped,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sk() -> SecretKey {
        SecretKey::from_bytes([7; 16])
    }

    #[test]
    fn master_wrap_round_trips_and_binds_the_id() {
        let master = MasterKey::from_bytes([1; KEY_LEN]);
        let ak = generate_account_key().unwrap();
        let id = generate_key_id().unwrap();
        assert_eq!(id.len(), 32);
        let wrapped = wrap_account_key_with_master(&master, &id, &ak).unwrap();
        assert_eq!(
            unwrap_account_key_with_master(&master, &id, &wrapped).unwrap(),
            ak
        );
        assert_eq!(
            unwrap_account_key_with_master(&master, "other", &wrapped),
            Err(Error::Decryption)
        );
        assert!(wrap_account_key_with_master(&master, "", &ak).is_err());
    }

    #[test]
    fn kinds_do_not_cross() {
        let key = SymmetricKey::from_bytes([2; KEY_LEN]);
        let ak = AccountKey::from_bytes([3; KEY_LEN]);
        let master = MasterKey::from_bytes([2; KEY_LEN]);
        // 同じ鍵と同じ ID の文字列でも、種類が違えば開けない
        let id = URL_SAFE_NO_PAD.encode(b"cred");
        let prf = wrap_account_key_with_prf(&key, b"cred", "ak", &ak).unwrap();
        assert_eq!(
            unwrap_account_key_with_master(&master, &id, &prf),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_account_key_with_recovery(&key, &id, "ak", &prf),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_account_key_with_prf(&key, b"cred", "ak", &prf).unwrap(),
            (ak, AccountKeyWrapFormat::V2)
        );
        assert_eq!(
            unwrap_account_key_with_prf(&key, b"cred2", "ak", &prf),
            Err(Error::Decryption)
        );
    }

    /// v2 は「今の ID ＋ 古いラップ」を開かない。v1 は ID を確かめられないまま開き、v1 だと分かる。
    #[test]
    fn v2_binds_the_account_key_id_and_v1_is_reported() {
        let key = SymmetricKey::from_bytes([2; KEY_LEN]);
        let old = AccountKey::from_bytes([3; KEY_LEN]);
        let prf = wrap_account_key_with_prf(&key, b"cred", "old", &old).unwrap();
        let recovery = wrap_account_key_with_recovery(&key, "rk", "old", &old).unwrap();
        assert_eq!(
            unwrap_account_key_with_prf(&key, b"cred", "current", &prf),
            Err(Error::Decryption)
        );
        assert_eq!(
            unwrap_account_key_with_recovery(&key, "rk", "current", &recovery),
            Err(Error::Decryption)
        );

        let v1 = |id: &str, kind| encrypt(&key, old.as_bytes(), &Aad::new("", id, kind)).unwrap();
        let prf = v1(
            &URL_SAFE_NO_PAD.encode(b"cred"),
            RecordKind::AccountKeyPrfWrap,
        );
        let recovery = v1("rk", RecordKind::AccountKeyRecoveryWrap);
        for id in ["old", "current"] {
            assert_eq!(
                unwrap_account_key_with_prf(&key, b"cred", id, &prf).unwrap(),
                (old.clone(), AccountKeyWrapFormat::V1)
            );
            assert_eq!(
                unwrap_account_key_with_recovery(&key, "rk", id, &recovery).unwrap(),
                (old.clone(), AccountKeyWrapFormat::V1)
            );
        }
        // ID が空なら、結び付ける相手が無いので断る
        assert!(wrap_account_key_with_prf(&key, b"cred", "", &old).is_err());
        assert!(wrap_account_key_with_recovery(&key, "rk", "", &old).is_err());
        assert!(unwrap_account_key_with_prf(&key, b"cred", "", &prf).is_err());
        assert!(unwrap_account_key_with_recovery(&key, "rk", "", &recovery).is_err());
    }

    #[test]
    fn prf_wrap_key_depends_on_every_input() {
        let out = PrfOutput::from_bytes([9; KEY_LEN]);
        let a = derive_prf_wrap_key(&out, &sk(), b"cred").unwrap();
        assert_ne!(
            a,
            derive_prf_wrap_key(&out, &SecretKey::from_bytes([8; 16]), b"cred").unwrap()
        );
        assert_ne!(a, derive_prf_wrap_key(&out, &sk(), b"cred2").unwrap());
        assert_ne!(
            a,
            derive_prf_wrap_key(&PrfOutput::from_bytes([0; KEY_LEN]), &sk(), b"cred").unwrap()
        );
        assert!(derive_prf_wrap_key(&out, &sk(), b"").is_err());
        assert!(derive_prf_wrap_key(&out, &sk(), &[0; MAX_CREDENTIAL_ID_LEN + 1]).is_err());
    }

    #[test]
    fn recovery_keys_are_separated() {
        let keys = derive_recovery_keys(&RecoveryKey::from_bytes([5; 16]), &sk()).unwrap();
        assert_ne!(keys.wrap_key.as_bytes(), keys.auth_key.as_bytes());
        assert!(!format!("{keys:?}").contains('5'));
    }

    #[test]
    fn recovery_key_text_requires_the_prefix() {
        for _ in 0..50 {
            let key = RecoveryKey::generate().unwrap();
            let text = key.to_text();
            assert_eq!(text.len(), RECOVERY_KEY_TEXT_LEN);
            assert!(text.starts_with("RK-"));
            assert_eq!(RecoveryKey::parse(&text).unwrap(), key);
            assert_eq!(RecoveryKey::parse(&text.to_lowercase()).unwrap(), key);
            assert_eq!(RecoveryKey::parse(&text.replace('-', " ")).unwrap(), key);
            // 前置きの無い表記（Secret Key の形）は読まない
            assert!(RecoveryKey::parse(&text[3..]).is_err());
            // Secret Key の欄に入れても読まない
            assert!(SecretKey::parse(&text).is_err());
        }
        // 先頭が RK の Secret Key は、前置きと取り違えない
        let sk_text = "RKAAA-AAAAA-AAAAA-AAAAA-AAAAA-A";
        assert!(SecretKey::parse(sk_text).is_ok());
        assert!(RecoveryKey::parse(sk_text).is_err());
        assert!(RecoveryKey::parse("").is_err());
        assert!(RecoveryKey::parse("RK").is_err());
    }

    #[test]
    fn prf_unlock_input_is_the_hash_of_the_label() {
        let input = prf_unlock_input();
        assert_eq!(
            input.to_vec(),
            Sha256::digest(b"serk/v1/prf-unlock").to_vec()
        );
    }
}
