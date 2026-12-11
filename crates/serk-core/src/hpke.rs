//! RFC 9180 Base モードの 1 メッセージに限った鍵導出。
//! DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20-Poly1305 の組のみを使う。

use sha2_zeroize::block_api::Sha256VarCore;
use sha2_zeroize::digest::block_api::{Buffer, UpdateCore, VariableOutputCore};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::keys::KEY_LEN;

fn sha256(first: &[u8], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut core = Sha256VarCore::new(32).map_err(|_| Error::KeyDerivation)?;
    let mut buffer = Zeroizing::new(Buffer::<Sha256VarCore>::default());
    buffer.digest_blocks(first, |blocks| core.update_blocks(blocks));
    for part in parts {
        buffer.digest_blocks(part, |blocks| core.update_blocks(blocks));
    }

    // 固定長出力のラッパーを経由すると SHA-256 の出力の写しが作られる。
    // SHA-256 本体からゼロ化対象の出力バッファへ直接書く。
    let mut output = Zeroizing::new([0; 32]);
    core.finalize_variable_core(&mut buffer, (&mut *output).into());
    Ok(output)
}

/// 32 バイトの鍵を使う HMAC-SHA256（RFC 2104）。
/// 鍵のパディング、中間ハッシュ、SHA-256 の状態・入力バッファをゼロ化する。
pub(crate) fn hmac_sha256(key: &[u8; 32], parts: &[&[u8]]) -> Result<Zeroizing<[u8; 32]>> {
    let mut pad = Zeroizing::new([0x36; 64]);
    for (byte, key_byte) in pad.iter_mut().zip(key) {
        *byte ^= *key_byte;
    }
    let inner_hash = sha256(pad.as_slice(), parts)?;
    for byte in pad.iter_mut() {
        *byte ^= 0x36 ^ 0x5c;
    }
    sha256(pad.as_slice(), &[inner_hash.as_ref()])
}

const KEM_SUITE: &[u8] = b"KEM\x00\x20";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x20\x00\x01\x00\x03";
const VERSION: &[u8] = b"HPKE-v1";
const EMPTY_SALT: &[u8; 32] = &[0; 32];
const NONCE_LEN: usize = 12;

fn labeled_extract(
    salt: &[u8; 32],
    suite: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    hmac_sha256(salt, &[VERSION, suite, label, ikm])
}

fn labeled_expand<const N: usize>(
    prk: &[u8; 32],
    suite: &[u8],
    label: &[u8],
    info: &[u8],
) -> Result<Zeroizing<[u8; N]>> {
    // この ciphersuite の出力はすべて 32 バイト以下なので HKDF-Expand の先頭ブロックだけを使う。
    let block = hmac_sha256(
        prk,
        &[&(N as u16).to_be_bytes(), VERSION, suite, label, info, &[1]],
    )?;
    let mut out = Zeroizing::new([0; N]);
    out.copy_from_slice(&block[..N]);
    Ok(out)
}

pub(crate) struct MessageKey {
    pub(crate) key: Zeroizing<[u8; KEY_LEN]>,
    pub(crate) nonce: Zeroizing<[u8; NONCE_LEN]>,
}

pub(crate) fn sender_message_key(
    ephemeral: &StaticSecret,
    recipient: &PublicKey,
    info: &[u8],
) -> Result<Option<(PublicKey, MessageKey)>> {
    let enc = PublicKey::from(ephemeral);
    Ok(message_key(ephemeral, recipient, &enc, recipient, info)?.map(|material| (enc, material)))
}

pub(crate) fn recipient_message_key(
    private: &StaticSecret,
    enc: &PublicKey,
    info: &[u8],
) -> Result<Option<MessageKey>> {
    let recipient = PublicKey::from(private);
    message_key(private, enc, enc, &recipient, info)
}

fn message_key(
    private: &StaticSecret,
    peer: &PublicKey,
    enc: &PublicKey,
    recipient: &PublicKey,
    info: &[u8],
) -> Result<Option<MessageKey>> {
    let dh = private.diffie_hellman(peer);
    if !dh.was_contributory() {
        return Ok(None);
    }

    // RFC 9180 §4.1 の ExtractAndExpand。kem_context = enc || pkR。
    let mut kem_context = [0; 64];
    kem_context[..32].copy_from_slice(enc.as_bytes());
    kem_context[32..].copy_from_slice(recipient.as_bytes());
    let eae_prk = labeled_extract(EMPTY_SALT, KEM_SUITE, b"eae_prk", dh.as_bytes())?;
    let shared_secret = labeled_expand::<32>(&eae_prk, KEM_SUITE, b"shared_secret", &kem_context)?;

    // RFC 9180 §5.1 の KeySchedule。Base モードでは mode = 0、PSK と PSK ID は空。
    let psk_id_hash = labeled_extract(EMPTY_SALT, HPKE_SUITE, b"psk_id_hash", b"")?;
    let info_hash = labeled_extract(EMPTY_SALT, HPKE_SUITE, b"info_hash", info)?;
    let mut context = [0; 65];
    context[1..33].copy_from_slice(psk_id_hash.as_ref());
    context[33..].copy_from_slice(info_hash.as_ref());
    let secret = labeled_extract(&shared_secret, HPKE_SUITE, b"secret", b"")?;

    // この形式では 1 回だけ Seal / Open する。seq = 0 なので base_nonce をそのまま使う。
    Ok(Some(MessageKey {
        key: labeled_expand(&secret, HPKE_SUITE, b"key", &context)?,
        nonce: labeled_expand(&secret, HPKE_SUITE, b"base_nonce", &context)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_vectors::decode_hex;

    #[test]
    fn matches_rfc_9180_base_mode_vector() {
        // RFC 9180 A.2.1 の入力と出力。
        let ephemeral_bytes: [u8; 32] =
            decode_hex("f4ec9b33b792c372c1d2c2063507b684ef925b8c75a42dbcbf57d63ccd381600")
                .try_into()
                .unwrap();
        let recipient_bytes: [u8; 32] =
            decode_hex("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
                .try_into()
                .unwrap();
        let ephemeral = StaticSecret::from(ephemeral_bytes);
        let recipient = StaticSecret::from(recipient_bytes);
        let recipient_pub = PublicKey::from(&recipient);
        let info = decode_hex("4f6465206f6e2061204772656369616e2055726e");
        let expected_key =
            decode_hex("ad2744de8e17f4ebba575b3f5f5a8fa1f69c2a07f6e7500bc60ca6e3e3ec1c91");
        let expected_nonce = decode_hex("5c4d98150661b848853b547f");

        let (enc, sender) = sender_message_key(&ephemeral, &recipient_pub, &info)
            .unwrap()
            .unwrap();
        let receiver = recipient_message_key(&recipient, &enc, &info)
            .unwrap()
            .unwrap();
        for material in [sender, receiver] {
            assert_eq!(material.key.as_slice(), expected_key.as_slice());
            assert_eq!(material.nonce.as_slice(), expected_nonce.as_slice());
        }
    }
}
