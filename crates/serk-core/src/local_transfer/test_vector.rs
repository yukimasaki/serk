//! libsodium の X25519 と XChaCha20-Poly1305 で独立に作った確認値のテストベクタ。
use super::{Offer, Pending, TransferSecret};
use crate::error::{Error, Result};

pub const PAIRING: [u8; 32] = [1; 32];
pub const ACCOUNT_ID: &str = "AAECAwQFBgcICQoLDA0ODw";
pub const NOW: u64 = 10_000;
pub const PIN: &str = r#"{"account_id":"AAECAwQFBgcICQoLDA0ODw","account_key_id":"00112233445566778899aabbccddeeff","version":2,"digest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#;
pub const OFFER: &str = r#"{
  "request": {
    "scope": {
      "origin": "https://example.com",
      "account_id": "AAECAwQFBgcICQoLDA0ODw",
      "account_key_id": "00112233445566778899aabbccddeeff",
      "subject": {
        "purpose": "creator_checkpoint"
      }
    },
    "service_id": "FWQ8G-2f2_2v-yzOaf74Ev0mbouuIREanwkHhks-jqY",
    "request_id": "EBESExQVFhcYGRobHB0eHw",
    "expires_at_ms": 20000,
    "recipient": "zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk"
  },
  "authentication": "_ELqoakMz5jg9cYGcJRIYL8KGA9zy6UW33iaW-CEpO8"
}"#;
pub const REPLY: &str = r#"{
  "request_id": "EBESExQVFhcYGRobHB0eHw",
  "sender": "Xf7dO2vUf2-ijuFdlp1bsOpTd01Ii9r53xxuASSz7yI",
  "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX",
  "ciphertext": "ZH_7MdmOpnDMfoMCM_5QB5YKuL2bD_V2Ishei_kd5rdIGWlIh2kgXKMPwKIM44l0nbcQf08GVLlfV2_YemymuBDvlJNq4kpW1c0O3WA6LUBsn956TxbQRK4ATy9_Xux2A3MJfNC1sZHKWEDhbkjbpBxxEw_FiTkWFiATYe4d0I2xWn0vgbLP6Qqrkw7521RqVSkSfpPectbWUfdyX7CIRsD51IskUkhmdX8OXoAA",
  "authentication": "3_zdnl_pglRvmSoSGclLXaG6X4PS1pxICzXI9PkqfU0"
}"#;

/// 公開鍵ラップの Vault の鍵の預託の要求（ADR 0020）。ダイジェストは `test_vectors::creator::SIGNED` のもの。
/// 認証の値は、この実装を使わずに HMAC-SHA256 で計算した。
pub const CREATED_OFFER: &str = r#"{
  "request": {
    "scope": {
      "origin": "https://example.com",
      "account_id": "AAECAwQFBgcICQoLDA0ODw",
      "account_key_id": "00112233445566778899aabbccddeeff",
      "subject": {
        "purpose": "created_vault_key",
        "vault_id": "vault-1",
        "generation": 7,
        "key_epoch": 2,
        "recipient_key_id": "0123456789abcdef0123456789abcdef",
        "recipient_generation": 3,
        "signer_id": "abababcdabababcdabababcdabababcd",
        "wrapped_key_sha256": "1NGSsSZOazBv7sxSLCchUcShT53m9UayfhinZwKaB14",
        "extension": true
      }
    },
    "service_id": "FWQ8G-2f2_2v-yzOaf74Ev0mbouuIREanwkHhks-jqY",
    "request_id": "EBESExQVFhcYGRobHB0eHw",
    "expires_at_ms": 20000,
    "recipient": "zo060cy2M-x7cMF4FKXHbs0CloUFDTRHRboFhw5YfVk"
  },
  "authentication": "H0WMC8yoiahcYIvb_9H05coyYRbU-pxE-mz4jCls-y0"
}"#;

/// 固定の要求を受領側の一時鍵と組にして、ネイティブと WASM のテストで使う。
pub fn pending() -> Result<Pending> {
    pending_for(OFFER)
}

/// [`CREATED_OFFER`] の受領側。
pub fn created_pending() -> Result<Pending> {
    pending_for(CREATED_OFFER)
}

fn pending_for(offer: &str) -> Result<Pending> {
    Ok(Pending {
        recipient: TransferSecret::from_bytes([2; 32]),
        offer: serde_json::from_str::<Offer>(offer).map_err(|_| Error::MalformedPayload)?,
    })
}
