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

/// 固定の要求を受領側の一時鍵と組にして、ネイティブと WASM のテストで使う。
pub fn pending() -> Result<Pending> {
    Ok(Pending {
        recipient: TransferSecret::from_bytes([2; 32]),
        offer: serde_json::from_str::<Offer>(OFFER).map_err(|_| Error::MalformedPayload)?,
    })
}
