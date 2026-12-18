//! #277 の WebUI ペアリングの golden vector。`serk-core` を使わない別の実装
//! （Python の標準ライブラリと `cryptography` の X25519・HKDF）で計算した。計算のスクリプトはコミットしない。
use super::{B64, BrowserPairing, CommitReply, ServicePairing};
use crate::error::Result;
use base64::Engine as _;
use x25519_dalek::{PublicKey, StaticSecret};

pub const REQUEST_ID: &str = "ICEiIyQlJicoKSorLC0uLw";
pub const REQUEST_ID_BYTES: [u8; 16] = [
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
];
pub const ORIGIN: &str = "https://example.com";
pub const ACCOUNT_ID: &str = "AAECAwQFBgcICQoLDA0ODw";
pub const ACCOUNT_TAG: &str = "0123456789ab";
pub const REPLACE: bool = true;
pub const NOW_MS: u64 = 1_700_000_000_000;
pub const EXPIRES_AT_MS: u64 = 1_700_000_300_000;
pub const BROWSER_SECRET: [u8; 32] = [0xa1; 32];
pub const SERVICE_SECRET: [u8; 32] = [0xb2; 32];
pub const BROWSER_RANDOM: [u8; 32] = [0xc3; 32];
pub const SERVICE_RANDOM: [u8; 32] = [0xd4; 32];
pub const BROWSER_PUBLIC_HEX: &str =
    "c306fb0ef2bf8b7f93bad98155fa37daec74db0c4cbeda6c6f1dba9d36558252";
pub const SERVICE_PUBLIC_HEX: &str =
    "db48257e1237976a74ad8cfedca00213408fe89ac6251f1b930245f242b5c31a";
pub const COMMITMENT_HEX: &str = "7ded477011a893354fd9a4d808cef0f05a76b82e36cfd15007d20792e07464c7";
pub const TRANSCRIPT_HEX: &str = "28cc0eaf4257792558ef2b5046ac5db78a9ba4f6505e5a07aae8a6e60d96d026";
pub const KEY_HEX: &str = "9b8c68e245a77476c867b8872ea0155ccf5ab2d1972af90b9b6cf7126f4d7a9f";
pub const CODE: &str = "303130";
pub const RECEIPT: &str = "aNhNVuuVOuGDbZTJ9qgKCZS9pLmDybvYDiCuO9GwS98";

pub fn service_public() -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(SERVICE_SECRET)).to_bytes()
}

pub fn browser_public() -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(BROWSER_SECRET)).to_bytes()
}

pub fn service() -> Result<ServicePairing> {
    ServicePairing::begin_with(
        ORIGIN,
        ACCOUNT_ID,
        ACCOUNT_TAG,
        REPLACE,
        NOW_MS,
        REQUEST_ID_BYTES,
        StaticSecret::from(SERVICE_SECRET),
    )
}

pub fn browser() -> Result<BrowserPairing> {
    BrowserPairing::begin_with(
        REQUEST_ID,
        ORIGIN,
        ACCOUNT_ID,
        &service_public(),
        REPLACE,
        StaticSecret::from(BROWSER_SECRET),
        zeroize::Zeroizing::new(BROWSER_RANDOM),
    )
}

/// サービスの commit の返事（⑤）。
pub fn reply() -> CommitReply {
    CommitReply {
        service_public: B64.encode(service_public()),
        service_random: B64.encode(SERVICE_RANDOM),
        account_tag: ACCOUNT_TAG.to_owned(),
        replace: REPLACE,
        expires_at_ms: EXPIRES_AT_MS,
    }
}
