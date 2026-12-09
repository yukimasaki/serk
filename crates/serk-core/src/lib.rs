//! serk の暗号コア。
//!
//! - [`envelope`]：XChaCha20-Poly1305 によるバージョン付き暗号エンベロープと AAD（ADR 0006）
//! - [`kdf`]：Argon2id + HKDF-SHA256 による Master Key / Auth Key の分離と、2 段の鍵導出（ADR 0003 / 0007 / 0012）
//! - [`keys`]：ドロップ時にゼロ化される鍵・平文の型
//! - [`secret_key`]：Secret Key の生成と文字表記（base32、5 文字ずつ `-` で区切る）
//! - [`vault`]：Vault Key の生成・Master Key によるラップと、Vault の暗号化メタデータ
//! - [`item`]：汎用アイテムペイロード（ADR 0008）の暗号化・復号
//! - [`url_match`]：ブラウザ拡張が候補を出すときの URL の照合と公開サフィックス一覧（ADR 0014 の 3）
//! - [`totp`]：ワンタイムパスワード（TOTP、RFC 6238）のコードを作る
//! - [`transfer`]：常駐エージェントからブラウザ拡張へ Vault Key を渡すときの包み方（X25519 + HKDF + XChaCha20-Poly1305。ADR 0014 の 6）
//! - [`json`]：ゼロ化できない一時コピーを作らない JSON の読み書き
//!
//! このクレートはネイティブ（CLI / Windows エージェント）と WASM（WebUI）の両方でビルドされる。
//! [`test_vectors`] の golden vector を両環境のテストで共有する。

pub mod envelope;
pub mod error;
pub mod item;
pub mod json;
pub mod kdf;
pub mod keys;
pub mod secret_key;
pub mod test_vectors;
pub mod totp;
pub mod transfer;
pub mod url_match;
pub mod vault;

pub use envelope::{Aad, Algorithm, Envelope, RecordKind, decrypt, encrypt};
pub use error::{Error, Result};
pub use item::{
    Field, FieldType, ITEM_SCHEMA_VERSION, ItemPayload, Section, decrypt_item,
    decrypt_item_revision, encrypt_item, encrypt_item_revision,
};
pub use kdf::{
    BASE_COST_RANGE, DerivedKeys, FirstStage, KdfCost, KdfCostRange, KdfParams, MASTER_COST_RANGE,
    MasterKdfParams, derive_first_stage, derive_keys, derive_keys_v2,
};
pub use keys::{AuthKey, MasterKey, Plaintext, SecretKey, SymmetricKey};
pub use totp::{Totp, TotpAlgorithm, TotpCode};
pub use url_match::{
    UrlMatch, match_item, match_url, public_suffix_list_version, registrable_domain,
};
pub use vault::{
    VaultMetadata, decrypt_vault_metadata, encrypt_vault_metadata, generate_vault_key,
    unwrap_vault_key, wrap_vault_key,
};
