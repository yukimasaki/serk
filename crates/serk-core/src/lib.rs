//! serk の暗号コア。
//!
//! - [`envelope`]：XChaCha20-Poly1305 によるバージョン付き暗号エンベロープと AAD（ADR 0006）
//! - [`kdf`]：Argon2id + HKDF-SHA256 による Master Key / Auth Key の分離（ADR 0003 / 0007）
//! - [`keys`]：ドロップ時にゼロ化される鍵・平文の型
//!
//! このクレートはネイティブ（CLI / Windows エージェント）と WASM（WebUI）の両方でビルドされる。
//! [`test_vectors`] の golden vector を両環境のテストで共有する。

pub mod envelope;
pub mod error;
pub mod kdf;
pub mod keys;
pub mod test_vectors;

pub use envelope::{Aad, Algorithm, Envelope, RecordKind, decrypt, encrypt};
pub use error::{Error, Result};
pub use kdf::{DerivedKeys, KdfParams, derive_keys};
pub use keys::{AuthKey, MasterKey, Plaintext, SecretKey, SymmetricKey};
