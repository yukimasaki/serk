//! ネイティブと WASM で共有する golden vector。
//!
//! 期待値を固定し、実装やクレートの更新で暗号の出力が変わらないことを検証する。
//! 期待値を書き換えるのは、エンベロープのバージョンを上げるときだけにする。

use crate::envelope::{Aad, NONCE_LEN, RecordKind};
use crate::kdf::{KdfParams, MASTER_KDF_SALT_LEN, MasterKdfParams};

/// 鍵導出の golden vector。
pub struct KdfVector {
    pub password: &'static str,
    pub secret_key_hex: &'static str,
    pub salt_hex: &'static str,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub master_key_hex: &'static str,
    pub auth_key_hex: &'static str,
}

impl KdfVector {
    /// テスト用の Argon2id パラメータ（テストを速くするため最小に近い値）。
    pub fn params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.memory_kib,
            iterations: self.iterations,
            parallelism: self.parallelism,
            salt: decode_hex(self.salt_hex),
        }
    }
}

pub const KDF_VECTOR: KdfVector = KdfVector {
    password: "correct horse battery staple",
    secret_key_hex: "000102030405060708090a0b0c0d0e0f",
    salt_hex: "73657216b2d1f5d0a4c3e2f1a0b9c8d7",
    memory_kib: 64,
    iterations: 1,
    parallelism: 1,
    master_key_hex: "5c0c3164888a2a39a904f1d69b19b3264b0ecdb39b3709dc4b51bf82149a3aed",
    auth_key_hex: "010894a39f8d1241bdfa5f0f9080ad00b3749357f6cd2df62706ad8a5cb7c417",
};

/// v2（第 2 段あり、ADR 0012）の鍵導出の golden vector。
///
/// 第 1 段は [`KDF_VECTOR`] と同じ入力を使う。Auth Key は [`KDF_VECTOR`] と同じ値になる。
/// 期待値は、Rust の実装とは別に、Node.js の `crypto.argon2Sync`（OpenSSL の Argon2id）と
/// HMAC-SHA256 で書いた HKDF で計算した。
pub struct KdfV2Vector {
    /// 第 2 段のソルト（16 バイト）。
    pub master_salt_hex: &'static str,
    pub master_memory_kib: u32,
    pub master_iterations: u32,
    pub master_parallelism: u32,
    /// v2 の Master Key。
    pub master_key_hex: &'static str,
}

impl KdfV2Vector {
    /// テスト用の第 2 段のパラメータ（並列度 2 のレーンも通すため、第 1 段と違う値にしている）。
    pub fn master_params(&self) -> MasterKdfParams {
        let mut salt = [0u8; MASTER_KDF_SALT_LEN];
        salt.copy_from_slice(&decode_hex(self.master_salt_hex));
        MasterKdfParams {
            memory_kib: self.master_memory_kib,
            iterations: self.master_iterations,
            parallelism: self.master_parallelism,
            salt,
        }
    }
}

pub const KDF_V2_VECTOR: KdfV2Vector = KdfV2Vector {
    master_salt_hex: "6d61737465722d6b64662d73616c7431",
    master_memory_kib: 128,
    master_iterations: 2,
    master_parallelism: 2,
    master_key_hex: "a8a5715f0a549e97fd9fbf75f5c607c4aefe1bb4e4ce418a6e6e18147ad2306a",
};

/// エンベロープの golden vector。
pub struct EnvelopeVector {
    pub key_hex: &'static str,
    pub nonce_hex: &'static str,
    pub plaintext: &'static str,
    pub vault_id: &'static str,
    pub item_id: &'static str,
    pub record_kind: RecordKind,
    /// アイテムの版番号（ADR 0006・0008）。`None` なら AAD に含めない。
    pub revision: Option<u64>,
    pub envelope: &'static str,
}

impl EnvelopeVector {
    pub fn aad(&self) -> Aad {
        Aad {
            revision: self.revision,
            ..Aad::new(self.vault_id, self.item_id, self.record_kind)
        }
    }

    pub fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        out.copy_from_slice(&decode_hex(self.nonce_hex));
        out
    }
}

/// 版番号の無い AAD（Vault Key のラップ・Vault メタデータと同じ形）の golden vector。
///
/// 現行のアイテムは版番号を AAD に含めるようになった（[`ITEM_VECTOR`]）。この vector は
/// 版番号の無い AAD のバイト列が変わらないことを確かめるために残す。
pub const ENVELOPE_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "404142434445464748494a4b4c4d4e4f5051525354555657",
    plaintext: "serk golden vector",
    vault_id: "vault-0001",
    item_id: "item-0001",
    record_kind: RecordKind::Item,
    revision: None,
    envelope: "v1:xchacha20poly1305:QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZX:gmkBn3uXmzafdxnzgMv-IV01uWAnsP4Tm1AaCxGNVN_4dA",
};

/// 現行のアイテム（`record_kind = item` と版番号を AAD に含める）の golden vector。
pub const ITEM_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "707172737475767778797a7b7c7d7e7f8081828384858687",
    plaintext: "serk item vector",
    vault_id: "vault-0001",
    item_id: "item-0001",
    record_kind: RecordKind::Item,
    revision: Some(7),
    envelope: "v1:xchacha20poly1305:cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaH:fXtnNSizaOu7Zdkw8XOqMKhF_cYM6CEbIo_cZnfrwJ0",
};

/// ラップ済みの Vault Key（`record_kind = vault-key` と鍵の世代を AAD に含める）の golden vector。
pub const VAULT_KEY_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7",
    plaintext: "serk vault key vector 32 bytes!!",
    vault_id: "vault-0001",
    item_id: "",
    record_kind: RecordKind::VaultKeyWrap,
    revision: Some(3),
    envelope: "v1:xchacha20poly1305:kJGSk5SVlpeYmZqbnJ2en6ChoqOkpaan:Ghbn7kPWiaqVeOxJCkhKTKmbj9sDLHIDnugmULoKiRt6gR3KAHfI87aFhCX_oiWw",
};

/// 履歴スナップショット（`record_kind = item_revision` と版番号を AAD に含める）の golden vector。
pub const REVISION_VECTOR: EnvelopeVector = EnvelopeVector {
    key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    nonce_hex: "606162636465666768696a6b6c6d6e6f7071727374757677",
    plaintext: "serk revision vector",
    vault_id: "vault-0001",
    item_id: "item-0001",
    record_kind: RecordKind::ItemRevision,
    revision: Some(42),
    envelope: "v1:xchacha20poly1305:YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3:omVgX5APKYyE6YrEO343l2lGfa3gUi7a3BFAy254HkyrqNxI",
};

/// Vault メタデータ（`record_kind = vault-meta`、版番号の無い AAD）の golden vector（#125）。
///
/// 平文は `serk-core` が書き出す正規の形（[`crate::VaultMetadata`] を JSON にしたもの）。
pub struct VaultMetadataVector {
    pub key_hex: &'static str,
    pub nonce_hex: &'static str,
    pub vault_id: &'static str,
    pub plaintext: &'static str,
    pub name: &'static str,
    pub sensitive: bool,
    pub envelope: &'static str,
}

impl VaultMetadataVector {
    pub fn aad(&self) -> Aad {
        Aad::new(self.vault_id, "", RecordKind::VaultMetadata)
    }

    pub fn nonce(&self) -> [u8; NONCE_LEN] {
        let mut out = [0u8; NONCE_LEN];
        out.copy_from_slice(&decode_hex(self.nonce_hex));
        out
    }
}

/// 印の無い Vault（印を足す前と同じ平文。偽として読む）と、高機密の印を付けた Vault。
pub const VAULT_METADATA_VECTORS: &[VaultMetadataVector] = &[
    VaultMetadataVector {
        key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        nonce_hex: "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7",
        vault_id: "vault-0001",
        plaintext: r#"{"name":"dev","description":""}"#,
        name: "dev",
        sensitive: false,
        envelope: "v1:xchacha20poly1305:sLGys7S1tre4ubq7vL2-v8DBwsPExcbH:QdfRE5sTec3ucbswuANDMiKAul7GAgZ-VojVfa947gJ1nK7gIbUecVEwYoLKZEQ",
    },
    VaultMetadataVector {
        key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        nonce_hex: "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7",
        vault_id: "vault-0002",
        plaintext: r#"{"name":"本番","description":"","sensitive":true}"#,
        name: "本番",
        sensitive: true,
        envelope: "v1:xchacha20poly1305:0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn:rjkNWGUbfq6Pu7jCo_klVU8qpi9w2Y-olTcYFima6f4bpoyr_TNVgOi0Q7tRdtpXES-A-QjmlnyAez-4RZpLkamLsQ",
    },
    // このクライアントが知らない欄（新しい版のクライアントが足した欄）を持つメタデータ（#143）。
    // 暗号化し直しても、知らない欄は表記のまま残る。
    VaultMetadataVector {
        key_hex: "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
        nonce_hex: "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7",
        vault_id: "vault-0003",
        plaintext: r#"{"name":"ops","description":"","future_level":{"tier":2,"tags":["a","\u00e9"]},"future_flag":false}"#,
        name: "ops",
        sensitive: false,
        envelope: "v1:xchacha20poly1305:4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3:m5BWgaCjcJ6vgOYaksFQE-fMIB-LE-mD0nPMpGQU8My4BEXuTt9wUjbl8EIxoKQqaT89gEMQxiISw98P8-4500f4tQ4Glljwb1Z219Emj-UClKDKUdvJz4hBtTTd2EBAW7zWr2YDgn8LiqRFFD52Q2K1tw",
    },
];

/// 読んで書き直しても同じバイト列になる平文（#143）。知らない欄の無いもの（今の形）と、
/// Vault のメタデータ・アイテム・セクション・フィールドの各階層に知らない欄があるもの。
pub struct RoundTripVector {
    /// `vault-meta` か `item`。
    pub kind: &'static str,
    pub plaintext: &'static str,
    /// 知らない欄の数（一番上の階層）。
    pub unknown: usize,
}

pub const ROUND_TRIP_VECTORS: &[RoundTripVector] = &[
    RoundTripVector {
        kind: "vault-meta",
        plaintext: r#"{"name":"dev","description":"開発用"}"#,
        unknown: 0,
    },
    RoundTripVector {
        kind: "vault-meta",
        plaintext: r#"{"name":"prod","description":"","sensitive":true,"retention_days":30}"#,
        unknown: 1,
    },
    RoundTripVector {
        kind: "item",
        plaintext: r#"{"schema_version":1,"kind":"login","title":"t","tags":["a"],"notes":"","sections":[{"name":"","fields":[{"name":"password","value":"p","type":"hidden","protected":false}]}]}"#,
        unknown: 0,
    },
    RoundTripVector {
        kind: "item",
        plaintext: r##"{"schema_version":1,"kind":"login","title":"t","tags":[],"notes":"n","sections":[{"name":"s","fields":[{"name":"password","value":"p","type":"hidden","protected":true,"expires_at":"2027-01-01"}],"collapsed":true}],"favorite":true,"icon":{"color":"#E89C00"}}"##,
        unknown: 2,
    },
];

/// Secret Key の表記の golden vector（ADR 0003）。
pub struct SecretKeyTextVector {
    pub secret_key_hex: &'static str,
    /// 正規の表記（[`crate::SecretKey::to_text`] の出力）。
    pub text: &'static str,
}

/// 正規の表記。どれも、serk-core にまとめる前の実装で作った表記をそのまま写している。
/// 期待値を書き換えると、利用者が控えた Secret Key が読めなくなる。
pub const SECRET_KEY_TEXT_VECTORS: &[SecretKeyTextVector] = &[
    // 変更前の WebUI（`web/src/lib/secretKey.ts` の `formatSecretKey`）で作った表記。
    SecretKeyTextVector {
        secret_key_hex: "00000000000000000000000000000000",
        text: "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A",
    },
    SecretKeyTextVector {
        secret_key_hex: "ffffffffffffffffffffffffffffffff",
        text: "77777-77777-77777-77777-77777-4",
    },
    SecretKeyTextVector {
        secret_key_hex: "8f3a2c19d04e7b6510aa55c3e9f0127d",
        text: "R45CY-GOQJZ-5WKEF-KKXB6-T4ASP-U",
    },
    SecretKeyTextVector {
        secret_key_hex: "7a3fb074ceabbd6acf83e00043813da4",
        text: "PI73A-5GOVO-6WVT4-D4AAE-HAJ5U-Q",
    },
    // 変更前の CLI（`serk-cli` の `secret_key::format`）で作った表記。
    SecretKeyTextVector {
        secret_key_hex: "000102030405060708090a0b0c0d0e0f",
        text: "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4",
    },
    SecretKeyTextVector {
        secret_key_hex: "0123456789abcdeffedcba9876543210",
        text: "AERUK-Z4JVP-G677W-4XKMH-MVBSC-A",
    },
    SecretKeyTextVector {
        secret_key_hex: "00e539d5141aab17e8042050714ca88f",
        text: "ADSTT-VIUDK-VRP2A-EEBIH-CTFIR-4",
    },
];

/// 正規の表記ではないが読める入力と、その鍵（16 進）。
pub const SECRET_KEY_TEXT_ACCEPTED: &[(&str, &str)] = &[
    // 小文字、区切りなし。
    (
        "aaaqeayeaudaocajbifqydiob4",
        "000102030405060708090a0b0c0d0e0f",
    ),
    // 前後の空白、区切りの代わりの空白、改行。
    (
        " aaaqe-ayeau daoca-jbifq-ydiob-4\n",
        "000102030405060708090a0b0c0d0e0f",
    ),
    // 大文字と小文字の混在、区切りの位置がずれている。
    (
        "r45c-ygoqjz5wKEF-KKXB6T4ASPu",
        "8f3a2c19d04e7b6510aa55c3e9f0127d",
    ),
    // タブ、全角スペース（U+3000）、ノーブレークスペース（U+00A0）、BOM（U+FEFF）。
    (
        "\u{feff}PI73A\t5GOVO\u{3000}6WVT4\u{a0}D4AAE-HAJ5U-Q",
        "7a3fb074ceabbd6acf83e00043813da4",
    ),
    // 変更前の WebUI は `toUpperCase()` で読んでいたので、大文字にすると base32 の文字になる文字も読む。
    // ドットなしの i（U+0131）は I、長い s（U+017F）は S。
    (
        "r45cy-goqjz-5wkef-kkxb6-t4a\u{017f}p-u",
        "8f3a2c19d04e7b6510aa55c3e9f0127d",
    ),
    (
        "\u{0131}\u{0131}\u{0131}\u{0131}\u{0131}-\u{0131}\u{0131}\u{0131}\u{0131}\u{0131}-AAAAA-AAAAA-AAAAA-A",
        "42108421084200000000000000000000",
    ),
    // ß（U+00DF）は SS、合字 ﬀ（U+FB00）は FF、ﬆ（U+FB06）は ST の 2 文字として読む。
    (
        "\u{00df}AAA-AAAAA-\u{fb00}AAA-AAAAA-\u{fb06}AAA-A",
        "9480000000000a5000000000094c0000",
    ),
];

/// 読まない入力。
pub const SECRET_KEY_TEXT_REJECTED: &[&str] = &[
    "",
    "-----",
    // 25 文字（1 文字足りない）。
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB",
    // 27 文字（1 文字多い）。
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4A",
    // base32 に無い文字（0・1・8・9 と記号）。
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-1",
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIO0-4",
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB=4",
    "AAAQE_AYEAU_DAOCA_JBIFQ_YDIOB_4",
    // 末尾の余り 2 ビットが 0 でない（4 は 11100、5 は 11101、B は 00001）。
    "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-5",
    "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-B",
    // 全角の英数字（大文字にしても全角のままなので読まない。変更前の WebUI も読まなかった）。
    "ＡＡＡＡＡ-AAAAA-AAAAA-AAAAA-AAAAA-A",
    // ß は 2 文字（SS）になるので、これは 27 文字になる。
    "\u{00df}AAAA-AAAAA-AAAAA-AAAAA-AAAAA-A",
    // ケルビン記号（U+212A）は大文字のままで K にならない（変更前の WebUI も読まなかった）。
    "\u{212a}AAAA-AAAAA-AAAAA-AAAAA-AAAAA-A",
];

/// URL の照合（ADR 0014 の 3）の golden vector。1 本のアイテム URL とページ URL の組。
///
/// `expected` は `Some("host")`（ホストが完全に一致）、`Some("domain")`（登録可能ドメインだけが一致）、
/// `None`（候補にしない）。ネイティブと WASM の両方のテストで同じ表を検証する。
pub struct UrlMatchVector {
    pub item: &'static str,
    pub host_only: bool,
    pub page: &'static str,
    pub expected: Option<&'static str>,
}

const fn um(
    item: &'static str,
    host_only: bool,
    page: &'static str,
    expected: Option<&'static str>,
) -> UrlMatchVector {
    UrlMatchVector {
        item,
        host_only,
        page,
        expected,
    }
}

pub const URL_MATCH_VECTORS: &[UrlMatchVector] = &[
    // 完全一致と登録可能ドメイン（パス・クエリ・フラグメント・ユーザー情報は比べない）
    um(
        "https://example.com/login",
        false,
        "https://example.com/other?x=1#y",
        Some("host"),
    ),
    um(
        "https://login.example.com",
        false,
        "https://www.example.com",
        Some("domain"),
    ),
    um(
        "https://example.com",
        false,
        "https://www.example.com",
        Some("domain"),
    ),
    um(
        "https://www.example.com",
        false,
        "https://example.com",
        Some("domain"),
    ),
    um(
        "https://EXAMPLE.com",
        false,
        "https://user:pw@example.COM/",
        Some("host"),
    ),
    um("https://example.com", false, "https://example.org", None),
    um(
        "https://example.com",
        false,
        "https://example.com.evil.test",
        None,
    ),
    um(
        "https://example.com",
        false,
        "https://evilexample.com",
        None,
    ),
    um("https://example.com", false, "https://notexample.com", None),
    // アイテムごとの「ホストが一致したときだけ」
    um(
        "https://login.example.com",
        true,
        "https://www.example.com",
        None,
    ),
    um(
        "https://login.example.com",
        true,
        "https://login.example.com",
        Some("host"),
    ),
    // スキーム
    um("https://example.com", false, "http://example.com", None),
    um(
        "http://example.com",
        false,
        "http://example.com",
        Some("host"),
    ),
    um(
        "http://example.com",
        false,
        "https://example.com",
        Some("host"),
    ),
    um(
        "http://example.com",
        false,
        "https://www.example.com",
        Some("domain"),
    ),
    um("https://example.com", false, "file:///etc/passwd", None),
    um(
        "https://example.com",
        false,
        "data:text/html,example.com",
        None,
    ),
    um(
        "https://example.com",
        false,
        "blob:https://example.com/uuid",
        None,
    ),
    um(
        "https://example.com",
        false,
        "chrome-extension://abcdef/page.html",
        None,
    ),
    um("https://example.com", false, "javascript:alert(1)", None),
    um("ftp://example.com", false, "https://example.com", None),
    um("https://example.com", false, "not a url", None),
    // https:// を省いた URL は https として照合する（#419）
    um("example.com", false, "https://example.com", Some("host")),
    um("example.com", false, "http://example.com", None),
    um(
        "example.com",
        false,
        "https://www.example.com",
        Some("domain"),
    ),
    um(
        "example.com/login?next=/a@b#top",
        false,
        "https://example.com/other",
        Some("host"),
    ),
    um(" example.com ", false, "https://example.com", Some("host")),
    um("example.com", false, "https://example.com.evil.test", None),
    um("example.com", false, "https://evilexample.com", None),
    um(
        "example.com:8443",
        false,
        "https://example.com:8443",
        Some("host"),
    ),
    um("example.com:8443", false, "https://example.com", None),
    um("example.com:8443", false, "http://example.com:8443", None),
    um("example.com:443", false, "https://example.com:8443", None),
    um("example.com:80", false, "http://example.com", None),
    um(
        "192.168.0.10:5001",
        false,
        "https://192.168.0.10:5001",
        Some("host"),
    ),
    um("192.168.0.10", false, "http://192.168.0.10", None),
    um("192.168.0.10", false, "https://192.168.0.11", None),
    um("[::1]:8443", false, "https://[::1]:8443", Some("host")),
    um(
        "localhost:3000",
        false,
        "https://localhost:3000",
        Some("host"),
    ),
    um("localhost:3000", false, "http://localhost:3000", None),
    um("localhost", false, "https://app.localhost", None),
    um("alice.github.io", false, "https://bob.github.io", None),
    um("co.jp", false, "https://example.co.jp", None),
    um(
        "日本語.example.jp",
        false,
        "https://xn--wgv71a119e.example.jp",
        Some("host"),
    ),
    // 省いた URL と読めない値は、どのホストにも一致させない
    um("user@example.com", false, "https://example.com", None),
    um("example.com:pw@evil.test", false, "https://evil.test", None),
    um(
        "example.com:443@evil.test",
        false,
        "https://evil.test",
        None,
    ),
    um(
        "example.com\\@evil.test",
        false,
        "https://example.com",
        None,
    ),
    um("exam\nple.com", false, "https://example.com", None),
    um("//example.com", false, "https://example.com", None),
    um("javascript:example.com", false, "https://example.com", None),
    um(
        "javascript://example.com",
        false,
        "https://example.com",
        None,
    ),
    um("1.5", false, "https://1.0.0.5", None),
    um("intranet", false, "https://intranet", None),
    // 角括弧の中に IPv6 アドレス以外を書いて、別のホストに読ませる値
    um(
        "[example.com@evil.test\\]",
        false,
        "https://evil.test",
        None,
    ),
    um(
        "[example.com@evil.test:8443\\]",
        false,
        "https://evil.test:8443",
        None,
    ),
    um("[a@[::1]", false, "https://[::1]", None),
    um("[a@0x7f.1\\]", false, "https://127.0.0.1", None),
    // ページの URL は省略を認めない
    um("https://example.com", false, "example.com", None),
    um("example.com", false, "example.com", None),
    um("example.com:8443", false, "example.com:8443", None),
    um("login.example.com", true, "https://www.example.com", None),
    // URL の解釈の差を使った誤一致
    um("http://a.localhost", false, "http://x.a.localhost", None),
    um(
        "https://nas.home.local",
        false,
        "https://evil.home.local",
        None,
    ),
    um(
        "https://nas.home.local",
        false,
        "https://nas.home.local",
        Some("host"),
    ),
    um(
        "https://example.com",
        false,
        "https://example.com@evil.test",
        None,
    ),
    um(
        "https://example.com",
        false,
        "https://example.com%2eevil.test",
        None,
    ),
    um(
        "https://example.com",
        false,
        "https://example.com．evil.test",
        None,
    ),
    um(
        "https://example.com",
        false,
        "https:example.com",
        Some("host"),
    ),
    um(
        "https://example.com",
        false,
        "https:\\\\example.com",
        Some("host"),
    ),
    um("http://127.0.0.1", false, "http://0x7f.1/", Some("host")),
    um(
        "http://127.0.0.1",
        false,
        "http://2130706433/",
        Some("host"),
    ),
    um(
        "https://example.com:443",
        false,
        "https://example.com:0443/",
        Some("host"),
    ),
    // 公開サフィックス（ICANN と PRIVATE の両方）
    um(
        "https://a.example.co.jp",
        false,
        "https://b.example.co.jp",
        Some("domain"),
    ),
    um("https://example.co.jp", false, "https://other.co.jp", None),
    um("https://co.jp", false, "https://co.jp", Some("host")),
    um("https://co.jp", false, "https://example.co.jp", None),
    um("https://example.co.jp", false, "https://co.jp", None),
    um(
        "https://alice.github.io",
        false,
        "https://bob.github.io",
        None,
    ),
    um(
        "https://alice.github.io",
        false,
        "https://www.alice.github.io",
        Some("domain"),
    ),
    um("https://github.io", false, "https://alice.github.io", None),
    um(
        "https://github.io",
        false,
        "https://github.io",
        Some("host"),
    ),
    // ワイルドカードと例外の規則（`*.ck` と `!www.ck`）
    um("https://a.foo.ck", false, "https://b.foo.ck", None),
    um(
        "https://a.foo.ck",
        false,
        "https://x.a.foo.ck",
        Some("domain"),
    ),
    um(
        "https://www.ck",
        false,
        "https://sub.www.ck",
        Some("domain"),
    ),
    // 一覧に無い TLD は、最後のラベルを公開サフィックスとみなす。ラベルが 1 つのホストは完全一致だけ
    um(
        "https://app.intranet.internal",
        false,
        "https://www.intranet.internal",
        Some("domain"),
    ),
    um("https://intranet", false, "https://intranet", Some("host")),
    um("https://intranet", false, "https://www.intranet", None),
    // IP アドレスと localhost は完全一致だけ
    um(
        "https://192.168.0.10",
        false,
        "https://192.168.0.10",
        Some("host"),
    ),
    um("https://192.168.0.10", false, "https://192.168.0.11", None),
    um(
        "https://192.168.0.10",
        false,
        "https://10.192.168.0.10",
        None,
    ),
    um("https://[::1]", false, "https://[::1]/", Some("host")),
    um("https://[::1]", false, "https://[::2]/", None),
    um(
        "http://localhost",
        false,
        "http://localhost:3000",
        Some("host"),
    ),
    um("http://localhost", false, "http://app.localhost", None),
    um(
        "http://app.localhost",
        false,
        "http://other.localhost",
        None,
    ),
    // 末尾が `.` のホストは完全一致だけ
    um(
        "https://example.com.",
        false,
        "https://www.example.com.",
        None,
    ),
    um(
        "https://example.com.",
        false,
        "https://example.com.",
        Some("host"),
    ),
    // ポート：書いたときだけページの実際のポートと一致させる
    um(
        "https://example.com:8443",
        false,
        "https://example.com:8443/",
        Some("host"),
    ),
    um(
        "https://example.com:8443",
        false,
        "https://example.com",
        None,
    ),
    um(
        "https://example.com:8443",
        false,
        "https://www.example.com:8443",
        Some("domain"),
    ),
    um(
        "https://example.com:8443",
        false,
        "https://www.example.com:9000",
        None,
    ),
    um(
        "https://example.com:443",
        false,
        "https://example.com",
        Some("host"),
    ),
    um(
        "https://example.com:443",
        false,
        "https://example.com:8443",
        None,
    ),
    um(
        "https://example.com:443",
        false,
        "https://www.example.com:8443",
        None,
    ),
    um(
        "https://example.com",
        false,
        "https://example.com:8443",
        Some("host"),
    ),
    um(
        "http://example.com:80",
        false,
        "http://example.com:8080",
        None,
    ),
    um(
        "http://example.com:80",
        false,
        "https://example.com:80",
        Some("host"),
    ),
    um(
        "http://example.com:80",
        false,
        "http://example.com",
        Some("host"),
    ),
    um(
        "http://example.com:8080",
        false,
        "https://example.com",
        None,
    ),
    um("https://[::1]:443", false, "https://[::1]:8443", None),
    um(
        "https://example.com:",
        false,
        "https://example.com:8443",
        Some("host"),
    ),
    // 国際化ドメイン名は ASCII（Punycode）で照合する
    um(
        "https://日本語.example.jp",
        false,
        "https://xn--wgv71a119e.example.jp",
        Some("host"),
    ),
    um(
        "https://日本語.example.jp",
        false,
        "https://www.example.jp",
        Some("domain"),
    ),
    um("https://example.com", false, "https://exаmple.com", None),
    um("https://exаmple.com", false, "https://example.com", None),
    um("https://公司.cn", false, "https://www.xn--55qx5d.cn", None),
    um(
        "https://www.公司.cn",
        false,
        "https://x.www.xn--55qx5d.cn",
        Some("domain"),
    ),
    um(
        "https://xn--55qx5d.cn",
        false,
        "https://xn--55qx5d.cn",
        Some("host"),
    ),
];

/// アイテムの URL として照合に使える値か（ADR 0014 の 3、#419）の golden vector。
/// `http`・`https` の URL と、`https://` を省いた URL だけが `true`。
pub const ITEM_URL_VECTORS: &[(&str, bool)] = &[
    ("https://example.com/login", true),
    ("http://example.com", true),
    ("https://intranet", true),
    ("https://user@example.com", true),
    ("example.com", true),
    ("EXAMPLE.com/login", true),
    ("example.com.", true),
    ("sub_domain.example.com", true),
    ("example.com:8443", true),
    ("example.com:8443/a:b", true),
    ("example.com?x=a@b", true),
    ("example.com/@user", true),
    ("192.168.0.10", true),
    ("192.168.0.10:5001/admin", true),
    ("[::1]", true),
    ("[2001:db8::1]", true),
    ("[2001:DB8:0:0::1]:8443/x", true),
    ("[::ffff:192.0.2.1]", true),
    ("example.com:0443", true),
    ("example。com", true),
    ("example．com", true),
    ("example｡com", true),
    ("日本語。example.jp", true),
    ("[::1]:8443/", true),
    ("localhost", true),
    ("localhost:3000", true),
    ("日本語.example.jp", true),
    (" example.com\t", true),
    ("", false),
    ("   ", false),
    ("none", false),
    ("intranet", false),
    ("intranet:8080", false),
    ("tel:110", false),
    ("/login", false),
    ("./login", false),
    ("../login", false),
    ("//example.com", false),
    ("/example.com/login", false),
    ("///example.com", false),
    (":8443", false),
    ("://example.com", false),
    ("?example.com", false),
    ("#example.com", false),
    ("?x=1", false),
    ("#top", false),
    (".", false),
    (".example.com", false),
    ("example..com", false),
    ("example.com..", false),
    ("javascript:alert(1)", false),
    ("javascript://example.com/%0aalert(1)", false),
    ("data:text/html,example.com", false),
    ("data:1", false),
    ("mailto:user@example.com", false),
    ("file:///etc/passwd", false),
    ("ftp://example.com", false),
    ("blob:https://example.com/x", false),
    ("view-source:example.com", false),
    ("chrome-extension://abcdef/page.html", false),
    ("androidapp://com.example.app", false),
    ("ms-settings:privacy", false),
    ("user@example.com", false),
    ("user:pw@example.com", false),
    ("example.com:8443@evil.test", false),
    ("example.com\\@evil.test", false),
    ("example.com%2eevil.test", false),
    ("example.com%40evil.test", false),
    ("C:\\Temp\\a.txt", false),
    ("C:/a.txt", false),
    ("\\\\server.example.com\\share", false),
    ("exam ple.com", false),
    ("example.com memo", false),
    ("example.com/a b", false),
    ("exam\nple.com", false),
    ("exam\u{0}ple.com", false),
    ("example.com\u{3000}evil.test", false),
    ("example.com,example.org", false),
    ("example.com，example.org", false),
    ("*.example.com", false),
    ("example.com:", false),
    ("example.com:x", false),
    ("example.com:99999", false),
    ("example.com:80:90", false),
    ("example.com：8443", false),
    ("example.com／evil.test", false),
    ("1.5", false),
    ("1.2.3", false),
    ("0x7f.1", false),
    ("127.1", false),
    ("2130706433", false),
    ("192.168.0.010", false),
    ("256.1.1.1", false),
    ("::1", false),
    ("fe80::1", false),
    ("[::1", false),
    ("[example.com@evil.test\\]", false),
    ("[example.com@evil.test:8443\\]", false),
    ("[a@[::1]", false),
    ("[a@0x7f.1\\]", false),
    ("[]", false),
    ("[]:443", false),
    ("[::1%25eth0]", false),
    ("[fe80::1%eth0]", false),
    ("[192.0.2.10]", false),
    ("[::1]evil.test", false),
    ("[::1]@evil.test", false),
    ("[::1/x]", false),
    ("[::g]", false),
    ("example.com:0", false),
    ("example.com:000", false),
    ("[::1]:0", false),
    ("https://example.com:0", false),
    ("example.com、example.org", false),
    ("「example.com」", false),
    ("example.com」", false),
    ("｢example.com｣", false),
    ("example.com､example.org", false),
    ("【example.com】", false),
    ("（example.com）", false),
    ("“example.com”", false),
    ("example.com…", false),
    ("[::1]x", false),
    ("[example.com]", false),
    ("[::1]:", false),
    ("https://", false),
    ("https:", false),
    ("https://exam ple.com", false),
    ("https//example.com", false),
    ("http;//example.com", false),
    ("https.//example.com", false),
];

/// iframe の照合の golden vector。アイテムは URL を複数持てる。
///
/// `chain` は、トップのページから入力欄があるフレームまでの URL の列（トップ → … → 入力欄のフレーム）。
/// 要素が 1 つなら、フレームの無いトップのページだけを照合する。
pub struct FrameMatchVector {
    pub items: &'static [&'static str],
    pub host_only: bool,
    pub chain: &'static [&'static str],
    pub expected: Option<&'static str>,
}

pub const FRAME_MATCH_VECTORS: &[FrameMatchVector] = &[
    // https:// を省いた URL も、https のホストの完全一致として数える（http のフレームには合わない）
    FrameMatchVector {
        items: &["example.com", "auth.example.net"],
        host_only: false,
        chain: &["https://example.com", "https://auth.example.net"],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["example.com"],
        host_only: false,
        chain: &["https://www.example.com", "https://example.com"],
        expected: None,
    },
    FrameMatchVector {
        items: &["example.com", "auth.example.net"],
        host_only: false,
        chain: &["https://example.com", "http://auth.example.net"],
        expected: None,
    },
    FrameMatchVector {
        items: &["example.com"],
        host_only: false,
        chain: &["example.com"],
        expected: None,
    },
    // フレームなし・同じ origin のフレームは、ページとして照合する（登録可能ドメインも使う）
    FrameMatchVector {
        items: &["https://login.example.com"],
        host_only: false,
        chain: &["https://www.example.com/a"],
        expected: Some("domain"),
    },
    FrameMatchVector {
        items: &["https://login.example.com"],
        host_only: false,
        chain: &["https://www.example.com/a", "https://www.example.com/b"],
        expected: Some("domain"),
    },
    // 別の origin のフレームは、トップとフレームの両方にホストが完全に一致する URL が要る
    FrameMatchVector {
        items: &["https://login.example.com"],
        host_only: false,
        chain: &["https://www.example.com", "https://login.example.com"],
        expected: None,
    },
    FrameMatchVector {
        items: &["https://login.example.com", "https://www.example.com"],
        host_only: false,
        chain: &["https://www.example.com", "https://login.example.com"],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://login.example.com", "https://www.example.com"],
        host_only: true,
        chain: &["https://www.example.com", "https://login.example.com"],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://login.example.com", "https://www.example.com"],
        host_only: false,
        chain: &["https://evil.example.com", "https://login.example.com"],
        expected: None,
    },
    FrameMatchVector {
        items: &["https://login.example.com", "https://www.example.com"],
        host_only: false,
        chain: &["https://www.example.com", "https://evil.example.com"],
        expected: None,
    },
    // ホストが同じでポートだけ違うフレーム：ポートを書いた URL は書いたポートのフレームにだけ、書いていない URL はどのポートにも合う
    FrameMatchVector {
        items: &["https://example.com"],
        host_only: false,
        chain: &["https://example.com", "https://example.com:8443"],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://example.com:8443", "https://example.com"],
        host_only: false,
        chain: &["https://example.com", "https://example.com:8443"],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://example.com:8443"],
        host_only: false,
        chain: &["https://example.com", "https://example.com:8443"],
        expected: None,
    },
    // トップがダウングレードされた http なら、https の URL だけのアイテムは出さない
    FrameMatchVector {
        items: &["https://login.example.com", "https://www.example.com"],
        host_only: false,
        chain: &["http://www.example.com", "https://login.example.com"],
        expected: None,
    },
    FrameMatchVector {
        items: &["http://www.example.com", "https://login.example.com"],
        host_only: false,
        chain: &["http://www.example.com", "https://login.example.com"],
        expected: Some("host"),
    },
    // 同じ登録可能ドメインでも、公開サフィックスの下で別の人が持つ origin には出さない
    FrameMatchVector {
        items: &["https://alice.github.io", "https://bob.example.com"],
        host_only: false,
        chain: &["https://alice.github.io", "https://bob.github.io"],
        expected: None,
    },
    // フレームやトップが http・https 以外なら出さない
    FrameMatchVector {
        items: &["https://example.com"],
        host_only: false,
        chain: &["https://example.com", "about:blank"],
        expected: None,
    },
    FrameMatchVector {
        items: &["https://example.com"],
        host_only: false,
        chain: &["file:///x.html"],
        expected: None,
    },
    // 祖先のフレームもすべて照合する：bank → evil の iframe → bank の iframe
    FrameMatchVector {
        items: &["https://bank.example.com"],
        host_only: false,
        chain: &[
            "https://bank.example.com",
            "https://evil.test",
            "https://bank.example.com",
        ],
        expected: None,
    },
    FrameMatchVector {
        items: &["https://bank.example.com", "https://evil.test"],
        host_only: false,
        chain: &[
            "https://bank.example.com",
            "https://evil.test",
            "https://bank.example.com",
        ],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://bank.example.com", "https://widget.example.com"],
        host_only: false,
        chain: &[
            "https://bank.example.com",
            "https://widget.example.com",
            "https://widget.example.com/inner",
        ],
        expected: Some("host"),
    },
    FrameMatchVector {
        items: &["https://bank.example.com", "https://widget.example.com"],
        host_only: false,
        chain: &[
            "https://bank.example.com",
            "https://evil.test",
            "https://widget.example.com",
        ],
        expected: None,
    },
    // 空の列は候補にしない
    FrameMatchVector {
        items: &["https://example.com"],
        host_only: false,
        chain: &[],
        expected: None,
    },
    // 解釈できないアイテムの URL は無視する
    FrameMatchVector {
        items: &["???", "https://example.com"],
        host_only: false,
        chain: &["https://example.com"],
        expected: Some("host"),
    },
];

/// 登録可能ドメインの golden vector（ホストは ASCII の小文字）。
pub struct RegistrableVector {
    pub host: &'static str,
    pub expected: Option<&'static str>,
}

pub const REGISTRABLE_DOMAIN_VECTORS: &[RegistrableVector] = &[
    RegistrableVector {
        host: "example.com",
        expected: Some("example.com"),
    },
    RegistrableVector {
        host: "www.example.com",
        expected: Some("example.com"),
    },
    RegistrableVector {
        host: "a.b.example.co.jp",
        expected: Some("example.co.jp"),
    },
    RegistrableVector {
        host: "co.jp",
        expected: None,
    },
    RegistrableVector {
        host: "jp",
        expected: None,
    },
    RegistrableVector {
        host: "alice.github.io",
        expected: Some("alice.github.io"),
    },
    RegistrableVector {
        host: "www.alice.github.io",
        expected: Some("alice.github.io"),
    },
    RegistrableVector {
        host: "github.io",
        expected: None,
    },
    RegistrableVector {
        host: "foo.ck",
        expected: None,
    },
    RegistrableVector {
        host: "a.foo.ck",
        expected: Some("a.foo.ck"),
    },
    RegistrableVector {
        host: "www.ck",
        expected: Some("www.ck"),
    },
    RegistrableVector {
        host: "x.www.ck",
        expected: Some("www.ck"),
    },
    RegistrableVector {
        host: "a.b.intranet.internal",
        expected: Some("intranet.internal"),
    },
    RegistrableVector {
        host: "intranet",
        expected: None,
    },
    RegistrableVector {
        host: "xn--55qx5d.cn",
        expected: None,
    },
    RegistrableVector {
        host: "www.xn--55qx5d.cn",
        expected: Some("www.xn--55qx5d.cn"),
    },
    RegistrableVector {
        host: "example.com.",
        expected: None,
    },
    RegistrableVector {
        host: "a..example.com",
        expected: None,
    },
    RegistrableVector {
        host: "www.city.kawasaki.jp",
        expected: Some("city.kawasaki.jp"),
    },
    RegistrableVector {
        host: "bar.kawasaki.jp",
        expected: None,
    },
    RegistrableVector {
        host: "alice.GITHUB.io",
        expected: Some("alice.github.io"),
    },
    RegistrableVector {
        host: "www.日本語.jp",
        expected: Some("xn--wgv71a119e.jp"),
    },
    RegistrableVector {
        host: "127.0.0.1",
        expected: None,
    },
    RegistrableVector {
        host: "",
        expected: None,
    },
];

/// ワンタイムパスワード（TOTP）の golden vector。
pub struct TotpVector {
    /// フィールドの値（`otpauth://` の URI か、Base32 のセットアップキー）。
    pub input: &'static str,
    pub unix_secs: u64,
    pub code: &'static str,
    /// 次のコードに替わるまでの秒数。
    pub remaining: u64,
}

/// RFC 6238 の付録 B のテストベクタ（セットアップキーは ASCII の `1234567890…` を Base32 にしたもの、8 桁・30 秒）、
/// 同じ SHA-1 のセットアップキーを Base32 だけで渡した既定（6 桁）の値、7 桁の値、ラベルの無い URI。期待値は、Rust の実装とは別に、
/// Python の `hmac` で計算して付録の値と一致することを確かめた。
pub const TOTP_VECTORS: &[TotpVector] = &[
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 59,
        code: "94287082",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 59,
        code: "46119246",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 59,
        code: "90693936",
        remaining: 1,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 59,
        code: "287082",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 1111111109,
        code: "07081804",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 1111111109,
        code: "68084774",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 1111111109,
        code: "25091201",
        remaining: 1,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 1111111109,
        code: "081804",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 1111111111,
        code: "14050471",
        remaining: 29,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 1111111111,
        code: "67062674",
        remaining: 29,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 1111111111,
        code: "99943326",
        remaining: 29,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 1111111111,
        code: "050471",
        remaining: 29,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 1234567890,
        code: "89005924",
        remaining: 30,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 1234567890,
        code: "91819424",
        remaining: 30,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 1234567890,
        code: "93441116",
        remaining: 30,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 1234567890,
        code: "005924",
        remaining: 30,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 2000000000,
        code: "69279037",
        remaining: 10,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 2000000000,
        code: "90698825",
        remaining: 10,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 2000000000,
        code: "38618901",
        remaining: 10,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 2000000000,
        code: "279037",
        remaining: 10,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8&issuer=RFC6238",
        unix_secs: 20000000000,
        code: "65353130",
        remaining: 10,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA256?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA====&algorithm=SHA256&digits=8",
        unix_secs: 20000000000,
        code: "77737706",
        remaining: 10,
    },
    TotpVector {
        input: "otpauth://totp/RFC6238:SHA512?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA%3D&algorithm=SHA512&digits=8&period=30",
        unix_secs: 20000000000,
        code: "47863826",
        remaining: 10,
    },
    TotpVector {
        input: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 20000000000,
        code: "353130",
        remaining: 10,
    },
    // 7 桁（RFC の 8 桁の値の下 7 桁）。
    TotpVector {
        input: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=7",
        unix_secs: 59,
        code: "4287082",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=7",
        unix_secs: 1111111109,
        code: "7081804",
        remaining: 1,
    },
    // ラベルの無い URI（`totp` のすぐ後ろが `?` か `/?`）。
    TotpVector {
        input: "otpauth://totp?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 59,
        code: "287082",
        remaining: 1,
    },
    TotpVector {
        input: "otpauth://totp/?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
        unix_secs: 1111111109,
        code: "081804",
        remaining: 1,
    },
];

/// 読まない値と、断る理由（[`crate::Error::MalformedTotp`] の中身）。
pub const TOTP_REJECTED: &[(&str, &str)] = &[
    ("", "セットアップキーが Base32 で 16 文字より短いです"),
    ("   ", "セットアップキーが Base32 で 16 文字より短いです"),
    // セットアップキーではない値（パスワードなど）。
    ("hunter2-password!", "Base32 ではない文字があります"),
    ("JBSWY3DPEHPK3PX0", "Base32 ではない文字があります"),
    // 8 文字（5 バイト）。
    (
        "JBSWY3DP",
        "セットアップキーが Base32 で 16 文字より短いです",
    ),
    // 17 文字（Base32 としてありえない長さ）。
    ("JBSWY3DPEHPK3PXPA", "Base32 として長さが正しくありません"),
    ("JBSWY3DP=EHPK3PXP", "Base32 の「=」は末尾にだけ置けます"),
    (
        "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1",
        "TOTP（otpauth://totp/）ではない URI です",
    ),
    (
        "otpauth:totp/x?secret=JBSWY3DPEHPK3PXP",
        "URI の形式が正しくありません",
    ),
    ("otpauth://totp", "URI の形式が正しくありません"),
    ("otpauth://totpx", "URI の形式が正しくありません"),
    ("otpauth://totp/x", "URI に secret がありません"),
    (
        "otpauth://totp/x?issuer=Example",
        "URI に secret がありません",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DP%ZZEHPK3PXP",
        "URI の形式が正しくありません",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=GEZDGNBVGY3TQOJQ",
        "URI に secret が複数あります",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5",
        "対応していないアルゴリズムです",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=5",
        "桁数（digits）は 6〜8 です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=10",
        "桁数（digits）は 6〜8 です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=0",
        "間隔（period）は 1〜3600 秒です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=+8",
        "桁数（digits）は 6〜8 です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&encoder=steam",
        "対応していないコードの形式（encoder）です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=abc",
        "間隔（period）は 1〜3600 秒です",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=6&digits=8",
        "URI に同じパラメータが複数あります",
    ),
    (
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PX1",
        "Base32 ではない文字があります",
    ),
];

/// ADR 0020 の公開鍵ラップ。RFC 9180 の手順を Python と libsodium で別に実行して照合した値。
pub mod account_encryption {
    use crate::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};

    pub const ACCOUNT_ID: &str = "42";
    pub const KEY_ID: &str = "0123456789abcdef0123456789abcdef";
    pub const GENERATION: u64 = 3;
    pub const VAULT_ID: &str = "vault-α";
    pub const KEY_EPOCH: u64 = 7;
    pub const VAULT_KEY: [u8; 32] = [0x56; 32];
    pub const PRIVATE_WRAP: &str = "v1:account-private-key:xchacha20poly1305:AAECAwQFBgcICQoLDA0ODxAREhMUFRYX:k1G15eY9a1Jzd9ULLaLdxKlcGXDnJ8XQKmaFhDXJa_aFk0pvfMHPaSHknzVf005k";
    pub const PUBLIC_MAC: &str =
        "v1:account-public-key:hmac-sha256:lMC5peD8p9ywM-zzXjCQ6j4pacH5kqDOuYE1V097oO8";
    pub const VAULT_WRAP: &str = "v1:vault-key:hpke-x25519-hkdf-sha256-chacha20poly1305:0123456789abcdef0123456789abcdef:CaJkmkt7eYo-MF73qky8PRAJgxhvjQwMHiBT_jEKy2k:XGvmhIRNpqDFptNVt7JARRWV6ZkLOKmrw5rzWvbTSybYfK1tj5zUY0b1XFKLl0wY";
    pub const PUBLIC_KEY_HEX: &str =
        "2a082bd0a097bda77158deadbecf043d15e5d09845bf8cfcd2d294d0b0a4ed04";

    pub const RECIPIENT_SECRET_HEX: &str =
        "30a4471575ede40d4d915f39d8a5fb27a8d6c794b7c6d4527c8910aa18a2c162";
    pub const EPHEMERAL_SECRET_HEX: &str =
        "6816982a157269a2c1daa45175b63726569da765d719bc66809fe36e3cca9244";
    pub const RECIPIENT: AccountEncryptionBinding<'static> = AccountEncryptionBinding {
        account_id: ACCOUNT_ID,
        key_id: KEY_ID,
        generation: GENERATION,
    };
    pub const VAULT: PublicVaultKeyBinding<'static> = PublicVaultKeyBinding {
        recipient: RECIPIENT,
        vault_id: VAULT_ID,
        key_epoch: KEY_EPOCH,
    };
}

/// 常駐エージェントから拡張へ Vault Key を渡すときの包み方（[`crate::transfer`]。ADR 0014 の 6）。
/// ネイティブ（常駐エージェント）と WASM（拡張）で同じ値になることを確かめる。
pub mod key_transfer {
    /// 受取先（拡張）の使い捨ての秘密鍵。
    pub const RECIPIENT_SECRET: [u8; 32] = [0x11; 32];
    pub const RECIPIENT_PUBLIC_HEX: &str =
        "7b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13";
    /// 包む側（常駐エージェント）の使い捨ての秘密鍵。
    pub const SENDER_SECRET: [u8; 32] = [0x22; 32];
    pub const NONCE: [u8; 24] = [0x33; 24];
    pub const VAULT_KEY: [u8; 32] = [0x44; 32];
    pub const VAULT_ID: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
    pub const GENERATION: u64 = 2;
    pub const KEY_EPOCH: u64 = 3;
    pub const REQUEST_NONCE: &str = "00112233445566778899aabbccddeeff";
    /// 受取先の公開鍵の指紋（`transfer::recipient_fingerprint`）。
    pub const RECIPIENT_FINGERPRINT: &str = "d19b f3f0 8278 2c87";
    pub const ORIGIN: &str = "https://serk.example.com";
    pub const ACCOUNT_ID: &str = "d3d3d3d3d3d3d3d3d3d3dw";
    /// 形 3 で包んだ値。Rust の実装とは別に、Python で書いた X25519・HKDF-SHA256・XChaCha20-Poly1305 でも
    /// 同じ値になることを確かめた。
    pub const WRAPPED_V3: &str = "v3:x25519-xchacha20poly1305:D6poTtKIZ7l_Smot7l34zpdOdrcBjj8iocTPJnhXDyA:MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMz:1rs6XCQdaHDtcxrAKYStLUt2RasNJcZSZohIiitlRJ8dgcjapAI2qUBUlIXDNOib";
}

/// Account Key と、それを包む 3 つの鍵（[`crate::account_key`]。ADR 0017・0018）。
///
/// 鍵の導出（PRF Wrap Key、Recovery Wrap Key、Recovery Auth Key、PRF の入力）と復旧キーの表記の期待値は、
/// Rust の実装とは別に、Python の `hmac`・`hashlib`・`base64` で書いた HKDF-SHA256 と base32 で計算した。
/// エンベロープは決まった nonce で暗号化した値で、ネイティブと WASM で同じになることを確かめる。
/// PRF と復旧キーのラップは、Python で書いた XChaCha20-Poly1305 でも同じ値になることを確かめた。
pub mod account_key_vectors {
    /// Master Key は [`super::KDF_V2_VECTOR`] の値。
    pub const ACCOUNT_KEY_HEX: &str =
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
    pub const ACCOUNT_KEY_ID: &str = "00112233445566778899aabbccddeeff";
    /// Master Key で包んだ Account Key（nonce は `b0`〜`c7`）。
    pub const MASTER_WRAP: &str = "v1:xchacha20poly1305:sLGys7S1tre4ubq7vL2-v8DBwsPExcbH:hSQKoyS186PCEvaLQvl5YInUNALhDrHHRwaRGv24MGLGrovM8Z3YiJlVckrTJY37";
    pub const MASTER_WRAP_NONCE_START: u8 = 0xb0;

    /// Account Key でラップした Vault Key（nonce は `c0`〜`d7`）。Vault Key は [`super::VAULT_KEY_VECTOR`] の平文。
    pub const VAULT_ID: &str = "vault-0001";
    pub const KEY_EPOCH: u64 = 3;
    pub const VAULT_KEY: &[u8; 32] = b"serk vault key vector 32 bytes!!";
    pub const VAULT_WRAP: &str = "v1:xchacha20poly1305:wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX:zEwL7126wfLLPCL0hEUUXNvlGs_1PxP9B35OmwT_Rger78JklnnQYutuLab4N3Ta";
    pub const VAULT_WRAP_NONCE_START: u8 = 0xc0;

    /// `SHA-256("serk/v1/prf-unlock")`。
    pub const PRF_UNLOCK_INPUT_HEX: &str =
        "ec57631b8eed14de005e483802481efc7bd883ae6f6041d7b57ede1c0d7e3a00";
    /// PRF の出力（`01`〜`20`）。Secret Key は [`super::KDF_VECTOR`] の値。
    pub const PRF_OUTPUT_HEX: &str =
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
    pub const CREDENTIAL_ID_HEX: &str = "c0ffee00112233445566778899aabbcc";
    /// クレデンシャル ID の base64url（AAD の `item_id`）。
    pub const CREDENTIAL_ID_B64: &str = "wP_uABEiM0RVZneImaq7zA";
    pub const PRF_WRAP_KEY_HEX: &str =
        "06746be8a4807c7080338029f18850757e15494ac951f243e369b3b109018b23";
    /// 読まなくなった v1 のラップ（AAD の `vault_id` が空。nonce は `d0`〜`e7`）。開かないことを確かめる。
    pub const PRF_WRAP_V1: &str = "v1:xchacha20poly1305:0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn:uuXrXuHjQWqF_hIl3uDdnKo3U1vCsxBGgUIDU1S6hHqlosHfXhkIpZgZJu1OyXYR";
    /// PRF Wrap Key で包んだ Account Key（AAD の `vault_id` に [`ACCOUNT_KEY_ID`]。nonce は `10`〜`27`）。
    pub const PRF_WRAP_V2: &str = "v1:xchacha20poly1305:EBESExQVFhcYGRobHB0eHyAhIiMkJSYn:jejs05d7q6Gr242tksT6-lwNZhb_C0aA95rS9DiWFSSK2UBUFgQRs4JL_LLEgW3K";
    pub const PRF_WRAP_V2_NONCE_START: u8 = 0x10;

    pub const RECOVERY_KEY_HEX: &str = "f0e1d2c3b4a5968778695a4b3c2d1e0f";
    pub const RECOVERY_KEY_TEXT_WITH_EXPANSION: &str = "r k-ßAAA-AAAAA-AAAAA-AAAAA-AAAAA-A";
    pub const SECRET_KEY_STARTING_WITH_RK: &str = "RKAAA-AAAAA-AAAAA-AAAAA-AAAAA-A";
    pub const RECOVERY_KEY_TEXT: &str = "RK-6DQ5F-Q5UUW-LIO6D-JLJFT-YLI6B-4";
    pub const RECOVERY_WRAP_KEY_HEX: &str =
        "23551266d12412ab9a024c5ef191ba772150d5c7c23d66a5b9be7185cd1bc751";
    pub const RECOVERY_AUTH_KEY_HEX: &str =
        "811ee7fd6dd38c300101ba887d359549c39c7d9b23664209112d393f592e5a48";
    pub const RECOVERY_KEY_ID: &str = "ffeeddccbbaa99887766554433221100";
    /// 読まなくなった v1 のラップ（AAD の `vault_id` が空。nonce は `e0`〜`f7`）。開かないことを確かめる。
    pub const RECOVERY_WRAP_V1: &str = "v1:xchacha20poly1305:4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3:IOKESz7wjz87xa9JbfBSUZJBsN_hpmdM5xBBBAzmbt3CamG3ehmBK_inU59ehMxc";
    /// Recovery Wrap Key で包んだ Account Key（AAD の `vault_id` に [`ACCOUNT_KEY_ID`]。nonce は `30`〜`47`）。
    pub const RECOVERY_WRAP_V2: &str = "v1:xchacha20poly1305:MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZH:mNF6Sw3d3c0tG-avLrH53LAzRVssmkVsgEncnGLwAZsJL-6ePP8REdwxOvTmNefM";
    pub const RECOVERY_WRAP_V2_NONCE_START: u8 = 0x30;

    /// `start` から 1 ずつ増える 24 バイトの nonce。
    pub fn nonce(start: u8) -> [u8; 24] {
        let mut out = [0u8; 24];
        for (i, b) in out.iter_mut().enumerate() {
            *b = start.wrapping_add(i as u8);
        }
        out
    }
}

/// 16 進文字列をバイト列にする（golden vector の定数専用。不正な入力は空のバイトとして扱う）。
pub fn decode_hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16).unwrap_or(0);
            let lo = pair
                .get(1)
                .and_then(|c| (*c as char).to_digit(16))
                .unwrap_or(0);
            ((hi << 4) | lo) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::{Envelope, decrypt, encrypt_with_nonce};
    use crate::kdf::{derive_first_stage, derive_keys, derive_keys_v2};
    use crate::keys::{SecretKey, SymmetricKey};

    #[test]
    fn kdf_golden_vector() {
        let v = &KDF_VECTOR;
        let sk = SecretKey::from_slice(&decode_hex(v.secret_key_hex)).unwrap();
        let keys = derive_keys(v.password.as_bytes(), &sk, &v.params()).unwrap();
        assert_eq!(hex::encode(keys.master_key.as_bytes()), v.master_key_hex);
        assert_eq!(hex::encode(keys.auth_key.as_bytes()), v.auth_key_hex);
    }

    #[test]
    fn kdf_v2_golden_vector() {
        let v1 = &KDF_VECTOR;
        let v = &KDF_V2_VECTOR;
        let sk = SecretKey::from_slice(&decode_hex(v1.secret_key_hex)).unwrap();
        let keys = derive_keys_v2(
            v1.password.as_bytes(),
            &sk,
            &v1.params(),
            &v.master_params(),
        )
        .unwrap();
        assert_eq!(hex::encode(keys.master_key.as_bytes()), v.master_key_hex);
        // Auth Key は v1 と同じ値。
        assert_eq!(hex::encode(keys.auth_key.as_bytes()), v1.auth_key_hex);

        // 段を分けて呼んでも同じ値。v1 の Master Key も v1 の golden vector と一致する。
        let stage = derive_first_stage(v1.password.as_bytes(), &sk, &v1.params()).unwrap();
        assert_eq!(
            hex::encode(stage.master_key_v1().unwrap().as_bytes()),
            v1.master_key_hex
        );
        assert_eq!(
            hex::encode(stage.master_key_v2(&v.master_params()).unwrap().as_bytes()),
            v.master_key_hex
        );
    }

    #[test]
    fn envelope_golden_vector() {
        let v = &ENVELOPE_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);

        let parsed: Envelope = v.envelope.parse().unwrap();
        let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
    }

    #[test]
    fn revision_golden_vector() {
        let v = &REVISION_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);
        assert_eq!(v.aad(), Aad::revision(v.vault_id, v.item_id, 42));

        let parsed: Envelope = v.envelope.parse().unwrap();
        let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
        // 版番号が違えば、同じ種別でも復号できない。
        assert!(decrypt(&key, &parsed, &Aad::revision(v.vault_id, v.item_id, 41)).is_err());
    }

    #[test]
    fn item_golden_vector() {
        let v = &ITEM_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);
        assert_eq!(v.aad(), Aad::item(v.vault_id, v.item_id, 7));

        let parsed: Envelope = v.envelope.parse().unwrap();
        let pt = decrypt(&key, &parsed, &v.aad()).unwrap();
        assert_eq!(pt.as_bytes(), v.plaintext.as_bytes());
        // 古い版・新しい版として、また同じ版番号の履歴としては読めない。
        for aad in [
            Aad::item(v.vault_id, v.item_id, 6),
            Aad::item(v.vault_id, v.item_id, 8),
            Aad::revision(v.vault_id, v.item_id, 7),
            Aad::new(v.vault_id, v.item_id, RecordKind::Item),
        ] {
            assert!(decrypt(&key, &parsed, &aad).is_err(), "{aad:?}");
        }
    }

    #[test]
    fn vault_key_golden_vector() {
        let v = &VAULT_KEY_VECTOR;
        let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
        let env = encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
        assert_eq!(env.to_string(), v.envelope);
        assert_eq!(v.aad(), Aad::vault_key(v.vault_id, 3));

        let parsed: Envelope = v.envelope.parse().unwrap();
        assert_eq!(
            decrypt(&key, &parsed, &v.aad()).unwrap().as_bytes(),
            v.plaintext.as_bytes()
        );
        for aad in [
            Aad::vault_key(v.vault_id, 2),
            Aad::vault_key(v.vault_id, 4),
            Aad::new(v.vault_id, "", RecordKind::VaultKeyWrap),
        ] {
            assert!(decrypt(&key, &parsed, &aad).is_err(), "{aad:?}");
        }
    }

    #[test]
    fn vault_metadata_golden_vectors() {
        for v in VAULT_METADATA_VECTORS {
            let key = SymmetricKey::from_slice(&decode_hex(v.key_hex)).unwrap();
            let env =
                encrypt_with_nonce(&key, &v.nonce(), v.plaintext.as_bytes(), &v.aad()).unwrap();
            assert_eq!(env.to_string(), v.envelope, "{}", v.vault_id);

            let parsed: Envelope = v.envelope.parse().unwrap();
            let meta = crate::decrypt_vault_metadata(&key, v.vault_id, &parsed).unwrap();
            assert_eq!(meta.name, v.name);
            assert_eq!(meta.sensitive, v.sensitive);
            // 書き出す平文は vector の平文と同じ（印の無い Vault は、印を足す前と同じバイト列）。
            assert_eq!(serde_json::to_string(&meta).unwrap(), v.plaintext);
            // 別の Vault のメタデータとしては読めない。
            assert!(crate::decrypt_vault_metadata(&key, "vault-other", &parsed).is_err());
        }
    }

    #[test]
    fn round_trip_vectors_keep_unknown_fields() {
        for v in ROUND_TRIP_VECTORS {
            let out = match v.kind {
                "vault-meta" => {
                    let m: crate::VaultMetadata = serde_json::from_str(v.plaintext).unwrap();
                    assert_eq!(m.extra.len(), v.unknown, "{}", v.plaintext);
                    crate::json::to_vec_zeroizing(&m).unwrap()
                }
                _ => {
                    let p: crate::ItemPayload = serde_json::from_str(v.plaintext).unwrap();
                    assert_eq!(p.extra.len(), v.unknown, "{}", v.plaintext);
                    crate::json::to_vec_zeroizing(&p).unwrap()
                }
            };
            assert_eq!(std::str::from_utf8(&out).unwrap(), v.plaintext);
        }
    }

    /// IETF draft-irtf-cfrg-xchacha（A.3.1）の公開テストベクタで、AEAD 本体が標準どおりか確かめる。
    #[test]
    fn xchacha20poly1305_ietf_vector() {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};

        let key = decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = decode_hex("404142434445464748494a4b4c4d4e4f5051525354555657");
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let expected = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                        731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                        2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                        21f9664c97637da9768812f615c68b13b52e\
                        c0875924c1c7987947deafd8780acf49";

        let cipher = XChaCha20Poly1305::new(key.as_slice().into());
        let out = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .unwrap();
        assert_eq!(hex::encode(out), expected);
    }

    #[test]
    fn secret_key_text_golden_vectors() {
        for v in SECRET_KEY_TEXT_VECTORS {
            let key = SecretKey::from_slice(&decode_hex(v.secret_key_hex)).unwrap();
            assert_eq!(key.to_text().as_str(), v.text);
            assert_eq!(SecretKey::parse(v.text), Ok(key));
        }
        for (input, hex) in SECRET_KEY_TEXT_ACCEPTED {
            let key = SecretKey::parse(input).unwrap_or_else(|_| panic!("{input:?}"));
            assert_eq!(hex::encode(key.as_bytes()), *hex, "{input:?}");
        }
        for input in SECRET_KEY_TEXT_REJECTED {
            assert_eq!(
                SecretKey::parse(input),
                Err(crate::Error::MalformedSecretKey),
                "{input:?}"
            );
        }
    }

    #[test]
    fn decode_hex_works() {
        assert_eq!(decode_hex("00ff10"), vec![0x00, 0xff, 0x10]);
    }

    /// v1 の AAD（`vault_id` が空）を手で組み立てて開く。v1 のラップの定数が、鍵も暗号文も正しく、AAD だけの
    /// 違いで断られることを確かめるため。v1 の `record_kind` は型に無い。
    fn open_v1(
        key: &SymmetricKey,
        record_kind: &str,
        item_id: &str,
        wrapped: &Envelope,
    ) -> Vec<u8> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        let mut aad = Vec::new();
        for field in [
            "serk/aad",
            "v1",
            "xchacha20poly1305",
            record_kind,
            "",
            item_id,
        ] {
            aad.extend_from_slice(&(field.len() as u64).to_be_bytes());
            aad.extend_from_slice(field.as_bytes());
        }
        chacha20poly1305::XChaCha20Poly1305::new(key.as_bytes().into())
            .decrypt(
                chacha20poly1305::XNonce::from_slice(&wrapped.nonce),
                Payload {
                    msg: &wrapped.ciphertext,
                    aad: &aad,
                },
            )
            .unwrap()
    }

    #[test]
    fn account_key_golden_vectors() {
        use super::account_key_vectors as v;
        use crate::account_key::*;
        use crate::envelope::{Aad, RecordKind, encrypt_with_nonce};
        use crate::keys::{AccountKey, MasterKey, PrfOutput, RecoveryKey};

        let master = MasterKey::from_slice(&decode_hex(KDF_V2_VECTOR.master_key_hex)).unwrap();
        let ak = AccountKey::from_slice(&decode_hex(v::ACCOUNT_KEY_HEX)).unwrap();
        let sk = SecretKey::from_slice(&decode_hex(KDF_VECTOR.secret_key_hex)).unwrap();

        // Master Key のラップ
        let wrapped: Envelope = v::MASTER_WRAP.parse().unwrap();
        assert_eq!(
            unwrap_account_key_with_master(&master, v::ACCOUNT_KEY_ID, &wrapped).unwrap(),
            ak
        );
        let again = encrypt_with_nonce(
            &master.as_symmetric_key(),
            &v::nonce(v::MASTER_WRAP_NONCE_START),
            ak.as_bytes(),
            &Aad::new("", v::ACCOUNT_KEY_ID, RecordKind::AccountKeyWrap),
        )
        .unwrap();
        assert_eq!(again.to_string(), v::MASTER_WRAP);

        // Account Key でラップした Vault Key
        let vault: Envelope = v::VAULT_WRAP.parse().unwrap();
        let vk =
            crate::vault::unwrap_vault_key_with_account_key(&ak, v::VAULT_ID, v::KEY_EPOCH, &vault)
                .unwrap();
        assert_eq!(vk.as_bytes(), v::VAULT_KEY);
        assert!(
            crate::vault::unwrap_vault_key_with_account_key(
                &ak,
                v::VAULT_ID,
                v::KEY_EPOCH + 1,
                &vault
            )
            .is_err()
        );
        assert!(
            crate::vault::unwrap_vault_key(&master, v::VAULT_ID, v::KEY_EPOCH, &vault).is_err()
        );

        // PRF
        assert_eq!(
            prf_unlock_input().to_vec(),
            decode_hex(v::PRF_UNLOCK_INPUT_HEX)
        );
        let cred = decode_hex(v::CREDENTIAL_ID_HEX);
        let prf = PrfOutput::from_slice(&decode_hex(v::PRF_OUTPUT_HEX)).unwrap();
        let wk = derive_prf_wrap_key(&prf, &sk, &cred).unwrap();
        assert_eq!(wk.as_bytes().to_vec(), decode_hex(v::PRF_WRAP_KEY_HEX));
        let wrapped: Envelope = v::PRF_WRAP_V1.parse().unwrap();
        assert_eq!(
            open_v1(&wk, "account_key_prf", v::CREDENTIAL_ID_B64, &wrapped),
            ak.as_bytes()
        );
        assert_eq!(
            unwrap_account_key_with_prf(&wk, &cred, v::ACCOUNT_KEY_ID, &wrapped),
            Err(crate::Error::Decryption)
        );
        let wrapped: Envelope = v::PRF_WRAP_V2.parse().unwrap();
        assert_eq!(
            unwrap_account_key_with_prf(&wk, &cred, v::ACCOUNT_KEY_ID, &wrapped).unwrap(),
            ak
        );
        let again = encrypt_with_nonce(
            &wk,
            &v::nonce(v::PRF_WRAP_V2_NONCE_START),
            ak.as_bytes(),
            &Aad::new(
                v::ACCOUNT_KEY_ID,
                v::CREDENTIAL_ID_B64,
                RecordKind::AccountKeyPrfWrapV2,
            ),
        )
        .unwrap();
        assert_eq!(again.to_string(), v::PRF_WRAP_V2);

        // 復旧キー
        let rk = RecoveryKey::from_slice(&decode_hex(v::RECOVERY_KEY_HEX)).unwrap();
        assert_eq!(rk.to_text().as_str(), v::RECOVERY_KEY_TEXT);
        assert_eq!(RecoveryKey::parse(v::RECOVERY_KEY_TEXT).unwrap(), rk);
        for text in [v::RECOVERY_KEY_TEXT, "r k-6dq5f q5uuw-lio6d-jljft-yli6b-4"] {
            assert!(crate::secret_key::has_recovery_key_format(text.chars()));
            assert_eq!(RecoveryKey::parse(text).unwrap(), rk);
        }
        assert!(!crate::secret_key::has_recovery_key_format(
            v::SECRET_KEY_STARTING_WITH_RK.chars()
        ));
        assert!(crate::SecretKey::parse(v::SECRET_KEY_STARTING_WITH_RK).is_ok());
        assert!(RecoveryKey::parse(v::SECRET_KEY_STARTING_WITH_RK).is_err());
        assert!(crate::secret_key::has_recovery_key_format(
            v::RECOVERY_KEY_TEXT_WITH_EXPANSION.chars()
        ));
        assert_eq!(
            RecoveryKey::parse(v::RECOVERY_KEY_TEXT_WITH_EXPANSION)
                .unwrap()
                .to_text()
                .as_str(),
            "RK-SSAAA-AAAAA-AAAAA-AAAAA-AAAAA-A"
        );
        let same = RecoveryKey::from_array(sk.as_bytes());
        assert!(matches!(
            derive_recovery_keys(&same, &sk),
            Err(crate::Error::RecoveryKeyMatchesSecretKey)
        ));
        let keys = derive_recovery_keys(&rk, &sk).unwrap();
        assert_eq!(
            keys.wrap_key.as_bytes().to_vec(),
            decode_hex(v::RECOVERY_WRAP_KEY_HEX)
        );
        assert_eq!(
            keys.auth_key.as_bytes().to_vec(),
            decode_hex(v::RECOVERY_AUTH_KEY_HEX)
        );
        let wrapped: Envelope = v::RECOVERY_WRAP_V1.parse().unwrap();
        assert_eq!(
            open_v1(
                &keys.wrap_key,
                "account_key_recovery",
                v::RECOVERY_KEY_ID,
                &wrapped
            ),
            ak.as_bytes()
        );
        assert_eq!(
            unwrap_account_key_with_recovery(
                &keys.wrap_key,
                v::RECOVERY_KEY_ID,
                v::ACCOUNT_KEY_ID,
                &wrapped
            ),
            Err(crate::Error::Decryption)
        );
        let wrapped: Envelope = v::RECOVERY_WRAP_V2.parse().unwrap();
        assert_eq!(
            unwrap_account_key_with_recovery(
                &keys.wrap_key,
                v::RECOVERY_KEY_ID,
                v::ACCOUNT_KEY_ID,
                &wrapped
            )
            .unwrap(),
            ak
        );
        let again = encrypt_with_nonce(
            &keys.wrap_key,
            &v::nonce(v::RECOVERY_WRAP_V2_NONCE_START),
            ak.as_bytes(),
            &Aad::new(
                v::ACCOUNT_KEY_ID,
                v::RECOVERY_KEY_ID,
                RecordKind::AccountKeyRecoveryWrapV2,
            ),
        )
        .unwrap();
        assert_eq!(again.to_string(), v::RECOVERY_WRAP_V2);
        let again = encrypt_with_nonce(
            &ak.as_symmetric_key(),
            &v::nonce(v::VAULT_WRAP_NONCE_START),
            v::VAULT_KEY,
            &Aad::vault_key(v::VAULT_ID, v::KEY_EPOCH),
        )
        .unwrap();
        assert_eq!(again.to_string(), v::VAULT_WRAP);
        assert_eq!(
            RecoveryKey::parse(&v::RECOVERY_KEY_TEXT[3..]),
            Err(crate::error::Error::MalformedRecoveryKey)
        );
    }
}

/// 作成者認証の共通 golden vector。Ed25519 と MAC は Python で独立に計算した。
pub mod creator {
    use crate::creator::{CreatorRegistry, CreatorRegistryPin, CreatorSigner};

    pub const ACCOUNT_KEY_ID: &str = "00112233445566778899aabbccddeeff";
    pub const SIGNER_ID: &str = "abababcdabababcdabababcdabababcd";
    pub const SERVICE_ID: &str = "ab00abcdab00abcdab00abcdab00abcd";
    pub const PUBLIC_KEY: &str = "GX9rI-FshTLGq8g4-s1ep4m-DHaykgM0A5v6iz02jWE";
    pub const REGISTRY_MAC: &str = "z2LcTQHZzG-TqbCTI6-r353N6sPCxZigRT9oT1rTVYg";
    pub const REGISTRY_DIGEST: &str = "hD_tVPKl5CXoNNdFloIWrrXdNJZ64mlZmXHFEAAH3y8";
    pub const SIGNED: &str = "v1:creator-signed:ed25519:abababcdabababcdabababcdabababcd:M3G_EqMA31ax5E-mIVioRqxEVOGv4nZAq3INwbWm0GcGznsBlqfkBI68iedKyHX3x3ZacpmdGcIx3YxRgszWBA:v1:vault-key:hpke-x25519-hkdf-sha256-chacha20poly1305:0123456789abcdef0123456789abcdef:CaJkmkt7eYo-MF73qky8PRAJgxhvjQwMHiBT_jEKy2k:XGvmhIRNpqDFptNVt7JARRWV6ZkLOKmrw5rzWvbTSybYfK1tj5zUY0b1XFKLl0wY";

    pub fn registry() -> CreatorRegistry {
        CreatorRegistry {
            account_id: super::account_encryption::ACCOUNT_ID.into(),
            account_key_id: ACCOUNT_KEY_ID.into(),
            version: 1,
            signers: vec![CreatorSigner {
                signer_id: SIGNER_ID.into(),
                service_id: SERVICE_ID.into(),
                public_key: PUBLIC_KEY.into(),
                revoked: false,
            }],
            mac: REGISTRY_MAC.into(),
        }
    }

    pub fn pin() -> CreatorRegistryPin {
        CreatorRegistryPin {
            account_id: super::account_encryption::ACCOUNT_ID.into(),
            account_key_id: ACCOUNT_KEY_ID.into(),
            version: 1,
            digest: REGISTRY_DIGEST.into(),
        }
    }
}

/// HKDF-SHA256 と libsodium の Ed25519 で独立に生成した Vault 作成証跡。
pub mod vault_creation {
    pub const SERVER_SECRET: [u8; 32] = [9; 32];
    pub const ACCOUNT_ID: &str = "AgICAgICAgICAgICAgICAg";
    pub const GENERATION: i64 = 42;
    pub const PUBLIC_KEY: &str = "RfDCzT1j7AYKWW66qyk_ia-GlxtCxZWcEpezwD718Ow";
    pub const RECEIPT: &str =
        "Udl7PPKmUwI8KiNFDdroP1bj87m1QMp-zPM-PNDMjMvpZtdBLvcw1DXwys8NzICORc4Ph8Mzjrztz4-TKysMAQ";
    pub const DRAFT: &str = r#"{"id":"vault-example","account_key_id":"11111111111111111111111111111111","key_id":"22222222222222222222222222222222","recipient_generation":3,"encrypted_metadata":"example-metadata","wrapped_key":"example-wrapped-key"}"#;
}
