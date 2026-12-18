use thiserror::Error;

/// `serk-core` のエラー。
///
/// 秘密の値（鍵・平文・パスワード）をメッセージに含めない。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    /// 認証タグの検証に失敗した（鍵・AAD・暗号文のいずれかが一致しない）。
    #[error("復号に失敗しました（鍵・AAD・暗号文のいずれかが一致しません）")]
    Decryption,
    /// 暗号化に失敗した。
    #[error("暗号化に失敗しました")]
    Encryption,
    /// エンベロープの書式が不正。
    #[error("暗号エンベロープの書式が不正です: {0}")]
    MalformedEnvelope(&'static str),
    /// 対応していないエンベロープのバージョンまたはアルゴリズム。
    ///
    /// 中身は未対応だった要素の名前（`version` / `algorithm`）だけで、入力値は含めない。
    #[error("対応していない暗号エンベロープです（未対応の要素: {0}）")]
    UnsupportedEnvelope(&'static str),
    /// 鍵や nonce の長さが不正。
    #[error("{what} の長さが不正です（期待値 {expected} バイト）")]
    InvalidLength { what: &'static str, expected: usize },
    /// 長さが、許す範囲の外（長さに幅のある値。空も含む）。
    #[error("{what} の長さが不正です（{min}〜{max} バイト）")]
    LengthOutOfRange {
        what: &'static str,
        min: usize,
        max: usize,
    },
    /// KDF のパラメータが不正。
    #[error("鍵導出のパラメータが不正です")]
    InvalidKdfParams,
    /// 鍵導出のコストが、対応する範囲（ADR 0012 の 2-2）の外にある。
    #[error("鍵導出のコストが、対応する範囲の外です")]
    KdfCostOutOfRange,
    /// 鍵導出に失敗した。
    #[error("鍵導出に失敗しました")]
    KeyDerivation,
    /// 乱数の取得に失敗した。
    #[error("乱数の取得に失敗しました")]
    Random,
    /// 復号した平文が、期待するペイロードの形式（JSON）ではない。
    ///
    /// serde のエラーメッセージは入力の断片を含むことがあるので、中身は持たない。
    #[error("ペイロードの形式が不正です")]
    MalformedPayload,
    /// Secret Key の表記が不正（長さ・文字・余りのビット）。
    ///
    /// 入力は秘密の値そのものなので、中身は持たない。
    #[error("Secret Key の形式が正しくありません")]
    MalformedSecretKey,
    /// 復旧キーの表記が不正（`RK` が無い・長さ・文字・余りのビット。ADR 0018 の 1）。
    ///
    /// 入力は秘密の値そのものなので、中身は持たない。
    #[error("復旧キーの形式が正しくありません")]
    MalformedRecoveryKey,
    /// 復旧キーと Secret Key が同じ値では、両方を要求する意味がなくなる。
    #[error("復旧キーと Secret Key に同じ値は使えません")]
    RecoveryKeyMatchesSecretKey,
    /// ワンタイムパスワード（TOTP）の値を読めない。
    ///
    /// 中身は読めなかった理由（固定の文）だけで、入力の値は含めない。
    #[error("ワンタイムパスワードのセットアップキーを読めません（{0}）")]
    MalformedTotp(&'static str),
    /// WebUI と常駐サービスのペアリングの要求を使えない（期限切れ・手順違い・二重の commit など）。
    ///
    /// 中身は理由の固定の文だけで、値は含めない。
    #[error("ペアリングの要求を使えません（{0}）")]
    Pairing(&'static str),
    /// 対応していないペイロードのスキーマバージョン。
    #[error("対応していないペイロードのスキーマバージョンです（{0}）")]
    UnsupportedSchema(u32),
}

pub type Result<T> = core::result::Result<T, Error>;
