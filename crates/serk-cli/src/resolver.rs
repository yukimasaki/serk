//! シークレットの取得元との境界。
//!
//! 配布エンジンはこのトレイトだけに依存する。暗号化キャッシュや同期ストアは実装側で差し込む。

use zeroize::Zeroizing;

use crate::uri::SecretRef;

/// 取得元の失敗（ロック中、承認の拒否、キャッシュの破損など）。
///
/// 理由の文字列には秘密の値や鍵を入れないこと。そのまま標準エラーに出る。
#[derive(Debug, thiserror::Error)]
#[error("シークレットを取得できません: {reason}")]
pub struct ResolveError {
    reason: String,
}

impl ResolveError {
    pub fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

pub trait SecretResolver {
    /// 参照の値を返す。参照先が無ければ `Ok(None)`。
    fn resolve(&self, reference: &SecretRef) -> Result<Option<Zeroizing<String>>, ResolveError>;

    /// 参照先があるかどうかを返す（`check` と計画の生成で使う）。
    ///
    /// 復号せずに判定できる実装は、これを上書きする。
    fn exists(&self, reference: &SecretRef) -> Result<bool, ResolveError> {
        Ok(self.resolve(reference)?.is_some())
    }
}
