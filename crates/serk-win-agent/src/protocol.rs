//! エージェントと CLI のあいだの IPC メッセージ。
//!
//! フレーミングは「4 バイトのビッグエンディアン長 + UTF-8 の JSON」とする。
//! WSL2 側の CLI は、interop で起動したブリッジの stdin / stdout 越しに同じフレームを送受信する。
//! メッセージに平文の Master Key や Secret Key を載せない。

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// プロトコルのバージョン。互換性の無い変更をしたら上げる。
pub const PROTOCOL_VERSION: u32 = 1;
/// 1 フレームの最大長（バイト）。
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// 承認を求める操作の種別。承認ダイアログに表示する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
}

/// CLI からエージェントへの要求。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// 疎通とバージョンの確認。
    Hello { protocol_version: u32 },
    /// エージェントのロック状態を問い合わせる。
    Status,
    /// Vault の操作を承認してもらう（高機密 Vault では毎回 Windows Hello を求める）。
    Authorize {
        vault_id: String,
        item_id: Option<String>,
        operation: Operation,
        /// 呼び出し元が示す理由（`--intent`）。承認ダイアログに表示する。
        intent: Option<String>,
    },
    /// エージェントをロックし、メモリ上の鍵をゼロ化させる。
    Lock,
}

/// エージェントから CLI への応答。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Hello { protocol_version: u32 },
    Status { locked: bool },
    Authorized { expires_in_secs: Option<u64> },
    Denied { reason: String },
    Locked,
    Error { message: String },
}

#[derive(Debug, Error)]
pub enum FrameError {
    #[error("フレームが長すぎます（{0} バイト）")]
    TooLarge(usize),
    #[error("フレームが途中で切れています")]
    Truncated,
    #[error("JSON の解釈に失敗しました: {0}")]
    Json(#[from] serde_json::Error),
}

/// メッセージを長さ付きのフレームにする。
pub fn encode<T: Serialize>(message: &T) -> Result<Vec<u8>, FrameError> {
    let body = serde_json::to_vec(message)?;
    let len = u32::try_from(body.len())
        .ok()
        .filter(|&n| (n as usize) <= MAX_FRAME_LEN)
        .ok_or(FrameError::TooLarge(body.len()))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// フレームの先頭からメッセージを 1 つ取り出し、読んだバイト数とともに返す。
pub fn decode<T: for<'de> Deserialize<'de>>(buf: &[u8]) -> Result<(T, usize), FrameError> {
    let header: [u8; 4] = buf
        .get(..4)
        .and_then(|h| h.try_into().ok())
        .ok_or(FrameError::Truncated)?;
    let len = u32::from_be_bytes(header) as usize;
    if len > MAX_FRAME_LEN {
        return Err(FrameError::TooLarge(len));
    }
    let body = buf.get(4..4 + len).ok_or(FrameError::Truncated)?;
    Ok((serde_json::from_slice(body)?, 4 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_round_trip() {
        let req = Request::Authorize {
            vault_id: "prod".into(),
            item_id: Some("db".into()),
            operation: Operation::Read,
            intent: Some("deploy".into()),
        };
        let frame = encode(&req).unwrap();
        let (decoded, used): (Request, usize) = decode(&frame).unwrap();
        assert_eq!(decoded, req);
        assert_eq!(used, frame.len());
    }

    #[test]
    fn wire_format_is_tagged_json() {
        let frame = encode(&Request::Hello {
            protocol_version: PROTOCOL_VERSION,
        })
        .unwrap();
        assert_eq!(&frame[4..], br#"{"type":"hello","protocol_version":1}"#);
    }

    #[test]
    fn rejects_truncated_and_oversized_frames() {
        let frame = encode(&Response::Locked).unwrap();
        assert!(matches!(
            decode::<Response>(&frame[..frame.len() - 1]),
            Err(FrameError::Truncated)
        ));
        assert!(matches!(
            decode::<Response>(&[0, 0]),
            Err(FrameError::Truncated)
        ));
        let huge = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes();
        assert!(matches!(
            decode::<Response>(&huge),
            Err(FrameError::TooLarge(_))
        ));
    }
}
