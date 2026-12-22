//! WebUI と Windows サービスの初回のペアリング（#277。ADR 0020 の「新しい端末への確認値の引き継ぎ」）。
//!
//! ペアリング鍵は、どの通信路にも流さない。WebUI と常駐サービスが、使い捨ての X25519 の
//! 公開鍵（WebUI が A、サービスが B）と乱数（rA・rB）を交換し、両側で同じ鍵 K を導く。
//! 交換するのは公開の値と、あとで両方の画面に出す確認コードの材料だけ。
//!
//! - **C（WebUI → サービス）**：A と rA への約束。サービスはこれを先に受け取り、そのあとで
//!   rB を作る。間に入った者が、両側のコードが合う値を探してから自分の値を決めるのを防ぐ
//! - **T（両側で計算）**：ペアリングの文脈（要求の ID・origin・アカウント ID・account_tag・
//!   replace・期限）と C・A・rA・B・rB を並べた SHA-256。長さを付けた区切りで並べる
//! - **K**：T を salt にした HKDF-SHA256。入力は X25519 の共有の値。`PairingKey` にして返し、
//!   保存の形（Account Key で封じる）と `receipt` は今のまま変えない
//! - **確認コード**：T から作る 6 桁。Windows の承認の画面と WebUI の両方に出し、利用者が見比べる
//!
//! origin・アカウント ID の形は [`crate::local_transfer::pairing_slot`] で、account_tag は
//! `local_transfer` の `CreatorRegistration` と同じ 16 進 12 文字の規則で検査する。
//!
//! 通信に使う型（[`CommitReply`]）は `serde` の `deny_unknown_fields` で読む。

use core::fmt;
use core::mem::size_of;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::local_transfer::{PairingKey, decode, hex_id, pairing_slot, random};
use crate::random::x25519_secret;

#[doc(hidden)]
pub mod test_vector;

/// 要求の期限（5 分）。サービスの時計で見る。
pub const PAIRING_LIFETIME_MS: u64 = 300_000;

/// 公開鍵と乱数の長さ（バイト）。
const VALUE_LEN: usize = 32;
/// 要求の ID の長さ（バイト。base64url で 22 文字）。
const REQUEST_ID_LEN: usize = 16;
/// account_tag の長さ（16 進の文字数）。
const ACCOUNT_TAG_LEN: usize = 12;

const COMMIT_DOMAIN: &[u8] = b"serk/v1/webui-pairing/commit\0";
const TRANSCRIPT_DOMAIN: &[u8] = b"serk/v1/webui-pairing/transcript\0";
const KEY_INFO: &[u8] = b"serk/v1/webui-pairing/key";
const CODE_DOMAIN: &[u8] = b"serk/v1/webui-pairing/code\0";

/// 8 バイトのビッグエンディアンの長さを付けて並べる（LP）。
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// C = SHA-256(区切り ‖ LP(要求の ID) ‖ LP(origin) ‖ LP(アカウント ID) ‖ A ‖ rA)。
fn commitment(
    request_id: &str,
    origin: &str,
    account_id: &str,
    browser_public: &[u8; VALUE_LEN],
    browser_random: &[u8; VALUE_LEN],
) -> [u8; VALUE_LEN] {
    // 長さを先に確保して、ゼロ化されない再確保を起こさない。
    let mut buf = Zeroizing::new(Vec::with_capacity(
        COMMIT_DOMAIN.len()
            + 3 * size_of::<u64>()
            + request_id.len()
            + origin.len()
            + account_id.len()
            + 2 * VALUE_LEN,
    ));
    buf.extend_from_slice(COMMIT_DOMAIN);
    for text in [request_id, origin, account_id] {
        field(&mut buf, text.as_bytes());
    }
    buf.extend_from_slice(browser_public);
    buf.extend_from_slice(browser_random);
    Sha256::digest(buf.as_slice()).into()
}

/// T の材料。両側で同じ値になることを前提に、1 か所で並べる。
struct Transcript<'a> {
    request_id: &'a str,
    origin: &'a str,
    account_id: &'a str,
    account_tag: &'a str,
    replace: bool,
    expires_at_ms: u64,
    commitment: &'a [u8; VALUE_LEN],
    browser_public: &'a [u8; VALUE_LEN],
    browser_random: &'a [u8; VALUE_LEN],
    service_public: &'a [u8; VALUE_LEN],
    service_random: &'a [u8; VALUE_LEN],
}

impl Transcript<'_> {
    /// T = SHA-256(区切り ‖ LP(文脈) ‖ replace(1) ‖ 期限(8) ‖ C ‖ A ‖ rA ‖ B ‖ rB)。
    fn digest(&self) -> [u8; VALUE_LEN] {
        // 長さを先に確保して、ゼロ化されない再確保を起こさない。
        let mut buf = Zeroizing::new(Vec::with_capacity(
            TRANSCRIPT_DOMAIN.len()
                + 4 * size_of::<u64>()
                + self.request_id.len()
                + self.origin.len()
                + self.account_id.len()
                + self.account_tag.len()
                + 1
                + size_of::<u64>()
                + 5 * VALUE_LEN,
        ));
        buf.extend_from_slice(TRANSCRIPT_DOMAIN);
        for text in [
            self.request_id,
            self.origin,
            self.account_id,
            self.account_tag,
        ] {
            field(&mut buf, text.as_bytes());
        }
        buf.push(u8::from(self.replace));
        buf.extend_from_slice(&self.expires_at_ms.to_be_bytes());
        for bytes in [
            self.commitment,
            self.browser_public,
            self.browser_random,
            self.service_public,
            self.service_random,
        ] {
            buf.extend_from_slice(bytes.as_slice());
        }
        Sha256::digest(buf.as_slice()).into()
    }
}

/// K = HKDF-SHA256(ikm = X25519(自分の秘密, 相手の公開), salt = T, info = 鍵の区切り)。
///
/// 共有の値がすべて 0 になる公開鍵（小さい位数の点）は断る。
fn derive_key(
    secret: &StaticSecret,
    peer: &[u8; VALUE_LEN],
    transcript: &[u8; VALUE_LEN],
) -> Result<PairingKey> {
    let shared = secret.diffie_hellman(&PublicKey::from(*peer));
    if !shared.was_contributory() {
        return Err(Error::Decryption);
    }
    let shared = Zeroizing::new(*shared.as_bytes());
    let mut key = Zeroizing::new([0u8; VALUE_LEN]);
    Hkdf::<Sha256>::new(Some(transcript.as_slice()), shared.as_slice())
        .expand(KEY_INFO, key.as_mut())
        .map_err(|_| Error::KeyDerivation)?;
    PairingKey::from_slice(key.as_ref())
}

/// 確認コード = SHA-256(区切り ‖ T) の先頭 8 バイトを u64 として 10^6 で割った余り。6 桁に 0 で埋める。
fn confirmation_code(transcript: &[u8; VALUE_LEN]) -> String {
    let digest = Sha256::new()
        .chain_update(CODE_DOMAIN)
        .chain_update(transcript)
        .finalize();
    let mut head = [0u8; 8];
    head.copy_from_slice(&digest[..8]);
    format!("{:06}", u64::from_be_bytes(head) % 1_000_000)
}

/// サービスの側が WebUI へ返す commit の返事。`deny_unknown_fields` で読む。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitReply {
    /// サービスの使い捨て公開鍵（B）。
    pub service_public: String,
    /// この commit で初めて作る乱数（rB）。base64url。
    pub service_random: String,
    /// アカウントのタグ（12 文字の 16 進）。WebUI はこれを持たないので、ここで返す。
    pub account_tag: String,
    /// 登録を置き換える要求か。
    pub replace: bool,
    /// 要求の期限（UNIX 時刻のミリ秒）。WebUI は形だけ見て、時計では止めない。
    pub expires_at_ms: u64,
}

/// サービス側のペアリングの状態。`begin` → `commit` → `reveal` の順にだけ使える。
pub struct ServicePairing {
    request_id: String,
    origin: String,
    account_id: String,
    account_tag: String,
    replace: bool,
    expires_at_ms: u64,
    secret: StaticSecret,
    public: [u8; VALUE_LEN],
    state: ServiceState,
}

enum ServiceState {
    Begun,
    Committed {
        commitment: [u8; VALUE_LEN],
        service_random: Zeroizing<[u8; VALUE_LEN]>,
    },
}

impl fmt::Debug for ServicePairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServicePairing")
            .field("request_id", &self.request_id)
            .field("origin", &self.origin)
            .field("account_id", &self.account_id)
            .field("replace", &self.replace)
            .field("expires_at_ms", &self.expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl ServicePairing {
    /// 要求を作る。要求の ID・B・期限（5 分）は、それぞれの取得関数で出す。
    pub fn begin(
        origin: &str,
        account_id: &str,
        account_tag: &str,
        replace: bool,
        now_ms: u64,
    ) -> Result<Self> {
        Self::begin_with(
            origin,
            account_id,
            account_tag,
            replace,
            now_ms,
            random::<REQUEST_ID_LEN>()?,
            x25519_secret()?,
        )
    }

    /// 乱数と鍵を与えて要求を作る（テストベクタ用）。
    fn begin_with(
        origin: &str,
        account_id: &str,
        account_tag: &str,
        replace: bool,
        now_ms: u64,
        request_id: [u8; REQUEST_ID_LEN],
        secret: StaticSecret,
    ) -> Result<Self> {
        pairing_slot(origin, account_id)?;
        if !hex_id(account_tag, ACCOUNT_TAG_LEN) {
            return Err(Error::MalformedPayload);
        }
        let expires_at_ms = now_ms
            .checked_add(PAIRING_LIFETIME_MS)
            .ok_or(Error::MalformedPayload)?;
        Ok(Self {
            request_id: B64.encode(request_id),
            origin: origin.to_owned(),
            account_id: account_id.to_owned(),
            account_tag: account_tag.to_owned(),
            replace,
            expires_at_ms,
            public: PublicKey::from(&secret).to_bytes(),
            secret,
            state: ServiceState::Begun,
        })
    }

    /// 要求の ID。WebUI の URL に載せる。
    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    /// サービスの使い捨て公開鍵（B）。WebUI は URL の `#` の後ろで受け取り、返事と照らす。
    pub fn service_public(&self) -> &[u8; VALUE_LEN] {
        &self.public
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.expires_at_ms
    }

    pub fn replace(&self) -> bool {
        self.replace
    }

    /// C を受け取り、はじめて rB を作って返す。2 回目は断る。
    pub fn commit(&mut self, commitment: &[u8; VALUE_LEN], now_ms: u64) -> Result<CommitReply> {
        self.commit_with(commitment, Zeroizing::new(random()?), now_ms)
    }

    /// rB を与えて commit する（テストベクタ用）。
    fn commit_with(
        &mut self,
        commitment: &[u8; VALUE_LEN],
        service_random: Zeroizing<[u8; VALUE_LEN]>,
        now_ms: u64,
    ) -> Result<CommitReply> {
        if now_ms >= self.expires_at_ms {
            return Err(Error::Pairing("期限切れです"));
        }
        if !matches!(self.state, ServiceState::Begun) {
            return Err(Error::Pairing("提出は 1 回だけです"));
        }
        let reply = CommitReply {
            service_public: B64.encode(self.public.as_slice()),
            service_random: B64.encode(service_random.as_slice()),
            account_tag: self.account_tag.clone(),
            replace: self.replace,
            expires_at_ms: self.expires_at_ms,
        };
        self.state = ServiceState::Committed {
            commitment: *commitment,
            service_random,
        };
        Ok(reply)
    }

    /// A と rA を受け取り、先に受け取った C と照らす。合えば確認コード・T・K を返す。
    /// この要求は使い切る（commit の前・期限切れ・不一致は断る）。
    pub fn reveal(
        self,
        browser_public: &[u8; VALUE_LEN],
        browser_random: &[u8; VALUE_LEN],
        now_ms: u64,
    ) -> Result<Verified> {
        if now_ms >= self.expires_at_ms {
            return Err(Error::Pairing("期限切れです"));
        }
        let ServiceState::Committed {
            commitment: submitted,
            service_random,
        } = self.state
        else {
            return Err(Error::Pairing("commit の前に reveal はできません"));
        };
        let expected = commitment(
            &self.request_id,
            &self.origin,
            &self.account_id,
            browser_public,
            browser_random,
        );
        if expected != submitted {
            return Err(Error::Decryption);
        }
        let transcript = Transcript {
            request_id: &self.request_id,
            origin: &self.origin,
            account_id: &self.account_id,
            account_tag: &self.account_tag,
            replace: self.replace,
            expires_at_ms: self.expires_at_ms,
            commitment: &submitted,
            browser_public,
            browser_random,
            service_public: &self.public,
            service_random: &service_random,
        }
        .digest();
        let key = derive_key(&self.secret, browser_public, &transcript)?;
        Ok(Verified {
            code: confirmation_code(&transcript),
            transcript,
            key,
        })
    }
}

/// サービス側の `reveal` の結果。要求はすでに使い切っている。
pub struct Verified {
    code: String,
    transcript: [u8; VALUE_LEN],
    key: PairingKey,
}

impl fmt::Debug for Verified {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verified")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl Verified {
    /// 6 桁の確認コード。承認の画面に出す。
    pub fn code(&self) -> &str {
        &self.code
    }

    /// T。テストベクタとの照合にだけ使う。
    pub fn transcript(&self) -> &[u8; VALUE_LEN] {
        &self.transcript
    }

    /// ペアリング鍵（K）。今までどおり Account Key で封じて保存する。
    pub fn pairing_key(&self) -> &PairingKey {
        &self.key
    }

    pub fn into_pairing_key(self) -> PairingKey {
        self.key
    }
}

/// WebUI 側のペアリングの状態。`begin` → `commit` → `respond` の順にだけ使える。
pub struct BrowserPairing {
    request_id: String,
    origin: String,
    account_id: String,
    expected_service: [u8; VALUE_LEN],
    replace: bool,
    /// 秘密鍵と rA は `Box` で持つ。状態を値で移しても（`respond` は所有権を取る）、元の領域に
    /// 写しが残らない。
    secret: Box<StaticSecret>,
    public: [u8; VALUE_LEN],
    random: Box<Zeroizing<[u8; VALUE_LEN]>>,
    commitment: [u8; VALUE_LEN],
}

impl fmt::Debug for BrowserPairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserPairing")
            .field("request_id", &self.request_id)
            .field("origin", &self.origin)
            .field("account_id", &self.account_id)
            .field("replace", &self.replace)
            .finish_non_exhaustive()
    }
}

impl BrowserPairing {
    /// 要求の ID と、URL の `#` の後ろで受け取った B から状態を作る。C は [`Self::commitment`]。
    pub fn begin(
        request_id: &str,
        origin: &str,
        account_id: &str,
        expected_service: &[u8; VALUE_LEN],
        replace: bool,
    ) -> Result<Self> {
        Self::begin_with(
            request_id,
            origin,
            account_id,
            expected_service,
            replace,
            x25519_secret()?,
            Zeroizing::new(random()?),
        )
    }

    /// 秘密鍵と rA を与えて状態を作る（テストベクタ用）。
    fn begin_with(
        request_id: &str,
        origin: &str,
        account_id: &str,
        expected_service: &[u8; VALUE_LEN],
        replace: bool,
        secret: StaticSecret,
        random: Zeroizing<[u8; VALUE_LEN]>,
    ) -> Result<Self> {
        pairing_slot(origin, account_id)?;
        decode::<REQUEST_ID_LEN>(request_id)?;
        let public = PublicKey::from(&secret).to_bytes();
        let commitment = commitment(request_id, origin, account_id, &public, &random);
        Ok(Self {
            request_id: request_id.to_owned(),
            origin: origin.to_owned(),
            account_id: account_id.to_owned(),
            expected_service: *expected_service,
            replace,
            public,
            secret: Box::new(secret),
            random: Box::new(random),
            commitment,
        })
    }

    pub fn request_id(&self) -> &str {
        &self.request_id
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// サービスへ送る C。
    pub fn commitment(&self) -> &[u8; VALUE_LEN] {
        &self.commitment
    }

    /// サービスの返事を受け取る。B が URL で受け取った値と違うか、replace が違えば断る。
    /// 合えば A・rA・確認コード・K を返す。
    pub fn respond(self, reply: &CommitReply) -> Result<BrowserResponse> {
        let service_public = decode::<VALUE_LEN>(&reply.service_public)?;
        let service_random = Zeroizing::new(decode::<VALUE_LEN>(&reply.service_random)?);
        if service_public != self.expected_service || reply.replace != self.replace {
            return Err(Error::Decryption);
        }
        // 期限は時計で見ない（WebUI の時計はずれることがある）。形だけ見る。
        if !hex_id(&reply.account_tag, ACCOUNT_TAG_LEN) || reply.expires_at_ms == 0 {
            return Err(Error::MalformedPayload);
        }
        let transcript = Transcript {
            request_id: &self.request_id,
            origin: &self.origin,
            account_id: &self.account_id,
            account_tag: &reply.account_tag,
            replace: reply.replace,
            expires_at_ms: reply.expires_at_ms,
            commitment: &self.commitment,
            browser_public: &self.public,
            browser_random: &self.random,
            service_public: &service_public,
            service_random: &service_random,
        }
        .digest();
        let key = derive_key(&self.secret, &service_public, &transcript)?;
        Ok(BrowserResponse {
            code: confirmation_code(&transcript),
            public: self.public,
            random: self.random,
            key,
        })
    }
}

/// WebUI 側の `respond` の結果。A と rA はサービスの `reveal` に送る。
pub struct BrowserResponse {
    code: String,
    public: [u8; VALUE_LEN],
    random: Box<Zeroizing<[u8; VALUE_LEN]>>,
    key: PairingKey,
}

impl fmt::Debug for BrowserResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserResponse")
            .field("code", &self.code)
            .finish_non_exhaustive()
    }
}

impl BrowserResponse {
    pub fn code(&self) -> &str {
        &self.code
    }

    /// A（WebUI の使い捨て公開鍵）。
    pub fn browser_public(&self) -> &[u8; VALUE_LEN] {
        &self.public
    }

    /// rA。サービスの `reveal` に送る。
    pub fn browser_random(&self) -> &[u8; VALUE_LEN] {
        &self.random
    }

    /// K。WASM の外（JavaScript）には出さず、Account Key で封じる。
    pub fn pairing_key(&self) -> &PairingKey {
        &self.key
    }
}

#[cfg(test)]
mod tests {
    use super::test_vector as v;
    use super::*;
    use crate::test_vectors::decode_hex;
    use x25519_dalek::{PublicKey, StaticSecret};

    fn transcript_hex(verified: &Verified) -> String {
        verified
            .transcript()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    /// 秘密を直接持つ形に戻ったら、コンパイルで気づけるようにする（`respond` は所有権を取るので、直接持つと
    /// 元の領域に写しが残る）。
    #[test]
    fn browser_secrets_are_boxed() {
        let browser = v::browser().unwrap();
        let _: Box<StaticSecret> = browser.secret;
        let _: Box<Zeroizing<[u8; VALUE_LEN]>> = browser.random;
    }

    #[test]
    fn pairing_matches_the_independent_golden_vector() {
        let mut service = v::service().unwrap();
        assert_eq!(service.request_id(), v::REQUEST_ID);
        assert_eq!(
            service.service_public().to_vec(),
            decode_hex(v::SERVICE_PUBLIC_HEX)
        );
        assert_eq!(service.expires_at_ms(), v::EXPIRES_AT_MS);

        let browser = v::browser().unwrap();
        assert_eq!(browser.commitment().to_vec(), decode_hex(v::COMMITMENT_HEX));

        let reply = service
            .commit_with(
                browser.commitment(),
                Zeroizing::new(v::SERVICE_RANDOM),
                v::NOW_MS,
            )
            .unwrap();
        assert_eq!(reply, v::reply());

        let response = browser.respond(&reply).unwrap();
        assert_eq!(response.code(), v::CODE);
        assert_eq!(
            response.browser_public().to_vec(),
            decode_hex(v::BROWSER_PUBLIC_HEX)
        );
        assert_eq!(response.browser_random().to_vec(), v::BROWSER_RANDOM);

        let verified = service
            .reveal(
                response.browser_public(),
                response.browser_random(),
                v::NOW_MS,
            )
            .unwrap();
        assert_eq!(verified.code(), v::CODE);
        assert_eq!(transcript_hex(&verified), v::TRANSCRIPT_HEX);
        assert_eq!(
            verified.pairing_key().as_bytes().to_vec(),
            decode_hex(v::KEY_HEX)
        );
        assert_eq!(
            verified.pairing_key().as_bytes(),
            response.pairing_key().as_bytes()
        );
        assert_eq!(
            verified
                .pairing_key()
                .receipt(v::ORIGIN, v::ACCOUNT_ID)
                .unwrap(),
            v::RECEIPT
        );
    }

    /// 文脈のどれを変えても T・コード・K が変わる。
    #[derive(Clone)]
    struct Inputs {
        request_id: [u8; REQUEST_ID_LEN],
        origin: &'static str,
        account_id: &'static str,
        account_tag: &'static str,
        replace: bool,
        now_ms: u64,
        browser_secret: [u8; VALUE_LEN],
        service_secret: [u8; VALUE_LEN],
        browser_random: [u8; VALUE_LEN],
        service_random: [u8; VALUE_LEN],
    }

    impl Default for Inputs {
        fn default() -> Self {
            Self {
                request_id: v::REQUEST_ID_BYTES,
                origin: v::ORIGIN,
                account_id: v::ACCOUNT_ID,
                account_tag: v::ACCOUNT_TAG,
                replace: v::REPLACE,
                now_ms: v::NOW_MS,
                browser_secret: v::BROWSER_SECRET,
                service_secret: v::SERVICE_SECRET,
                browser_random: v::BROWSER_RANDOM,
                service_random: v::SERVICE_RANDOM,
            }
        }
    }

    /// 両側を通して (T, コード, K) を返す。
    fn run(inputs: &Inputs) -> (Vec<u8>, String, Vec<u8>) {
        let mut service = ServicePairing::begin_with(
            inputs.origin,
            inputs.account_id,
            inputs.account_tag,
            inputs.replace,
            inputs.now_ms,
            inputs.request_id,
            StaticSecret::from(inputs.service_secret),
        )
        .unwrap();
        let browser = BrowserPairing::begin_with(
            &B64.encode(inputs.request_id),
            inputs.origin,
            inputs.account_id,
            &PublicKey::from(&StaticSecret::from(inputs.service_secret)).to_bytes(),
            inputs.replace,
            StaticSecret::from(inputs.browser_secret),
            Zeroizing::new(inputs.browser_random),
        )
        .unwrap();
        let reply = service
            .commit_with(
                browser.commitment(),
                Zeroizing::new(inputs.service_random),
                inputs.now_ms,
            )
            .unwrap();
        let response = browser.respond(&reply).unwrap();
        let verified = service
            .reveal(
                response.browser_public(),
                response.browser_random(),
                inputs.now_ms,
            )
            .unwrap();
        (
            verified.transcript().to_vec(),
            verified.code().to_owned(),
            verified.pairing_key().as_bytes().to_vec(),
        )
    }

    #[test]
    fn every_context_field_changes_the_transcript_code_and_key() {
        let base = Inputs::default();
        let (t0, c0, k0) = run(&base);
        let changes = [
            (
                "要求の ID",
                Inputs {
                    request_id: [0x21; 16],
                    ..base.clone()
                },
            ),
            (
                "origin",
                Inputs {
                    origin: "https://other.example",
                    ..base.clone()
                },
            ),
            (
                "アカウント ID",
                Inputs {
                    account_id: "EBESExQVFhcYGRobHB0eHw",
                    ..base.clone()
                },
            ),
            (
                "account_tag",
                Inputs {
                    account_tag: "0123456789ac",
                    ..base.clone()
                },
            ),
            (
                "replace",
                Inputs {
                    replace: !base.replace,
                    ..base.clone()
                },
            ),
            (
                "期限",
                Inputs {
                    now_ms: base.now_ms + 1,
                    ..base.clone()
                },
            ),
            (
                "A",
                Inputs {
                    browser_secret: [0xa2; 32],
                    ..base.clone()
                },
            ),
            (
                "B",
                Inputs {
                    service_secret: [0xb3; 32],
                    ..base.clone()
                },
            ),
            (
                "rA",
                Inputs {
                    browser_random: [0xc4; 32],
                    ..base.clone()
                },
            ),
            (
                "rB",
                Inputs {
                    service_random: [0xd5; 32],
                    ..base.clone()
                },
            ),
        ];
        for (name, inputs) in changes {
            let (t, c, k) = run(&inputs);
            assert_ne!(t, t0, "{name}");
            assert_ne!(c, c0, "{name}");
            assert_ne!(k, k0, "{name}");
        }
    }

    #[test]
    fn bad_shapes_are_refused() {
        let service = |origin, account_id, tag| {
            ServicePairing::begin(origin, account_id, tag, false, v::NOW_MS).unwrap_err()
        };
        assert_eq!(
            service("http://example.com", v::ACCOUNT_ID, v::ACCOUNT_TAG),
            Error::MalformedPayload
        );
        assert_eq!(
            service(v::ORIGIN, "not-an-account", v::ACCOUNT_TAG),
            Error::MalformedPayload
        );
        assert_eq!(
            service(v::ORIGIN, v::ACCOUNT_ID, "0123456789ABC"),
            Error::MalformedPayload
        );
        assert_eq!(
            BrowserPairing::begin(
                "short",
                v::ORIGIN,
                v::ACCOUNT_ID,
                &v::service_public(),
                false
            )
            .unwrap_err(),
            Error::MalformedPayload
        );
    }

    #[test]
    fn out_of_order_requests_are_refused() {
        let browser = v::browser().unwrap();
        let commitment = *browser.commitment();

        // commit の前の reveal
        let service = v::service().unwrap();
        assert_eq!(
            service
                .reveal(&v::browser_public(), &v::BROWSER_RANDOM, v::NOW_MS)
                .unwrap_err(),
            Error::Pairing("commit の前に reveal はできません")
        );

        // 2 回目の commit
        let mut service = v::service().unwrap();
        service.commit(&commitment, v::NOW_MS).unwrap();
        assert_eq!(
            service.commit(&commitment, v::NOW_MS).unwrap_err(),
            Error::Pairing("提出は 1 回だけです")
        );

        // 期限切れ（commit と reveal の両方）
        let mut service = v::service().unwrap();
        assert_eq!(
            service.commit(&commitment, v::EXPIRES_AT_MS).unwrap_err(),
            Error::Pairing("期限切れです")
        );
        let mut service = v::service().unwrap();
        service.commit(&commitment, v::NOW_MS).unwrap();
        assert_eq!(
            service
                .reveal(&v::browser_public(), &v::BROWSER_RANDOM, v::EXPIRES_AT_MS)
                .unwrap_err(),
            Error::Pairing("期限切れです")
        );
    }

    #[test]
    fn a_commitment_that_does_not_match_the_browser_values_is_refused() {
        let commitment = *v::browser().unwrap().commitment();
        for (browser_public, browser_random) in [
            ([1; VALUE_LEN], v::BROWSER_RANDOM),
            (v::browser_public(), [1; VALUE_LEN]),
        ] {
            let mut service = v::service().unwrap();
            service.commit(&commitment, v::NOW_MS).unwrap();
            assert_eq!(
                service
                    .reveal(&browser_public, &browser_random, v::NOW_MS)
                    .unwrap_err(),
                Error::Decryption
            );
        }
    }

    #[test]
    fn a_reply_with_a_different_service_key_or_replace_is_refused() {
        let mut reply = v::reply();
        reply.service_public =
            B64.encode(PublicKey::from(&StaticSecret::from([0xb3; 32])).to_bytes());
        assert_eq!(
            v::browser().unwrap().respond(&reply).unwrap_err(),
            Error::Decryption
        );

        let mut reply = v::reply();
        reply.replace = !v::REPLACE;
        assert_eq!(
            v::browser().unwrap().respond(&reply).unwrap_err(),
            Error::Decryption
        );

        // 形の違う値
        for reply in [
            CommitReply {
                service_public: "short".into(),
                ..v::reply()
            },
            CommitReply {
                service_random: "short".into(),
                ..v::reply()
            },
            CommitReply {
                account_tag: "not-hex".into(),
                ..v::reply()
            },
            CommitReply {
                expires_at_ms: 0,
                ..v::reply()
            },
        ] {
            assert_eq!(
                v::browser().unwrap().respond(&reply).unwrap_err(),
                Error::MalformedPayload
            );
        }
    }

    #[test]
    fn all_zero_public_keys_are_refused() {
        // B が 0：共有の値が 0 になる
        let browser = BrowserPairing::begin_with(
            v::REQUEST_ID,
            v::ORIGIN,
            v::ACCOUNT_ID,
            &[0; VALUE_LEN],
            v::REPLACE,
            StaticSecret::from(v::BROWSER_SECRET),
            Zeroizing::new(v::BROWSER_RANDOM),
        )
        .unwrap();
        let reply = CommitReply {
            service_public: B64.encode([0; VALUE_LEN]),
            service_random: B64.encode(v::SERVICE_RANDOM),
            account_tag: v::ACCOUNT_TAG.to_owned(),
            replace: v::REPLACE,
            expires_at_ms: v::EXPIRES_AT_MS,
        };
        assert_eq!(browser.respond(&reply).unwrap_err(), Error::Decryption);

        // A が 0：悪意のある WebUI が 0 の A で C を作った場合
        let mut service = v::service().unwrap();
        let c = commitment(
            v::REQUEST_ID,
            v::ORIGIN,
            v::ACCOUNT_ID,
            &[0; VALUE_LEN],
            &v::BROWSER_RANDOM,
        );
        service.commit(&c, v::NOW_MS).unwrap();
        assert_eq!(
            service
                .reveal(&[0; VALUE_LEN], &v::BROWSER_RANDOM, v::NOW_MS)
                .unwrap_err(),
            Error::Decryption
        );
    }

    /// 間に入った者が、WebUI には自分をサービスと名乗り、サービスには自分を WebUI と名乗る。
    /// 両側の K と確認コードは一致しないので、利用者がコードを見比べれば見つかる。
    #[test]
    fn an_intermediary_leaves_the_two_sides_with_different_codes_and_keys() {
        let to_service = StaticSecret::from([0xe1; 32]);
        let to_service_public = PublicKey::from(&to_service).to_bytes();
        let to_browser_public = PublicKey::from(&StaticSecret::from([0xe2; 32])).to_bytes();
        let attacker_random = Zeroizing::new([0xe3; 32]);

        let mut service = v::service().unwrap();
        let c = commitment(
            v::REQUEST_ID,
            v::ORIGIN,
            v::ACCOUNT_ID,
            &to_service_public,
            &attacker_random,
        );
        service.commit(&c, v::NOW_MS).unwrap();
        let service_verified = service
            .reveal(&to_service_public, &attacker_random, v::NOW_MS)
            .unwrap();

        let browser = BrowserPairing::begin_with(
            v::REQUEST_ID,
            v::ORIGIN,
            v::ACCOUNT_ID,
            &to_browser_public,
            v::REPLACE,
            StaticSecret::from(v::BROWSER_SECRET),
            Zeroizing::new(v::BROWSER_RANDOM),
        )
        .unwrap();
        let browser_response = browser
            .respond(&CommitReply {
                service_public: B64.encode(to_browser_public),
                service_random: B64.encode([0xe4; 32]),
                account_tag: v::ACCOUNT_TAG.to_owned(),
                replace: v::REPLACE,
                expires_at_ms: v::EXPIRES_AT_MS,
            })
            .unwrap();

        assert_ne!(browser_response.code(), service_verified.code());
        assert_ne!(
            browser_response.pairing_key().as_bytes(),
            service_verified.pairing_key().as_bytes()
        );
    }

    #[test]
    fn the_code_is_padded_to_six_digits() {
        let mut padded = 0;
        for i in 0u8..=255 {
            let code = confirmation_code(&[i; VALUE_LEN]);
            assert_eq!(code.len(), 6, "{code}");
            assert!(code.bytes().all(|b| b.is_ascii_digit()), "{code}");
            if code.starts_with('0') {
                padded += 1;
            }
        }
        assert!(padded > 0, "先頭が 0 のコードが 1 つも無い");
    }
}
