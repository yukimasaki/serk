//! 暗号化と復号を、解錠の方式ごとに切り替える。
//!
//! - [`Keys::Local`]（Linux ネイティブ）：カーネルの鍵束から読んだ Master Key で Vault Key を
//!   取り出し、このプロセスの中で暗号化・復号する
//! - [`Keys::Agent`]（WSL2）：Vault Key は Windows のエージェントに預けてあり、このプロセスは
//!   鍵を持たない。1 つずつのエンベロープの暗号化・復号をエージェントに頼む（承認はエージェントが出す）
//!
//! Vault の名前と高機密の印は、一覧を端末鍵（[`device_key_id`]）で封印して `account.json` に置く。
//! Vault の編集では預けた対象 Vault の鍵でメタデータを暗号化・復号し、一覧の対象 Vault だけを更新する。
//! Secret Key も同じ端末鍵で封印する（新しい Vault の鍵を預けるときにマスターパスワードだけで済むように）。

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Context as _;
use serk_core::local_transfer::ServerAccount;
use serk_core::{Envelope, ItemPayload, MasterKey, SymmetricKey};
use zeroize::Zeroizing;

use crate::agent::{AgentError, BatchFindResult, BatchItem, Kind, Link};
use crate::masterkdf::{Masters, WrapKey};
use crate::state::{
    Account, AgentConfig, CachedItem, CachedVault, Home, KeyMatch, Mode, StoredVault,
};
use crate::store::ItemMetadata;

pub fn deposited_vault_key_id(
    account: &ServerAccount,
    tag: &str,
    vault: &CachedVault,
    stored: Option<&StoredVault>,
) -> String {
    if stored.is_some_and(|stored| stored.web_deposited && stored.same_key(vault)) {
        return serk_core::local_transfer::web_vault_key_id(
            account,
            tag,
            &vault.id,
            vault.generation,
            vault.key_epoch,
        );
    }
    vault_key_id(account, tag, vault)
}

/// パスワードで預けた鍵（`<識別子>:v:…`）の ID か。
fn is_password_deposited(key_id: &str) -> bool {
    key_id.split(':').nth(1) == Some("v")
}

/// エージェントの端末鍵の `key_id`。
pub fn device_key_id(tag: &str) -> String {
    format!("{tag}:local")
}

/// エージェントの端末鍵を結び付ける `vault_id`（サーバの Vault の ID には `:` が使えないので重ならない）。
pub fn device_vault_id(tag: &str) -> String {
    format!("serk:{tag}")
}

/// エージェントに預ける Vault Key の `key_id`。
///
/// Vault の ID（128 バイトまで）をそのまま足すとエージェントの上限（128 バイト）を超えうるので、
/// ID の SHA-256 の先頭 16 バイトを 16 進で書いた固定長（`<識別子>:v:<32 桁>`、47 文字）にする。
/// 端末鍵（`<識別子>:local`）とは形が違うので重ならない。
///
/// Vault の作成世代（`generation`）と鍵の世代（`key_epoch`）も入れる（ADR 0013）。世代ごとに別の
/// ID にするので、照合した Vault の世代と、エージェントが実際に使う鍵がずれない（解錠と
/// ローテーションが重なって、古い鍵が新しい世代の ID を上書きすることがない）。
///
/// サーバの origin とアカウントの ID も入れる（#368）。同じユーザーのほかのコードが、別のサーバやアカウントの
/// ものとして預けた鍵と、取り違えないように。
pub fn vault_key_id(account: &ServerAccount, tag: &str, vault: &CachedVault) -> String {
    if vault.wrapping.is_symmetric() {
        serk_core::local_transfer::vault_key_id(
            account,
            tag,
            &vault.id,
            vault.generation,
            vault.key_epoch,
        )
    } else {
        serk_core::local_transfer::created_vault_key_id(
            account,
            tag,
            &vault.id,
            vault.generation,
            vault.key_epoch,
        )
    }
}

/// 端末鍵で暗号化するものの `item_id`。エージェントは承認画面の文面とポリシーの要約に、この値と
/// 版番号（[`DEVICE_SEALED_REVISION`]）を使うので、変えるときはエージェントの側もそろえる。
pub const SEALED_SECRET_KEY: &str = "secret-key";
pub const SEALED_VAULT_NAMES: &str = "vault-names";

/// Vault の名前の一覧の中で、高機密の印を付けた Vault の ID（`,` 区切り）を置くキー（#125）。
///
/// サーバの Vault の ID には `:` が使えないので、Vault の ID と重ならない。エージェントは名前の一覧を
/// ポリシーの承認画面の Vault 名にだけ使い、預かっている Vault の ID で引くだけなので、このキーは画面に出ない。印を
/// 名前と同じ封印に入れるのは、端末鍵での復号（承認が要ることがある）を増やさないため。このキーが
/// 無い一覧（印を足す前の CLI が封印したもの）では、印は分からないものとして扱う。
pub const SEALED_MARKS_KEY: &str = "serk:sensitive";

/// 印の一覧が無い旧形式では、編集した Vault の印だけを個別に控える。
fn vault_mark_key(vault_id: &str) -> String {
    format!("{SEALED_MARKS_KEY}:{vault_id}")
}

/// 鍵の持ち方。
pub enum Keys {
    Local(LocalKeys),
    Agent(Box<AgentKeys>),
}

pub struct LocalKeys {
    /// 世代ごとの Master Key（新しい世代から順に試す。ADR 0012 の 6-1）。
    masters: Masters,
    /// 鍵束の Master Key に、サーバの今の世代が無い（ほかの端末が第 2 段を切り替えた）。
    stale: bool,
    /// [`open_vault_key`] を通して取り出した鍵と、そのときのラップ済み鍵（同じものにだけ使い回す）。
    vault_keys: HashMap<String, (OpenedAs, SymmetricKey)>,
    /// 確認済みの鍵の世代を読み書きする状態のフォルダ（[`open_vault_key`] に渡す）。
    home: Option<Home>,
    /// 使う前の照合のたびに読む確認済みの鍵の世代。
    known: KnownEpochs,
}

/// 確認済みの鍵の世代を、使う前に毎回読む（ほかのプロセスが上げた世代も反映する）。
///
/// `known-revisions.json` を毎回読み、中身が前回と同じなら解析し直さない（アイテムごとに
/// 解析すると、アイテムが多いと遅いため）。
#[derive(Default)]
pub struct KnownEpochs {
    raw: Option<Zeroizing<Vec<u8>>>,
    known: crate::state::KnownRevisions,
}

impl KnownEpochs {
    /// `vault` の鍵の世代が、確認済みの世代より古ければ断る。
    pub fn check(&mut self, home: Option<&Home>, vault: &CachedVault) -> anyhow::Result<()> {
        let Some(home) = home else { return Ok(()) };
        let raw = home.load_known_raw()?;
        if raw.as_deref() != self.raw.as_deref() {
            self.known = home.parse_known(raw.as_deref().map(Vec::as_slice))?;
            self.raw = raw;
        }
        if let Some(k) = self.known.vault_epoch(&vault.id) {
            anyhow::ensure!(
                vault.key_epoch >= k.revision,
                "Vault {} の鍵（世代 {}）は、確認した世代 {} より古いので使いません。`serk sync` で新しい鍵を\
                 取り込んでください（取り込めなければ、サーバが古い鍵を返している疑いがあります）",
                vault.id,
                vault.key_epoch,
                k.revision
            );
        }
        Ok(())
    }
}

/// 鍵を取り出したときの Vault（世代・鍵の世代・ラップ済み鍵）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct OpenedAs {
    generation: i64,
    key_epoch: i64,
    wrapped_key: String,
    account_key_id: Option<String>,
    wrapping: crate::state::VaultWrapping,
    creator_registry: Option<std::sync::Arc<serk_core::creator::CreatorRegistry>>,
}

impl OpenedAs {
    fn of(v: &CachedVault) -> Self {
        Self {
            generation: v.generation,
            key_epoch: v.key_epoch,
            wrapped_key: v.wrapped_key.clone(),
            account_key_id: v.account_key_id.clone(),
            wrapping: v.wrapping.clone(),
            creator_registry: v.creator_registry.clone(),
        }
    }
}

impl LocalKeys {
    pub fn new(master: MasterKey) -> Self {
        Self::from_masters(Masters::single(0, master))
    }

    pub fn from_masters(masters: Masters) -> Self {
        Self {
            masters,
            stale: false,
            vault_keys: HashMap::new(),
            home: None,
            known: KnownEpochs::default(),
        }
    }

    /// 鍵束の Master Key に、サーバの今の世代が無いことを知らせる（取り出せなかったときの案内）。
    pub fn with_stale(mut self, stale: bool) -> Self {
        self.stale = stale;
        self
    }

    /// Vault Key を取り出せたら、その鍵の世代を確認済みとして `home` に残す（ADR 0013）。
    pub fn with_home(mut self, home: Home) -> Self {
        self.home = Some(home);
        self
    }

    fn vault_key(&mut self, vault: &CachedVault) -> anyhow::Result<&SymmetricKey> {
        // 取り出した鍵を使い回すときも、使う前に毎回、確認済みの鍵の世代と照らす（ほかの
        // プロセスが新しい世代を確かめたかもしれない）。古いと分かった鍵は捨てる。
        if let Err(e) = self.known.check(self.home.as_ref(), vault) {
            self.vault_keys.remove(&vault.id);
            return Err(e);
        }
        // 同じラップ済み鍵を [`open_vault_key`] で確かめたものだけを使い回す。違うもの
        // （同期で替わった、作り直された）は、取り出しからやり直す。
        let opened = OpenedAs::of(vault);
        if !vault.wrapping.is_symmetric()
            && !has_current_creator_registry(self.home.as_ref(), vault)?
        {
            self.vault_keys.remove(&vault.id);
        }
        if self.vault_keys.get(&vault.id).map(|(o, _)| o) != Some(&opened) {
            let key = match open_vault_key_any(self.home.as_ref(), &self.masters, vault) {
                Ok(key) => key,
                Err(e) if self.stale => {
                    return Err(e.context(
                        "ほかのデバイスで鍵導出のパラメータが切り替わりました。`serk unlock` でロックを解除し直してください",
                    ));
                }
                Err(e) => return Err(e),
            };
            self.vault_keys.insert(vault.id.clone(), (opened, key));
        }
        self.vault_keys
            .get(&vault.id)
            .map(|(_, k)| k)
            .context("Vault Key を取り出せません")
    }
}

/// Vault Key を使う・預ける・保存する前に必ず通す照合（ADR 0013）。
///
/// 1. 確認済みの鍵の世代（`known-revisions.json`。同期・ログイン・ローテーション・ほかのプロセスが
///    残したもの）をその場で読み、`vault` の鍵の世代がそれより古ければ断る（[`check_vault_epoch`]）
/// 2. ラップ済み鍵を、Vault Key を包む鍵（版 1 は Master Key、版 2 は Account Key。ADR 0017 の 1）で
///    取り出す（AAD に入っている鍵の世代を確かめる）
/// 3. 取り出せたら、その鍵の世代を確認済みとして残す
///
/// キャッシュ（`cache.json`）の鍵を使うとき、エージェントに預けるとき、ログインと解錠で
/// Master Key を確かめるとき、ローテーションの今の鍵と切り替えの応答の鍵を取り出すときも、
/// これを通す。経路ごとに照合を書くと、照合の漏れる経路が出るため。
pub fn open_vault_key(
    home: Option<&Home>,
    wrap: WrapKey<'_>,
    vault: &CachedVault,
) -> anyhow::Result<SymmetricKey> {
    check_vault_epoch(home, vault)?;
    let key = unwrap_vault_key(wrap, vault)?;
    // 名前を見るだけの Vault（アイテムが無い・復号しない）でも、鍵の世代を確かめたことを
    // 残す。残さないと、そのあとの同期で古い世代の鍵を断れない。
    note_vault_epoch(home, vault);
    Ok(key)
}

/// [`open_vault_key`] を、世代ごとの Vault Key を包む鍵で順に試す（ADR 0012 の 6-1）。
///
/// 切り替えをまたいだ同期で、キャッシュの Vault ごとに、どの世代の鍵でラップしたものかが違いうる
/// （版 2 への切り替えの前後では、Master Key と Account Key が混ざる）。新しい世代から順に試し、
/// どれでも取り出せなければ候補を試す。Account Key の作り直しのあいだは、Vault の `account_key_id` で
/// 今か保留の Account Key を選ぶ（ADR 0019 の 8）。照合と記録は [`open_vault_key`] と同じ。
pub fn open_vault_key_any(
    home: Option<&Home>,
    masters: &Masters,
    vault: &CachedVault,
) -> anyhow::Result<SymmetricKey> {
    check_vault_epoch(home, vault)?;
    if !vault.wrapping.is_symmetric() {
        let key = open_public_wrapped_vault(home, masters, vault)?;
        note_vault_epoch(home, vault);
        return Ok(key);
    }
    let mut last = None;
    for wrap in masters.wrap_keys_for(vault.account_key_id.as_deref()) {
        match unwrap_vault_key(wrap, vault) {
            Ok(key) => {
                note_vault_epoch(home, vault);
                return Ok(key);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("Master Key がありません")))
}

fn open_public_wrapped_vault(
    home: Option<&Home>,
    masters: &Masters,
    vault: &CachedVault,
) -> anyhow::Result<SymmetricKey> {
    let home = home.context("署名鍵一覧の確認済みのバージョンがありません")?;
    let pin = home
        .creator_pin()?
        .context("署名鍵一覧の確認済みのバージョンがありません")?;
    open_with_registry(masters, vault, &pin, |registry, verified| {
        crate::account::ensure_revocations_kept(home, registry)?;
        // 一覧の MAC が有効なら、個々の署名が失効していても版の巻き戻しを防ぐ。
        home.save_creator_pin(verified, false)?;
        home.remember_creator_registry(registry);
        Ok(())
    })
}

/// 公開鍵ラップの Vault の名前。一覧の版を確認値と比べないので、画面に出す名前にだけ使う。何も保存しない。
pub(crate) fn public_vault_label(masters: &Masters, vault: &CachedVault) -> Option<String> {
    let pin = vault.creator_registry.as_deref()?.checkpoint().ok()?;
    let key = open_with_registry(masters, vault, &pin, |_, _| Ok(())).ok()?;
    decrypt_vault_name(&key, vault).ok()
}

/// 署名鍵一覧を `pin` と照らし、`on_verified` を呼んでから、公開鍵ラップを開く。
fn open_with_registry(
    masters: &Masters,
    vault: &CachedVault,
    pin: &serk_core::creator::CreatorRegistryPin,
    on_verified: impl FnOnce(
        &serk_core::creator::CreatorRegistry,
        &serk_core::creator::CreatorRegistryPin,
    ) -> anyhow::Result<()>,
) -> anyhow::Result<SymmetricKey> {
    use base64::Engine as _;
    use serk_core::account_encryption::{
        AccountEncryptionBinding, AccountEncryptionSecret, PUBLIC_KEY_LEN, PublicVaultKeyBinding,
        verify_public_key,
    };

    let state = vault
        .account_encryption
        .as_deref()
        .filter(|state| masters.account_id() == Some(state.account_id.as_str()))
        .context("公開鍵レコードを確認できません")?;
    let recipient = state
        .recipient_for(vault)
        .context("公開鍵ラップの受取先を確認できません")?;
    let public_key: [u8; PUBLIC_KEY_LEN] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(&recipient.public_key)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("公開鍵の長さが不正です"))?;
    let binding = AccountEncryptionBinding {
        account_id: &state.account_id,
        key_id: &recipient.key_id,
        generation: recipient.generation,
    };
    let account = masters
        .wrap_keys_for(Some(&recipient.account_key_id))
        .find_map(|wrap| match wrap {
            WrapKey::Account { key, .. } => Some(key),
            WrapKey::Master { .. } => None,
        })
        .context("公開鍵ラップを開くアカウントの鍵を確認できません")?;
    let registry = vault
        .creator_registry
        .as_deref()
        .context("署名鍵一覧がありません")?;
    let verified = registry
        .verify(account, &state.account_id, &recipient.account_key_id, pin)
        .map_err(|e| {
            crate::account::restored_registry_error(registry, account, pin)
                .unwrap_or_else(|| e.into())
        })?;
    on_verified(registry, &verified.pin)?;
    let signed = serk_core::creator::SignedVaultWrap::parse(&vault.wrapped_key)?;
    let vault_binding = PublicVaultKeyBinding {
        recipient: binding,
        vault_id: &vault.id,
        key_epoch: u64::try_from(vault.key_epoch).context("鍵の世代が不正です")?,
    };
    verified.verify_vault_wrap(&recipient.account_key_id, &vault_binding, &signed)?;
    verify_public_key(account, &binding, &public_key, &recipient.public_key_mac)?;
    let private = AccountEncryptionSecret::open(
        account,
        &binding,
        &recipient.wrapped_private_key,
        &public_key,
    )?;
    Ok(private.open_vault_key(signed.wrapped, &vault_binding)?)
}

fn has_current_creator_registry(home: Option<&Home>, vault: &CachedVault) -> anyhow::Result<bool> {
    use serk_core::account_encryption::{AccountEncryptionBinding, PublicVaultKeyBinding};
    use serk_core::creator::SignedVaultWrap;

    let Some(home) = home else { return Ok(false) };
    let Some(registry) = vault.creator_registry.as_deref() else {
        return Ok(false);
    };
    let Some(state) = vault.account_encryption.as_deref() else {
        return Ok(false);
    };
    let Some(recipient) = state.recipient_for(vault) else {
        return Ok(false);
    };
    // 一覧が確認値と違うときも、確認値を取り込み直す案内より先に、失効が消えたことを知らせる。
    crate::account::ensure_revocations_kept(home, registry)?;
    if home.creator_pin()?.as_ref() != Some(&registry.checkpoint()?) {
        return Ok(false);
    }
    let signed = SignedVaultWrap::parse(&vault.wrapped_key)?;
    let binding = PublicVaultKeyBinding {
        recipient: AccountEncryptionBinding {
            account_id: &state.account_id,
            key_id: &recipient.key_id,
            generation: recipient.generation,
        },
        vault_id: &vault.id,
        key_epoch: u64::try_from(vault.key_epoch).context("鍵の世代が不正です")?,
    };
    Ok(registry
        .validate_vault_signature(&recipient.account_key_id, &binding, &signed)
        .is_ok())
}

/// [`open_vault_key`] の照合だけを行う（エージェントに預けた鍵を使う前。鍵を取り出さない）。
///
/// キャッシュの Vault の鍵の世代が、確認済みの世代より古ければ断る。同期の照合は、応答に
/// 入っていた Vault にしか当たらないので、切り替えたあとの同期に失敗したときなど、キャッシュに
/// 古い鍵が残っていることがある。
pub fn check_vault_epoch(home: Option<&Home>, vault: &CachedVault) -> anyhow::Result<()> {
    KnownEpochs::default().check(home, vault)
}

/// ローテーションの切り替えの応答のラップ済み鍵を確かめる（[`open_vault_key`] と同じ照合）。
///
/// 取り出した鍵が、今回作った新しい鍵（`expected`）と同じときだけ、鍵の世代を確認済みとして
/// 残す。違う鍵なら残さずに断る（切り替えが成り立っていないのに世代だけ上げると、そのあとの
/// 同期でサーバの今の鍵を古いとして断ってしまうため）。
pub fn accept_committed_key(
    home: Option<&Home>,
    wrap: WrapKey<'_>,
    vault: &CachedVault,
    expected: &SymmetricKey,
) -> anyhow::Result<()> {
    check_vault_epoch(home, vault)?;
    let key = unwrap_vault_key(wrap, vault)?;
    anyhow::ensure!(
        key == *expected,
        "切り替えの応答の鍵が、今回作った鍵と違います"
    );
    // 切り替えの応答で確かめた世代は、あとの同期に頼らず必ず残す（ADR 0013）。ほかのプロセスの
    // 同期を待ってでも保存し、保存できなければエラーにする。
    if let Some(home) = home {
        home.note_verified_all(
            &[],
            &[crate::state::VerifiedVault {
                vault_id: vault.id.clone(),
                key_epoch: vault.key_epoch,
                seq: vault.version,
            }],
        )
        .context("確認した鍵の世代を保存できませんでした")?;
    }
    Ok(())
}

/// ラップ済み鍵を取り出せた Vault の鍵の世代を、確認済みとして残す（失敗は警告だけ）。
/// 鍵の世代を記録するときに、`cache.lock` を待つ時間の上限。
#[cfg(not(test))]
const NOTE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
#[cfg(test)]
const NOTE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(300);

fn note_vault_epoch(home: Option<&Home>, vault: &CachedVault) {
    let Some(home) = home else { return };
    let verified = crate::state::VerifiedVault {
        vault_id: vault.id.clone(),
        key_epoch: vault.key_epoch,
        seq: vault.version,
    };
    // 解錠のときは、ほかのプロセスの同期が `cache.lock` を持っていることがある。決まった時間だけ待ち、
    // 取れなければ記録を見送る（記録は、次に鍵を取り出したときにやり直す）。
    if let Err(e) = home.note_verified_all_within(&[], &[verified], NOTE_LOCK_WAIT) {
        eprintln!(
            "警告: 確認済みの鍵の世代を保存できませんでした（{}）",
            e.root_cause()
        );
    }
}

/// Vault Key を包む鍵で Vault Key を取り出す（照合と記録は [`open_vault_key`] が行う）。
fn unwrap_vault_key(wrap: WrapKey<'_>, vault: &CachedVault) -> anyhow::Result<SymmetricKey> {
    anyhow::ensure!(
        vault.wrapping.is_symmetric(),
        "Vault のラップ済みの鍵の形式が不正です"
    );
    let wrapped: Envelope = vault
        .wrapped_key
        .parse()
        .context("Vault のラップ済みの鍵の形式が不正です")?;
    let epoch = u64::try_from(vault.key_epoch).unwrap_or(0);
    wrap.unwrap_vault_key(&vault.id, epoch, &wrapped).map_err(|_| {
        anyhow::anyhow!(
            "Vault {} の鍵を取り出せません（マスターパスワードか Secret Key が違うか、データが壊れています）",
            vault.id
        )
    })
}

/// テストだけ：照合も記録もせずに Vault Key を取り出す（サーバの代わりに暗号文を作るため）。
#[cfg(test)]
pub(crate) fn unwrap_vault_key_unchecked(
    master: &MasterKey,
    vault: &CachedVault,
) -> anyhow::Result<SymmetricKey> {
    unwrap_vault_key(
        WrapKey::Master {
            generation: 0,
            key: master,
        },
        vault,
    )
}

/// テストだけ：照合も記録もせずに、Account Key でラップした Vault Key を取り出す（版 2）。
#[cfg(test)]
pub(crate) fn unwrap_vault_key_with_account_key_unchecked(
    id: &str,
    key: &serk_core::AccountKey,
    vault: &CachedVault,
) -> anyhow::Result<SymmetricKey> {
    unwrap_vault_key(WrapKey::Account { id, key }, vault)
}

/// Vault のメタデータ（名前・説明・高機密の印）を Vault Key で復号する。
pub fn decrypt_vault_meta(
    key: &SymmetricKey,
    vault: &CachedVault,
) -> anyhow::Result<serk_core::VaultMetadata> {
    let env: Envelope = vault
        .encrypted_metadata
        .parse()
        .context("Vault のメタデータの形式が不正です")?;
    serk_core::decrypt_vault_metadata(key, &vault.id, &env)
        .map_err(|_| anyhow::anyhow!("Vault {} の名前を復号できません", vault.id))
}

/// Vault の名前を Vault Key で復号する。
pub fn decrypt_vault_name(key: &SymmetricKey, vault: &CachedVault) -> anyhow::Result<String> {
    Ok(decrypt_vault_meta(key, vault)?.name.clone())
}

/// 封印する Vault の名前の一覧に、高機密の印を付けた Vault の ID を足す（[`SEALED_MARKS_KEY`]）。
pub fn add_marks_to_names(names: &mut BTreeMap<String, String>, sensitive: &BTreeSet<String>) {
    names.insert(
        SEALED_MARKS_KEY.to_owned(),
        pack_marks(sensitive.iter().map(String::as_str)),
    );
}

fn pack_marks<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    ids.collect::<Vec<_>>().join(",")
}

#[derive(serde::Deserialize)]
#[serde(transparent)]
struct VaultNameValue(
    #[serde(deserialize_with = "serk_core::json::secret_zeroizing_string")] Zeroizing<String>,
);

impl serde::Serialize for VaultNameValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0.as_str())
    }
}

type VaultNames = BTreeMap<String, VaultNameValue>;

pub struct AgentKeys {
    pub link: Link,
    tag: String,
    /// 鍵の ID に入れる、サーバとアカウント。アカウントの ID を控えていなければ `None`。
    account: Option<ServerAccount>,
    /// 確認済みの鍵の世代を読む状態のフォルダ（[`check_vault_epoch`] に渡す）。
    home: Option<Home>,
    /// 使う前の照合のたびに読む確認済みの鍵の世代。
    known: KnownEpochs,
    sealed_names: Option<String>,
    names: Option<VaultNames>,
    /// 名前の一覧を作ったときの Vault の世代・版。今のキャッシュと違う Vault の名前は使わない。
    stored: BTreeMap<String, StoredVault>,
    sealed_by_service: bool,
    /// 使う Vault を選んで預けた端末か（[`AgentConfig::selects_vaults`]）。
    selects_vaults: bool,
}

/// サーバを更新する前に封印まで済ませた、名前と印の一覧（[`AgentKeys::prepare_metadata`]）。
pub struct PreparedMetadata {
    before: AgentConfig,
    sealed: String,
    /// 前の一覧を読めず、この Vault だけの一覧を作り直した。
    rebuilt: bool,
}

impl AgentKeys {
    pub fn new(
        link: Link,
        tag: String,
        account: Option<ServerAccount>,
        config: &AgentConfig,
    ) -> Self {
        Self {
            link,
            tag,
            account,
            home: None,
            known: KnownEpochs::default(),
            sealed_names: config.sealed_vault_names.clone(),
            names: None,
            stored: config.stored.clone(),
            sealed_by_service: config.sealed_by_service,
            selects_vaults: config.selects_vaults(),
        }
    }

    /// 確認済みの鍵の世代を読む状態のフォルダ。
    pub fn with_home(mut self, home: Home) -> Self {
        self.home = Some(home);
        self
    }

    /// エージェントに預けた鍵を使う前の照合（[`check_vault_epoch`]）。
    fn check_epoch(&mut self, vault: &CachedVault) -> anyhow::Result<()> {
        // 使うたびに照らす（ほかのプロセスが新しい世代を確かめたかもしれない）。
        self.known.check(self.home.as_ref(), vault)
    }

    /// 公開鍵ラップの Vault は、確かめた今の一覧で、作った署名鍵が有効なときだけ使う。
    fn check_creator(&self, vault: &CachedVault) -> anyhow::Result<()> {
        anyhow::ensure!(
            vault.wrapping.is_symmetric()
                || has_current_creator_registry(self.home.as_ref(), vault)?,
            "Vault {} を作った署名鍵を、今の署名鍵一覧で確認できません（一覧が変わったか、失効しています）。\
             `serk trust-creator-checkpoint --local` でチェックポイントを取り込んでから、もう一度実行してください",
            vault.id
        );
        Ok(())
    }

    /// 預けた Vault の鍵の ID。
    fn vault_key_id(&self, vault: &CachedVault) -> anyhow::Result<String> {
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| self.key_unavailable(vault))?;
        Ok(vault_key_id(account, &self.tag, vault))
    }

    /// 控えのとおりに預けた（CLI からか WebUI からか）Vault の鍵の ID。
    fn deposited_key_id(&self, vault: &CachedVault) -> anyhow::Result<String> {
        let account = self
            .account
            .as_ref()
            .ok_or_else(|| self.key_unavailable(vault))?;
        let stored = self.stored.get(&vault.id);
        Ok(deposited_vault_key_id(account, &self.tag, vault, stored))
    }

    fn key_match(&self, vault: &CachedVault) -> Option<KeyMatch> {
        self.stored
            .get(&vault.id)
            .map(|stored| stored.key_match(vault))
    }

    /// 復号の前：鍵が替わっていれば、預けた鍵では読めない（預けた記録の無い古い設定は通す）。
    fn ensure_same_key(&mut self, vault: &CachedVault) -> anyhow::Result<()> {
        self.check_epoch(vault)?;
        self.check_creator(vault)?;
        match self.key_match(vault) {
            Some(KeyMatch::Same) => Ok(()),
            Some(KeyMatch::NewerRegistry) => self.confirm_before_use(vault),
            None if vault.wrapping.is_symmetric() => Ok(()),
            Some(KeyMatch::Changed) | None => Err(self.key_unavailable(vault)),
        }
    }

    fn key_unavailable(&self, vault: &CachedVault) -> anyhow::Error {
        if !vault.wrapping.is_symmetric() {
            anyhow::anyhow!("{}", created_vault_guide(&vault.id))
        } else if self.selects_vaults && !self.stored.contains_key(&vault.id) {
            anyhow::anyhow!(
                "Vault {0} の鍵を、このデバイスに登録していません。`serk agent deposit-vault {0}` を実行してください",
                vault.id
            )
        } else {
            anyhow::anyhow!(
                "Windows サービスに保存した Vault {} の鍵が古いか、まだ保存していません（作り直されたか、鍵が変わりました）。\
                 `serk unlock` で保存し直してから、もう一度実行してください",
                vault.id
            )
        }
    }

    /// 暗号化の前：預けた鍵が今の鍵で、名前と印も確かめてあるか。名前の暗号文だけが変わっていれば、
    /// 預けた鍵で復号して確かめる。確かめられなければ、その鍵で暗号化しない。
    fn ensure_current_key(&mut self, vault: &CachedVault) -> anyhow::Result<()> {
        self.ensure_same_key(vault)?;
        match self.stored.get(&vault.id) {
            None => Err(self.key_unavailable(vault)),
            Some(stored) if stored.has_confirmed_metadata(vault) => Ok(()),
            Some(_) => self.confirm_before_use(vault),
        }
    }

    /// 名前と印を確かめる。控えの保存だけに失敗したら、鍵は確かめてあるので、知らせて続ける。
    fn confirm_before_use(&mut self, vault: &CachedVault) -> anyhow::Result<()> {
        let (_, saved) = self.confirm_metadata(vault)?;
        if let Err(e) = saved {
            let account = self.home()?.account()?;
            anyhow::ensure!(
                account
                    .agent
                    .and_then(|config| config.stored.get(&vault.id).cloned())
                    .is_some_and(|stored| stored.key_match(vault) != KeyMatch::Changed),
                "Windows サービスに保存した鍵が変わりました。もう一度実行してください"
            );
            eprintln!(
                "警告: Vault {} の名前と高機密の設定を保存できませんでした（{e:#}）。次に使うときに確認し直します",
                vault.id
            );
        }
        Ok(())
    }

    fn home(&self) -> anyhow::Result<Home> {
        self.home
            .clone()
            .context("デバイスの状態のフォルダを確認できません")
    }

    /// 今の `encrypted_metadata` を、預けた鍵で復号して確かめ、端末の控えを進める。
    ///
    /// 控えを確認済みにするのは、この復号が通ったときだけにする。サーバの応答や、鍵の ID が
    /// エージェントにあることだけでは進めない。復号できても控えを保存できなかったときは、2 つ目に
    /// その理由を返す。
    pub fn confirm_metadata(
        &mut self,
        vault: &CachedVault,
    ) -> anyhow::Result<(serk_core::VaultMetadata, anyhow::Result<()>)> {
        self.check_epoch(vault)?;
        self.check_creator(vault)?;
        let stored = self
            .stored
            .get(&vault.id)
            .filter(|stored| stored.key_match(vault) != KeyMatch::Changed)
            .cloned()
            .ok_or_else(|| self.key_unavailable(vault))?;
        anyhow::ensure!(
            stored.version <= vault.version || stored.has_confirmed_metadata(vault),
            "Vault {} の名前が、確認したバージョン {} より古いバージョン {} です。サーバが古い名前を返した疑いがあるので使いません。\
             `serk sync` のあとに、もう一度実行してください",
            vault.id,
            stored.version,
            vault.version
        );
        let home = self.home()?;
        let account = home.account()?;
        let key = if stored.web_deposited {
            self.deposited_key_id(vault)?
        } else {
            self.vault_key_id(vault)?
        };
        let metadata = self.decrypt_metadata_with(&key, vault)?;
        let was_confirmed = stored.has_confirmed_metadata(vault);
        let saved = self.remember_vault_metadata(&home, &account, vault, &metadata);
        self.stored
            .insert(vault.id.clone(), stored.confirmed(vault));
        if metadata.sensitive && !was_confirmed {
            eprintln!(
                "Vault {} は高機密に設定されています。毎回の承認は、ポリシーに反映するまで有効になりません（`{}`）",
                vault.id,
                crate::policy_marks::apply_command(std::slice::from_ref(&vault.id))
            );
        }
        Ok((metadata, saved))
    }

    /// 預けた鍵で Vault の名前を開けなかったときのエラー。鍵が違うときの戻し方を添える。
    fn name_unreadable(&self, error: AgentError, key: &str, vault: &CachedVault) -> anyhow::Error {
        if !matches!(error, AgentError::CryptoFailed) {
            return error.into();
        }
        anyhow::Error::from(AgentError::VaultKeyMismatch).context(format!(
            "Vault {} の名前を確認できません。鍵が違うときは、{}",
            vault.id,
            self.replaced_key_guide(key, vault)
        ))
    }

    fn decrypt_metadata_with(
        &mut self,
        key: &str,
        vault: &CachedVault,
    ) -> anyhow::Result<serk_core::VaultMetadata> {
        let plaintext = self
            .link
            .decrypt(key, "", Kind::VaultMetadata, &vault.encrypted_metadata)
            .map_err(|e| self.name_unreadable(e, key, vault))?;
        serde_json::from_slice(plaintext.as_bytes())
            .map_err(|_| anyhow::anyhow!("Vault のメタデータの形式が不正です"))
    }

    pub fn encrypt_vault_metadata(
        &mut self,
        vault: &CachedVault,
        metadata: &serk_core::VaultMetadata,
    ) -> anyhow::Result<String> {
        self.check_epoch(vault)?;
        // 控えの一致だけでは失効を見分けられないので、名前を書く前にも署名鍵を確かめる。
        self.check_creator(vault)?;
        self.stored
            .get(&vault.id)
            .filter(|stored| stored.same_key(vault))
            .ok_or_else(|| self.key_unavailable(vault))?;
        let key = self.deposited_key_id(vault)?;
        let json = serk_core::json::to_vec_zeroizing(metadata)
            .map_err(|_| anyhow::anyhow!("Vault のメタデータを書き出せません"))?;
        self.encrypt_with(&key, vault, "", Kind::VaultMetadata, &json)
    }

    /// 預けた Vault の鍵で暗号化する。エージェントは、その鍵で Vault の今の名前を開けなければ断る。
    fn encrypt_with(
        &mut self,
        key: &str,
        vault: &CachedVault,
        item_id: &str,
        kind: Kind,
        plaintext: &[u8],
    ) -> anyhow::Result<String> {
        let current = Some(vault.encrypted_metadata.as_str());
        match self.link.encrypt(key, item_id, kind, plaintext, current) {
            Err(e @ AgentError::VaultKeyMismatch) => {
                let guide = self.replaced_key_guide(key, vault);
                Err(anyhow::Error::from(e).context(format!(
                    "Vault {} に書き込みませんでした。{guide}",
                    vault.id
                )))
            }
            r => Ok(r?),
        }
    }

    /// 預けた鍵でアイテムか履歴を復号できなかったときのエラー。原因は見分けられない（確かめるには復号が
    /// 要り、承認が増える）ので、`reason` に、鍵が違うときの戻し方を続ける。
    fn item_unreadable(
        &self,
        error: AgentError,
        reason: &str,
        key: &str,
        vault: &CachedVault,
    ) -> anyhow::Error {
        if !matches!(error, AgentError::CryptoFailed) {
            return error.into();
        }
        anyhow::anyhow!(
            "{reason}。保存した鍵が入れ替わった疑いもあります。鍵が違うときは、{}",
            self.replaced_key_guide(key, vault)
        )
    }

    /// 預けた鍵が違うものに入れ替わっていたときの、戻し方。
    fn replaced_key_guide(&self, key: &str, vault: &CachedVault) -> String {
        if !self.link.is_service() {
            return "`serk agent forget --user-mode` で鍵を削除してから、`serk unlock --rekey` で保存し直してください"
                .to_owned();
        }
        let id = &vault.id;
        let forget = format!("`serk agent forget --vault {id}` で鍵を削除してから、");
        if is_password_deposited(key) {
            format!("{forget}`serk unlock --rekey` で保存し直してください")
        } else {
            // WebUI から預ける鍵を入れ替えるには、偽の WebUI の登録が要る。登録が残っていれば、また入れ替えられる。
            format!(
                "{forget}`serk agent deposit-vault {id}` で保存し直してください。保存し直しを拒否されるか、\
                 WebUI の登録に心当たりが無ければ、先に `serk agent pair-web --replace` で登録し直してください"
            )
        }
    }

    fn encrypt_payload(
        &mut self,
        vault: &CachedVault,
        item_id: &str,
        kind: Kind,
        payload: &ItemPayload,
    ) -> anyhow::Result<String> {
        self.ensure_current_key(vault)?;
        let key = self.deposited_key_id(vault)?;
        self.encrypt_with(&key, vault, item_id, kind, &payload_json(payload)?)
    }

    /// 端末鍵が無ければ、作ってエージェントに預ける（承認ログインだけで使う端末には無い）。
    ///
    /// ここで作る端末鍵で封印してよいのは、Vault の名前の一覧だけ。Secret Key は封印しない。同じ
    /// Windows ユーザーのコードは、中身を知っている鍵を、先にこの ID で預けておける。その鍵で Secret Key
    /// を封印すると、`account.json` を読むだけで開かれる。Secret Key を封印するときは、
    /// `session::deposit_keys` が端末鍵を消して作り直す。
    fn ensure_device_key(&mut self, home: &Home, account: &Account) -> anyhow::Result<()> {
        let id = device_key_id(&self.tag);
        let ids = [id.clone()];
        if self.link.check_keys(&ids)? {
            return Ok(());
        }
        let key = SymmetricKey::generate().map_err(|e| anyhow::anyhow!("{e}"))?;
        if let Err(e) = self
            .link
            .store_key(&id, &device_vault_id(&self.tag), &key, true)
        {
            // ほかのプロセスが先に作っていれば、その端末鍵を使う。
            if !self.link.check_keys(&ids)? {
                return Err(e.into());
            }
        }
        if !self.link.is_service() {
            home.update_account(|disk| {
                check_login(disk, account)?;
                if let Some(config) = disk.agent.as_mut() {
                    config.user_mode_keys = true;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    /// `vault` の名前と印を `metadata` にした一覧を、端末鍵で封印する。控えが既に同じなら `None`。
    pub fn prepare_metadata(
        &mut self,
        home: &Home,
        account: &Account,
        vault: &CachedVault,
        metadata: &serk_core::VaultMetadata,
    ) -> anyhow::Result<Option<PreparedMetadata>> {
        self.check_epoch(vault)?;
        let disk = home.account()?;
        check_login(&disk, account)?;
        let mut before = disk.agent.context("Windows サービスの設定がありません")?;
        let stored = before
            .stored
            .get(&vault.id)
            .filter(|s| s.key_match(vault) != KeyMatch::Changed)
            .context("Windows サービスに保存した鍵が変わりました")?;
        if stored.version > vault.version {
            return Ok(None);
        }
        let known = match before.sealed_vault_names.as_deref() {
            None => None,
            Some(sealed) => match self.read_names(sealed) {
                Ok(names) => Some(names),
                Err(e) if self.names_are_lost(&e, before.sealed_by_service) => None,
                Err(e) => return Err(e),
            },
        };
        let rebuilt = known.is_none();
        let mut names = known.unwrap_or_else(|| {
            BTreeMap::from([(
                SEALED_MARKS_KEY.to_owned(),
                VaultNameValue(Zeroizing::default()),
            )])
        });
        if !rebuilt
            && stored.has_confirmed_metadata(vault)
            && names.get(&vault.id).map(|name| name.0.as_str()) == Some(&metadata.name)
            && sensitive_mark(&names, &vault.id) == Some(metadata.sensitive)
        {
            return Ok(None);
        }
        names.insert(
            vault.id.clone(),
            VaultNameValue(Zeroizing::new(metadata.name.clone())),
        );
        if let Some(marks) = names.get(SEALED_MARKS_KEY) {
            let mut marks: BTreeSet<&str> =
                marks.0.split(',').filter(|id| !id.is_empty()).collect();
            if metadata.sensitive {
                marks.insert(vault.id.as_str());
            } else {
                marks.remove(vault.id.as_str());
            }
            let packed = VaultNameValue(Zeroizing::new(pack_marks(marks.into_iter())));
            names.insert(SEALED_MARKS_KEY.to_owned(), packed);
        } else {
            names.insert(
                vault_mark_key(&vault.id),
                VaultNameValue(Zeroizing::new(metadata.sensitive.to_string())),
            );
        }
        if rebuilt {
            self.ensure_device_key(home, account)?;
            before.user_mode_keys |= !self.link.is_service();
        }
        let json = serk_core::json::to_vec_zeroizing(&names)
            .map_err(|_| anyhow::anyhow!("Vault の名前の一覧を書き出せません"))?;
        let sealed = seal(&mut self.link, &self.tag, SEALED_VAULT_NAMES, &json)?;
        Ok(Some(PreparedMetadata {
            before,
            sealed,
            rebuilt,
        }))
    }

    /// 封印した一覧と、確かめた `vault` の控えを、1 回の書き込みで保存する。封印のあとに設定が
    /// 変わっていれば、保存せずに偽を返す。
    pub fn commit_metadata(
        &mut self,
        home: &Home,
        account: &Account,
        prepared: PreparedMetadata,
        vault: &CachedVault,
    ) -> anyhow::Result<bool> {
        let PreparedMetadata {
            before,
            sealed,
            rebuilt,
        } = prepared;
        let saved = home
            .update_account(|disk| {
                check_login(disk, account)?;
                let current = disk
                    .agent
                    .as_mut()
                    .context("Windows サービスの設定がありません")?;
                if *current != before {
                    return Ok(None);
                }
                if rebuilt {
                    unverify_names(current);
                    current.sealed_marks = true;
                }
                current.sealed_vault_names = Some(sealed);
                let stored = current
                    .stored
                    .get_mut(&vault.id)
                    .filter(|stored| stored.key_match(vault) != KeyMatch::Changed)
                    .context("Windows サービスに保存した鍵が変わりました")?;
                *stored = stored.confirmed(vault);
                Ok(Some(current.clone()))
            })?
            .context("ログイン先が変わりました")?;
        let Some(config) = saved else {
            return Ok(false);
        };
        self.stored = config.stored;
        self.sealed_names = config.sealed_vault_names;
        self.names = None;
        Ok(true)
    }

    /// 承認を待つ間はアカウントをロックせず、保存時に読み取った控えと照合する。
    pub fn remember_vault_metadata(
        &mut self,
        home: &Home,
        account: &Account,
        vault: &CachedVault,
        metadata: &serk_core::VaultMetadata,
    ) -> anyhow::Result<()> {
        for _ in 0..3 {
            let Some(prepared) = self.prepare_metadata(home, account, vault, metadata)? else {
                return Ok(());
            };
            if self.commit_metadata(home, account, prepared, vault)? {
                return Ok(());
            }
        }
        anyhow::bail!("Vault の名前の一覧が同時に更新されました")
    }

    /// 預けたときから世代・版が変わっていない Vault の名前。
    fn current_name(&mut self, vault: &CachedVault) -> anyhow::Result<Option<String>> {
        Ok(self.current_metadata(vault)?.map(|(name, _)| name))
    }

    /// 預けたときから世代・版が変わっていない Vault の高機密の印。分からなければ `None`
    /// （名前を控えたあとに Vault が変わった、印を足す前の CLI が控えた）。
    fn current_sensitive(&mut self, vault: &CachedVault) -> anyhow::Result<Option<bool>> {
        Ok(self.current_metadata(vault)?.and_then(|(_, mark)| mark))
    }

    fn current_metadata(
        &mut self,
        vault: &CachedVault,
    ) -> anyhow::Result<Option<(String, Option<bool>)>> {
        if !self
            .stored
            .get(&vault.id)
            .is_some_and(|s| s.has_confirmed_metadata(vault))
        {
            return Ok(None);
        }
        let names = self.names()?;
        // 一覧に名前が無い Vault は、印の一覧に無くても「印なし」とは決めない。
        if let Some(name) = names.get(&vault.id) {
            return Ok(Some((name.0.to_string(), sensitive_mark(names, &vault.id))));
        }
        if vault.wrapping.is_symmetric() {
            return Ok(None);
        }
        self.ensure_same_key(vault)?;
        let key = self.vault_key_id(vault)?;
        let metadata = self
            .link
            .created_vault_metadata(&key, &vault.encrypted_metadata)
            .map_err(|e| self.name_unreadable(e, &key, vault))?;
        Ok(Some((metadata.name, Some(metadata.sensitive))))
    }

    /// 名前の一覧を封印した端末鍵が無くなったか、替わっている。封印したときと違う動き方の
    /// エージェントにつないでいるとき（サービスへ移行する前）は、失ったとはみなさない。
    fn names_are_lost(&self, error: &anyhow::Error, sealed_by_service: bool) -> bool {
        sealed_by_service == self.link.is_service()
            && matches!(
                error.downcast_ref::<AgentError>(),
                Some(AgentError::KeyNotFound | AgentError::CryptoFailed)
            )
    }

    /// 開けなくなった名前の一覧を捨てる。名前は、次に使うときに Vault の鍵で確かめ直す。
    pub fn discard_lost_names(&mut self) -> anyhow::Result<()> {
        let lost = self.sealed_names.take();
        self.names = Some(BTreeMap::new());
        if let Some(home) = &self.home {
            home.update_account(|disk| {
                if let Some(config) = disk
                    .agent
                    .as_mut()
                    .filter(|config| disk.tag == self.tag && config.sealed_vault_names == lost)
                {
                    config.sealed_vault_names = None;
                    unverify_names(config);
                }
                Ok(())
            })?;
        }
        for stored in self.stored.values_mut() {
            stored.metadata_unverified |= stored.public_wrap.is_none();
        }
        Ok(())
    }

    fn read_names(&mut self, sealed: &str) -> anyhow::Result<VaultNames> {
        let pt = unseal(&mut self.link, &self.tag, SEALED_VAULT_NAMES, sealed)?;
        serde_json::from_slice(pt.as_bytes())
            .map_err(|_| anyhow::anyhow!("Vault の名前の一覧の形式が不正です"))
    }

    fn names(&mut self) -> anyhow::Result<&VaultNames> {
        if self.names.is_none() {
            let names = match self.sealed_names.clone() {
                None => BTreeMap::new(),
                Some(sealed) => match self.read_names(&sealed) {
                    Ok(names) => names,
                    Err(e) if self.names_are_lost(&e, self.sealed_by_service) => {
                        self.discard_lost_names()?;
                        BTreeMap::new()
                    }
                    Err(e) => return Err(e),
                },
            };
            self.names = Some(names);
        }
        self.names
            .as_ref()
            .context("Vault の名前の一覧を読めません")
    }

    /// 預けた鍵で使える Vault のうち、名前と印を確かめていないもの。
    pub fn unconfirmed<'a>(
        &self,
        vaults: impl Iterator<Item = &'a CachedVault>,
    ) -> Vec<&'a CachedVault> {
        vaults
            .filter(|vault| {
                self.stored.get(&vault.id).is_some_and(|stored| {
                    stored.key_match(vault) != KeyMatch::Changed
                        && !stored.has_confirmed_metadata(vault)
                })
            })
            .collect()
    }
}

/// 承認を待つあいだに、別のアカウントに変わっていないか。
fn check_login(disk: &Account, account: &Account) -> anyhow::Result<()> {
    disk.ensure_logged_in()?;
    anyhow::ensure!(
        disk.mode == Mode::Agent
            && disk.tag == account.tag
            && (disk.account_id == account.account_id || account.account_id.is_none()),
        "ログイン先が変わりました"
    );
    Ok(())
}

/// 名前の一覧を失った設定で、名前を一覧からしか読めない Vault を未確認に戻す。
fn unverify_names(config: &mut AgentConfig) {
    for stored in config.stored.values_mut() {
        stored.metadata_unverified |= stored.public_wrap.is_none();
    }
}

/// 名前と印を確かめていない Vault を、確かめるコマンド。
pub(crate) fn refresh_guide(ids: &[String]) -> String {
    let commands: Vec<_> = ids
        .iter()
        .map(|id| format!("`serk vault refresh {id}`"))
        .collect();
    format!(
        "名前と高機密の設定を確認できていない Vault が {} 個あります。次のコマンドで確認できます（Windows の承認ウィンドウが出ることがあります）: {}",
        ids.len(),
        commands.join("、")
    )
}

/// パスワードでは預けられない Vault の、鍵の戻し方。
pub fn created_vault_guide(vault_id: &str) -> String {
    format!(
        "Vault {vault_id} は Windows Hello で作った Vault なので、鍵をパスワードでは保存できません。\
         `serk agent deposit-vault {vault_id}` を実行してください"
    )
}

fn sensitive_mark(names: &VaultNames, vault_id: &str) -> Option<bool> {
    match names.get(SEALED_MARKS_KEY) {
        Some(ids) => Some(ids.0.split(',').any(|id| id == vault_id)),
        None => names.get(&vault_mark_key(vault_id))?.0.parse().ok(),
    }
}

/// 端末鍵で封印する値の版番号。端末の中だけで使う値で、サーバの版を持たないので固定する。
const DEVICE_SEALED_REVISION: u64 = 0;

/// 端末鍵で暗号化する（エージェントの方式）。
pub fn seal(link: &mut Link, tag: &str, item_id: &str, plaintext: &[u8]) -> anyhow::Result<String> {
    Ok(link.encrypt(
        &device_key_id(tag),
        item_id,
        Kind::Item(DEVICE_SEALED_REVISION),
        plaintext,
        None,
    )?)
}

/// 端末鍵で復号する（エージェントの方式）。
pub fn unseal(
    link: &mut Link,
    tag: &str,
    item_id: &str,
    envelope: &str,
) -> anyhow::Result<serk_core::Plaintext> {
    Ok(link.decrypt(
        &device_key_id(tag),
        item_id,
        Kind::Item(DEVICE_SEALED_REVISION),
        envelope,
    )?)
}

fn parse_env(s: &str) -> anyhow::Result<Envelope> {
    s.parse().context("暗号文の形式が不正です")
}

fn batch_items(items: &[CachedItem]) -> Vec<BatchItem<'_>> {
    items
        .iter()
        .map(|i| BatchItem {
            item_id: &i.id,
            revision: u64::try_from(i.revision).unwrap_or(0),
            envelope: &i.encrypted_payload,
        })
        .collect()
}

pub(crate) fn parse_payload(plaintext: &serk_core::Plaintext) -> anyhow::Result<ItemPayload> {
    let payload: ItemPayload = serde_json::from_slice(plaintext.as_bytes())
        .map_err(|_| anyhow::anyhow!("アイテムの形式が不正です"))?;
    anyhow::ensure!(
        payload.schema_version >= 1 && payload.schema_version <= serk_core::ITEM_SCHEMA_VERSION,
        "対応していないアイテムのスキーマバージョンです（{}）",
        payload.schema_version
    );
    Ok(payload)
}

fn payload_json(payload: &ItemPayload) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    serk_core::json::to_vec_zeroizing(payload)
        .map_err(|_| anyhow::anyhow!("アイテムを書き出せません"))
}

impl Keys {
    /// Vault の名前。分からなければ `None`（エージェントの方式で、まだ名前を控えていない）。
    pub fn vault_name(&mut self, vault: &CachedVault) -> anyhow::Result<Option<String>> {
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?.clone();
                decrypt_vault_name(&key, vault).map(Some)
            }
            Keys::Agent(a) => a.current_name(vault),
        }
    }

    /// Vault の高機密の印（#125）。分からなければ `None`（エージェントの方式で、まだ控えていない）。
    pub fn vault_sensitive(&mut self, vault: &CachedVault) -> anyhow::Result<Option<bool>> {
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?.clone();
                decrypt_vault_meta(&key, vault).map(|m| Some(m.sensitive))
            }
            Keys::Agent(a) => a.current_sensitive(vault),
        }
    }

    /// 今の名前と印を、預けた鍵で確かめられる Vault か（[`refresh_guide`] で案内できるか）。
    pub fn can_confirm(&self, vault: &CachedVault) -> bool {
        match self {
            Keys::Local(_) => false,
            Keys::Agent(a) => a
                .key_match(vault)
                .is_some_and(|found| found != KeyMatch::Changed),
        }
    }

    /// 分からない高機密の印を、Vault の鍵で確かめる。承認の画面が出ることがある。
    pub fn confirm_sensitive(&mut self, vault: &CachedVault) -> anyhow::Result<Option<bool>> {
        match self {
            Keys::Local(_) => self.vault_sensitive(vault),
            Keys::Agent(a) => {
                let (metadata, saved) = a.confirm_metadata(vault)?;
                if let Err(e) = saved {
                    eprintln!(
                        "警告: Vault {} の名前と高機密の設定を保存できませんでした（{e:#}）",
                        vault.id
                    );
                }
                Ok(Some(metadata.sensitive))
            }
        }
    }

    /// サーバの状態だけを変える操作（削除・完全削除・ゴミ箱からの復元）の前に、書き込みを
    /// 承認させる。エージェントの方式だけ。Linux の鍵束の方式では、解錠していれば通る。
    pub fn authorize_write(&mut self, vault: &CachedVault, item_id: &str) -> anyhow::Result<()> {
        match self {
            Keys::Local(_) => Ok(()),
            Keys::Agent(a) => Ok(a.link.authorize(&vault.id, Some(item_id), "write")?),
        }
    }

    /// Vault 全体への書き込み（新しい Vault の作成、鍵のローテーション）を、サーバへ送る前に
    /// 承認させる（エージェントの方式だけ）。
    pub fn authorize_new_vault(&mut self, vault_id: &str) -> anyhow::Result<()> {
        match self {
            Keys::Local(_) => Ok(()),
            Keys::Agent(a) => Ok(a.link.authorize(vault_id, None, "write")?),
        }
    }

    /// 現行のアイテムを、サーバが返した版番号（`revision`）で復号する。
    ///
    /// 暗号文が別の版のもの（サーバによる巻き戻し）なら、AAD が合わずに失敗する。
    pub fn decrypt_item(
        &mut self,
        vault: &CachedVault,
        item_id: &str,
        revision: u64,
        envelope: &str,
    ) -> anyhow::Result<ItemPayload> {
        let reason = format!(
            "アイテム {item_id}（バージョン {revision}）を復号できません。\
             サーバが古いバージョンを現行として返した（巻き戻し）か、暗号文が改ざんされた疑いがあります"
        );
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                serk_core::decrypt_item(key, &vault.id, item_id, revision, &parse_env(envelope)?)
                    .map_err(|_| anyhow::anyhow!(reason))
            }
            Keys::Agent(a) => {
                // ローテーションか作り直しで鍵が替わっていれば、預けた鍵では読めない。
                a.ensure_same_key(vault)?;
                let key = a.deposited_key_id(vault)?;
                let pt = a
                    .link
                    .decrypt(&key, item_id, Kind::Item(revision), envelope)
                    .map_err(|e| a.item_unreadable(e, &reason, &key, vault))?;
                parse_payload(&pt)
            }
        }
    }

    /// タイトルで 1 件を探す（通常 Vault でも新バッチを使い、承認は 1 回だけ）。
    pub fn batch_find_by_title(
        &mut self,
        vault: &CachedVault,
        title: &str,
        items: &[CachedItem],
    ) -> anyhow::Result<BatchFindResult> {
        let batch_items = batch_items(items);
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                let mut found: Option<(String, serk_core::Plaintext)> = None;
                let mut ids = Vec::new();
                for item in items {
                    let revision = u64::try_from(item.revision).unwrap_or(0);
                    let payload = serk_core::decrypt_item(
                        key,
                        &vault.id,
                        &item.id,
                        revision,
                        &parse_env(&item.encrypted_payload)?,
                    )
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "アイテム {}（バージョン {revision}）を復号できません",
                            item.id
                        )
                    })?;
                    if payload.title == title {
                        if found.is_some() || !ids.is_empty() {
                            if let Some((first_id, _)) = found.take() {
                                ids.push(first_id);
                            }
                            ids.push(item.id.clone());
                        } else {
                            let mut json = payload_json(&payload)?;
                            found = Some((
                                item.id.clone(),
                                serk_core::Plaintext::new(core::mem::take(&mut *json)),
                            ));
                        }
                    }
                }
                Ok(match found {
                    Some((item_id, plaintext)) => BatchFindResult::Found { item_id, plaintext },
                    None if !ids.is_empty() => BatchFindResult::Ambiguous(ids),
                    None => BatchFindResult::NotFound,
                })
            }
            Keys::Agent(a) => {
                a.ensure_same_key(vault)?;
                let key = a.deposited_key_id(vault)?;
                let reason = "アイテムを検索できません。暗号文が改ざんされた疑いがあります";
                Ok(a.link
                    .batch_query_find_by_title(&key, &vault.id, title, &batch_items)
                    .map_err(|e| a.item_unreadable(e, reason, &key, vault))?)
            }
        }
    }

    /// 1 回のバッチで、ID・タイトル・種別・タグだけを一覧する。
    pub fn batch_list_metadata(
        &mut self,
        vault: &CachedVault,
        items: &[CachedItem],
    ) -> anyhow::Result<Vec<(String, ItemMetadata)>> {
        let batch_items = batch_items(items);
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let revision = u64::try_from(item.revision).unwrap_or(0);
                    let mut payload = serk_core::decrypt_item(
                        key,
                        &vault.id,
                        &item.id,
                        revision,
                        &parse_env(&item.encrypted_payload)?,
                    )
                    .map_err(|_| {
                        anyhow::anyhow!(
                            "アイテム {}（バージョン {revision}）を復号できません",
                            item.id
                        )
                    })?;
                    out.push((
                        item.id.clone(),
                        ItemMetadata {
                            title: core::mem::take(&mut payload.title),
                            kind: core::mem::take(&mut payload.kind),
                            tags: core::mem::take(&mut payload.tags),
                        },
                    ));
                }
                Ok(out)
            }
            Keys::Agent(a) => {
                a.ensure_same_key(vault)?;
                let key = a.deposited_key_id(vault)?;
                let reason = "アイテムの一覧を取得できません。暗号文が改ざんされた疑いがあります";
                Ok(a.link
                    .batch_query_list_metadata(&key, &vault.id, &batch_items)
                    .map_err(|e| a.item_unreadable(e, reason, &key, vault))?)
            }
        }
    }

    /// アイテムを、保存したあとの版番号（作成なら 1、更新なら更新前の `revision` + 1）で
    /// 暗号化する。
    pub fn encrypt_item(
        &mut self,
        vault: &CachedVault,
        item_id: &str,
        revision: u64,
        payload: &ItemPayload,
    ) -> anyhow::Result<String> {
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                Ok(
                    serk_core::encrypt_item(key, &vault.id, item_id, revision, payload)
                        .map_err(|e| anyhow::anyhow!("アイテムを暗号化できません: {e}"))?
                        .to_string(),
                )
            }
            Keys::Agent(a) => a.encrypt_payload(vault, item_id, Kind::Item(revision), payload),
        }
    }

    pub fn encrypt_revision(
        &mut self,
        vault: &CachedVault,
        item_id: &str,
        revision: u64,
        payload: &ItemPayload,
    ) -> anyhow::Result<String> {
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                Ok(
                    serk_core::encrypt_item_revision(key, &vault.id, item_id, revision, payload)
                        .map_err(|e| anyhow::anyhow!("履歴を暗号化できません: {e}"))?
                        .to_string(),
                )
            }
            Keys::Agent(a) => a.encrypt_payload(vault, item_id, Kind::History(revision), payload),
        }
    }

    pub fn decrypt_revision(
        &mut self,
        vault: &CachedVault,
        item_id: &str,
        revision: u64,
        envelope: &str,
    ) -> anyhow::Result<ItemPayload> {
        match self {
            Keys::Local(k) => {
                let key = k.vault_key(vault)?;
                serk_core::decrypt_item_revision(
                    key,
                    &vault.id,
                    item_id,
                    revision,
                    &parse_env(envelope)?,
                )
                .map_err(|_| anyhow::anyhow!("履歴（バージョン {revision}）を復号できません"))
            }
            Keys::Agent(a) => {
                a.ensure_same_key(vault)?;
                let key = a.deposited_key_id(vault)?;
                let reason = format!(
                    "履歴（バージョン {revision}）を復号できません。暗号文が改ざんされた疑いがあります"
                );
                let pt = a
                    .link
                    .decrypt(&key, item_id, Kind::History(revision), envelope)
                    .map_err(|e| a.item_unreadable(e, &reason, &key, vault))?;
                parse_payload(&pt)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(master: &MasterKey, id: &str, name: &str) -> (CachedVault, SymmetricKey) {
        let vk = serk_core::generate_vault_key().unwrap();
        let wrapped = serk_core::wrap_vault_key(master, id, 1, &vk).unwrap();
        let meta = serk_core::encrypt_vault_metadata(
            &vk,
            id,
            &serk_core::VaultMetadata {
                name: name.into(),
                description: String::new(),
                sensitive: false,
                extra: Default::default(),
            },
        )
        .unwrap();
        (
            CachedVault {
                id: id.into(),
                encrypted_metadata: meta.to_string(),
                wrapped_key: wrapped.to_string(),
                generation: 1,
                key_epoch: 1,
                version: 1,
                sync_cursor: 1,
                account_key_id: None,
                wrapping: Default::default(),
                account_encryption: None,
                creator_registry: None,
            },
            vk,
        )
    }

    fn test_account() -> ServerAccount {
        ServerAccount::from_origin("https://serk.example.com", "d3d3d3d3d3d3d3d3d3d3dw").unwrap()
    }

    #[test]
    fn vault_key_ids_are_fixed_length_and_distinct() {
        let account = test_account();
        let cv = |id: &str, generation: i64, key_epoch: i64| CachedVault {
            id: id.into(),
            encrypted_metadata: String::new(),
            wrapped_key: String::new(),
            generation,
            key_epoch,
            version: 1,
            sync_cursor: 1,
            account_key_id: None,
            wrapping: Default::default(),
            account_encryption: None,
            creator_registry: None,
        };
        let long = "x".repeat(128);
        let a = vault_key_id(&account, "0123456789ab", &cv(&long, 1, 1));
        assert!(a.len() <= 128, "{}", a.len());
        assert_eq!(
            a.len(),
            vault_key_id(&account, "0123456789ab", &cv("v", 1, 1)).len()
        );
        assert_ne!(
            a,
            vault_key_id(&account, "0123456789ab", &cv(&"x".repeat(127), 1, 1))
        );
        assert_ne!(
            vault_key_id(&account, "t", &cv("local", 1, 1)),
            device_key_id("t")
        );
        // 作成世代と鍵の世代ごとに別の ID にする（古い鍵が新しい世代の ID を上書きしない）。
        let base = vault_key_id(&account, "t", &cv("v", 1, 1));
        assert_ne!(base, vault_key_id(&account, "t", &cv("v", 1, 2)));
        assert_ne!(base, vault_key_id(&account, "t", &cv("v", 2, 1)));
        assert_eq!(base, vault_key_id(&account, "t", &cv("v", 1, 1)));
        assert!(a.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':'));
        assert_eq!(
            vault_key_id(&account, "t", &cv("vault-a", 1, 2)),
            "t:v:d818e2eacd6051829a1c608be14930a9"
        );
    }

    #[test]
    fn agent_does_not_encrypt_with_the_key_of_a_recreated_vault() {
        let master = MasterKey::from_bytes([5u8; 32]);
        let (mut v, _) = vault(&master, "v1", "dev");
        let mut cfg = AgentConfig::default();
        cfg.stored.insert(
            "v1".into(),
            StoredVault {
                generation: 1,
                key_epoch: 1,
                version: 1,
                metadata: None,
                metadata_unverified: false,
                web_deposited: false,
                public_wrap: None,
                creator_checkpoint: None,
                scope: None,
                in_scope: true,
            },
        );
        let link = Link::new(
            std::path::PathBuf::from("/nonexistent/serk-wsl-bridge.exe"),
            None,
            crate::agent::Caller::default(),
        );
        let mut keys = Keys::Agent(Box::new(AgentKeys::new(
            link,
            "t".into(),
            Some(test_account()),
            &cfg,
        )));
        let payload = ItemPayload::new("secret_bundle", "x");
        // 作り直された（世代が変わった）Vault には、エージェントに呼びに行く前に断る。
        v.generation = 2;
        for err in [
            keys.encrypt_item(&v, "i", 1, &payload).unwrap_err(),
            keys.encrypt_revision(&v, "i", 3, &payload).unwrap_err(),
        ] {
            assert!(err.to_string().contains("serk unlock"), "{err:#}");
        }
        // 変わっていなければエージェントを呼ぶ（ここではブリッジが無いので起動に失敗する）。
        v.generation = 1;
        let err = keys.encrypt_item(&v, "i", 1, &payload).unwrap_err();
        assert!(!err.to_string().contains("serk unlock"), "{err:#}");
    }

    #[test]
    fn agent_names_of_changed_vaults_are_not_used() {
        let master = MasterKey::from_bytes([5u8; 32]);
        let (mut v, _) = vault(&master, "v1", "dev");
        let mut cfg = AgentConfig {
            sealed_vault_names: Some("sealed".into()),
            ..AgentConfig::default()
        };
        cfg.stored.insert(
            "v1".into(),
            StoredVault {
                generation: 1,
                key_epoch: 1,
                version: 1,
                metadata: None,
                metadata_unverified: false,
                web_deposited: false,
                public_wrap: None,
                creator_checkpoint: None,
                scope: None,
                in_scope: true,
            },
        );
        // 名前の一覧を引きに行けば、ブリッジが無いので起動に失敗する。
        let link = Link::new(
            std::path::PathBuf::from("/nonexistent/serk-wsl-bridge.exe"),
            None,
            crate::agent::Caller::default(),
        );
        let mut keys = Keys::Agent(Box::new(AgentKeys::new(
            link,
            "t".into(),
            Some(test_account()),
            &cfg,
        )));
        // 名前を変えた（版が進んだ）・作り直した（世代が変わった）Vault の古い名前は使わない。
        v.version = 2;
        assert_eq!(keys.vault_name(&v).unwrap(), None);
        v.version = 1;
        v.generation = 5;
        assert_eq!(keys.vault_name(&v).unwrap(), None);
        // 変わっていなければ一覧を引きに行く（ここではブリッジが無いので失敗する）。
        v.generation = 1;
        assert!(keys.vault_name(&v).is_err());
    }

    #[test]
    fn local_keys_round_trip_items_and_revisions() {
        let master = MasterKey::from_bytes([5u8; 32]);
        let (v, _) = vault(&master, "v1", "dev");
        let mut keys = Keys::Local(LocalKeys::new(master.clone()));
        assert_eq!(keys.vault_name(&v).unwrap().as_deref(), Some("dev"));

        let mut payload = ItemPayload::new("secret_bundle", "api");
        payload.sections.push(serk_core::Section {
            name: String::new(),
            fields: vec![serk_core::Field {
                name: "token".into(),
                value: "s3cret".into(),
                field_type: serk_core::FieldType::Hidden,
                protected: false,
                extra: Default::default(),
            }],
            extra: Default::default(),
        });
        let env = keys.encrypt_item(&v, "i1", 2, &payload).unwrap();
        assert_eq!(keys.decrypt_item(&v, "i1", 2, &env).unwrap(), payload);
        assert!(keys.decrypt_item(&v, "i2", 2, &env).is_err());
        // 版番号 2 の暗号文を版番号 3 として渡されたら、巻き戻しの疑いとして断る。
        let err = keys.decrypt_item(&v, "i1", 3, &env).unwrap_err();
        assert!(err.to_string().contains("巻き戻し"), "{err:#}");

        let rev = keys.encrypt_revision(&v, "i1", 4, &payload).unwrap();
        assert_eq!(keys.decrypt_revision(&v, "i1", 4, &rev).unwrap(), payload);
        assert!(keys.decrypt_revision(&v, "i1", 5, &rev).is_err());
        assert!(keys.decrypt_item(&v, "i1", 4, &rev).is_err());

        // 別の Master Key では Vault Key を取り出せない。
        let mut other = Keys::Local(LocalKeys::new(MasterKey::from_bytes([6u8; 32])));
        assert!(other.decrypt_item(&v, "i1", 2, &env).is_err());
    }
}
