/**
 * サーバの復元の確認（ADR 0019 の 7-1、#339）。サーバを古いバックアップから復元すると、端末の控えより古い鍵・
 * Vault・アイテムが届き、巻き戻しとして止まる。利用者が復元を確認し、マスターパスワードで今のサーバの鍵を
 * 開けたときだけ、控えを、サーバの応答のうち開けて確かめたものに合わせて作り直す。
 *
 * - `readServer`：サーバの今の状態を取り、開けた（AAD の検証を通った）ものを集める。控えは読み書きしない
 * - `rebuildRecords`：集めたものと今の控えから、新しい控えを作る。書き込まない
 *
 * 控えは空にしない。それまでの Account Key の ID は捨てた ID に移すので、そのあと別の状態に戻されたら、また止まる。
 * 画面と保存先に頼らないので、WebUI とブラウザ拡張の両方で使える。
 */
import { ApiError, type ApiClient, type CreatorRegistryPin, type ServerItem, type ServerVault } from "../api/client";
import { parseCreatorPin } from "../wasm/creatorPin";
import { isSymmetricVaultWrap, publicVaultRecipient } from "../wasm/publicVaultWrap";
import type { RemoteKeyring } from "../wasm/remoteKeyring";
import { UserError, type MasterState } from "./kdfState";
import type { AccountKeysRecord, RevertedKeys } from "./knownAccountKeys";
import { copyRevisions, type Known, type RevisionsRecord } from "./knownRevisions";
import { nextResets } from "./resets";

/** 開けた鍵が無い（入力が違うか、復元で前のマスターパスワードに戻っている）。 */
export const RESTORE_WRONG_PASSWORD =
  "マスターパスワードか Secret Key が正しくありません。復元した時点のマスターパスワードを入力してください。";

/** 前に使った Vault が 1 つも届かず、鍵を確かめられない（版 1 のころのバックアップ）。 */
export const RESTORE_VAULTS_MISSING = "サーバに Vault がないため、復元を確認できません。サーバの管理者に連絡してください。";

/** 確かめているあいだに、ほかのタブか端末が変えた。 */
export const RESTORE_CONFLICT = "ほかの端末かタブの変更と重なりました。もう一度お試しください。";

/** 同期の続きが途中で切れたときに、最初から取り直す回数の上限。 */
const MAX_RESTARTS = 3;

/** 1 回に Worker へ渡して復号するアイテムの数。 */
const DECRYPT_CHUNK = 100;

export type LocalRecords = { accountKeys: AccountKeysRecord; revisions: RevisionsRecord };

/** サーバの応答のうち、鍵で開けて確かめたもの。 */
export type VerifiedServer = {
  /** Master Key のラップを開けて AAD で確かめた、今と保留の Account Key の ID（版 1 はどちらも `null`）。 */
  account: string | null;
  pending: string | null;
  /** サーバの今の変更番号。 */
  cursor: number;
  /** サーバが返した Vault の数（開けなかったものを含む）。 */
  returnedVaults: number;
  /** 開けた Vault の鍵の世代と、復号できたアイテムの版（鍵の形は `RevisionsRecord` と同じ）。 */
  vaults: ReadonlyMap<string, Known>;
  items: ReadonlyMap<string, Known>;
};

/**
 * 新しい控えを作る。`before` はサーバに聞く前の控え、`now` は今の控え（あいだにほかのタブが書いたものを含む）。
 *
 * - Account Key：今と保留を `server` のものにし、それまでの今と保留は捨てた ID に移す。捨てた ID から外すのは、
 *   `server` の今と保留の ID だけ
 * - 版 1 に戻ったとき：Vault を 1 つ以上開けたときだけ通す。控えにもサーバにも Vault が無ければ、守るものが無いので通す
 * - Vault の鍵の世代とアイテムの版：開けたものだけ、その値にする。開けなかったものは残す。`before` のあとに
 *   ほかのタブが進めたものは下げない
 * - 削除の記録：サーバの今の変更番号より後のものと、開けたものに当たるものは、復元で無くなった削除なので捨てる
 */
export function rebuildRecords(before: LocalRecords, now: LocalRecords, server: VerifiedServer): LocalRecords {
  const keys = now.accountKeys;
  if (
    keys.resets !== before.accountKeys.resets ||
    keys.current !== before.accountKeys.current ||
    keys.pending !== before.accountKeys.pending ||
    now.revisions.resets !== before.revisions.resets
  ) {
    throw new UserError(RESTORE_CONFLICT);
  }
  if (server.account === null && server.vaults.size === 0) {
    if (server.returnedVaults > 0) throw new UserError(RESTORE_WRONG_PASSWORD);
    if (now.revisions.vaults.size > 0 || now.revisions.items.size > 0) throw new UserError(RESTORE_VAULTS_MISSING);
  }
  const resets = nextResets(keys, now.revisions);
  return {
    accountKeys: rebuildAccountKeys(keys, now.revisions, server, resets),
    revisions: rebuildRevisions(before.revisions, now.revisions, server, resets),
  };
}

function rebuildAccountKeys(
  keys: AccountKeysRecord,
  revisions: RevisionsRecord,
  server: VerifiedServer,
  resets: number,
): AccountKeysRecord {
  const { account, pending } = server;
  const seen = [...keys.retired, keys.current, keys.pending].filter((id) => id !== null);
  const retired = [...new Set(seen)].filter((id) => id !== account && id !== pending);
  return {
    resets,
    current: account,
    pending,
    retired,
    // 版 2 で使ったことが無ければ、印が無くても版 1 を受け付ける。
    v1Confirmed: account === null && retired.length > 0,
    reverted: revertedKeys(keys, revisions, server),
  };
}

/** 古いものに戻った鍵。前の確認で戻ったまま、まだ作り直していないものも残す。 */
function revertedKeys(keys: AccountKeysRecord, revisions: RevisionsRecord, server: VerifiedServer): RevertedKeys {
  const { account } = server;
  const replaced =
    account !== null &&
    (keys.retired.includes(account) || (keys.current !== null && keys.current !== account && keys.pending !== account));
  const vaults = { ...keys.reverted.vaults };
  for (const [id, { revision }] of server.vaults) {
    if (revision < (revisions.vaults.get(id)?.revision ?? 0)) vaults[id] = revision;
  }
  return { account: replaced || keys.reverted.account === account ? account : null, vaults };
}

function rebuildRevisions(
  before: RevisionsRecord,
  now: RevisionsRecord,
  server: VerifiedServer,
  resets: number,
): RevisionsRecord {
  const next = { ...copyRevisions(now), resets };
  const rebuild = (into: Map<string, Known>, was: Map<string, Known>, opened: ReadonlyMap<string, Known>) => {
    for (const [key, known] of into) {
      into.set(key, { revision: known.revision, seq: Math.min(known.seq, server.cursor) });
    }
    for (const [key, value] of opened) {
      const known = into.get(key);
      const advanced = known !== undefined && known.revision > (was.get(key)?.revision ?? 0);
      if (!advanced || value.revision > known.revision) into.set(key, { ...value });
    }
  };
  rebuild(next.vaults, before.vaults, server.vaults);
  rebuild(next.items, before.items, server.items);
  const drop = (removed: Map<string, number>, opened: ReadonlyMap<string, Known>) => {
    for (const [key, seq] of removed) if (seq > server.cursor || opened.has(key)) removed.delete(key);
  };
  drop(next.removedVaults, server.vaults);
  drop(next.removedItems, server.items);
  return next;
}

/**
 * サーバの今の Vault とアイテムを全件取り、`keyring`（`master` の Account Key を開いた鍵束。版 1 なら Master Key の
 * 鍵束）で開けたものを集める。公開鍵ラップの Vault は、`trustsCreators`（このブラウザが署名鍵の一覧を確かめた
 * ことがある）のときだけ、MAC を確かめた一覧で開く。`pin` はその一覧の確認値。
 */
export async function readServer(
  api: ApiClient,
  keyring: RemoteKeyring,
  master: MasterState,
  accountId: string | null,
  trustsCreators: boolean,
): Promise<{ server: VerifiedServer; pin: CreatorRegistryPin | null }> {
  const { vaults, items, cursor } = await readAll(api, master.generation);

  const registry = trustsCreators && accountId !== null && master.account !== null ? await api.creatorRegistry() : null;
  const pin = registry && parseCreatorPin(await keyring.confirmCreatorRegistry(accountId!, registry));
  const encryption =
    pin && [...vaults.values()].some((v) => v.key_wrap_kind === "hpke") ? await api.accountEncryptionKey() : null;

  const openedVaults = new Map<string, Known>();
  for (const v of vaults.values()) {
    let opened = false;
    if (isSymmetricVaultWrap(v)) {
      opened = await keyring.openVault(v.id, v.key_epoch, v.wrapped_key, v.account_key_id ?? null);
    } else {
      const recipient = publicVaultRecipient(v, accountId, encryption);
      if (recipient && registry && pin) {
        opened =
          parseCreatorPin(await keyring.openPublicVault(v.id, v.key_epoch, v.wrapped_key, recipient, registry, pin)) !== null;
      }
    }
    if (opened) openedVaults.set(v.id, { revision: v.key_epoch, seq: v.version });
  }

  const openedItems = new Map<string, Known>();
  const readable = [...items.values()].filter((i) => openedVaults.has(i.vault_id));
  for (let at = 0; at < readable.length; at += DECRYPT_CHUNK) {
    const chunk = readable.slice(at, at + DECRYPT_CHUNK);
    const results = await keyring.decryptItems(
      chunk.map((i) => ({ vaultId: i.vault_id, itemId: i.id, revision: i.revision, envelope: i.encrypted_payload })),
    );
    chunk.forEach((i, n) => {
      const plain = results[n];
      if (!plain) return;
      // 要るのは復号できたことだけなので、平文は読まずに消す。
      plain.fill(0);
      openedItems.set(`${i.vault_id}/${i.id}`, { revision: i.revision, seq: i.version });
    });
  }
  return {
    server: {
      account: master.account?.id ?? null,
      pending: master.pending?.id ?? null,
      cursor,
      returnedVaults: vaults.size,
      vaults: openedVaults,
      items: openedItems,
    },
    pin,
  };
}

/** 全件の同期。途中で鍵の世代が変わったら、確かめた鍵の設定と組にならないので止める。 */
async function readAll(
  api: ApiClient,
  generation: number,
): Promise<{ vaults: Map<string, ServerVault>; items: Map<string, ServerItem>; cursor: number }> {
  for (let restarts = 0; ; restarts++) {
    const vaults = new Map<string, ServerVault>();
    const items = new Map<string, ServerItem>();
    let cursor = 0;
    let continuation: string | null = null;
    try {
      for (;;) {
        const page = await api.sync(cursor, continuation);
        if (page.master_key_generation !== undefined && page.master_key_generation !== generation) {
          throw new UserError(RESTORE_CONFLICT);
        }
        for (const d of page.deleted) {
          if (d.item_id !== null) {
            items.delete(`${d.vault_id}/${d.item_id}`);
            continue;
          }
          vaults.delete(d.vault_id);
          for (const [key, i] of items) if (i.vault_id === d.vault_id) items.delete(key);
        }
        for (const v of page.vaults) vaults.set(v.id, v);
        for (const i of page.items) items.set(`${i.vault_id}/${i.id}`, i);
        cursor = page.cursor;
        continuation = page.continuation ?? null;
        if (!page.has_more) return { vaults, items, cursor };
      }
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 410 && cursor !== 0 && restarts < MAX_RESTARTS)) throw err;
    }
  }
}
