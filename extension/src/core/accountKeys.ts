/**
 * 拡張が見た Account Key の ID の控え（ADR 0019）。作り直しの確定で置き換わった古い Account Key と、取りやめた
 * 保留の Account Key を覚え、サーバがそれを今か保留の鍵として出し直しても受け付けない。版 2 で使ったアカウントを
 * サーバが版 1 と返したときも受け付けない。
 *
 * 控えは、アカウントの記録（`StoredAccount`。確定前のセッションの控えの中のものも）と、`accountKeyIdsKey` の 2 か所に
 * 同じ欄で置く。控えを戻すのは、利用者がサーバの復元を確認したときだけ（ADR 0019 の 7-1）。
 */
import type { MasterState } from "@web/vault/kdfState";
import type { AccountKeysRecord } from "@web/vault/knownAccountKeys";
import { readResets, syncByResets } from "@web/vault/resets";
import { isRevertedKeys, type StoredAccount } from "./storage";

/** 覚えておく、使われなくなった Account Key の ID の数（古いものから捨てる）。 */
export const MAX_RETIRED_ACCOUNT_KEYS = 32;

type IdFields = "accountKeyId" | "pendingAccountKeyId" | "retiredAccountKeyIds";
type RestoreFields = "resets" | "v1Confirmed" | "reverted";

export type AccountKeyIds = Pick<StoredAccount, IdFields | RestoreFields>;

/** 記録に重ねて書く欄の全部。復元の確認の欄は、無いときも `undefined` で持つ（重ねた先の古い値を残さない）。 */
export type AccountKeyFields = Required<Pick<StoredAccount, IdFields>> & { [K in RestoreFields]: StoredAccount[K] };

/** WebUI と同じ形の控えにする（番号と作り直しの決まりを共有するため）。 */
export function accountKeysRecord(ids: AccountKeyIds | null): AccountKeysRecord {
  return {
    resets: ids?.resets ?? 0,
    current: ids?.accountKeyId ?? null,
    pending: ids?.pendingAccountKeyId ?? null,
    retired: [...(ids?.retiredAccountKeyIds ?? [])],
    v1Confirmed: ids?.v1Confirmed === true,
    reverted: ids?.reverted ?? { account: null, vaults: {} },
  };
}

/** 保存する欄にする。復元を確認していなければ、前の版と同じ形になる。 */
export function accountKeyFields(record: AccountKeysRecord): AccountKeyFields {
  const { resets, current, pending, retired, v1Confirmed, reverted } = record;
  return {
    accountKeyId: current,
    pendingAccountKeyId: pending,
    retiredAccountKeyIds: retired.slice(-MAX_RETIRED_ACCOUNT_KEYS),
    resets: resets > 0 ? resets : undefined,
    v1Confirmed: v1Confirmed ? true : undefined,
    reverted: reverted.account !== null || Object.keys(reverted.vaults).length > 0 ? reverted : undefined,
  };
}

/** 控えに残す欄だけを取り出す。ID を 1 つも見ておらず、復元も確認していなければ `null`。 */
export function accountKeyIdsOf(account: AccountKeyIds): AccountKeyFields | null {
  const record = accountKeysRecord(account);
  if (record.current === null && record.pending === null && record.retired.length === 0 && record.resets === 0) return null;
  return accountKeyFields(record);
}

/** 保存した控えを読む。形の違う値は無いものとして扱う。 */
export function parseAccountKeyIds(value: unknown): AccountKeyFields | null {
  if (typeof value !== "object" || value === null) return null;
  const { accountKeyId, pendingAccountKeyId, retiredAccountKeyIds, resets, v1Confirmed, reverted } = value as Record<string, unknown>;
  const isId = (id: unknown): id is string | null => id === null || typeof id === "string";
  if (!isId(accountKeyId) || !isId(pendingAccountKeyId)) return null;
  if (!Array.isArray(retiredAccountKeyIds) || !retiredAccountKeyIds.every((id) => typeof id === "string")) return null;
  return accountKeyIdsOf({
    accountKeyId,
    pendingAccountKeyId,
    retiredAccountKeyIds,
    resets: readResets(resets),
    ...(v1Confirmed === true && { v1Confirmed }),
    ...(isRevertedKeys(reverted) && { reverted }),
  });
}

/**
 * 2 か所の控えを合わせる。確認の番号が違えば、大きいほうだけを使う（`syncByResets`）。同じなら、使われなくなった ID は
 * 足し、今と保留の ID は、使われなくなっていないものを `stored`、`record` の順に選ぶ。
 */
export function mergeAccountKeys(stored: AccountKeyIds | null, record: AccountKeyIds | null): AccountKeyFields | null {
  const [a, b] = [stored && accountKeyIdsOf(stored), record && accountKeyIdsOf(record)];
  if (a === null || b === null) return a ?? b;
  return accountKeyFields(
    syncByResets(accountKeysRecord(a), accountKeysRecord(b), (x, y) => {
      const retired = [...new Set([...x.retired, ...y.retired])];
      const live = (ids: (string | null)[]) => ids.find((id) => id !== null && !retired.includes(id)) ?? null;
      const current = live([x.current, y.current]);
      return {
        resets: x.resets,
        current,
        pending: live([x.pending, y.pending].filter((id) => id !== current)),
        retired,
        v1Confirmed: x.v1Confirmed && y.v1Confirmed,
        reverted: {
          account: x.reverted.account ?? y.reverted.account,
          vaults: { ...y.reverted.vaults, ...x.reverted.vaults },
        },
      };
    }),
  );
}

/**
 * `previous`（前に保存した控え。同じアカウントでなければ `null`）と、サーバの今の状態から、新しい控えを
 * 返す。今か保留の鍵が、使われなくなった ID なら `null`（受け付けない）。前に ID を見たのに、サーバの状態が版 1
 * （Account Key が無い）のときも `null`（版 1 に戻ったと確認した印があるあいだは受け付ける）。前に見た ID のうち、
 * 今の状態で使われていないものは、使われなくなった ID に移す。
 */
export function trackAccountKeys(previous: AccountKeyIds | null, master: MasterState): AccountKeyFields | null {
  const before = accountKeysRecord(previous);
  const retired = [...before.retired];
  const current = master.account?.id ?? null;
  const pending = master.pending?.id ?? null;
  const seen = before.current !== null || before.pending !== null || retired.length > 0;
  if (current === null && seen && !before.v1Confirmed) return null;
  if ((current !== null && retired.includes(current)) || (pending !== null && retired.includes(pending))) return null;
  for (const id of [before.current, before.pending]) {
    if (id && id !== current && id !== pending && !retired.includes(id)) retired.push(id);
  }
  // 版 2 の Account Key を開いたら印を消す。そのあと版 1 に戻されたら、また断る。
  return accountKeyFields({ ...before, current, pending, retired, v1Confirmed: before.v1Confirmed && current === null });
}
