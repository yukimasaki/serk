/**
 * 拡張が見た Account Key の ID の控え（ADR 0019）。作り直しの確定で置き換わった古い Account Key と、取りやめた
 * 保留の Account Key を覚え、サーバがそれを今か保留の鍵として出し直しても受け付けない。版 2 で使ったアカウントを
 * サーバが版 1 と返したときも受け付けない。
 */
import type { MasterState } from "@web/vault/kdfState";
import type { StoredAccount } from "./storage";

/** 覚えておく、使われなくなった Account Key の ID の数（古いものから捨てる）。 */
export const MAX_RETIRED_ACCOUNT_KEYS = 32;

type AccountKeyIds = Pick<StoredAccount, "accountKeyId" | "pendingAccountKeyId" | "retiredAccountKeyIds">;

/**
 * `previous`（前に保存した控え。同じアカウントでなければ `null`）と、サーバの今の状態から、新しい控えを
 * 返す。今か保留の鍵が、使われなくなった ID なら `null`（受け付けない）。前に ID を見たのに、サーバの状態が版 1
 * （Account Key が無い）のときも `null`。前に見た ID のうち、今の状態で使われていないものは、使われなくなった ID に移す。
 */
export function trackAccountKeys(previous: AccountKeyIds | null, master: MasterState): Required<AccountKeyIds> | null {
  const retired = [...(previous?.retiredAccountKeyIds ?? [])];
  const current = master.account?.id ?? null;
  const pending = master.pending?.id ?? null;
  if (current === null && (previous?.accountKeyId || previous?.pendingAccountKeyId || retired.length > 0)) return null;
  if ((current !== null && retired.includes(current)) || (pending !== null && retired.includes(pending))) return null;
  for (const id of [previous?.accountKeyId, previous?.pendingAccountKeyId]) {
    if (id && id !== current && id !== pending && !retired.includes(id)) retired.push(id);
  }
  return {
    accountKeyId: current,
    pendingAccountKeyId: pending,
    retiredAccountKeyIds: retired.slice(-MAX_RETIRED_ACCOUNT_KEYS),
  };
}
