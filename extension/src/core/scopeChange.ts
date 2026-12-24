/**
 * 拡張に出す Vault の変更（ADR 0014 の 9-4）を、始める必要があるかの判定。
 *
 * 常駐エージェントのポリシーのうち、このアカウントに許可した一覧（`AccountAgentStatus.extensionVaults`）と、アカウントの
 * 記録にある範囲を比べる。許可したあとに消した Vault は一覧に残るので、サーバが「無い」と返した ID をポリシーの版と一緒に控え（`StoredAccount.scopeMissing`）、同じ版のあいだは数えない。
 */
import { supportsTransferV2, type AccountAgentStatus } from "./agentLink";
import type { ScopeMissing, StoredAccount } from "./storage";

type Policy = Pick<AccountAgentStatus, "extensionVaults" | "policyVersion" | "transferFormats">;

/** ログインのときにポリシーが拡張に出すとしていた Vault（前の版のアカウントは範囲そのもの）。 */
export function agentScopeOf(account: StoredAccount): string[] {
  return account.agentScope ?? account.vaultIds;
}

export function sameIds(a: string[], b: string[]): boolean {
  const x = new Set(a);
  return x.size === new Set(b).size && b.every((id) => x.has(id));
}

/** 今の範囲に、ポリシーの一覧から外れた Vault があるか。 */
export function hasDropped(account: StoredAccount, policy: Pick<Policy, "extensionVaults">): boolean {
  return account.vaultIds.some((id) => !policy.extensionVaults.includes(id));
}

/** サーバが「無い」と返した ID の控えを作る（要求した一覧にあるものだけ）。 */
export function scopeMissing(policyVersion: number, requested: string[], missing: string[]): ScopeMissing {
  return { policyVersion, ids: requested.filter((id) => missing.includes(id)) };
}

/**
 * 範囲を変える必要があるか。次のどれかなら真（ADR 0014 の 9-4 の「いつ始めるか」）。
 *
 * - ポリシーの一覧が、控え（`agentScope`）と違う
 * - ポリシーの一覧に、今の範囲（`vaultIds`）に無い Vault がある
 * - 範囲の Vault をサーバが 404 で返し（`notFound`）、その Vault がポリシーの一覧に残っている
 *
 * 後ろの 2 つでは、同じポリシーの版でサーバが「無い」と返した ID を数えない。形 2 に対応しない常駐サービスの
 * ためにログインで外した公開鍵ラップの Vault も、対応するまでは数えない（範囲に入れても開けない）。
 */
export function scopeChangeNeeded(account: StoredAccount, policy: Policy, notFound: string[] = []): boolean {
  if (!sameIds(policy.extensionVaults, agentScopeOf(account))) return true;
  const missing = account.scopeMissing?.policyVersion === policy.policyVersion ? account.scopeMissing.ids : [];
  const unsupported = supportsTransferV2(policy) ? [] : (account.scopeUnsupported ?? []);
  return policy.extensionVaults.some(
    (id) => !missing.includes(id) && (notFound.includes(id) || (!account.vaultIds.includes(id) && !unsupported.includes(id))),
  );
}
