import { describe, expect, it } from "vitest";
import { scopeChangeNeeded, scopeMissing } from "./scopeChange";
import { parseAccount, type StoredAccount } from "./storage";

function account(extra: Partial<StoredAccount> = {}): StoredAccount {
  return {
    serverUrl: "https://serk.example.com",
    email: "user@example.com",
    kdf: null,
    masterKdf: null,
    secretKey: null,
    refreshToken: "refresh",
    sessionId: "session",
    vaultIds: ["v1"],
    agent: true,
    agentScope: ["v1"],
    ...extra,
  };
}

const policy = (extensionVaults: string[], policyVersion = 1, transferFormats = [1, 2]) => ({ extensionVaults, policyVersion, transferFormats });

describe("scopeChangeNeeded（ADR 0014 の 9-4 の「いつ始めるか」）", () => {
  it("ポリシーの一覧が控えと同じで、すべて範囲にあれば始めない（順は問わない）", () => {
    expect(scopeChangeNeeded(account(), policy(["v1"]))).toBe(false);
    expect(scopeChangeNeeded(account({ vaultIds: ["v1", "v2"], agentScope: ["v2", "v1"] }), policy(["v1", "v2"], 9))).toBe(false);
  });

  it("ポリシーの一覧が控えと違えば始める（増える・減る・入れ替わる）", () => {
    expect(scopeChangeNeeded(account(), policy(["v1", "v2"]))).toBe(true);
    expect(scopeChangeNeeded(account({ vaultIds: ["v1", "v2"], agentScope: ["v1", "v2"] }), policy(["v1"]))).toBe(true);
    expect(scopeChangeNeeded(account(), policy(["v2"]))).toBe(true);
  });

  it("一覧が控えと同じでも、範囲に無い Vault があれば始める（9-5 #30）", () => {
    expect(scopeChangeNeeded(account({ agentScope: ["v1", "c1"] }), policy(["v1", "c1"]))).toBe(true);
  });

  it("サーバが「無い」と返した ID は、同じポリシーの版のあいだは数えず、版が変わったらまた数える（9-5 #30）", () => {
    const noted = account({ agentScope: ["v1", "x"], scopeMissing: scopeMissing(3, ["v1", "x"], ["x", "other"]) });
    expect(noted.scopeMissing).toEqual({ policyVersion: 3, ids: ["x"] });
    expect(scopeChangeNeeded(noted, policy(["v1", "x"], 3))).toBe(false);
    expect(scopeChangeNeeded(noted, policy(["v1", "x"], 4))).toBe(true);
  });

  it("範囲の Vault が 404 で、ポリシーに残っていれば始める。「無い」と控えたあとは数えない", () => {
    expect(scopeChangeNeeded(account(), policy(["v1"]), ["v1"])).toBe(true);
    expect(scopeChangeNeeded(account({ scopeMissing: { policyVersion: 1, ids: ["v1"] } }), policy(["v1"]), ["v1"])).toBe(false);
  });

  it("形 2 に対応しないためにログインで外した Vault は、常駐サービスが対応したら数える", () => {
    const old = account({ agentScope: ["v1", "c1"], scopeUnsupported: ["c1"] });
    expect(scopeChangeNeeded(old, policy(["v1", "c1"], 1, [1]))).toBe(false);
    expect(scopeChangeNeeded(old, policy(["v1", "c1"], 1, [1, 2]))).toBe(true);
  });

  it("控えの形が違うアカウントの記録は読まない", () => {
    expect(parseAccount(account({ scopeMissing: { policyVersion: 1, ids: ["x"] }, scopeUnsupported: ["c1"] }))).not.toBeNull();
    for (const bad of [{ scopeMissing: { ids: ["x"] } }, { scopeMissing: { policyVersion: 1, ids: [1] } }, { scopeUnsupported: "c1" }]) {
      expect(parseAccount({ ...account(), ...bad })).toBeNull();
    }
  });
});
