import { describe, expect, it } from "vitest";
import { MAX_HELD_DEPTH, forRevocation, heldAccounts, parseAccount } from "./storage";

const KDF = { memory_kib: 64, iterations: 1, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" };

/** マスターパスワードでログインした形の、確かめを通るアカウント。 */
function account(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    serverUrl: "https://serk.example.com",
    email: "user@example.com",
    kdf: KDF,
    masterKdf: null,
    secretKey: null,
    refreshToken: null,
    sessionId: null,
    vaultIds: ["v1"],
    ...extra,
  };
}

describe("parseAccount", () => {
  it("つなぐ形（agent: true）は鍵導出のパラメータを持たなくてよい（kdf: null）", () => {
    const parsed = parseAccount(account({ agent: true, kdf: null }));
    expect(parsed).not.toBeNull();
    expect(parsed!.kdf).toBeNull();
    expect(parsed!.agent).toBe(true);
  });

  it("つなぐ形でなければ kdf は必須で、null は読まない", () => {
    expect(parseAccount(account({ agent: false, kdf: null }))).toBeNull();
    expect(parseAccount(account({ kdf: null }))).toBeNull();
    expect(parseAccount(account({ kdf: undefined }))).toBeNull();
  });

  it("つなぐ形でも kdf を持っていれば読む（前の版でログインした記録）", () => {
    expect(parseAccount(account({ agent: true }))?.kdf).toEqual(KDF);
  });

  it("つなぐ形で Secret Key が置いてあれば読まない", () => {
    expect(parseAccount(account({ agent: true, kdf: null, secretKey: Array(16).fill(1) }))).toBeNull();
  });

  it("agent の型が真偽以外なら読まない", () => {
    expect(parseAccount(account({ agent: "yes", kdf: null }))).toBeNull();
  });

  it("控えの欄（unconfirmed）の無い古い記録は、確定済みとして読む", () => {
    const parsed = parseAccount(account());
    expect(parsed).not.toBeNull();
    expect(parsed!.unconfirmed).toBeUndefined();
  });

  it("範囲を縮める要求の控えは、形が違えばその項目だけを捨て、記録は読む", () => {
    const scopeShrink = { policyVersion: 2, keep: ["v1"] };
    expect(parseAccount(account({ scopeShrink }))?.scopeShrink).toEqual(scopeShrink);
    expect(parseAccount(account({ scopeShrink: { ...scopeShrink, declined: true } }))?.scopeShrink).toEqual({ ...scopeShrink, declined: true });
    for (const bad of [{ ...scopeShrink, declined: "yes" }, null, {}, { keep: ["v1"] }, { policyVersion: 2, keep: [] }, { policyVersion: 2, keep: [1] }, { policyVersion: 0.5, keep: ["v1"] }]) {
      expect(parseAccount(account({ scopeShrink: bad }))).toEqual(account());
      const held = account({ agent: true, unconfirmed: { previous: account({ scopeShrink: bad }) } });
      expect(parseAccount(held)?.unconfirmed?.previous).toEqual(account());
    }
  });

  it("控えの中のアカウントも、同じ形の確かめに通す", () => {
    const agent = { agent: true, kdf: null };
    expect(parseAccount(account({ ...agent, unconfirmed: { previous: null } }))?.unconfirmed).toEqual({ previous: null });
    expect(parseAccount(account({ ...agent, unconfirmed: { previous: account() } }))?.unconfirmed?.previous?.kdf).toEqual(KDF);
    expect(parseAccount(account({ ...agent, unconfirmed: { previous: account({ kdf: null }) } }))).toBeNull();
    expect(parseAccount(account({ ...agent, unconfirmed: {} }))).toBeNull();
    expect(parseAccount(account({ ...agent, unconfirmed: "x" }))).toBeNull();
  });

  it("控えの入れ子は決めた深さまで読み、超えたら読まない", () => {
    const nested = (depth: number) => {
      let value = account({ agent: true, kdf: null });
      for (let i = 0; i < depth; i += 1) value = account({ agent: true, kdf: null, unconfirmed: { previous: value } });
      return value;
    };
    expect(parseAccount(nested(MAX_HELD_DEPTH))).not.toBeNull();
    expect(parseAccount(nested(MAX_HELD_DEPTH + 1))).toBeNull();
  });

  it("失効させるためだけの控えには、どの段の Secret Key も残さない", () => {
    const secretKey = Array(16).fill(1);
    const inner = account({ secretKey, sessionId: "s1" });
    const outer = parseAccount(account({ agent: true, kdf: null, sessionId: "s2", unconfirmed: { previous: inner } }))!;
    const held = forRevocation(outer);
    expect(heldAccounts(held).map((a) => [a.sessionId, a.secretKey])).toEqual([["s1", null]]);
    expect(outer.unconfirmed?.previous?.secretKey).toEqual(secretKey);
  });
});
