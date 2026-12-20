import { describe, expect, it } from "vitest";
import { parseAccount } from "./storage";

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
});
