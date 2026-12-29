import { describe, expect, it } from "vitest";
import { isTrustedSender, parseRequest } from "./messages";
import { hostPermission, normalizeServerUrl } from "./serverUrl";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const ORIGIN = `chrome-extension://${ID}`;

describe("isTrustedSender", () => {
  it("この拡張のページ（ポップアップ、タブで開いたポップアップ）だけを受け付ける", () => {
    expect(isTrustedSender({ id: ID, url: `${ORIGIN}/popup.html`, origin: ORIGIN }, ID, ORIGIN)).toBe(true);
    expect(isTrustedSender({ id: ID, url: `${ORIGIN}/popup.html` }, ID, ORIGIN)).toBe(true);
  });

  it("content script（ページの URL）・ほかの拡張・origin の食い違いは断る", () => {
    expect(isTrustedSender({ id: ID, url: "https://example.com/", origin: "https://example.com" }, ID, ORIGIN)).toBe(false);
    expect(isTrustedSender({ id: "other", url: `${ORIGIN}/popup.html` }, ID, ORIGIN)).toBe(false);
    expect(isTrustedSender({ id: ID, url: `${ORIGIN}/popup.html`, origin: "https://example.com" }, ID, ORIGIN)).toBe(false);
    expect(isTrustedSender({ id: ID, url: `${ORIGIN}.evil.example/` }, ID, ORIGIN)).toBe(false);
    expect(isTrustedSender({ id: ID }, ID, ORIGIN)).toBe(false);
  });
});

describe("parseRequest", () => {
  it("形の違う要求は断る", () => {
    expect(parseRequest(null)).toBeNull();
    expect(parseRequest({ type: "acknowledgeRecoveryNotice", id: 1 })).toBeNull();
    expect(parseRequest({ type: "unknown" })).toBeNull();
    expect(parseRequest({ type: "select", vaultIds: [1] })).toBeNull();
    expect(parseRequest({ type: "unlock", password: 1, secretKey: null })).toBeNull();
    expect(parseRequest({ type: "login", serverUrl: "x", email: "e", password: "p", secretKey: null, storeSecretKey: "yes", reselect: true })).toBeNull();
    expect(parseRequest({ type: "setAutoLock", minutes: "15" })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyStart", serverUrl: "https://srk.example.com", email: "a@example.com" })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyStart", serverUrl: 1, email: "a@example.com", extensionId: "id" })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyStart", serverUrl: "https://srk.example.com", email: "a@example.com", extensionId: 1 })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyPoll", pendingId: "p" })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyPoll", pendingId: 1, pollSecret: "s" })).toBeNull();
    expect(parseRequest({ type: "agentPasskeyCancel", pendingId: "p", pollSecret: 1 })).toBeNull();
    expect(parseRequest({ type: "getTotp" })).toBeNull();
    expect(parseRequest({ type: "getTotp", vaultId: "v" })).toBeNull();
    expect(parseRequest({ type: "getTotp", vaultId: 1, itemId: "i" })).toBeNull();
    expect(parseRequest({ type: "getTotp", vaultId: "v", itemId: 1 })).toBeNull();
    expect(parseRequest({ type: "getLoginField", vaultId: "v", itemId: "i" })).toBeNull();
    expect(parseRequest({ type: "clipboard" })).toBeNull();
    expect(parseRequest({ type: "clipboard", step: "begin" })).toBeNull();
    expect(parseRequest({ type: "clipboard", step: "begin", digest: { salt: "ab", hash: "cd" } })).toBeNull();
    // 値が付いていても受け取らない。
    const digest = { salt: "ab".repeat(16), hash: "cd".repeat(32) };
    expect(parseRequest({ type: "clipboard", step: "begin", digest: { ...digest, value: "x" }, value: "x" }))
      .toEqual({ type: "clipboard", step: "begin", digest });
    expect(parseRequest({ type: "getLoginField", vaultId: "v", itemId: "i", field: "url" })).toBeNull();
  });

  it("要求の形を保つ（余計なフィールドは落とす）", () => {
    expect(parseRequest({ type: "lock", extra: 1 })).toEqual({ type: "lock" });
    expect(parseRequest({ type: "scopeChangeStart", extra: 1 })).toEqual({ type: "scopeChangeStart" });
    expect(parseRequest({ type: "scopeShrinkRetry", extra: 1 })).toEqual({ type: "scopeShrinkRetry" });
    expect(parseRequest({ type: "checkpointBegin", extra: 1 })).toEqual({ type: "checkpointBegin" });
    expect(parseRequest({ type: "agentSwitchStart", extra: 1 })).toEqual({ type: "agentSwitchStart" });
    expect(parseRequest({ type: "agentSwitchContinue", extra: 1 })).toEqual({ type: "agentSwitchContinue" });
    expect(parseRequest({ type: "scopeChangeCancel", extra: 1 })).toEqual({ type: "scopeChangeCancel" });
    expect(parseRequest({ type: "acknowledgeRecoveryNotice", id: "event", extra: true }))
      .toEqual({ type: "acknowledgeRecoveryNotice", id: "event" });
    expect(parseRequest({ type: "select", vaultIds: ["a"] })).toEqual({ type: "select", vaultIds: ["a"] });
    expect(parseRequest({ type: "unlock", password: "p", secretKey: null })).toEqual({ type: "unlock", password: "p", secretKey: null });
    expect(parseRequest({ type: "agentPasskeyStart", serverUrl: "https://srk.example.com", email: "a@example.com", extensionId: "id", extra: 1 }))
      .toEqual({ type: "agentPasskeyStart", serverUrl: "https://srk.example.com", email: "a@example.com", extensionId: "id" });
    expect(parseRequest({ type: "agentPasskeyPoll", pendingId: "p", pollSecret: "s" }))
      .toEqual({ type: "agentPasskeyPoll", pendingId: "p", pollSecret: "s" });
    expect(parseRequest({ type: "agentPasskeyCancel", pendingId: "p", pollSecret: "s" }))
      .toEqual({ type: "agentPasskeyCancel", pendingId: "p", pollSecret: "s" });
    expect(parseRequest({ type: "getTotp", vaultId: "v", itemId: "i", extra: 1 }))
      .toEqual({ type: "getTotp", vaultId: "v", itemId: "i" });
    expect(parseRequest({ type: "getLoginField", vaultId: "v", itemId: "i", field: "password", extra: 1 }))
      .toEqual({ type: "getLoginField", vaultId: "v", itemId: "i", field: "password" });
  });
});

describe("normalizeServerUrl", () => {
  it.each([
    ["https://serk.example.com/path?q=1", "https://serk.example.com"],
    ["https://serk.example.com:8443", "https://serk.example.com:8443"],
    ["http://localhost:8080", "http://localhost:8080"],
    ["http://127.0.0.1:8080/", "http://127.0.0.1:8080"],
    ["http://[::1]:8080", "http://[::1]:8080"],
  ])("%s は %s にする", (input, origin) => {
    expect(normalizeServerUrl(input)).toBe(origin);
  });

  it.each(["http://serk.example.com", "ftp://serk.example.com", "https://user:pw@serk.example.com", "serk.example.com", ""])(
    "%s は受け付けない",
    (input) => {
      expect(normalizeServerUrl(input)).toBeNull();
    },
  );

  it("権限の match pattern はポートを書かない", () => {
    expect(hostPermission("http://127.0.0.1:8080")).toBe("http://127.0.0.1/*");
    expect(hostPermission("https://serk.example.com:8443")).toBe("https://serk.example.com/*");
  });
});
