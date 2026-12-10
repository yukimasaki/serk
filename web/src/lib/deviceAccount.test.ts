import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { forgetDeviceAccount, getDeviceAccount, isDeviceAccount, saveDeviceAccount, savedSecretKey } from "./deviceAccount";

const KEY = "serk.deviceAccount";
const SECRET = "AAAAA-BBBBB-CCCCC-DDDDD-EEEEE-A";

beforeEach(() => {
  localStorage.clear();
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("deviceAccount", () => {
  it("保存したメールアドレスと Secret Key を読み、メールアドレスは大文字と小文字を区別しない", () => {
    expect(saveDeviceAccount(" User@Example.com ", SECRET)).toBe(true);
    expect(getDeviceAccount()).toEqual({ email: "User@Example.com" });
    expect(isDeviceAccount(getDeviceAccount(), "user@example.com")).toBe(true);
    expect(isDeviceAccount(getDeviceAccount(), "other@example.com")).toBe(false);
    expect(savedSecretKey("user@example.com")).toBe(SECRET);
    expect(savedSecretKey("other@example.com")).toBeNull();
  });

  it("ほかの origin で保存した値と、形の違う値は読まない", () => {
    saveDeviceAccount("user@example.com", SECRET);
    const stored = JSON.parse(localStorage.getItem(KEY)!) as Record<string, unknown>;
    localStorage.setItem(KEY, JSON.stringify({ ...stored, serverUrl: "https://other.example.com" }));
    expect(getDeviceAccount()).toBeNull();
    expect(savedSecretKey("user@example.com")).toBeNull();
    localStorage.setItem(KEY, JSON.stringify({ ...stored, secretKey: [1, 2, 3] }));
    expect(getDeviceAccount()).toBeNull();
    localStorage.setItem(KEY, "{");
    expect(getDeviceAccount()).toBeNull();
  });

  it("形の違う Secret Key は保存せず、削除すると読めなくなる", () => {
    expect(saveDeviceAccount("user@example.com", "not a key")).toBe(false);
    expect(localStorage.getItem(KEY)).toBeNull();
    saveDeviceAccount("user@example.com", SECRET);
    expect(forgetDeviceAccount("other@example.com")).toBe("changed");
    expect(getDeviceAccount()).toEqual({ email: "user@example.com" });
    expect(forgetDeviceAccount("USER@example.com")).toBe("removed");
    expect(localStorage.getItem(KEY)).toBeNull();
    expect(getDeviceAccount()).toBeNull();
  });

  it("保存を読み取れなければ、削除できなかったと返す（ほかのタブで変わったとは扱わない）", () => {
    saveDeviceAccount("user@example.com", SECRET);
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("denied", "SecurityError");
    });
    expect(forgetDeviceAccount("user@example.com")).toBe("failed");
  });
});
