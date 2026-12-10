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

describe("deviceAccount", async () => {
  it("保存したメールアドレスと Secret Key を読み、メールアドレスは大文字と小文字を区別しない", async () => {
    expect(await saveDeviceAccount(" User@Example.com ", SECRET)).toBe("saved");
    expect(getDeviceAccount()).toEqual({ email: "User@Example.com" });
    expect(isDeviceAccount(getDeviceAccount(), "user@example.com")).toBe(true);
    expect(isDeviceAccount(getDeviceAccount(), "other@example.com")).toBe(false);
    expect(savedSecretKey("user@example.com")).toBe(SECRET);
    expect(savedSecretKey("other@example.com")).toBeNull();
  });

  it("ほかの origin で保存した値と、形の違う値は読まない", async () => {
    await saveDeviceAccount("user@example.com", SECRET);
    const stored = JSON.parse(localStorage.getItem(KEY)!) as Record<string, unknown>;
    localStorage.setItem(KEY, JSON.stringify({ ...stored, serverUrl: "https://other.example.com" }));
    expect(getDeviceAccount()).toBeNull();
    expect(savedSecretKey("user@example.com")).toBeNull();
    localStorage.setItem(KEY, JSON.stringify({ ...stored, secretKey: [1, 2, 3] }));
    expect(getDeviceAccount()).toBeNull();
    localStorage.setItem(KEY, "{");
    expect(getDeviceAccount()).toBeNull();
  });

  it("形の違う Secret Key は保存せず、削除すると読めなくなる", async () => {
    expect(await saveDeviceAccount("user@example.com", "not a key")).toBe("failed");
    expect(localStorage.getItem(KEY)).toBeNull();
    await saveDeviceAccount("user@example.com", SECRET);
    expect(await forgetDeviceAccount("other@example.com")).toBe("changed");
    expect(getDeviceAccount()).toEqual({ email: "user@example.com" });
    expect(await forgetDeviceAccount("USER@example.com")).toBe("removed");
    expect(localStorage.getItem(KEY)).toBeNull();
    expect(getDeviceAccount()).toBeNull();
  });

  it("保存を読み取れなければ、削除できなかったと返す（ほかのタブで変わったとは扱わない）", async () => {
    await saveDeviceAccount("user@example.com", SECRET);
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("denied", "SecurityError");
    });
    expect(await forgetDeviceAccount("user@example.com")).toBe("failed");
  });

  it("確かめたときの保存と今の保存が違えば、上書きしない", async () => {
    // 確かめたときは保存が無かったが、ほかのタブで保存された。
    await saveDeviceAccount("other@example.com", SECRET);
    expect(await saveDeviceAccount("user@example.com", SECRET, null)).toBe("changed");
    expect(getDeviceAccount()).toEqual({ email: "other@example.com" });
    // 確かめたとき（other を置き換えると確かめた）と同じなら置き換える。
    expect(await saveDeviceAccount("user@example.com", SECRET, "other@example.com")).toBe("saved");
    // 同じアカウントの保存し直しは構わない。
    expect(await saveDeviceAccount("user@example.com", SECRET, null)).toBe("saved");
    expect(getDeviceAccount()).toEqual({ email: "user@example.com" });
  });
});
