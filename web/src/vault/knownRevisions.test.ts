import { beforeEach, describe, expect, it } from "vitest";
import { KnownRevisions, storageKey } from "./knownRevisions";

const KEY = storageKey("user@example.com");

beforeEach(() => {
  localStorage.clear();
});

describe("KnownRevisions", () => {
  it("別のタブが保存した確認済みの版番号と鍵の世代を、古いスナップショットで下げない", () => {
    const tabA = new KnownRevisions(KEY);
    const tabB = new KnownRevisions(KEY);
    tabA.noteVault("v", 1, 3);
    tabA.note("v/a", 1, 3);
    // B は A の保存より前に読んだまま。A が鍵の世代 2・版番号 2 を確かめる。
    tabA.noteVault("v", 2, 10);
    tabA.note("v/a", 2, 9);
    // B が別のアイテムを確かめて保存しても、A の分は下がらない。
    tabB.note("v/b", 1, 4);
    const fresh = new KnownRevisions(KEY);
    expect(fresh.getVault("v")).toEqual({ revision: 2, seq: 10 });
    expect(fresh.get("v/a")).toEqual({ revision: 2, seq: 9 });
    expect(fresh.get("v/b")).toEqual({ revision: 1, seq: 4 });
    // 保存したタブも、取り込んだ値で比べる。
    expect(tabB.getVault("v")?.revision).toBe(2);
  });

  it("このタブで削除の記録を当てて消したものは、ほかのタブの古い値で戻さない", () => {
    const tabA = new KnownRevisions(KEY);
    tabA.noteVault("v", 2, 10);
    tabA.note("v/a", 2, 9);
    const tabB = new KnownRevisions(KEY);
    tabB.forgetVault("v", 11);
    expect(new KnownRevisions(KEY).getVault("v")).toBeUndefined();
    expect(new KnownRevisions(KEY).get("v/a")).toBeUndefined();
    // A も同期で同じ削除の記録を当て、作り直した Vault の世代 1 を確かめる。B が保存しても残る。
    tabA.forgetVault("v", 11);
    tabA.noteVault("v", 1, 12);
    tabB.note("v/b", 1, 13);
    expect(new KnownRevisions(KEY).getVault("v")).toEqual({ revision: 1, seq: 12 });
  });

  it("削除をまだ同期していないタブが保存しても、削除された Vault の鍵の世代を戻さない", () => {
    // 世代 2・変更番号 10 の Vault を、タブ A が変更番号 11 の削除の記録で消し、
    // 同じ ID で作り直した世代 1・変更番号 12 を確かめる。
    const tabB = new KnownRevisions(KEY);
    const tabA = new KnownRevisions(KEY);
    tabA.noteVault("v", 2, 10);
    tabB.noteVault("v", 2, 10);
    tabA.forgetVault("v", 11);
    tabA.noteVault("v", 1, 12);
    // B は削除をまだ同期していないまま、別の Vault を確かめて保存する。
    tabB.noteVault("w", 1, 13);
    expect(new KnownRevisions(KEY).getVault("v")).toEqual({ revision: 1, seq: 12 });
    // B も、マージで削除の記録を受け取り、削除より前の世代 2 を基準にしない。
    expect(tabB.getVault("v")).toEqual({ revision: 1, seq: 12 });
  });
});
