import { beforeEach, describe, expect, it } from "vitest";
import { KnownRevisions, storageKey, type RevisionsRecord } from "./knownRevisions";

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

  it("照合の前に、ほかのタブが保存した鍵の世代を読み直す（保存するときに限らない）", () => {
    const tabA = new KnownRevisions(KEY);
    tabA.noteVault("v", 1, 3);
    const tabB = new KnownRevisions(KEY);
    // A がローテーションした世代 2 を確かめる。B は何も保存しない。
    tabA.noteVault("v", 2, 10);
    expect(tabB.getVault("v")?.revision).toBe(1);
    tabB.refresh();
    expect(tabB.getVault("v")).toEqual({ revision: 2, seq: 10 });
  });

  it("このタブで確かめていない Vault の削除の記録も共有し、ほかのタブの削除より前の世代を戻さない", () => {
    // タブ A がまだ確かめていない Vault を、タブ B が世代 2・変更番号 10 で確かめる。
    const tabA = new KnownRevisions(KEY);
    const tabB = new KnownRevisions(KEY);
    tabB.noteVault("v", 2, 10);
    tabB.note("v/a", 3, 10);
    // A がその Vault の削除（変更番号 11）を同期し、同じ ID で作り直した世代 1・変更番号 12 を確かめる。
    tabA.forgetVault("v", 11);
    tabA.noteVault("v", 1, 12);
    expect(new KnownRevisions(KEY).getVault("v")).toEqual({ revision: 1, seq: 12 });
    expect(new KnownRevisions(KEY).get("v/a")).toBeUndefined();
    // B も読み直すと、削除より前の世代 2 を基準にしない。
    tabB.refresh();
    expect(tabB.getVault("v")).toEqual({ revision: 1, seq: 12 });
    // アイテムの削除の記録も同じ（A は確かめていないアイテム）。
    tabB.note("v/b", 4, 13);
    tabA.forget("v/b", 14);
    tabA.note("v/b", 1, 15);
    expect(new KnownRevisions(KEY).get("v/b")).toEqual({ revision: 1, seq: 15 });
  });

  it("`__proto__` のような ID の確認済みの世代も保存し、読み込み直しても使う", () => {
    const tab = new KnownRevisions(KEY);
    tab.noteVault("__proto__", 2, 5);
    tab.note("__proto__/constructor", 3, 6);
    tab.forget("toString/x", 7);
    const fresh = new KnownRevisions(KEY);
    expect(fresh.getVault("__proto__")).toEqual({ revision: 2, seq: 5 });
    expect(fresh.get("__proto__/constructor")).toEqual({ revision: 3, seq: 6 });
    const stored = JSON.parse(localStorage.getItem(KEY)!) as { vaults: Record<string, unknown> };
    expect(Object.keys(stored.vaults)).toEqual(["__proto__"]);
  });

  describe("確認の番号（#339）", () => {
    const record = (resets: number, item: number): RevisionsRecord => ({
      resets,
      items: new Map([["v/a", { revision: item, seq: 5 }]]),
      vaults: new Map([["v", { revision: 1, seq: 4 }]]),
      removedItems: new Map(),
      removedVaults: new Map(),
    });

    it("番号の無い、今までの控えは 0 と読み、番号が 0 のあいだは書かない", () => {
      const tab = new KnownRevisions(KEY);
      tab.note("v/a", 3, 9);
      expect(tab.resets).toBe(0);
      expect(JSON.parse(localStorage.getItem(KEY)!)).not.toHaveProperty("resets");
    });

    it("開いたままのタブが保存しても、確認で下げた版と鍵の世代が戻らない", () => {
      const [one, two] = [new KnownRevisions(KEY), new KnownRevisions(KEY)];
      two.noteVault("v", 2, 9);
      two.note("v/a", 3, 9);
      two.forget("v/b", 10);
      one.reset(record(1, 1));
      two.note("v/c", 1, 11);
      const fresh = new KnownRevisions(KEY);
      expect([fresh.resets, fresh.get("v/a"), fresh.getVault("v"), fresh.get("v/c")]).toEqual([
        1, { revision: 1, seq: 5 }, { revision: 1, seq: 4 }, undefined,
      ]);
      expect(fresh.snapshot().removedItems.size).toBe(0);
      expect(two.snapshot()).toEqual(fresh.snapshot());
    });

    it("小さい番号の控えを書き戻されても、読まずに、次の保存で手元のものに替える", () => {
      const other = new KnownRevisions(KEY);
      other.note("v/a", 3, 9);
      const stale = localStorage.getItem(KEY)!;
      const tab = new KnownRevisions(KEY);
      tab.reset(record(1, 1));
      localStorage.setItem(KEY, stale);
      tab.refresh();
      expect(tab.get("v/a")).toEqual({ revision: 1, seq: 5 });
      tab.note("v/a", 2, 6);
      expect(new KnownRevisions(KEY).get("v/a")).toEqual({ revision: 2, seq: 6 });
    });

    it("同じ番号の控えは、大きいほうの版に合わせる", () => {
      const [one, two] = [new KnownRevisions(KEY), new KnownRevisions(KEY)];
      one.reset(record(1, 1));
      two.reset(record(1, 2));
      one.refresh();
      expect(one.get("v/a")?.revision).toBe(2);
    });
  });
});
