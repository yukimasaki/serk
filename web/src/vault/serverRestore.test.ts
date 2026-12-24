/** 復元の確認で作り直す控え（ADR 0019 の 7-1）。通信と画面を通さず、控えと確かめた応答から決まることを見る。 */
import { describe, expect, it } from "vitest";
import type { AccountKeysRecord } from "./knownAccountKeys";
import type { Known, RevisionsRecord } from "./knownRevisions";
import {
  RESTORE_CONFLICT, RESTORE_VAULTS_MISSING, RESTORE_WRONG_PASSWORD, RestoreScopeError, ensureScopeShown, rebuildRecords,
  rolledBackScope, type LocalRecords, type VerifiedServer,
} from "./serverRestore";

const id = (n: number) => n.toString(16).padStart(32, "0");
const at = (revision: number, seq: number): Known => ({ revision, seq });

const keys = (over: Partial<AccountKeysRecord> = {}): AccountKeysRecord => ({
  resets: 0, current: id(3), pending: null, retired: [id(1), id(2)], v1Confirmed: false,
  reverted: { account: null, vaults: {} }, ...over,
});
const revisions = (over: Partial<RevisionsRecord> = {}): RevisionsRecord => ({
  resets: 0,
  vaults: new Map([["v", at(3, 90)], ["w", at(2, 95)]]),
  items: new Map([["v/a", at(5, 91)], ["v/b", at(4, 92)], ["w/c", at(2, 93)]]),
  removedItems: new Map(),
  removedVaults: new Map(),
  ...over,
});
const local = (k = keys(), r = revisions()): LocalRecords => ({ accountKeys: k, revisions: r });
const server = (over: Partial<VerifiedServer> = {}): VerifiedServer => ({
  account: id(2), pending: null, cursor: 50, returnedVaults: 2,
  vaults: new Map([["v", at(1, 40)]]),
  items: new Map([["v/a", at(2, 41)]]),
  ...over,
});
const rebuild = (records: LocalRecords, s: VerifiedServer) => rebuildRecords(records, records, s);

describe("Account Key の控え", () => {
  it("それまでの今と保留の ID を捨てた ID に足し、外すのは確かめた今の ID だけ", () => {
    const next = rebuild(local(keys({ pending: id(4) })), server()).accountKeys;
    expect(next).toMatchObject({ resets: 1, current: id(2), pending: null, retired: [id(1), id(3), id(4)] });
  });

  it("確かめた保留の ID も、捨てた ID から外す", () => {
    const next = rebuild(local(), server({ account: id(1), pending: id(2) })).accountKeys;
    expect(next).toMatchObject({ current: id(1), pending: id(2), retired: [id(3)] });
  });

  it("番号は、2 つの控えの大きいほうの次にして、両方に書く", () => {
    const next = rebuild(local(keys({ resets: 1 }), revisions({ resets: 4 })), server());
    expect([next.accountKeys.resets, next.revisions.resets]).toEqual([5, 5]);
  });

  it("渡した控えを書き換えない", () => {
    const records = local();
    const copy = structuredClone(records);
    rebuild(records, server());
    expect(records).toEqual(copy);
  });

  it("サーバに聞いたあとに、ほかのタブが鍵の控えを進めたか復元を確認したら、作り直さない", () => {
    const before = local();
    for (const now of [
      local(keys({ current: id(5) })), local(keys({ pending: id(5) })), local(keys({ resets: 1 })),
      local(keys(), revisions({ resets: 1 })),
    ]) {
      expect(() => rebuildRecords(before, now, server())).toThrow(RESTORE_CONFLICT);
    }
  });
});

describe("版 1 に戻ったとき", () => {
  const v1 = (over: Partial<VerifiedServer> = {}) => server({ account: null, ...over });
  const none = { vaults: new Map(), items: new Map() };

  it("Vault を 1 つでも開けたら、それまでの ID を全部捨てて印を付ける", () => {
    expect(rebuild(local(), v1()).accountKeys).toMatchObject({
      current: null, pending: null, retired: [id(1), id(2), id(3)], v1Confirmed: true,
    });
  });

  it("Vault を 1 つも開けなければ通さない", () => {
    expect(() => rebuild(local(), v1(none))).toThrow(RESTORE_WRONG_PASSWORD);
    // 控えに Vault が無くても、サーバの Vault を開けなければ通さない。
    expect(() => rebuild(local(keys(), revisions(none)), v1(none))).toThrow(RESTORE_WRONG_PASSWORD);
  });

  it("控えに Vault があるのに、サーバが 1 つも返さなければ通さない", () => {
    const hidden = v1({ ...none, returnedVaults: 0 });
    expect(() => rebuild(local(), hidden)).toThrow(RESTORE_VAULTS_MISSING);
    expect(() => rebuild(local(keys(), revisions({ vaults: new Map() })), hidden)).toThrow(RESTORE_VAULTS_MISSING);
  });

  it("控えにもサーバにも Vault が無ければ通す", () => {
    const next = rebuild(local(keys(), revisions(none)), v1({ ...none, returnedVaults: 0 }));
    expect(next.accountKeys.v1Confirmed).toBe(true);
  });

  it("版 2 で使ったことが無ければ、印を付けない", () => {
    const next = rebuild(local(keys({ current: null, retired: [] })), v1());
    expect(next.accountKeys.v1Confirmed).toBe(false);
  });

  it("版 2 を確認すると、前の印が消える", () => {
    const next = rebuild(local(keys({ current: null, v1Confirmed: true })), server());
    expect(next.accountKeys.v1Confirmed).toBe(false);
  });
});

describe("版の控え", () => {
  it("開けたものだけを確かめた値まで下げ、開けなかったものと届かなかったものは残す", () => {
    const next = rebuild(local(), server()).revisions;
    expect(Object.fromEntries(next.vaults)).toEqual({ v: at(1, 40), w: at(2, 50) });
    expect(Object.fromEntries(next.items)).toEqual({ "v/a": at(2, 41), "v/b": at(4, 50), "w/c": at(2, 50) });
  });

  it("サーバの今の変更番号より後の削除の記録と、開けたものに当たる削除の記録を捨てる", () => {
    const removed = {
      removedItems: new Map([["v/x", 60], ["v/y", 30], ["v/a", 45]]),
      removedVaults: new Map([["x", 60], ["y", 30], ["v", 45]]),
    };
    const next = rebuild(local(keys(), revisions(removed)), server()).revisions;
    expect([...next.removedItems]).toEqual([["v/y", 30]]);
    expect([...next.removedVaults]).toEqual([["y", 30]]);
  });

  it("サーバに聞いたあとにほかのタブが進めた版は下げない", () => {
    const now = revisions();
    now.items.set("v/a", at(6, 51));
    now.vaults.set("v", at(4, 52));
    const next = rebuildRecords(local(), local(keys(), now), server()).revisions;
    expect([next.items.get("v/a")?.revision, next.vaults.get("v")?.revision]).toEqual([6, 4]);
  });
});

describe("古いものに戻った鍵", () => {
  const reverted = (records: LocalRecords, s: VerifiedServer) => rebuild(records, s).accountKeys.reverted;

  it("Account Key の ID が前と違うか、Vault の鍵の世代が下がったら残す", () => {
    expect(reverted(local(), server())).toEqual({ account: id(2), vaults: { v: 1 } });
    expect(reverted(local(keys({ current: null })), server())).toMatchObject({ account: id(2) });
  });

  it("鍵が同じなら残さない", () => {
    const same = server({ account: id(3), vaults: new Map([["v", at(3, 40)]]) });
    expect(reverted(local(), same)).toEqual({ account: null, vaults: {} });
    // 保留だった ID に確定していた（作り直しが進んだだけ）。
    expect(reverted(local(keys({ pending: id(4) })), server({ account: id(4) }))).toMatchObject({ account: null });
  });

  it("作り直さないままもう一度確認しても残す", () => {
    const first = rebuild(local(), server());
    expect(reverted(first, server())).toEqual({ account: id(2), vaults: { v: 1 } });
  });
});

describe("確認の画面に出した範囲との比較", () => {
  const scope = (accountKey: boolean, vaults: number, items: number, creators = false) => ({ accountKey, vaults, creators, items });
  const current = { account: id(3), vaults: new Map([["v", at(3, 40)]]), items: new Map([["v/a", at(5, 41)]]) };

  it("控えと、開けて確認したものから数える（開けなかったものは数えない）", () => {
    expect(rolledBackScope(local(), server(), false)).toEqual(scope(true, 1, 1));
    expect(rolledBackScope(local(), server(current), false)).toEqual(scope(false, 0, 0));
    expect(rolledBackScope(local(), server(current), true)).toEqual(scope(false, 0, 0, true));
  });

  it("捨てた ID、捨てた保留の ID、見たことの無い ID、版 1 は、アカウントの鍵の巻き戻しとみなす", () => {
    const accountKey = (s: Partial<VerifiedServer>, k = keys()) => rolledBackScope(local(k), server({ ...current, ...s }), false).accountKey;
    expect([{ account: id(1) }, { pending: id(2) }, { account: id(9) }, { account: null }].map((s) => accountKey(s))).toEqual([
      true, true, true, true,
    ]);
    // 保留だった ID への確定、版 1 に戻ったと確認したあとの版 1、版 2 で使ったことの無いアカウントは、巻き戻しではない。
    expect(accountKey({ account: id(4) }, keys({ pending: id(4) }))).toBe(false);
    expect(accountKey({ account: null }, keys({ current: null, v1Confirmed: true }))).toBe(false);
    expect(accountKey({ account: null }, keys({ current: null, retired: [] }))).toBe(false);
  });

  it.each([
    ["アイテムだけ → アカウントの鍵", scope(false, 0, 1), scope(true, 0, 0), true],
    ["アイテムだけ → Vault の鍵", scope(false, 0, 1), scope(false, 1, 0), true],
    ["アイテムだけ → 署名鍵の一覧", scope(false, 0, 1), scope(false, 0, 0, true), true],
    ["Vault の鍵 → アカウントの鍵", scope(false, 1, 0), scope(true, 1, 0), true],
    ["アイテムの数が増えた", scope(false, 0, 1), scope(false, 0, 9), false],
    ["Vault の鍵 → 署名鍵の一覧とアイテム", scope(false, 1, 0), scope(false, 3, 9, true), false],
    ["アカウントの鍵を出してある", scope(true, 0, 0), scope(true, 3, 9, true), false],
    ["食い違いが無くなった", scope(false, 0, 1), scope(false, 0, 0), false],
  ])("%s", (_name, shown, found, stops) => {
    const check = () => ensureScopeShown(shown, found);
    if (stops) expect(check).toThrow(RestoreScopeError);
    else expect(check).not.toThrow();
  });
});
