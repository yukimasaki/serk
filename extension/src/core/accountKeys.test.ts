/** Account Key の ID の控えの形と、サーバの復元の確認の番号（ADR 0019 の 7-1、#339）。 */
import { describe, expect, it } from "vitest";
import type { MasterState } from "@web/vault/kdfState";
import { MAX_RETIRED_ACCOUNT_KEYS, mergeAccountKeys, parseAccountKeyIds, trackAccountKeys } from "./accountKeys";
import { parseAccount } from "./storage";

const ids = (current: string | null, retired: string[] = [], extra = {}) => ({
  accountKeyId: current, pendingAccountKeyId: null, retiredAccountKeyIds: retired, ...extra,
});
const v2 = (id: string): MasterState => ({ generation: 1, kdf: null, account: { id, wrapped: "" } });
const v1: MasterState = { generation: 0, kdf: null, account: null };
const reverted = { account: "a", vaults: { v: 1 } };

describe("控えの形", () => {
  it("前の版の控えはそのまま読み、復元を確認していなければ同じ形で書く", () => {
    const old = ids("b", ["a"]);
    const parsed = parseAccountKeyIds(old);
    expect(JSON.parse(JSON.stringify(parsed))).toStrictEqual(old);
  });

  it("確認の番号・版 1 の印・戻った鍵を読み、形の違うものだけを捨てる", () => {
    expect(parseAccountKeyIds(ids(null, ["b"], { resets: 2, v1Confirmed: true, reverted }))).toMatchObject({
      resets: 2, v1Confirmed: true, reverted,
    });
    const broken = parseAccountKeyIds(ids("a", [], { resets: -1, v1Confirmed: "yes", reverted: { account: 1, vaults: {} } }));
    expect(broken).toEqual(ids("a"));
  });

  it("ID を 1 つも見ていなくても、復元を確認した番号は残す", () => {
    expect(parseAccountKeyIds(ids(null))).toBeNull();
    expect(parseAccountKeyIds(ids(null, [], { resets: 1 }))).toMatchObject({ resets: 1 });
  });

  it("アカウントの記録でも、控えの中の記録でも同じに読む", () => {
    const account = (extra = {}) => ({
      serverUrl: "https://serk.example.com", email: "user@example.com", masterKdf: null, secretKey: null,
      kdf: { memory_kib: 64, iterations: 1, parallelism: 1, salt: "AAAAAAAAAAAAAAAAAAAAAA" },
      refreshToken: null, sessionId: null, vaultIds: ["v"], ...extra,
    });
    const good = { resets: 3, v1Confirmed: true, reverted };
    const held = (extra: object) => account({ unconfirmed: { previous: account(extra) } });
    expect(parseAccount(account(good))).toMatchObject(good);
    expect(parseAccount(held(good))?.unconfirmed?.previous).toMatchObject(good);
    const bad = { resets: "3", v1Confirmed: 1, reverted: [] };
    expect(parseAccount(account(bad))).toStrictEqual(account());
    expect(parseAccount(held(bad))?.unconfirmed?.previous).toStrictEqual(account());
  });
});

describe("2 か所の控えを合わせる", () => {
  it("番号が違えば、どちらの順でも大きいほうだけを使う", () => {
    const before = ids("new", ["old"]);
    const after = ids("old", ["new"], { resets: 1 });
    expect(mergeAccountKeys(before, after)).toEqual(after);
    expect(mergeAccountKeys(after, before)).toEqual(after);
  });

  it("番号が同じなら、捨てた ID を足し、捨てた ID を今の ID にしない", () => {
    expect(mergeAccountKeys(ids("a"), ids("b", ["a"]))).toEqual(ids("b", ["a"]));
    expect(mergeAccountKeys(ids("b", ["a"]), ids("a"))).toEqual(ids("b", ["a"]));
  });

  it("どちらかが無ければ、あるほうを使う", () => {
    expect(mergeAccountKeys(null, ids("a"))).toEqual(ids("a"));
    expect(mergeAccountKeys(ids("a"), {})).toEqual(ids("a"));
    expect(mergeAccountKeys(null, {})).toBeNull();
  });
});

describe("サーバの状態との照合", () => {
  it("番号と戻った鍵を引き継ぎ、捨てた ID は上限までにする", () => {
    const many = Array.from({ length: MAX_RETIRED_ACCOUNT_KEYS }, (_, i) => `r${i}`);
    const next = trackAccountKeys(ids("a", many, { resets: 2, reverted }), v2("b"))!;
    expect(next).toMatchObject({ accountKeyId: "b", resets: 2, reverted });
    expect(next.retiredAccountKeyIds).toEqual([...many.slice(1), "a"]);
  });

  it("版 1 に戻ったと確認した印があるあいだだけ版 1 を受け付け、版 2 を開いたら印を消す", () => {
    const confirmed = ids(null, ["a"], { resets: 1, v1Confirmed: true });
    expect(trackAccountKeys(ids(null, ["a"], { resets: 1 }), v1)).toBeNull();
    expect(trackAccountKeys(confirmed, v1)).toEqual(confirmed);
    expect(trackAccountKeys(confirmed, v2("a"))).toBeNull();
    const upgraded = trackAccountKeys(confirmed, v2("b"))!;
    expect({ ...confirmed, ...upgraded }.v1Confirmed).toBeUndefined();
    expect(trackAccountKeys(upgraded, v1)).toBeNull();
  });
});
