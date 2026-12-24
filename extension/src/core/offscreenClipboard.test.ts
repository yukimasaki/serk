// @vitest-environment jsdom
import { afterEach, describe, expect, it } from "vitest";
import { digestOf, matchesDigest, parseDigest } from "./clipboardDigest";
import { clearIfMatches } from "./offscreenClipboard";

/** `document.execCommand` のふりをする。`null` は、読む権限が無くてイベントが起きないこと。 */
function fakeClipboard(initial: string | null, writable = true) {
  const state = { text: initial, reads: 0 };
  document.execCommand = (command: string) => {
    if (command === "paste") {
      state.reads += 1;
      if (state.text === null) return false;
      const e = Object.assign(new Event("paste", { cancelable: true }), { clipboardData: { getData: () => state.text } });
      return !document.dispatchEvent(e);
    }
    if (!writable) return false;
    const e = Object.assign(new Event("copy", { cancelable: true }), {
      clipboardData: { setData: (_: string, value: string) => (state.text = value) },
    });
    return !document.dispatchEvent(e);
  };
  return state;
}

afterEach(() => {
  delete (document as Partial<Document>).execCommand;
});

describe("コピーした値のままかの照合（#430）", () => {
  it("同じ値でも塩が違えば別の照合の値になり、改行の書き方の違いは同じとみなす", async () => {
    const [a, b] = await Promise.all([digestOf("line 1\nline 2"), digestOf("line 1\nline 2")]);
    expect(a.hash).not.toBe(b.hash);
    expect(JSON.stringify(a)).not.toContain("line");
    expect(await matchesDigest("line 1\r\nline 2", [a])).toBe(true);
    expect(await matchesDigest("line 1", [a, b])).toBe(false);
    expect(parseDigest(a)).toEqual(a);
    expect(parseDigest({ ...a, hash: "x" })).toBeNull();
    expect(parseDigest({ ...a, salt: "" })).toBeNull();
  });

  it("コピーした値のままなら空にする。1 回の確認で読むのは 1 回だけ", async () => {
    const clipboard = fakeClipboard("secret");
    expect(await clearIfMatches([await digestOf("previous"), await digestOf("secret")])).toBe("cleared");
    expect(clipboard).toEqual({ text: "", reads: 1 });
  });

  it("別のものがコピーされていれば、残す", async () => {
    const clipboard = fakeClipboard("another");
    expect(await clearIfMatches([await digestOf("secret")])).toBe("kept");
    expect(clipboard).toEqual({ text: "another", reads: 1 });
  });

  it("読めなければ消さない。書き込めなければ失敗を返す", async () => {
    const digest = await digestOf("secret");
    const unreadable = fakeClipboard(null);
    expect(await clearIfMatches([digest])).toBe("failed");
    expect(unreadable.text).toBeNull();
    // 端末のロック中などに空で返っても、消し終えたとみなさない
    fakeClipboard("");
    expect(await clearIfMatches([digest])).toBe("failed");
    fakeClipboard("secret", false);
    expect(await clearIfMatches([digest])).toBe("failed");
  });
});
