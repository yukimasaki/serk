import { describe, expect, it, vi } from "vitest";
import { ClipboardGuard, type ClipboardDeps } from "./clipboard";

/** 時計とタイマーを手で進める見張り。 */
function setup(opts: { canRead: boolean; readable?: boolean } = { canRead: true }) {
  let now = 1_000_000;
  let focused = true;
  let content = "";
  const timers: { at: number; fn: () => void; id: number }[] = [];
  let nextId = 1;
  const clipboard = {
    writeText: vi.fn(async (text: string) => {
      if (!focused) throw new DOMException("Document is not focused.", "NotAllowedError");
      content = text;
    }),
    readText: opts.readable === false ? undefined : vi.fn(async () => content),
  };
  const deps: ClipboardDeps = {
    clipboard: () => clipboard,
    canRead: async () => opts.canRead,
    now: () => now,
    setTimeout: (fn, ms) => {
      const id = nextId++;
      timers.push({ at: now + ms, fn, id });
      return id;
    },
    clearTimeout: (id) => {
      const i = timers.findIndex((t) => t.id === id);
      if (i >= 0) timers.splice(i, 1);
    },
    target: window,
  };
  const guard = new ClipboardGuard(deps);
  const flush = () => new Promise((r) => setTimeout(r, 0));
  return {
    guard,
    clipboard,
    get content() {
      return content;
    },
    /** ほかのアプリでコピーしたことにする。 */
    setContent: (text: string) => {
      content = text;
    },
    setFocused: (f: boolean) => {
      focused = f;
    },
    /** 時計を進め、期限の来たタイマーを動かす。 */
    advance: async (ms: number) => {
      now += ms;
      for (;;) {
        const due = timers.filter((t) => t.at <= now).sort((a, b) => a.at - b.at)[0];
        if (!due) break;
        timers.splice(timers.indexOf(due), 1);
        due.fn();
        await flush();
      }
      await flush();
    },
  };
}

describe("ClipboardGuard", () => {
  it("決めた時間のあとに、コピーした値を消す", async () => {
    const t = setup();
    await t.guard.copy("s3cret", 30_000);
    expect(t.content).toBe("s3cret");
    await t.advance(29_000);
    expect(t.content).toBe("s3cret");
    await t.advance(1_000);
    expect(t.content).toBe("");
    expect(t.guard.hasPending).toBe(false);
  });

  it("消す前にほかのアプリで別のものをコピーしていたら、読めるときは消さない", async () => {
    const t = setup({ canRead: true });
    await t.guard.copy("s3cret", 30_000);
    t.setContent("利用者がコピーした文");
    await t.advance(30_000);
    expect(t.content).toBe("利用者がコピーした文");
    expect(t.clipboard.writeText).toHaveBeenCalledTimes(1);
  });

  it("読めないときも、このページで別のものをコピーしていたら消さない", async () => {
    const t = setup({ canRead: false });
    await t.guard.copy("s3cret", 30_000);
    document.dispatchEvent(new Event("copy"));
    t.setContent("ページの文");
    await t.advance(30_000);
    expect(t.content).toBe("ページの文");
  });

  it("読めないときは、ほかのアプリでのコピーを見分けられないので消す", async () => {
    const t = setup({ canRead: false });
    await t.guard.copy("s3cret", 30_000);
    await t.advance(30_000);
    expect(t.content).toBe("");
  });

  it("readText の無いブラウザでも消す", async () => {
    const t = setup({ canRead: true, readable: false });
    await t.guard.copy("s3cret", 30_000);
    await t.advance(30_000);
    expect(t.content).toBe("");
  });

  it("期限にフォーカスが無ければ、フォーカスが戻ったときに消す", async () => {
    const t = setup();
    await t.guard.copy("s3cret", 30_000);
    t.setFocused(false);
    await t.advance(60_000);
    expect(t.content).toBe("s3cret");
    t.setFocused(true);
    window.dispatchEvent(new Event("focus"));
    await new Promise((r) => setTimeout(r, 0));
    await new Promise((r) => setTimeout(r, 0));
    expect(t.content).toBe("");
  });

  it("続けて別の値をコピーしたら、あとの値の時間で消す", async () => {
    const t = setup();
    await t.guard.copy("one", 30_000);
    await t.advance(20_000);
    await t.guard.copy("two", 30_000);
    await t.advance(15_000);
    expect(t.content).toBe("two");
    await t.advance(15_000);
    expect(t.content).toBe("");
  });

  it("expire でその場で消す（ロックしたとき）", async () => {
    const t = setup();
    await t.guard.copy("s3cret", 30_000);
    await t.guard.expire();
    expect(t.content).toBe("");
  });
});
