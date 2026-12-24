import { describe, expect, it, vi } from "vitest";
import { ClipboardGuard, type ClipboardDeps } from "./clipboard";

/** 時計とタイマーを手で進める見張り。 */
function setup(
  opts: {
    canRead: boolean;
    readable?: boolean;
    userActivationRequired?: boolean;
    /** 権限の問い合わせのあいだに呼ぶ（問い合わせを待つあいだの出来事をまねる）。 */
    whileCheckingPermission?: () => void;
  } = { canRead: true },
) {
  let now = 1_000_000;
  let focused = true;
  let content = "";
  /** 利用者の操作の中か（`userActivationRequired` のブラウザでは、操作の外の書き込みを断る）。 */
  let activated = false;
  let releaseWrite: (() => void) | null = null;
  let holdWrites = false;
  let rejectNext = false;
  const timers: { at: number; fn: () => void; id: number }[] = [];
  let nextId = 1;
  const clipboard = {
    writeText: vi.fn(async (text: string) => {
      if (!focused) throw new DOMException("Document is not focused.", "NotAllowedError");
      if (opts.userActivationRequired && !activated) throw new DOMException("not allowed", "NotAllowedError");
      if (rejectNext) {
        rejectNext = false;
        throw new DOMException("not allowed", "NotAllowedError");
      }
      if (holdWrites) {
        holdWrites = false;
        await new Promise<void>((r) => (releaseWrite = r));
      }
      content = text;
    }),
    readText: opts.readable === false ? undefined : vi.fn(async () => content),
  };
  const deps: ClipboardDeps = {
    clipboard: () => clipboard,
    canRead: async () => {
      opts.whileCheckingPermission?.();
      return opts.canRead;
    },
    hasFocus: () => focused,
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
    /** 利用者の操作の中で `fn` を呼ぶ。 */
    activate: async (fn: () => Promise<void>) => {
      activated = true;
      try {
        await fn();
      } finally {
        activated = false;
      }
    },
    /** 次の書き込みを断る。 */
    rejectNextWrite: () => {
      rejectNext = true;
    },
    /** 次の書き込みを、返した関数を呼ぶまで止める。 */
    holdNextWrite: () => {
      holdWrites = true;
      return () => releaseWrite?.();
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
  it("消さない値をコピーしたら、前の秘密の値の消す予定を外し、新しい値を消さない", async () => {
    const t = setup({ canRead: false });
    await t.guard.copy("s3cret", 30_000);
    await t.guard.copyPlain("AI エージェントへの指示");
    expect(t.guard.hasPending).toBe(false);
    await t.advance(30_000);
    expect(t.content).toBe("AI エージェントへの指示");
  });

  it("消さない値の書き込みが断られたら、前の値の消す予定を残す", async () => {
    const t = setup({ canRead: false });
    await t.guard.copy("s3cret", 30_000);
    t.rejectNextWrite();
    await expect(t.guard.copyPlain("AI エージェントへの指示")).rejects.toThrow();
    await t.advance(30_000);
    expect(t.content).toBe("");
  });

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
  it("書き込みが終わる前にロックしたら、書き込みが終わったときにすぐ消す", async () => {
    const t = setup();
    const release = t.holdNextWrite();
    const copying = t.guard.copy("s3cret", 30_000);
    await t.guard.expire();
    release();
    await copying;
    expect(t.content).toBe("");
    expect(t.guard.hasPending).toBe(false);
  });

  it("操作なしの書き込みを断るブラウザでは、手で消してもらう状態にし、利用者の操作で消せる", async () => {
    const t = setup({ canRead: false, userActivationRequired: true });
    const changes = vi.fn();
    t.guard.subscribe(changes);
    await t.activate(() => t.guard.copy("s3cret", 30_000));
    expect(t.guard.needsManualClear).toBe(false);
    await t.advance(30_000);
    expect(t.content).toBe("s3cret");
    expect(t.guard.needsManualClear).toBe(true);
    expect(t.guard.getAutoClearBlocked()).toBe(true);
    expect(changes).toHaveBeenCalled();

    await t.activate(() => t.guard.clearNow());
    expect(t.content).toBe("");
    expect(t.guard.needsManualClear).toBe(false);
    expect(t.guard.hasPending).toBe(false);
    expect(t.guard.getAutoClearBlocked()).toBe(true);
  });

  it("フォーカスが無くて書けなかっただけなら、手で消してもらう状態にしない", async () => {
    const t = setup();
    await t.guard.copy("s3cret", 30_000);
    t.setFocused(false);
    await t.advance(30_000);
    expect(t.guard.needsManualClear).toBe(false);
  });

  it("次のコピーの書き込みが断られたら、前の値の消去の予定を残して消す", async () => {
    const t = setup();
    await t.guard.copy("one", 30_000);
    t.rejectNextWrite();
    await expect(t.guard.copy("two", 30_000)).rejects.toThrow();
    expect(t.content).toBe("one");
    expect(t.guard.hasPending).toBe(true);
    await t.advance(30_000);
    expect(t.content).toBe("");
  });

  it("次のコピーの書き込みが断られたら、前の値を手で消してもらう帯も残す", async () => {
    const t = setup({ canRead: false, userActivationRequired: true });
    await t.activate(() => t.guard.copy("one", 30_000));
    await t.advance(30_000);
    expect(t.guard.needsManualClear).toBe(true);
    // 次のコピーは、書き込みが断られる（クリップボードには前の値のまま）。
    await expect(t.guard.copy("two", 30_000)).rejects.toThrow();
    expect(t.content).toBe("one");
    expect(t.guard.needsManualClear).toBe(true);
  });

  it("手で消しているあいだに新しいコピーが入ったら、その予定は残す", async () => {
    const t = setup();
    await t.guard.copy("one", 30_000);
    const release = t.holdNextWrite();
    const clearing = t.guard.clearNow();
    await t.guard.copy("two", 30_000).catch(() => undefined);
    release();
    await clearing;
    // 書き込みが止まっていたのは手での消去。新しいコピーはそのあとに入った。
    expect(t.guard.hasPending).toBe(true);
    await t.advance(30_000);
    expect(t.content).toBe("");
  });

  it("権限の問い合わせを待つあいだにこのページで別のコピーが起きたら、消さない", async () => {
    const t = setup({ canRead: false, whileCheckingPermission: () => {
      document.dispatchEvent(new Event("copy"));
      t.setContent("ページの文");
    } });
    await t.guard.copy("s3cret", 30_000);
    await t.advance(30_000);
    expect(t.content).toBe("ページの文");
    expect(t.guard.hasPending).toBe(false);
  });
  it("書き込みの完了が前後したら、最後に書き込みが終わった値を消す", async () => {
    const t = setup();
    const release = t.holdNextWrite();
    const first = t.guard.copy("one", 30_000);
    await t.guard.copy("two", 30_000);
    release();
    await first;
    expect(t.content).toBe("one");
    await t.advance(30_000);
    expect(t.content).toBe("");
  });
});
