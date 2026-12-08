import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { watchIdle } from "./idle";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval", "Date"] });
});

afterEach(() => {
  vi.useRealTimers();
});

function setVisibility(state: DocumentVisibilityState) {
  Object.defineProperty(document, "visibilityState", { value: state, configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
}

describe("watchIdle", () => {
  it("操作が無いまま時間がたったら 1 回だけ呼ぶ", () => {
    const onIdle = vi.fn();
    watchIdle({ timeoutMs: 60_000, onIdle });
    vi.advanceTimersByTime(59_000);
    expect(onIdle).not.toHaveBeenCalled();
    vi.advanceTimersByTime(2_000);
    expect(onIdle).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(120_000);
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it("操作があれば、そこから数え直す", () => {
    const onIdle = vi.fn();
    watchIdle({ timeoutMs: 60_000, onIdle });
    vi.advanceTimersByTime(50_000);
    window.dispatchEvent(new KeyboardEvent("keydown"));
    vi.advanceTimersByTime(50_000);
    expect(onIdle).not.toHaveBeenCalled();
    vi.advanceTimersByTime(11_000);
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it("タブが隠れていてタイマーが動かなかったあいだも数え、表示に戻ったらその場で呼ぶ", () => {
    const onIdle = vi.fn();
    watchIdle({ timeoutMs: 60_000, onIdle });
    setVisibility("hidden");
    // タイマーを進めずに時計だけ進める（隠れたタブでタイマーが止められた状態）。
    vi.setSystemTime(Date.now() + 61_000);
    expect(onIdle).not.toHaveBeenCalled();
    setVisibility("visible");
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it("期限を過ぎてから届いた最初の操作では延ばさない", () => {
    const onIdle = vi.fn();
    watchIdle({ timeoutMs: 60_000, onIdle });
    vi.setSystemTime(Date.now() + 61_000);
    window.dispatchEvent(new PointerEvent("pointerdown"));
    expect(onIdle).toHaveBeenCalledTimes(1);
  });

  it("止めたら呼ばない", () => {
    const onIdle = vi.fn();
    const stop = watchIdle({ timeoutMs: 60_000, onIdle });
    stop();
    vi.advanceTimersByTime(120_000);
    expect(onIdle).not.toHaveBeenCalled();
  });
});
