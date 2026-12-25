/**
 * `background.ts` の `chrome` の API と `Controller` のつなぎ（#441）。
 * `chrome.idle` の `active` で消す予定を確かめ、ロック中は `chrome.idle.queryState` で確かめることを固定する。
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { FakeArea } from "../test/fakeChrome";
import { CLIPBOARD_GIVE_UP_MS, SESSION_CLIPBOARD } from "./clipboard";

vi.mock("./wasm", () => ({ loadWasm: async () => undefined }));
vi.mock("./offscreenClipboard", () => ({ clearClipboardIfMatches: vi.fn() }));

import { clearClipboardIfMatches } from "./offscreenClipboard";
import { startBackground } from "./background";

const digest = { salt: "ab".repeat(16), hash: "cd".repeat(32) };

type IdleListener = (state: "active" | "idle" | "locked") => void;

function fakeChrome(idleState: () => "active" | "idle" | "locked") {
  const local = new FakeArea();
  const session = new FakeArea();
  let idleListener: IdleListener | null = null;
  const create = vi.fn();
  const queryState = vi.fn(async () => idleState());
  const chrome = {
    runtime: {
      id: "test-extension",
      getURL: (path: string) => `chrome-extension://test-extension/${path}`,
      lastError: undefined,
      onMessage: { addListener: vi.fn() },
      onMessageExternal: { addListener: vi.fn() },
      onStartup: { addListener: vi.fn() },
      onInstalled: { addListener: vi.fn() },
    },
    storage: { local, session },
    alarms: {
      create,
      clear: vi.fn(async () => true),
      get: vi.fn(async () => undefined),
      onAlarm: { addListener: vi.fn() },
    },
    idle: {
      onStateChanged: { addListener: (fn: IdleListener) => (idleListener = fn) },
      queryState,
    },
    permissions: { contains: vi.fn(async () => true) },
    webNavigation: { getAllFrames: vi.fn(async () => null) },
    tabs: { create: vi.fn(async () => undefined), sendMessage: vi.fn(async () => undefined) },
  };
  vi.stubGlobal("chrome", chrome);
  return { local, session, create, queryState, idle: () => idleListener };
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.clearAllMocks();
});

describe("端末のロック解除と消す予定（#441）", () => {
  it("chrome.idle が active になったら、session に残った消す予定をすぐ確かめる", async () => {
    const { session, idle } = fakeChrome(() => "active");
    session.values.set(SESSION_CLIPBOARD, JSON.stringify({ digest, at: Date.now() - 1000, writing: false, previous: null }));
    vi.mocked(clearClipboardIfMatches).mockResolvedValue(undefined);
    startBackground();
    expect(idle()).not.toBeNull();
    idle()!("active");
    await vi.waitFor(() => expect(clearClipboardIfMatches).toHaveBeenCalledWith([digest]));
    await vi.waitFor(() => expect(session.read(SESSION_CLIPBOARD)).toBeUndefined());
  });

  it("ロック中の失敗では queryState を確かめ、5 分たってもあきらめず、解除で消す", async () => {
    let state: "active" | "idle" | "locked" = "locked";
    const { session, queryState, idle } = fakeChrome(() => state);
    session.values.set(SESSION_CLIPBOARD, JSON.stringify({ digest, at: Date.now() - CLIPBOARD_GIVE_UP_MS * 2, writing: false, previous: null }));
    vi.mocked(clearClipboardIfMatches).mockRejectedValue(new Error("offscreen"));
    startBackground();
    // 定期の確認（`serk-tick`）で失敗しても、ロック中は消す予定を残す。
    const alarms = vi.mocked(chrome.alarms.onAlarm.addListener).mock.calls[0]![0];
    alarms({ name: "serk-tick" } as chrome.alarms.Alarm);
    await vi.waitFor(() => expect(queryState).toHaveBeenCalled());
    expect(session.read(SESSION_CLIPBOARD)).toMatchObject({ digest });

    state = "active";
    vi.mocked(clearClipboardIfMatches).mockResolvedValue(undefined);
    idle()!("active");
    await vi.waitFor(() => expect(clearClipboardIfMatches).toHaveBeenCalledWith([digest]));
    await vi.waitFor(() => expect(session.read(SESSION_CLIPBOARD)).toBeUndefined());
  });
});
