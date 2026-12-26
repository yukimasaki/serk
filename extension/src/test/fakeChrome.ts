/**
 * テスト用の `chrome.storage` の保存場所と、`Controller` に渡す `Platform`。
 *
 * 値は JSON にしてから置く（`chrome.storage` と同じく、置いた値と読んだ値は別のオブジェクト）。
 */
import type { ClipboardPlatform } from "../core/clipboard";
import type { ClipboardDigest } from "../core/clipboardDigest";
import type { Platform } from "../core/controller";
import type { RestrictableArea } from "../core/storage";

export class FakeArea implements RestrictableArea {
  readonly values = new Map<string, string>();
  accessLevel: string | null = null;
  /** `setAccessLevel` を失敗させる。 */
  failAccessLevel = false;
  /** 書いた順の記録（`setAccessLevel` は `"<accessLevel>"`）。 */
  readonly log: string[] = [];
  /** 書く前に待つ（キーを受け取り、待つ Promise を返す）。書いているあいだのロックをまねる。 */
  beforeSet: ((key: string) => Promise<void>) | null = null;

  async get(keys: string[]): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const key of keys) {
      const raw = this.values.get(key);
      if (raw !== undefined) out[key] = JSON.parse(raw);
    }
    return out;
  }

  async set(items: Record<string, unknown>): Promise<void> {
    // 本物と同じく、1 回の `set` の値はまとめて入る（途中まで書いた状態は残らない）。
    const raws = Object.entries(items).map(([key, value]) => [key, JSON.stringify(value)] as const);
    for (const [key] of raws) if (this.beforeSet) await this.beforeSet(key);
    for (const [key, raw] of raws) {
      this.values.set(key, raw);
      this.log.push(`set:${key}`);
    }
  }

  async remove(keys: string[]): Promise<void> {
    for (const key of keys) {
      this.values.delete(key);
      this.log.push(`remove:${key}`);
    }
  }

  async clear(): Promise<void> {
    this.values.clear();
    this.log.push("clear");
  }

  async setAccessLevel(options: { accessLevel: string }): Promise<void> {
    if (this.failAccessLevel) throw new Error("setAccessLevel failed");
    this.accessLevel = options.accessLevel;
    this.log.push(`<${options.accessLevel}>`);
  }

  read(key: string): unknown {
    const raw = this.values.get(key);
    return raw === undefined ? undefined : JSON.parse(raw);
  }

  /** ブラウザを閉じた（`chrome.storage.session` が消える）。 */
  closeBrowser(): void {
    this.values.clear();
    this.accessLevel = null;
  }
}

export type FakePlatform = Platform & {
  local: FakeArea;
  session: FakeArea;
  clock: { now: number };
  lockAt: number | null;
  /** 端末がロックされているか（`chrome.idle.queryState` の代わり）。 */
  locked: boolean;
  /** クリップボードを確かめて消した記録（渡した照合の値）と、次に消す時刻。 */
  clipboard: ClipboardPlatform & { cleared: ClipboardDigest[][]; at: number | null };
};

export function fakePlatform(local = new FakeArea(), session = new FakeArea(), clock = { now: 1_000_000 }): FakePlatform {
  const platform: FakePlatform = {
    local,
    session,
    clock,
    lockAt: null,
    locked: false,
    now: () => clock.now,
    loadWasm: async () => undefined,
    scheduleLock: (at) => {
      platform.lockAt = at;
    },
    clearLockSchedule: () => {
      platform.lockAt = null;
    },
    hasHostPermission: async () => true,
    deviceName: "Chrome 拡張機能",
    extensionId: "test-extension",
    clipboard: {
      cleared: [],
      at: null,
      clearIfMatches: async (digests) => {
        platform.clipboard.cleared.push(digests);
      },
      schedule: (at) => {
        platform.clipboard.at = at;
      },
      cancel: () => {
        platform.clipboard.at = null;
      },
      isDeviceLocked: async () => platform.locked,
    },
  };
  return platform;
}
