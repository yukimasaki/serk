/**
 * 端末ごとの設定（自動ロックまでの時間、クリップボードを消すまでの時間）。
 *
 * 秘密ではないので localStorage に置く。読めない・壊れているときは既定の値を使う。
 */
import { useSyncExternalStore } from "react";

export type Settings = {
  /** 操作が無いままこの分数がたったらロックする。 */
  autoLockMinutes: number;
  /** コピーした値を、この秒数のあとにクリップボードから消す。 */
  clipboardClearSeconds: number;
};

export const DEFAULT_SETTINGS: Settings = { autoLockMinutes: 15, clipboardClearSeconds: 30 };

export const AUTO_LOCK_CHOICES = [1, 5, 15, 30, 60, 240] as const;
export const CLIPBOARD_CLEAR_CHOICES = [10, 30, 60, 120] as const;

const STORAGE_KEY = "serk.settings";

function pick(value: unknown, choices: readonly number[], fallback: number): number {
  return typeof value === "number" && choices.includes(value) ? value : fallback;
}

function load(): Settings {
  try {
    const raw = globalThis.localStorage?.getItem(STORAGE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw) as Partial<Settings>;
    return {
      autoLockMinutes: pick(parsed.autoLockMinutes, AUTO_LOCK_CHOICES, DEFAULT_SETTINGS.autoLockMinutes),
      clipboardClearSeconds: pick(
        parsed.clipboardClearSeconds,
        CLIPBOARD_CLEAR_CHOICES,
        DEFAULT_SETTINGS.clipboardClearSeconds,
      ),
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

let current: Settings | null = null;
const listeners = new Set<() => void>();

export function getSettings(): Settings {
  current ??= load();
  return current;
}

export function updateSettings(patch: Partial<Settings>): void {
  current = { ...getSettings(), ...patch };
  try {
    globalThis.localStorage?.setItem(STORAGE_KEY, JSON.stringify(current));
  } catch {
    // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
  }
  notify();
}

/** テスト用：保存した設定を読み直す。 */
export function resetSettingsForTest(): void {
  current = null;
}

function notify(): void {
  for (const l of listeners) l();
}

/** ほかのタブで設定が変わったら（`storage` イベント）、読み直して知らせる。 */
function onStorage(event: StorageEvent): void {
  if (event.key !== STORAGE_KEY && event.key !== null) return;
  const next = load();
  const prev = getSettings();
  if (next.autoLockMinutes === prev.autoLockMinutes && next.clipboardClearSeconds === prev.clipboardClearSeconds) return;
  current = next;
  notify();
}

function subscribe(listener: () => void): () => void {
  if (listeners.size === 0) globalThis.addEventListener?.("storage", onStorage);
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
    if (listeners.size === 0) globalThis.removeEventListener?.("storage", onStorage);
  };
}

export function useSettings(): Settings {
  return useSyncExternalStore(subscribe, getSettings);
}
