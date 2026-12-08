import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { getSettings, resetSettingsForTest, updateSettings, useSettings } from "./settings";

beforeEach(() => {
  localStorage.clear();
  resetSettingsForTest();
});

afterEach(() => {
  localStorage.clear();
  resetSettingsForTest();
});

/** ほかのタブで設定を書き換えたことにする（そのタブの localStorage への書き込みと `storage` イベント）。 */
function changeInOtherTab(value: unknown) {
  const newValue = JSON.stringify(value);
  localStorage.setItem("serk.settings", newValue);
  window.dispatchEvent(new StorageEvent("storage", { key: "serk.settings", newValue }));
}

describe("設定", () => {
  it("ほかのタブで変えた自動ロックとクリップボードの消去の時間を、開いているタブにも反映する", () => {
    const { result } = renderHook(() => useSettings());
    expect(result.current).toEqual({ autoLockMinutes: 15, clipboardClearSeconds: 30 });
    act(() => changeInOtherTab({ autoLockMinutes: 1, clipboardClearSeconds: 10 }));
    expect(result.current).toEqual({ autoLockMinutes: 1, clipboardClearSeconds: 10 });
    expect(getSettings()).toEqual({ autoLockMinutes: 1, clipboardClearSeconds: 10 });
  });

  it("ほかのタブで設定が消されたら既定に戻し、関係ないキーの変更では読み直さない", () => {
    const { result } = renderHook(() => useSettings());
    act(() => updateSettings({ autoLockMinutes: 5 }));
    act(() => window.dispatchEvent(new StorageEvent("storage", { key: "other", newValue: "x" })));
    expect(result.current.autoLockMinutes).toBe(5);
    localStorage.clear();
    act(() => window.dispatchEvent(new StorageEvent("storage", { key: null })));
    expect(result.current.autoLockMinutes).toBe(15);
  });
});
