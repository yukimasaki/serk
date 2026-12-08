import { useState, useSyncExternalStore } from "react";
import { clipboardGuard } from "../lib/clipboard";

/**
 * クリップボードを時間で消せなかったとき（利用者の操作なしの書き込みを断るブラウザ）に出す帯。
 * ボタンのクリックの中でなら書き込めるので、利用者に消してもらう。
 */
export function ClipboardNotice() {
  const needed = useSyncExternalStore(clipboardGuard.subscribe, clipboardGuard.getNeedsManualClear);
  const [failed, setFailed] = useState(false);
  if (!needed) return null;
  return (
    <p role="alert" className="notice notice-error banner clipboard-notice">
      {failed ? "クリップボードを消去できませんでした" : "クリップボードを自動で消去できませんでした"}
      <button
        type="button"
        className="small"
        onClick={async () => {
          try {
            await clipboardGuard.clearNow();
            setFailed(false);
          } catch {
            setFailed(true);
          }
        }}
      >
        クリップボードを消去
      </button>
    </p>
  );
}
