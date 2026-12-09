import { useState, useSyncExternalStore } from "react";
import { Button } from "@/components/m3e/button";
import { clipboardGuard } from "../lib/clipboard";
import { NoticeBar } from "./NoticeBar";

/**
 * クリップボードを時間で消せなかったとき（利用者の操作なしの書き込みを断るブラウザ）に出す帯。
 * ボタンのクリックの中でなら書き込めるので、利用者に消してもらう。
 */
export function ClipboardNotice() {
  const needed = useSyncExternalStore(clipboardGuard.subscribe, clipboardGuard.getNeedsManualClear);
  const [failed, setFailed] = useState(false);
  if (!needed) return null;
  return (
    <NoticeBar
      tone="error"
      className="fixed inset-x-4 bottom-4 z-20 w-auto rounded-md shadow-elevation-3 min-[700px]:left-auto min-[700px]:max-w-120"
      action={
        <Button
          variant="text"
          size="sm"
          className="text-current"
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
        </Button>
      }
    >
      {failed ? "クリップボードを消去できませんでした" : "クリップボードを自動で消去できませんでした"}
    </NoticeBar>
  );
}
