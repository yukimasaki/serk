import { useEffect, useState } from "react";
import { Button } from "@/components/m3e/button";
import { clipboardGuard } from "../lib/clipboard";
import { getSettings } from "../lib/settings";

/**
 * 値をクリップボードにコピーするボタン。コピーしたら少しのあいだ「コピーしました」にする。
 * コピーした値は、設定の時間のあとにクリップボードから消す（`clipboardGuard`）。
 */
export function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);
  return (
    <Button
      type="button"
      variant="outlined"
      size="sm"
      aria-label={label}
      onClick={async () => {
        await clipboardGuard.copy(value, getSettings().clipboardClearSeconds * 1000);
        setCopied(true);
      }}
    >
      {copied ? "コピーしました" : "コピー"}
    </Button>
  );
}
