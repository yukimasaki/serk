import { useEffect, useState } from "react";
import { Button } from "@/components/m3e/button";
import { clipboardGuard } from "../lib/clipboard";
import { getSettings } from "../lib/settings";
import { CheckIcon, CopyIcon } from "./icons";

/**
 * 値をクリップボードにコピーするボタン。コピーしたら少しのあいだ「コピーしました」にする。
 * コピーした値は、設定の時間のあとにクリップボードから消す（`clipboardGuard`）。
 * 値はボタンの属性に入れず、押したときだけ読む。
 *
 * `icon` のときはアイコンだけのボタンにし、「コピーしました」は画面に出さない読み上げの領域で知らせる。
 */
export function CopyButton({ value, label, icon = false }: { value: string; label: string; icon?: boolean }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1500);
    return () => clearTimeout(t);
  }, [copied]);
  const copy = async () => {
    await clipboardGuard.copy(value, getSettings().clipboardClearSeconds * 1000);
    setCopied(true);
  };
  if (icon) {
    return (
      <>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={label} onClick={copy}>
          {copied ? <CheckIcon /> : <CopyIcon />}
        </Button>
        <span aria-live="polite" className="sr-only">
          {copied ? "コピーしました" : ""}
        </span>
      </>
    );
  }
  return (
    <Button type="button" variant="outlined" size="sm" aria-label={label} onClick={copy}>
      {copied ? "コピーしました" : "コピー"}
    </Button>
  );
}
