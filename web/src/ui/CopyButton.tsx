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
 * `keep` のときは、秘密でない値（エージェントへの指示など）として、クリップボードから消さない。
 */
export function CopyButton({
  value,
  label,
  icon = false,
  keep = false,
}: {
  value: string;
  label: string;
  icon?: boolean;
  keep?: boolean;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state === "idle") return;
    const t = setTimeout(() => setState("idle"), state === "failed" ? 4000 : 1500);
    return () => clearTimeout(t);
  }, [state]);
  const copy = async () => {
    try {
      if (keep) await clipboardGuard.copyPlain(value);
      else await clipboardGuard.copy(value, getSettings().clipboardClearSeconds * 1000);
      setState("copied");
    } catch {
      // 失敗の理由（ブラウザの例外）は値を含みうるので出さず、失敗したことだけを画面に出す
      setState("failed");
    }
  };
  const copied = state === "copied";
  const failed = state === "failed";
  if (icon) {
    return (
      <>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={label} onClick={copy}>
          {copied ? <CheckIcon /> : <CopyIcon />}
        </Button>
        <span aria-live="polite" className="sr-only">
          {copied ? "コピーしました" : ""}
        </span>
        {failed && (
          <span role="alert" className="text-body-small whitespace-nowrap text-error">
            コピーできませんでした
          </span>
        )}
      </>
    );
  }
  return (
    <Button type="button" variant="outlined" size="sm" aria-label={label} onClick={copy}>
      {failed ? "コピーできませんでした" : copied ? "コピーしました" : "コピー"}
    </Button>
  );
}
