// 承認と解錠の画面（#67）。WebUI（#93）と同じ M3E の部品とブランドの見た目で描く。
//
// 表示する文面は Rust の `show` から受け取り、押したボタンの種類だけを Rust へ送る。承認するか・
// 窓を閉じるかは Rust が決める。キーの扱いは keys.ts（設計書の 7-1）、本文の表は body.ts。

import { type MouseEvent, useCallback, useEffect, useRef, useState } from "react";
import { Button as M3Button } from "@/components/m3e/button";
import { Card } from "@/components/m3e/card";
import { cn } from "@/lib/m3e/cn";
import { type BodyRow, groupRows, isSensitive } from "./body";
import { KeyGate } from "./keys";
import { type Bridge, type Button, parseIncoming } from "./protocol";

/** 本人確認のあいだの見出し。 */
export const VERIFYING_HEADING = "Windows Hello で本人確認しています";
const DENY_LABEL = "拒否";

type View = { heading: string; lines: string[]; approve: string; timed: string | null };

/** 要素の `data-button`（押したボタンの種類）。ボタンでなければ `null`。 */
function buttonOf(el: Element | null): Button | null {
  const b = el instanceof HTMLElement ? el.dataset.button : undefined;
  return b === "approve" || b === "timed" || b === "deny" ? b : null;
}

export function ApprovalApp({ bridge }: { bridge: Bridge }) {
  const [view, setView] = useState<View | null>(null);
  // show を受けるたびに増やし、［拒否］のフォーカスを置き直す
  const [shown, setShown] = useState(0);
  const [verifying, setVerifying] = useState(false);
  const gate = useRef(new KeyGate());
  // キーとクリックのハンドラーが読む、今の表示と状態（知らせを受けたときに、state と一緒に書く）
  const current = useRef<{ view: View | null; verifying: boolean }>({ view: null, verifying: false });

  // ハンドラーからだけ呼ぶ（描画のあいだには呼ばない）
  const choose = useCallback(
    (button: Button, gen: number) => {
      const { view: v, verifying: busy } = current.current;
      if (v === null || busy) {
        return;
      }
      // 出していない［時間付き］は送らない（Rust も捨てる）
      if (button === "timed" && v.timed === null) {
        return;
      }
      bridge.post({ type: "choose", button, gen });
    },
    [bridge],
  );

  useEffect(() => {
    const unsubscribe = bridge.subscribe((data) => {
      const m = parseIncoming(data);
      if (m === null) {
        return;
      }
      switch (m.type) {
        case "show": {
          gate.current.show();
          const next = { heading: m.heading, lines: m.lines, approve: m.approve, timed: m.timed };
          current.current = { view: next, verifying: false };
          setView(next);
          setVerifying(false);
          setShown((n) => n + 1);
          break;
        }
        case "guard":
          gate.current.guard();
          break;
        case "armed":
          gate.current.armed(m.gen);
          break;
        case "verifying":
          current.current = { ...current.current, verifying: true };
          setVerifying(true);
          break;
      }
    });
    bridge.post({ type: "ready" });
    return unsubscribe;
  }, [bridge]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (gate.current.keydown(e.key, e.code, e.repeat, buttonOf(document.activeElement))) {
        e.preventDefault();
      }
    };
    const onKeyUp = (e: KeyboardEvent) => {
      const focused = buttonOf(document.activeElement);
      const action = gate.current.keyup(e.key, e.code, focused);
      if (action === null) {
        // 扱うキーは、離したときの既定の動き（スペースでのボタンの click）も止める
        if (e.key === "Enter" || e.key === " " || e.key === "Escape") {
          e.preventDefault();
        }
        return;
      }
      e.preventDefault();
      if (action.kind === "deny") {
        choose("deny", action.gen);
        return;
      }
      if (focused !== null) {
        choose(focused, action.gen);
      }
    };
    const onBlur = () => gate.current.blur();
    // 押し始めたボタンからフォーカスが外れたら、そのボタンの押下の記録を消す
    const onFocusOut = (e: FocusEvent) => {
      const left = e.target instanceof Element ? buttonOf(e.target) : null;
      if (left !== null) {
        gate.current.leave(left);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("keyup", onKeyUp, true);
    window.addEventListener("blur", onBlur);
    window.addEventListener("focusout", onFocusOut, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("keyup", onKeyUp, true);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focusout", onFocusOut, true);
    };
  }, [choose]);

  const onClick = useCallback(
    (e: MouseEvent<HTMLButtonElement>) => {
      // スクリプトが起こした click（isTrusted が false）は捨てる。マウスと支援技術（スクリーンリーダーの
      // 既定のアクション。detail が 0 の click）は受ける。Enter とスペースはキーのハンドラーで既定の動きを
      // 止めているので、キーボードからの click は起きない（キーは keyup で扱う）
      if (!e.nativeEvent.isTrusted) {
        return;
      }
      const button = buttonOf(e.currentTarget);
      const gen = gate.current.currentGen();
      // ガードのあいだのクリックは送らない（Rust もガードと世代で捨てる）
      if (button === null || gen === null) {
        return;
      }
      choose(button, gen);
    },
    [choose],
  );

  if (view === null) {
    return <main className="min-h-screen" aria-busy="true" />;
  }
  const sensitive = isSensitive(view.heading);
  const groups = groupRows(view.lines);
  const hasFields = groups.some((g) => g.some((r) => r.kind === "field"));
  return (
    // 見出しとボタンは常に見せ、本文だけをスクロールする（窓が小さいときも、最初のフォーカスの［拒否］で
    // 見出しが隠れない）。さらに小さい窓では、ページ全体をスクロールしてボタンに届く（approval.css）
    <div
      role="alertdialog"
      aria-labelledby="approval-heading"
      aria-describedby={groups.length > 0 ? "approval-body" : undefined}
      className="flex h-dvh min-h-56 flex-col gap-4 px-5 pt-5 pb-4"
    >
      <header className="flex shrink-0 flex-col items-start gap-2">
        {sensitive && (
          <p className="inline-flex items-center gap-1.5 rounded-sm bg-sensitive-container py-1 pr-3 pl-2 text-label-large text-on-sensitive-container">
            <ShieldIcon />
            高機密
          </p>
        )}
        <h1 id="approval-heading" aria-live="polite" className="text-title-large text-on-surface">
          {verifying ? VERIFYING_HEADING : view.heading}
        </h1>
      </header>
      {groups.length > 0 && (
        <Body groups={groups} framed={hasFields} sensitive={sensitive} />
      )}
      <div className="mt-auto flex shrink-0 flex-wrap justify-end gap-2">
        <M3Button variant="filled" data-button="approve" disabled={verifying} onClick={onClick}>
          {view.approve}
        </M3Button>
        {view.timed !== null && (
          <M3Button variant="tonal" data-button="timed" disabled={verifying} onClick={onClick}>
            {view.timed}
          </M3Button>
        )}
        <M3Button
          key={shown}
          variant="outlined"
          data-button="deny"
          disabled={verifying}
          autoFocus
          onClick={onClick}
        >
          {DENY_LABEL}
        </M3Button>
      </div>
    </div>
  );
}

/** 本文。「名前: 値」の行は表にし、空の行で区切ったまとまりは線で分ける。 */
function Body({
  groups,
  framed,
  sensitive,
}: {
  groups: BodyRow[][];
  framed: boolean;
  sensitive: boolean;
}) {
  const content = groups.map((rows, i) => (
    <div
      key={i}
      className={cn(
        "flex flex-col gap-2",
        i > 0 && (framed ? "border-t border-outline-variant pt-3" : "pt-1"),
      )}
    >
      {runs(rows).map((run, j) =>
        run.kind === "text" ? (
          <p key={j} className="text-body-large wrap-anywhere text-on-surface-variant">
            {run.text}
          </p>
        ) : (
          <dl
            key={j}
            className="grid grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-4 gap-y-1 text-body-medium max-[26rem]:grid-cols-1 max-[26rem]:gap-y-0.5"
          >
            {run.fields.map((f, k) => (
              <div key={k} className="contents">
                <dt className="max-w-52 text-on-surface-variant max-[26rem]:mt-1.5 max-[26rem]:max-w-none max-[26rem]:text-label-medium">
                  {f.label}
                </dt>
                <dd className="m-0 wrap-anywhere text-on-surface">
                  {sensitive && f.label === "Vault" ? (
                    <mark className="rounded-xs bg-sensitive-container px-1.5 py-0.5 text-on-sensitive-container [box-decoration-break:clone]">
                      {f.value}
                    </mark>
                  ) : (
                    f.value
                  )}
                </dd>
              </div>
            ))}
          </dl>
        ),
      )}
    </div>
  ));
  if (!framed) {
    return (
      <section aria-label="詳細" className="flex min-h-0 flex-col overflow-y-auto">
        {/* 説明（aria-describedby）が「詳細」にならないよう、名前の無い要素を指す */}
        <div id="approval-body" className="flex flex-col gap-2">
          {content}
        </div>
      </section>
    );
  }
  return (
    <Card
      role="region"
      aria-label="詳細"
      variant="filled"
      size="sm"
      className="min-h-0 shrink overflow-y-auto px-4"
    >
      <div id="approval-body" className="flex flex-col gap-3">
        {content}
      </div>
    </Card>
  );
}

type Run =
  | { kind: "text"; text: string }
  | { kind: "fields"; fields: { label: string; value: string }[] };

/** 続く「名前: 値」の行を 1 つの表にまとめる。 */
function runs(rows: BodyRow[]): Run[] {
  const out: Run[] = [];
  for (const row of rows) {
    if (row.kind === "text") {
      out.push({ kind: "text", text: row.text });
      continue;
    }
    const last = out[out.length - 1];
    if (last?.kind === "fields") {
      last.fields.push({ label: row.label, value: row.value });
    } else {
      out.push({ kind: "fields", fields: [{ label: row.label, value: row.value }] });
    }
  }
  return out;
}

/** 高機密の印のアイコン（盾）。 */
function ShieldIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="size-4.5 shrink-0 fill-none stroke-current stroke-2 [stroke-linecap:round] [stroke-linejoin:round]"
    >
      <path d="M12 3 5 6v5.5c0 4.2 2.9 7.9 7 9.5 4.1-1.6 7-5.3 7-9.5V6l-7-3zM12 8.5v4M12 15.8v.1" />
    </svg>
  );
}
