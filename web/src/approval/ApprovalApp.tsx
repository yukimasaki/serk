// 承認と解錠の画面（#67）。見た目は最小（ブランドの見た目と部品は PR 6）。
//
// 表示する文面は Rust の `show` から受け取り、押したボタンの種類だけを Rust へ送る。承認するか・
// 窓を閉じるかは Rust が決める。キーの扱いは keys.ts（設計書の 7-1）。

import { type MouseEvent, useCallback, useEffect, useRef, useState } from "react";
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
    return <main className="approval" aria-busy="true" />;
  }
  return (
    <main className="approval">
      <h1>{verifying ? VERIFYING_HEADING : view.heading}</h1>
      <ul className="lines">
        {view.lines.map((line, i) =>
          line === "" ? (
            <li key={i} className="spacer" aria-hidden="true" />
          ) : (
            <li key={i}>{line}</li>
          ),
        )}
      </ul>
      <div className="actions">
        <button type="button" data-button="approve" disabled={verifying} onClick={onClick}>
          {view.approve}
        </button>
        {view.timed !== null && (
          <button type="button" data-button="timed" disabled={verifying} onClick={onClick}>
            {view.timed}
          </button>
        )}
        <button
          key={shown}
          type="button"
          data-button="deny"
          disabled={verifying}
          autoFocus
          onClick={onClick}
        >
          {DENY_LABEL}
        </button>
      </div>
    </main>
  );
}
