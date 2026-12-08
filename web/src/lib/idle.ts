/**
 * 操作が無い時間を数え、決めた時間を過ぎたら `onIdle` を 1 回呼ぶ。
 *
 * 時間は壁時計（`Date.now()`）で数える。タブが隠れているあいだはブラウザがタイマーを間引くが、
 * 最後に操作した時刻からの経過で判定するので、隠れていた時間も数えに入る。タブが表示に戻った
 * ときとフォーカスが戻ったときにも、その場で判定する。
 */

const ACTIVITY_EVENTS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart", "scroll"] as const;

export type IdleWatchOptions = {
  timeoutMs: number;
  onIdle: () => void;
  /** 判定の間隔。 */
  checkEveryMs?: number;
  target?: Window;
  now?: () => number;
};

/** 見張りを始める。止める関数を返す。 */
export function watchIdle({
  timeoutMs,
  onIdle,
  checkEveryMs = 1000,
  target = window,
  now = () => Date.now(),
}: IdleWatchOptions): () => void {
  let last = now();
  let fired = false;

  const check = () => {
    if (fired) return;
    if (now() - last >= timeoutMs) {
      fired = true;
      stop();
      onIdle();
    }
  };
  const activity = () => {
    // 判定より先に操作が届いても、期限を過ぎていればロックする（戻ってきた最初の操作で延ばさない）。
    check();
    last = now();
  };
  const onVisible = () => {
    if (target.document.visibilityState === "visible") check();
  };

  for (const e of ACTIVITY_EVENTS) target.addEventListener(e, activity, { capture: true, passive: true });
  target.addEventListener("focus", check);
  target.document.addEventListener("visibilitychange", onVisible);
  const timer = target.setInterval(check, checkEveryMs);

  function stop() {
    for (const e of ACTIVITY_EVENTS) target.removeEventListener(e, activity, { capture: true });
    target.removeEventListener("focus", check);
    target.document.removeEventListener("visibilitychange", onVisible);
    target.clearInterval(timer);
  }
  return () => {
    fired = true;
    stop();
  };
}
