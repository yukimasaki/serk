import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";

/**
 * 行の高さが一定の一覧を、見えている範囲（と前後の数行）だけ描く。数千件でも DOM の行は数十に収まる。
 */
export function VirtualList<T>({
  items,
  rowHeight,
  getKey,
  renderRow,
  label,
  overscan = 8,
  className = "relative h-full min-h-0 overflow-y-auto",
  scrollRequest,
  pinIndex,
  isHeading,
}: {
  items: readonly T[];
  rowHeight: number;
  getKey: (item: T) => string;
  renderRow: (item: T, index: number) => ReactNode;
  label: string;
  overscan?: number;
  className?: string;
  /**
   * この番号の行が見えていなければ、見える位置までスクロールする（キーボードで行を移ったとき）。
   * 同じ行への依頼でも毎回動くよう、`seq` を変えて渡す。
   */
  scrollRequest?: { index: number; seq: number } | null;
  /**
   * 見えている範囲の外でも描いておく行（キーボードの起点の行）。ホイールでスクロールしても、フォーカスしている行を
   * DOM から外さない（外すとフォーカスが body に落ちる）。
   */
  pinIndex?: number | null;
  /** まとまりの見出しの行。一覧の項目として数えない。描画のたびに変わらない関数を渡す。 */
  isHeading?: (item: T) => boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(0);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    // 隠されたあと（1 ペインの幅で詳細から一覧に戻ったときなど）は、ブラウザがスクロール位置を
    // scroll イベントなしで 0 に戻すので、高さと一緒にスクロール位置も読み直す。
    const measure = () => {
      setHeight(el.clientHeight);
      setScrollTop(el.scrollTop);
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    const el = ref.current;
    if (!el || !scrollRequest || scrollRequest.index < 0) return;
    const rowTop = scrollRequest.index * rowHeight;
    const viewport = el.clientHeight;
    let next = el.scrollTop;
    if (rowTop < next) next = rowTop;
    else if (viewport > 0 && rowTop + rowHeight > next + viewport) next = rowTop + rowHeight - viewport;
    if (next !== el.scrollTop) {
      el.scrollTop = next;
      setScrollTop(next);
    }
  }, [scrollRequest, rowHeight]);

  // 件数が減ってスクロール位置が末尾を越えたら、ブラウザが戻す位置に合わせる。
  const total = items.length * rowHeight;
  const top = Math.min(scrollTop, Math.max(0, total - height));
  // 高さを測れない環境（テストの jsdom など）では、画面の高さぶんを描く。
  const viewport = height > 0 ? height : globalThis.innerHeight || 800;
  const first = Math.max(0, Math.floor(top / rowHeight) - overscan);
  const last = Math.min(items.length, Math.ceil((top + viewport) / rowHeight) + overscan);
  const rows: number[] = [];
  if (pinIndex != null && pinIndex >= 0 && pinIndex < first && pinIndex < items.length) rows.push(pinIndex);
  for (let i = first; i < last; i++) rows.push(i);
  if (pinIndex != null && pinIndex >= last && pinIndex < items.length) rows.push(pinIndex);

  /** 見出しを除いた、行ごとの順番（1 から）。見出しは `null` */
  const positions = useMemo(() => {
    const out: (number | null)[] = [];
    let position = 0;
    for (const item of items) out.push(isHeading?.(item) ? null : ++position);
    return out;
  }, [items, isHeading]);
  const size = useMemo(() => positions.filter((p) => p !== null).length, [positions]);

  return (
    <div
      ref={ref}
      role="list"
      className={className}
      aria-label={label}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
    >
      <div aria-hidden="true" className="w-px" style={{ height: total }} />
      {rows.map((index) => {
        const item = items[index]!;
        return (
          <div
            key={getKey(item)}
            role={positions[index] === null ? "presentation" : "listitem"}
            className="absolute inset-x-0 top-0"
            style={{ transform: `translateY(${index * rowHeight}px)`, height: rowHeight }}
            aria-setsize={positions[index] === null ? undefined : size}
            aria-posinset={positions[index] ?? undefined}
          >
            {renderRow(item, index)}
          </div>
        );
      })}
    </div>
  );
}
