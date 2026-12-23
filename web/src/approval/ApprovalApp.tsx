// 承認と解錠の画面（#67。#149 で、短い見出し・呼び出し元から Vault へのつながり・1 文・畳んだ［詳細］の
// 形にした）。WebUI（#93）と同じ M3E の色と部品で描く。
//
// 表示する文面は Rust の `show` から受け取り、押したボタンの種類だけを Rust へ送る。承認するか・
// 窓を閉じるかは Rust が決める。キーの扱いは keys.ts（設計書の 7-1）、画面の組み立ては screen.ts、
// 知らない形の本文の表は body.ts。

import { Fragment, type MouseEvent, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Button as M3Button } from "@/components/m3e/button";
import { Card } from "@/components/m3e/card";
import { cn } from "@/lib/m3e/cn";
import { type BodyRow, isVaultRow, VAULT_ITEM, vaultLabels } from "./body";
import {
  ArrowIcon,
  ChevronIcon,
  ClockIcon,
  FingerprintIcon,
  HelloIcon,
  KeyIcon,
  ShieldIcon,
  TerminalIcon,
  VaultIcon,
} from "./icons";
import { KeyGate } from "./keys";
import { type Bridge, type Button, parseIncoming } from "./protocol";
import { type DetailRow, isLongPeer, isPeerLabel, screenOf, type Segment } from "./screen";

/** 本人確認のあいだの見出し。 */
export const VERIFYING_HEADING = "Windows Hello で本人確認しています";
const DENY_LABEL = "拒否";
const DETAILS_LABEL = "詳細";
const DECLARED_TAG = "申告";
const VERIFIED_TAG = "Windows で確認";
/** 拡張の解錠の受取先の指紋の見出し。拡張のポップアップにも同じ値が出る（#135）。 */
const FINGERPRINT_LABEL = "拡張のポップアップの指紋と照合";

type View = { heading: string; lines: string[]; approve: string; timed: string | null };

/** 長い 1 文などの、キーボードでスクロールする領域か。 */
function isScrollRegion(el: Element | null): boolean {
  return el instanceof HTMLElement && el.dataset.scroll !== undefined;
}

/** ［詳細］の開閉のボタンか。 */
function isToggle(el: Element | null): boolean {
  return el instanceof HTMLElement && el.dataset.toggle === "details";
}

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
  // ［詳細］を開いているか。show を受けるたびに閉じる
  const [open, setOpen] = useState(false);
  const onToggle = useCallback(() => setOpen((o) => !o), []);
  // ［詳細］にフォーカスがあるときに押し始めたキー（物理キー `event.code`）
  const toggleKeys = useRef(new Set<string>());
  const denyRef = useRef<HTMLButtonElement>(null);

  // show を受けるたびに、最初のフォーカスを［拒否］に置く。窓が小さくページがスクロールするときも、
  // フォーカスでページを下へずらさず、見出しを見せたままにする（ボタンの列は窓の下に貼り付けてあるので、
  // ［拒否］とフォーカスの輪も見える。approval.css）
  useLayoutEffect(() => {
    if (shown === 0) {
      return;
    }
    denyRef.current?.focus({ preventScroll: true });
    document.scrollingElement?.scrollTo({ top: 0 });
  }, [shown]);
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
          setOpen(false);
          toggleKeys.current.clear();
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
      // スクロールの領域（長い 1 文など）では、スペースでのページ送りを通す（承認にも拒否にも関わらない）
      if (e.key === " " && isScrollRegion(document.activeElement)) {
        return;
      }
      // ［詳細］にフォーカスがあるときに押し始めたキーだけを、開閉に使う
      if ((e.key === "Enter" || e.key === " ") && !e.repeat && isToggle(document.activeElement)) {
        toggleKeys.current.add(e.code);
      }
      if (gate.current.keydown(e.key, e.code, e.repeat, buttonOf(document.activeElement))) {
        e.preventDefault();
      }
    };
    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key === " " && isScrollRegion(document.activeElement)) {
        return;
      }
      const focused = buttonOf(document.activeElement);
      const action = gate.current.keyup(e.key, e.code, focused);
      if (action === null) {
        // 扱うキーは、離したときの既定の動き（スペースでのボタンの click）も止める
        if (e.key === "Enter" || e.key === " " || e.key === "Escape") {
          e.preventDefault();
        }
        // ［詳細］の開閉は、承認と拒否に関わらないので、ガードのあいだも Enter とスペースで開け閉めする
        // （押したときの既定の click は上の keydown で止めている）
        if (toggleKeys.current.delete(e.code) && isToggle(document.activeElement)) {
          setOpen((o) => !o);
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
    const onBlur = () => {
      gate.current.blur();
      toggleKeys.current.clear();
    };
    // 押し始めたボタンからフォーカスが外れたら、そのボタンの押下の記録を消す
    const onFocusOut = (e: FocusEvent) => {
      // ［詳細］からフォーカスが外れたら、そこで押し始めたキーの記録を消す
      if (e.target instanceof Element && isToggle(e.target)) {
        toggleKeys.current.clear();
      }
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
  const shape = screenOf(view);
  const longPeer = shape.kind === "flow" && isLongPeer(shape.peer);
  const heading = verifying ? VERIFYING_HEADING : shape.heading;
  const described =
    shape.kind === "flow"
      ? [
          "approval-sentence",
          ...(shape.notice !== null ? ["approval-notice"] : []),
          ...(shape.peer !== null ? ["approval-peer"] : []),
          ...(shape.fingerprint !== null ? ["approval-fingerprint-label", "approval-fingerprint"] : []),
          ...(shape.scope !== null ? ["approval-scope"] : []),
        ].join(" ")
      : shape.groups.length > 0
        ? "approval-body"
        : undefined;
  return (
    // 見出しとボタンは常に見せる。［詳細］を開いて収まらないときは、中段だけをスクロールする（窓が小さい
    // ときも、最初のフォーカスの［拒否］で見出しが隠れない）。さらに小さい窓では、ページ全体をスクロール
    // してボタンに届く（approval.css）
    <div
      role="alertdialog"
      aria-labelledby={shape.sensitive ? "approval-chip approval-heading" : "approval-heading"}
      aria-describedby={described}
      data-open={open ? "" : undefined}
      data-long-peer={longPeer ? "" : undefined}
      className="approval"
    >
      <header className="approval-head">
        {shape.sensitive && (
          <p id="approval-chip" className="approval-chip bg-sensitive-container text-on-sensitive-container">
            <ShieldIcon />
            高機密
          </p>
        )}
        <h1 id="approval-heading" aria-live="polite">
          {heading}
        </h1>
      </header>
      {shape.kind === "flow" ? (
        <>
          <div className="approval-flow" aria-hidden="true">
            <div className="approval-tile approval-tile-caller">
              <TerminalIcon />
            </div>
            <div className="approval-link">
              <span>
                <ArrowIcon />
              </span>
            </div>
            <div className={cn("approval-tile approval-tile-target", shape.sensitive && "approval-tile-sensitive")}>
              {shape.flow.target === "key" ? <KeyIcon /> : <VaultIcon />}
              {shape.sensitive && (
                <span className="approval-badge">
                  <ShieldIcon />
                </span>
              )}
            </div>
          </div>
          {/* 拡張の解錠の長い Vault の一覧はこの中だけでスクロールするので、キーボードでもスクロールできるように
              フォーカスを取れるようにする（スクロールの領域を自動で Tab の順に入れない WebView2 のため） */}
          <p
            id="approval-sentence"
            className={cn("approval-say", shape.fingerprint !== null && "approval-say-list")}
            tabIndex={0}
            data-scroll=""
          >
            <Segments of={shape.sentence} />
          </p>
          {shape.notice !== null && (
            <p id="approval-notice" className="approval-notice">
              <VaultIcon />
              {/* 長い一覧はこの中だけでスクロールする（1 文と同じく、キーボードでもスクロールできる） */}
              <span tabIndex={0} data-scroll="">
                <Segments of={shape.notice} />
              </span>
            </p>
          )}
          {/* 似た名前のサーバを見分けられるよう、省略せずに折り返す */}
          {shape.peer !== null && <Details id="approval-peer" className={longPeer ? "approval-peer approval-dense" : "approval-peer"} rows={shape.peer} dense={longPeer} />}
          <div className="approval-mid">
            {shape.details.length > 0 && (
              <section className="approval-card approval-more" aria-label={DETAILS_LABEL}>
                <button
                  type="button"
                  data-toggle="details"
                  aria-expanded={open}
                  aria-controls="approval-details"
                  onClick={onToggle}
                >
                  <ChevronIcon />
                  {DETAILS_LABEL}
                </button>
                {open && <Details id="approval-details" rows={shape.details} />}
              </section>
            )}
          </div>
        </>
      ) : (
        shape.groups.length > 0 && (
          <Body groups={shape.groups} framed={shape.groups.some((g) => g.some((r) => r.kind === "field"))} sensitive={shape.sensitive} dense={shape.dense} />
        )
      )}
      {/* 受取先の指紋・時間付きの範囲・ボタンは、窓の下に一緒に貼り付ける。窓が小さくページがスクロールする
          ときも、押す前に指紋と範囲が見える（approval.css） */}
      <div className="approval-foot">
        {shape.kind === "flow" && shape.fingerprint !== null && (
          <div className="approval-card approval-fingerprint">
            <FingerprintIcon />
            <div>
              <p id="approval-fingerprint-label">{FINGERPRINT_LABEL}</p>
              <p id="approval-fingerprint" className="approval-mono">
                {shape.fingerprint}
              </p>
            </div>
          </div>
        )}
        {shape.kind === "flow" && shape.scope !== null && (
          <p className="approval-scope">
            <ClockIcon />
            <span id="approval-scope">{shape.scope}</span>
          </p>
        )}
        <div className="approval-actions">
          <M3Button variant="filled" data-button="approve" disabled={verifying} onClick={onClick}>
            <HelloIcon />
            {view.approve}
          </M3Button>
          {view.timed !== null && (
            <M3Button variant="tonal" data-button="timed" disabled={verifying} onClick={onClick}>
        {view.timed}
            </M3Button>
          )}
          <M3Button
            key={shown}
            ref={denyRef}
            variant="outlined"
            data-button="deny"
            disabled={verifying}
            onClick={onClick}
          >
            {DENY_LABEL}
          </M3Button>
        </div>
      </div>
    </div>
  );
}

/** 1 文と、畳まずに出す結果。 */
function Segments({ of }: { of: Segment[] }) {
  return of.map((s, i) => {
    const text = s.vaults ? <VaultLabels value={s.text} /> : s.text;
    if (s.mark) return <mark key={i}>{text}</mark>;
    if (s.strong) {
      return (
        <b key={i} className={cn(s.code && "approval-mono")}>
          {text}
        </b>
      );
    }
    return <Fragment key={i}>{text}</Fragment>;
  });
}

/**
 * Vault の ID と名前の並び。名前には別の Vault の ID も、太字や等幅に見える文字も書けるので、ID だけを枠で囲む。
 * 名前の中の右から左へ書く文字が、隣の ID や区切りの並びを変えないよう、`bdi` で分ける（#397）。
 */
function VaultLabels({ value }: { value: string }) {
  return vaultLabels(value).map(({ id, rest }, i) => (
    <Fragment key={i}>
      {i > 0 && "、"}
      {id !== null && (
        <bdi dir="ltr" className="approval-mono approval-vault-id">
          {id}
        </bdi>
      )}
      {rest !== "" && <bdi dir="ltr">{rest}</bdi>}
    </Fragment>
  ));
}

/** 名前と値の行（［詳細］の中身と、拡張の解錠の相手）。申告の項目には「申告」、Windows 側で確かめた項目には「Windows で確認」の印を付ける。 */
function Details({ id, className, rows, dense = false }: { id: string; className?: string; rows: DetailRow[]; dense?: boolean }) {
  return (
    <dl id={id} className={className}>
      {rows.map((r, i) => (
        <div key={i} className={dense ? undefined : "contents"}>
          {/* 出どころの印は項目名に付ける（値が長く折り返しても、読み始めで申告か確かめた値かが分かる） */}
          <dt>
            {r.label}
            {r.tag !== undefined && (
              <span className="approval-tag">{r.tag === "declared" ? DECLARED_TAG : VERIFIED_TAG}</span>
            )}
          </dt>
          <dd>
            <span className={cn(r.code && "approval-mono")}>{r.vaults ? <VaultLabels value={r.value} /> : r.value}</span>
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** 本文。「名前: 値」の行は表にし、空の行で区切ったまとまりは線で分ける。 */
function Body({
  groups,
  framed,
  sensitive,
  dense,
}: {
  groups: BodyRow[][];
  framed: boolean;
  sensitive: boolean;
  dense: boolean;
}) {
  const content = groups.map((rows, i) => (
    <div
      key={i}
      className={cn(
        "flex flex-col",
        dense ? "gap-0.5" : "gap-2",
        i > 0 && (framed ? cn("border-t border-outline-variant", dense ? "pt-1.5" : "pt-3") : "pt-1"),
      )}
    >
      {runs(rows).map((run, j) =>
        run.kind === "text" ? (
          <p key={j} className={cn("wrap-anywhere text-on-surface-variant", dense ? "text-[12px] leading-4" : "text-body-large")}>
            {run.text.startsWith(VAULT_ITEM) ? (
              <>
                {VAULT_ITEM}
                <VaultLabels value={run.text.slice(VAULT_ITEM.length)} />
              </>
            ) : (
              run.text
            )}
          </p>
        ) : (
          <dl
            key={j}
            className={
              dense
                ? "approval-dense"
                : "grid grid-cols-[minmax(0,max-content)_minmax(0,1fr)] gap-x-4 gap-y-1 text-body-medium max-[26rem]:grid-cols-1 max-[26rem]:gap-y-0.5"
            }
          >
            {run.fields.map((f, k) => (
              <div key={k} className={dense ? undefined : "contents"}>
                <dt className={cn("text-on-surface-variant", !dense && "max-w-52 max-[26rem]:mt-1.5 max-[26rem]:max-w-none max-[26rem]:text-label-medium")}>
                  {f.label}
                </dt>
                <dd className={cn("wrap-anywhere text-on-surface", !dense && "m-0", dense && isPeerLabel(f.label) && "approval-mono")}>
                  {sensitive && f.label === "Vault" ? (
                    <mark className="rounded-xs bg-sensitive-container px-1.5 py-0.5 text-on-sensitive-container [box-decoration-break:clone]">
                      <VaultLabels value={f.value} />
                    </mark>
                  ) : isVaultRow(f.label) ? (
                    <VaultLabels value={f.value} />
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
      className={cn("min-h-0 shrink overflow-y-auto px-4", dense && "py-2")}
    >
      <div id="approval-body" className={cn("flex flex-col", dense ? "gap-1.5" : "gap-3")}>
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
