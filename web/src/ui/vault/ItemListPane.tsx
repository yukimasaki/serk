import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { isEditable } from "../../lib/dom";
import { useMediaQuery } from "../../lib/useMediaQuery";
import type { ItemEntry } from "../../vault/session";
import { kindLabel } from "../../vault/types";
import { ChevronDownIcon, CopyIcon, ImportIcon, KindIcon, PlusIcon, SearchIcon, SyncIcon } from "../icons";
import { ONE_PANE_QUERY, useShellNav } from "../shell/AppShell";
import { VirtualList } from "../VirtualList";
import { SensitiveMark } from "../SensitiveMark";
import { formatShortTime, itemSubtitle, primaryCopyField } from "./itemSummary";

/** 一覧の行の間隔（行の高さ＋すき間 2px）。1 ペインの幅では、指で押しやすい高さにする。 */
const ROW_PITCH = 42;
const ROW_PITCH_TOUCH = 54;

const columns = {
  row: "flex min-w-0 flex-1 items-center gap-3 pr-2 pl-4",
  kind: "w-8 shrink-0",
  vault: "w-36 shrink-0 @max-[899px]:hidden",
  tags: "w-44 shrink-0 @max-[899px]:hidden",
  date: "w-20 shrink-0 text-right",
};

/**
 * アイテムの一覧のペイン。上に Vault の切り替え（1100px 未満）・検索・同期・新規アイテム、1100px 未満ではタグのチップ、
 * その下に 1 行 1 件のリスト（M3E の segmented list の形）を置く。
 *
 * キーボード：`/` で検索へ、検索で ↓ を押すと一覧へ、一覧で ↑↓ で行を移り、Enter で開き、C で主なフィールドをコピーする。
 * 検索の Esc は検索語を消す。詳細を閉じる Esc は VaultScreen が扱う。
 */
export function ItemListPane({
  title,
  header,
  items,
  vaultNames,
  sensitiveVaults,
  showVault,
  activeKey,
  query,
  onQuery,
  tags,
  tag,
  onTag,
  inTrash,
  syncing,
  onSync,
  onNew,
  onImport,
  onOpen,
  onCopy,
  focusSignal = 0,
}: {
  /** 選んでいる表示の名前（Vault 名・すべてのアイテム・ゴミ箱・タグ） */
  title: string;
  /** 一覧の上に置く、選んでいる Vault の操作（名前の変更など） */
  header?: ReactNode;
  items: ItemEntry[];
  vaultNames: Map<string, string>;
  /** 高機密の印が付いた Vault の ID（行の Vault 名に印を出す） */
  sensitiveVaults?: ReadonlySet<string>;
  /** 行に Vault 名を出す（すべてのアイテム・タグ・ゴミ箱の表示） */
  showVault: boolean;
  /** 詳細に開いているアイテム（`vaultId/itemId`） */
  activeKey: string | null;
  query: string;
  onQuery: (q: string) => void;
  tags: [string, number][];
  tag: string | null;
  onTag: (tag: string | null) => void;
  inTrash: boolean;
  syncing: boolean;
  onSync: () => void;
  /** 新規アイテム。作る先の Vault が決まらない表示（すべて・タグ・ゴミ箱）では渡さない */
  onNew?: () => void;
  /** インポートの画面を開く。ゴミ箱では渡さない */
  onImport?: () => void;
  onOpen: (item: ItemEntry) => void;
  onCopy: (item: ItemEntry) => void;
  /** 増えるたびに、起点の行を見える位置までスクロールしてフォーカスを移す（詳細を閉じたとき） */
  focusSignal?: number;
}) {
  const touch = useMediaQuery(ONE_PANE_QUERY);
  const pitch = touch ? ROW_PITCH_TOUCH : ROW_PITCH;
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const { openNav, navOpen, navId } = useShellNav();
  const [cursor, setCursor] = useState(0);
  /** キーボードで移った先の行。見える位置までスクロールさせる */
  const [scrollRequest, setScrollRequest] = useState<{ index: number; seq: number } | null>(null);
  /** フォーカスを移すのを待っている行（描かれたら移す） */
  const pendingFocus = useRef<number | null>(null);

  const keyOf = (item: ItemEntry) => `${item.vaultId}/${item.id}`;
  const activeIndex = activeKey === null ? -1 : items.findIndex((i) => keyOf(i) === activeKey);
  // 開いているアイテムがあれば、そこをキーボードの起点にする（閉じたあとも、その行から続ける）
  if (activeIndex >= 0 && activeIndex !== cursor) setCursor(activeIndex);
  const current = Math.min(activeIndex >= 0 ? activeIndex : cursor, Math.max(0, items.length - 1));

  // 行に移ったら、その行が描かれてからフォーカスを移す（仮想スクロールなので、描かれるまで要素が無いことがある）
  useEffect(() => {
    if (pendingFocus.current === null) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[data-row-index="${pendingFocus.current}"] [data-slot="row"]`);
    if (!el) return;
    el.focus();
    pendingFocus.current = null;
  });

  // `/` で検索へ（入力中は横取りしない）
  useEffect(() => {
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey || isEditable(document.activeElement)) return;
      e.preventDefault();
      searchRef.current?.focus();
      searchRef.current?.select();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const moveTo = (i: number) => {
    if (items.length === 0) return;
    const next = Math.max(0, Math.min(items.length - 1, i));
    setCursor(next);
    setScrollRequest((r) => ({ index: next, seq: (r?.seq ?? 0) + 1 }));
    // 描かれている行なら、その場で移す。まだ描かれていなければ、スクロールして描かれてから移す
    const el = listRef.current?.querySelector<HTMLElement>(`[data-row-index="${next}"] [data-slot="row"]`);
    if (el) el.focus();
    else pendingFocus.current = next;
  };

  // 詳細を閉じたら、起点の行に戻る（描かれていなければスクロールしてから）
  const signalSeen = useRef(focusSignal);
  useEffect(() => {
    if (signalSeen.current === focusSignal) return;
    signalSeen.current = focusSignal;
    requestAnimationFrame(() => {
      // 一覧が空なら、検索欄に戻す（フォーカスを落とさない）
      if (items.length === 0) searchRef.current?.focus();
      else moveTo(current);
    });
  });

  const onRowKey = (e: KeyboardEvent<HTMLElement>, index: number, item: ItemEntry) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === "ArrowDown") moveTo(index + 1);
    else if (e.key === "ArrowUp") {
      if (index === 0) searchRef.current?.focus();
      else moveTo(index - 1);
    } else if (e.key === "Home") moveTo(0);
    else if (e.key === "End") moveTo(items.length - 1);
    else if ((e.key === "c" || e.key === "C") && !inTrash) onCopy(item);
    else return;
    e.preventDefault();
  };

  const onSearchKey = (e: KeyboardEvent<HTMLInputElement>) => {
    // IME の変換中のキー（確定の Enter・候補の ↓・取り消しの Esc）は横取りしない
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveTo(current);
    } else if (e.key === "Enter") {
      const item = items[current];
      if (item) {
        e.preventDefault();
        setCursor(current);
        onOpen(item);
      }
    } else if (e.key === "Escape" && query !== "") {
      e.preventDefault();
      e.stopPropagation();
      onQuery("");
    }
  };

  return (
    <section className="@container flex h-full min-h-0 flex-col" aria-label="アイテム">
      <div className="flex flex-wrap items-center gap-1 px-3 pt-3 pb-2 min-[1100px]:gap-2 min-[1100px]:px-5">
        <Button
          variant="ghost"
          className="max-w-[60%] justify-start px-3 text-title-medium text-on-surface min-[1100px]:hidden"
          aria-label={`Vault を切り替え（${title}）`}
          aria-haspopup="dialog"
          aria-expanded={navOpen}
          aria-controls={navId}
          onClick={(e) => openNav(e.currentTarget)}
        >
          <span className="truncate">{title}</span>
          <ChevronDownIcon data-icon="inline-end" />
        </Button>
        <label className="relative order-last basis-full min-[1100px]:order-first min-[1100px]:max-w-[560px] min-[1100px]:min-w-48 min-[1100px]:flex-1 min-[1100px]:basis-0">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-4 size-5 -translate-y-1/2 text-on-surface-variant" />
          <input
            ref={searchRef}
            type="search"
            data-slot="search-input"
            placeholder="検索"
            aria-label="検索"
            aria-keyshortcuts="/"
            autoComplete="off"
            spellCheck={false}
            value={query}
            onChange={(e) => onQuery(e.target.value)}
            onKeyDown={onSearchKey}
            onFocus={() => {
              // 検索に戻ったら、行へのフォーカスの予約を消す（入力の途中で行へ移らないように）
              pendingFocus.current = null;
            }}
            className="h-12 w-full rounded-full bg-surface-container-high pr-4 pl-12 text-body-large text-on-surface outline-none placeholder:text-on-surface-variant focus-visible:outline-3 focus-visible:outline-offset-2 focus-visible:outline-secondary"
          />
        </label>
        <span className="flex-1" />
        <Button variant="ghost" size="icon" aria-label="同期" disabled={syncing} onClick={onSync}>
          <SyncIcon className={cn(syncing && "animate-spin")} />
        </Button>
        {onImport && (
          <Button
            variant="outlined"
            aria-label="インポート"
            className="max-[1099px]:w-10 max-[1099px]:px-0"
            onClick={onImport}
          >
            <ImportIcon data-icon="inline-start" />
            <span className="max-[1099px]:sr-only">インポート</span>
          </Button>
        )}
        {onNew && (
          <Button aria-label="新規アイテム" className="max-[1099px]:w-10 max-[1099px]:px-0" onClick={onNew}>
            <PlusIcon data-icon="inline-start" />
            <span className="max-[1099px]:sr-only">新規アイテム</span>
          </Button>
        )}
      </div>

      {!inTrash && tags.length > 0 && (
        <div
          role="group"
          aria-label="タグでフィルター"
          className="flex gap-2 overflow-x-auto px-3 pb-2 [scrollbar-width:none] min-[1100px]:hidden"
        >
          <Chip pressed={tag === null} onClick={() => onTag(null)}>
            すべて
          </Chip>
          {tags.map(([t]) => (
            <Chip key={t} pressed={tag === t} onClick={() => onTag(t)}>
              {t}
            </Chip>
          ))}
        </div>
      )}

      {header}

      <div ref={listRef} className="flex min-h-0 flex-1 flex-col">
        {items.length === 0 ? (
          query.trim() === "" && onImport ? (
            <div className="flex flex-col items-start gap-4 px-6 py-6">
              <p className="text-body-medium text-on-surface-variant">アイテムはありません</p>
              <Button onClick={onImport}>
                <ImportIcon data-icon="inline-start" />
                インポート
              </Button>
            </div>
          ) : (
            <p className="px-6 py-6 text-body-medium text-on-surface-variant">
              {query.trim() !== "" ? "一致するアイテムがありません" : "アイテムはありません"}
            </p>
          )
        ) : (
          <>
            <div role="group" aria-label="列の見出し" className="shrink-0 overflow-hidden [scrollbar-gutter:stable]">
              <div className="flex items-center px-2 py-1.5 text-label-medium text-on-surface-variant">
                <div className={columns.row}>
                  <span className={columns.kind}>種類</span>
                  <span className="min-w-0 flex-1">タイトル</span>
                  {showVault && <span className={columns.vault}>Vault</span>}
                  <span className={columns.tags}>タグ</span>
                  <span className={columns.date}>更新日</span>
                </div>
                <span className="w-11 shrink-0" />
              </div>
            </div>
            <VirtualList
              label={title}
              className="relative min-h-0 flex-1 overflow-y-auto pb-2 [scrollbar-gutter:stable]"
              items={items}
              rowHeight={pitch}
              getKey={keyOf}
              scrollRequest={scrollRequest}
              pinIndex={current}
              renderRow={(item, index) => (
                <ItemRow
                  item={item}
                  index={index}
                  first={index === 0}
                  last={index === items.length - 1}
                  active={keyOf(item) === activeKey}
                  tabbable={index === current}
                  showVault={showVault}
                  vaultName={showVault ? vaultNames.get(item.vaultId) : undefined}
                  vaultSensitive={sensitiveVaults?.has(item.vaultId) ?? false}
                  copyable={!inTrash}
                  onOpen={() => {
                    setCursor(index);
                    onOpen(item);
                  }}
                  onCopy={() => onCopy(item)}
                  onKeyDown={(e) => onRowKey(e, index, item)}
                />
              )}
            />
          </>
        )}
      </div>
    </section>
  );
}

function Chip({ pressed, onClick, children }: { pressed: boolean; onClick: () => void; children: ReactNode }) {
  return (
    <button
      type="button"
      data-slot="chip"
      aria-pressed={pressed}
      onClick={onClick}
      className={cn(
        // 押せるチップの枠は outline（outline-variant は 3:1 に届かない。#93 のコメント）
        "state-layer h-8 shrink-0 cursor-pointer rounded-sm border border-outline px-3 text-label-large whitespace-nowrap text-on-surface-variant focus-ring transition-shape",
        pressed && "border-transparent bg-secondary-container text-on-secondary-container",
      )}
    >
      {children}
    </button>
  );
}

function ItemRow({
  item,
  index,
  first,
  last,
  active,
  tabbable,
  showVault,
  vaultName,
  vaultSensitive,
  copyable,
  onOpen,
  onCopy,
  onKeyDown,
}: {
  item: ItemEntry;
  index: number;
  first: boolean;
  last: boolean;
  active: boolean;
  /** Tab で一覧に入ったときにフォーカスする行（roving tabindex） */
  tabbable: boolean;
  showVault: boolean;
  vaultName?: string;
  /** 行の Vault が高機密（Vault 名を出すときに印を添える） */
  vaultSensitive: boolean;
  copyable: boolean;
  onOpen: () => void;
  onCopy: () => void;
  onKeyDown: (e: KeyboardEvent<HTMLElement>) => void;
}) {
  const descId = useId();
  const p = item.payload;
  const title = p ? p.title || "（タイトルなし）" : "（復号できません）";
  const sub = p ? itemSubtitle(p) : "";
  const time = formatShortTime(item.server.updated_at);
  const field = p && copyable ? primaryCopyField(p) : null;
  const vaultLabel = vaultName !== undefined && vaultSensitive ? `${vaultName}（高機密）` : vaultName;
  const description = [p && kindLabel(p.kind), sub, vaultLabel, p?.tags.join("、"), `更新 ${time}`]
    .filter(Boolean)
    .join("・");

  return (
    <div className="h-full px-2 pb-0.5">
      <div
        data-row-index={index}
        data-row-active={active || undefined}
        className={cn(
          // M3E の segmented list：行の角は 4、両端の行の外側は 16。選んだ行は secondary-container で角を 16 に
          "group/row flex h-full items-center rounded-xs bg-surface-container-low text-on-surface transition-shape hover:rounded-md",
          first && "rounded-t-lg",
          last && "rounded-b-lg",
          active && "rounded-lg bg-secondary-container text-on-secondary-container",
        )}
      >
        <button
          type="button"
          data-slot="row"
          tabIndex={tabbable ? 0 : -1}
          aria-current={active ? "true" : undefined}
          aria-describedby={descId}
          onClick={onOpen}
          onKeyDown={onKeyDown}
          className={cn(columns.row, "state-layer h-full cursor-pointer rounded-[inherit] text-left focus-ring-inset")}
        >
          <span className={columns.kind} title={p ? kindLabel(p.kind) : undefined}>
            <KindIcon
              kind={p?.kind}
              className="size-5 text-on-surface-variant group-data-row-active/row:text-current"
            />
          </span>
          <span className="flex min-w-0 flex-1 items-baseline gap-3">
            <span className="min-w-0 shrink truncate text-body-large-emphasized">{title}</span>
            {sub && (
              <span
                aria-hidden="true"
                className="min-w-0 shrink-[4] truncate font-mono text-body-small text-on-surface-variant @max-[360px]:hidden"
              >
                {sub}
              </span>
            )}
          </span>
          {showVault && (
            <span
              aria-hidden="true"
              className={cn(columns.vault, "flex items-center gap-1.5 text-body-medium text-on-surface-variant")}
            >
              {vaultSensitive && <SensitiveMark variant="icon" />}
              <span className="min-w-0 truncate">{vaultName}</span>
            </span>
          )}
          <span aria-hidden="true" className={columns.tags}>
            {p && p.tags.length > 0 && <ItemTags tags={p.tags} />}
          </span>
          <span
            aria-hidden="true"
            className={cn(columns.date, "font-mono text-body-small tabular-nums text-on-surface-variant")}
          >
            {time}
          </span>
        </button>
        <span id={descId} className="sr-only">
          {description}
        </span>
        {field ? (
          <Button
            variant="ghost"
            size="icon-sm"
            tabIndex={-1}
            aria-label={`${field.name || "値"}をコピー（${title}）`}
            aria-keyshortcuts="C"
            onClick={onCopy}
            className="mr-1 opacity-0 group-focus-within/row:opacity-100 group-hover/row:opacity-100 group-data-row-active/row:opacity-100 max-[700px]:opacity-100"
          >
            <CopyIcon />
          </Button>
        ) : (
          <span className="w-11 shrink-0" />
        )}
      </div>
    </div>
  );
}

const tagChip = "rounded-sm bg-surface-container-highest px-1.5 py-0.5 text-label-medium text-on-surface-variant";
const tagSegmenter = typeof Intl.Segmenter === "function" ? new Intl.Segmenter() : null;

function tagLabel(tag: string): string {
  if (!tagSegmenter) return tag;
  let count = 0;
  for (const { index } of tagSegmenter.segment(tag)) {
    if (count === 16) return `${tag.slice(0, index)}…`;
    count++;
  }
  return tag;
}

function ItemTags({ tags }: { tags: string[] }) {
  const cell = useRef<HTMLSpanElement>(null);
  const labels = useRef<HTMLSpanElement>(null);
  const counter = useRef<HTMLSpanElement>(null);
  const [overflow, setOverflow] = useState<{ shown: number; offset: number } | null>(null);

  useLayoutEffect(() => {
    const box = cell.current;
    const strip = labels.current;
    const probe = counter.current;
    if (!box || !strip || !probe) return;
    const measure = () => {
      const width = box.getBoundingClientRect().width;
      const { width: fullWidth, left } = strip.getBoundingClientRect();
      if (width === 0 || fullWidth <= width) {
        setOverflow(null);
        return;
      }

      // 件数欄は最大桁数で測る。次のチップの位置に置けば、チップと同じ間隔を保てる。
      const available = width - probe.getBoundingClientRect().width;
      let shown = 0;
      let offset = 0;
      for (let i = 1; i < strip.children.length; i++) {
        const start = strip.children[i]!.getBoundingClientRect().left - left;
        if (start > available) break;
        offset = start;
        shown = i;
      }
      setOverflow({ shown, offset });
    };
    measure();
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(measure);
    observer.observe(box);
    observer.observe(strip);
    observer.observe(probe);
    return () => observer.disconnect();
  }, [tags]);

  const badge = cn(tagChip, "font-mono tabular-nums");
  return (
    <span ref={cell} className="relative block overflow-hidden">
      <span ref={labels} className="flex w-max gap-1">
        {tags.map((tag, index) => (
          <span
            key={index}
            title={tag}
            className={cn(tagChip, "max-w-28 truncate", overflow && index >= overflow.shown && "invisible")}
          >
            {tagLabel(tag)}
          </span>
        ))}
      </span>
      <span ref={counter} className={cn(badge, "invisible absolute top-0 left-0")}>
        +{tags.length}
      </span>
      {overflow && (
        <span
          className={cn(badge, "absolute top-0")}
          style={{ left: overflow.offset }}
          title={tags.slice(overflow.shown).join("\n")}
        >
          +{tags.length - overflow.shown}
        </span>
      )}
    </span>
  );
}
