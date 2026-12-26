import { useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { isEditable } from "../../lib/dom";
import { useMediaQuery } from "../../lib/useMediaQuery";
import type { ItemEntry } from "../../vault/session";
import { ITEM_KINDS, kindLabel } from "../../vault/types";
import { VaultMark, vaultMaterialStyle } from "../../brand";
import { ChevronDownIcon, CopyIcon, ImportIcon, MenuIcon, PlusIcon, SearchIcon, SyncIcon } from "../icons";
import { ONE_PANE_QUERY, useShellNav } from "../shell/AppShell";
import { VirtualList } from "../VirtualList";
import { SensitiveMark } from "../SensitiveMark";
import { formatShortTime, itemSubtitle, primaryCopyField } from "./itemSummary";

/** 一覧の行の高さ。種類の見出しも同じ高さの行にする。1 ペインの幅では、指で押しやすい高さにする。 */
const ROW_PITCH = 34;
const ROW_PITCH_TOUCH = 48;

const columns = {
  row: "flex min-w-0 flex-1 items-center gap-3 px-3",
  vault: "w-36 shrink-0 @max-[899px]:hidden",
  tags: "w-44 shrink-0 @max-[899px]:hidden",
  date: "w-20 shrink-0 text-right @max-[899px]:hidden",
};

/** 一覧の行：種類の見出しか、アイテム（`index` は見出しを数えない番号） */
type Row = { kind: "heading"; label: string } | { kind: "item"; item: ItemEntry; index: number };

const isHeading = (row: Row) => row.kind === "heading";

/** 種類ごとにまとめる。種類は決まった順、知らない種類はその後ろ、復号できないアイテムは最後。中の順は変えない。 */
function groupByKind(items: ItemEntry[]): { label: string; items: ItemEntry[] }[] {
  const groups = new Map<string, ItemEntry[]>(ITEM_KINDS.map((k) => [k.label, []]));
  const unreadable: ItemEntry[] = [];
  for (const item of items) {
    if (!item.payload) {
      unreadable.push(item);
      continue;
    }
    const label = kindLabel(item.payload.kind) || "その他";
    const group = groups.get(label);
    if (group) group.push(item);
    else groups.set(label, [item]);
  }
  return [...groups, ["復号できないアイテム", unreadable] as const]
    .filter(([, list]) => list.length > 0)
    .map(([label, list]) => ({ label, items: list }));
}

/**
 * アイテムの一覧のペイン。上に選んでいる Vault（名前・ID・操作）と、検索・追加・インポート・同期、
 * その下に種類ごとの見出しと 1 行 1 件のリストを置く。
 *
 * キーボード：`/` で検索へ、検索で ↓ を押すと一覧へ、一覧で ↑↓ で行を移り、Enter で開き、C で主なフィールドをコピーする。
 * 検索の Esc は検索語を消す。詳細を閉じる Esc は VaultScreen が扱う。
 */
export function ItemListPane({
  title,
  header,
  items: given,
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
  /** 高機密の Vault の ID（行の Vault 名に添える） */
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
  const groups = useMemo(() => groupByKind(given), [given]);
  const items = useMemo(() => groups.flatMap((g) => g.items), [groups]);
  const rows = useMemo(() => {
    let index = 0;
    return groups.flatMap<Row>((g) => [
      { kind: "heading", label: g.label },
      ...g.items.map((item): Row => ({ kind: "item", item, index: index++ })),
    ]);
  }, [groups]);
  /** アイテムの番号から、見出しを含めた行の番号へ */
  const rowOf = (index: number) => rows.findIndex((row) => row.kind === "item" && row.index === index);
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
    // 先頭のアイテムへは、その上の見出しも見えるところまで戻す
    setScrollRequest((r) => ({ index: next === 0 ? 0 : rowOf(next), seq: (r?.seq ?? 0) + 1 }));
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
    <section className="@container flex h-full min-h-0 flex-col pt-6 max-[1099px]:pt-3" aria-label="アイテム">
      <Button
        variant="ghost"
        className="mb-2 ml-1 max-w-[calc(100%-1rem)] self-start px-3 text-[14px] text-on-surface min-[1100px]:hidden"
        aria-label={`Vault を切り替え（${title}）`}
        aria-haspopup="dialog"
        aria-expanded={navOpen}
        aria-controls={navId}
        onClick={(e) => openNav(e.currentTarget)}
      >
        <MenuIcon />
        <span className="truncate">{header ? "Vault" : title}</span>
        <ChevronDownIcon data-icon="inline-end" />
      </Button>

      {header || (
        <h1 className="truncate px-4 text-[28px] leading-[1.2] font-bold tracking-[0.01em] max-[1099px]:sr-only">
          {title}
        </h1>
      )}

      <div className="mt-[22px] mb-2.5 flex flex-wrap items-center gap-1 pr-5 pl-4 max-[1099px]:mt-3">
        <label className="find-box mr-0.5 max-w-[560px] flex-1">
          <SearchIcon className="size-[18px] shrink-0" />
          <input
            ref={searchRef}
            type="search"
            data-slot="search-input"
            placeholder="アイテムを検索"
            aria-label="アイテムを検索"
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
          />
          <kbd aria-hidden="true" className="font-mono text-[12px] font-medium max-[700px]:hidden">
            /
          </kbd>
        </label>
        {onNew && (
          <Button
            variant="ghost"
            size="icon"
            className="text-on-surface"
            aria-label="アイテムを追加"
            title="アイテムを追加"
            onClick={onNew}
          >
            <PlusIcon />
          </Button>
        )}
        {onImport && (
          <Button variant="ghost" size="icon" aria-label="インポート" title="インポート" onClick={onImport}>
            <ImportIcon />
          </Button>
        )}
        <Button variant="ghost" size="icon" aria-label="同期" title="同期" disabled={syncing} onClick={onSync}>
          <SyncIcon className={cn(syncing && "animate-spin")} />
        </Button>
      </div>

      {!inTrash && tags.length > 0 && (
        <div
          role="group"
          aria-label="タグでフィルター"
          className="flex shrink-0 gap-1.5 overflow-x-auto px-4 py-1 [scrollbar-width:none] min-[1100px]:hidden"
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

      <div ref={listRef} className="flex min-h-0 flex-1 flex-col">
        {items.length === 0 ? (
          query.trim() === "" && onImport ? (
            <div className="flex flex-col items-start gap-4 px-7 py-6">
              <p className="text-body-medium text-on-surface-variant">アイテムはありません</p>
              <Button onClick={onImport}>
                <ImportIcon data-icon="inline-start" />
                インポート
              </Button>
            </div>
          ) : (
            <p className="px-7 py-6 text-body-medium text-on-surface-variant">
              {query.trim() !== "" ? "一致するアイテムがありません" : "アイテムはありません"}
            </p>
          )
        ) : (
          <>
            <div
              role="group"
              aria-label="列の見出し"
              className="shrink-0 pr-5 pl-4 @max-[899px]:hidden"
            >
              <div className="flex items-center py-1 text-[12px] text-on-surface-variant">
                <div className={columns.row}>
                  <span className="min-w-0 flex-1">タイトル</span>
                  {showVault && <span className={columns.vault}>Vault</span>}
                  <span className={columns.tags}>タグ</span>
                  <span className={columns.date}>更新日</span>
                </div>
                <span className="w-10 shrink-0" />
              </div>
            </div>
            <VirtualList
              label={title}
              className="relative min-h-0 flex-1 overflow-y-auto pb-6 [scrollbar-width:none]"
              items={rows}
              rowHeight={pitch}
              getKey={(row) => (row.kind === "heading" ? `#${row.label}` : keyOf(row.item))}
              isHeading={isHeading}
              scrollRequest={scrollRequest}
              pinIndex={rowOf(current)}
              renderRow={(row) =>
                row.kind === "heading" ? (
                  <h2 className="flex h-full items-end px-7 pb-1 text-[12px] leading-[1.6] font-bold text-on-surface-variant">
                    {row.label}
                  </h2>
                ) : (
                  <ItemRow
                    item={row.item}
                    index={row.index}
                    active={keyOf(row.item) === activeKey}
                    tabbable={row.index === current}
                    showVault={showVault}
                    vaultName={showVault ? vaultNames.get(row.item.vaultId) : undefined}
                    vaultSensitive={sensitiveVaults?.has(row.item.vaultId) ?? false}
                    copyable={!inTrash}
                    onOpen={() => {
                      setCursor(row.index);
                      onOpen(row.item);
                    }}
                    onCopy={() => onCopy(row.item)}
                    onKeyDown={(e) => onRowKey(e, row.index, row.item)}
                  />
                )
              }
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
        "h-8 shrink-0 cursor-pointer rounded-[7px] px-3 text-[13px] whitespace-nowrap focus-visible:outline-offset-1!",
        pressed
          ? "bg-(--brand-button) font-bold text-(--brand-on-button)"
          : "text-on-surface shadow-[inset_0_0_0_1px_var(--brand-field-line)]",
      )}
    >
      {children}
    </button>
  );
}

function ItemRow({
  item,
  index,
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
  active: boolean;
  /** Tab で一覧に入ったときにフォーカスする行（roving tabindex） */
  tabbable: boolean;
  showVault: boolean;
  vaultName?: string;
  /** 行の Vault が高機密（Vault 名を出すときに添える） */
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
    <div className="h-full pr-5 pl-4">
      <div
        data-row-index={index}
        data-row-active={active || undefined}
        className={cn("item-row group/row", active && "brand-lift")}
        style={active ? vaultMaterialStyle(item.vaultId) : undefined}
      >
        <button
          type="button"
          data-slot="row"
          tabIndex={tabbable ? 0 : -1}
          aria-current={active ? "true" : undefined}
          aria-describedby={descId}
          onClick={onOpen}
          onKeyDown={onKeyDown}
          className={cn(
            columns.row,
            "h-full cursor-pointer rounded-[inherit] text-left focus-visible:-outline-offset-2!",
          )}
        >
          {showVault && <VaultMark vaultId={item.vaultId} size={20} />}
          <span className="flex min-w-0 flex-1 items-baseline gap-3">
            <span className="min-w-0 shrink truncate text-[14px] font-bold">{title}</span>
            {sub && (
              <span aria-hidden="true" className="item-sub ml-auto min-w-0 shrink-[4] truncate @min-[900px]:ml-0">
                {sub}
              </span>
            )}
          </span>
          {showVault && (
            <span aria-hidden="true" className={cn(columns.vault, "item-sub truncate")}>
              {vaultName}
              {vaultSensitive && <SensitiveMark className="ml-1.5 text-current" />}
            </span>
          )}
          <span aria-hidden="true" className={columns.tags}>
            {p && p.tags.length > 0 && <ItemTags tags={p.tags} />}
          </span>
          <span aria-hidden="true" className={cn(columns.date, "item-sub tabular-nums")}>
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
            className="hidden h-full text-current group-focus-within/row:inline-flex group-hover/row:inline-flex max-[700px]:inline-flex @min-[900px]:inline-flex"
          >
            <CopyIcon />
          </Button>
        ) : (
          <span className="w-10 shrink-0 @max-[899px]:hidden" />
        )}
      </div>
    </div>
  );
}

const tagChip = "rounded-xs bg-surface-container-highest px-1.5 py-1 text-[12px] leading-none text-on-surface-variant";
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
