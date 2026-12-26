import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { formatTime } from "../lib/format";
import { groupCode, totpCode } from "../lib/totp";
import { linkableUrl } from "../lib/url";
import { useNowEverySecond } from "../lib/useNow";
import type { ItemEntry } from "../vault/session";
import { FIELD_TYPES, isSecretField, kindLabel, type Field, type ItemPayload } from "../vault/types";
import { CoverGrip, VaultBackdrop, vaultMaterialStyle } from "../brand";
import { CopyButton } from "./CopyButton";
import {
  BackIcon,
  CloseIcon,
  EyeIcon,
  EyeOffIcon,
  PencilIcon,
  RestoreIcon,
  TrashIcon,
} from "./icons";

const MASK = "••••••••";

/**
 * 詳細のペインの上のバー。700px 未満では左に［戻る］（一覧へ）、700px 以上では右に［閉じる］を置く。
 * `data-detail-back` の付いたボタンには、1 ペインの幅で詳細を開いたときに外枠がフォーカスを移す。
 */
export function PaneTopBar({
  onBack,
  backLabel = "戻る",
  backAlways = false,
  title,
  children,
  onClose,
  autoFocusBack = false,
}: {
  onBack: () => void;
  /** 開いたときに［戻る］へフォーカスを移す（押したボタンが消える画面の切り替えで、フォーカスを落とさない） */
  autoFocusBack?: boolean;
  backLabel?: string;
  /** どの幅でも［戻る］を出す（履歴から詳細へ戻るとき） */
  backAlways?: boolean;
  title?: ReactNode;
  children?: ReactNode;
  /** 700px 以上で出す［閉じる］ */
  onClose?: () => void;
}) {
  const backRef = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (autoFocusBack) backRef.current?.focus();
  }, [autoFocusBack]);
  return (
    <div className="sticky top-0 z-10 flex h-16 shrink-0 items-center gap-1 bg-surface px-3">
      <Button
        variant="ghost"
        size="icon"
        ref={backRef}
        aria-label={backLabel}
        data-detail-back
        className={cn(!backAlways && "min-[700px]:hidden")}
        onClick={onBack}
      >
        <BackIcon />
      </Button>
      {title && <span className="min-w-0 truncate px-1 text-[20px] font-bold">{title}</span>}
      <span className="flex-1" />
      {children}
      {onClose && (
        <Button
          variant="ghost"
          size="icon"
          aria-label="閉じる"
          data-detail-close
          aria-keyshortcuts="Escape"
          className="max-[700px]:hidden"
          onClick={onClose}
        >
          <CloseIcon />
        </Button>
      )}
    </div>
  );
}

export function ItemDetail({
  item,
  vaultName,
  onEdit,
  onHistory,
  onTrash,
  onRestore,
  onPurge,
  onClose,
}: {
  item: ItemEntry;
  vaultName: string;
  onEdit: () => void;
  onHistory: () => void;
  onTrash: () => Promise<unknown> | void;
  onRestore: () => Promise<unknown> | void;
  onPurge: () => Promise<unknown> | void;
  /** 詳細を閉じて一覧へ戻る */
  onClose: () => void;
}) {
  const titleId = useId();
  const toolsRef = useRef<HTMLDivElement>(null);
  const [scrolled, setScrolled] = useState(false);
  // 詳細がスクロールされたら、操作のバーに見出しと同じ素材の背景を出す
  useEffect(() => {
    const scroller = (() => {
      for (let p = toolsRef.current?.parentElement ?? null; p; p = p.parentElement) {
        const overflow = getComputedStyle(p).overflowY;
        if (overflow === "auto" || overflow === "scroll") return p;
      }
      return null;
    })();
    if (!scroller) return;
    const update = () => setScrolled(scroller.scrollTop > 0);
    update();
    scroller.addEventListener("scroll", update, { passive: true });
    return () => scroller.removeEventListener("scroll", update);
  }, []);
  // 削除・復元・完全に削除を送っているあいだは、上のバーの操作を押せなくする（二度押しで同じ版を基に 2 回送らない）
  const [busy, setBusy] = useState(false);
  // disabled にするとフォーカスが落ちるので、aria-disabled にして、送っているあいだの押下は何もしない
  const act = (action: () => Promise<unknown> | void) => async () => {
    if (busy) return;
    setBusy(true);
    try {
      await action();
    } finally {
      setBusy(false);
    }
  };
  const deleted = item.server.deleted_at !== null;
  const payload = item.payload;
  const host = payload ? itemHost(payload) : null;
  const disabled = "aria-disabled:cursor-default aria-disabled:opacity-45";
  // 復号できないアイテムも、削除・復元・完全削除は ID と版で行えるので、操作は出す。
  return (
    <article className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <div
        ref={toolsRef}
        className="detail-tools-bar"
        data-scrolled={scrolled || undefined}
        style={vaultMaterialStyle(item.vaultId)}
      >
        <div className="detail-tools">
          <Button
            variant="ghost"
            size="icon"
            aria-label="戻る"
            data-detail-back
            className="min-[700px]:hidden"
            onClick={onClose}
          >
            <BackIcon />
          </Button>
          <span className="flex-1" />
          {deleted ? (
            <>
              <Button
                variant="tonal"
                data-detail-primary
                aria-disabled={busy || undefined}
                className={disabled}
                onClick={act(onRestore)}
              >
                <RestoreIcon data-icon="inline-start" />
                復元
              </Button>
              <Button variant="text" aria-disabled={busy || undefined} className={disabled} onClick={act(onPurge)}>
                完全に削除
              </Button>
            </>
          ) : (
            <>
              {payload && (
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="編集"
                  title="編集"
                  data-detail-primary
                  aria-disabled={busy || undefined}
                  className={disabled}
                  onClick={() => !busy && onEdit()}
                >
                  <PencilIcon />
                </Button>
              )}
              <Button
                variant="ghost"
                size="icon"
                aria-label="削除"
                title="削除"
                aria-disabled={busy || undefined}
                className={disabled}
                onClick={act(onTrash)}
              >
                <TrashIcon />
              </Button>
            </>
          )}
          <Button
            variant="ghost"
            size="icon"
            aria-label="閉じる"
            title="閉じる"
            data-detail-close
            aria-keyshortcuts="Escape"
            className="max-[700px]:hidden"
            onClick={onClose}
          >
            <CloseIcon />
          </Button>
        </div>
      </div>
      <header className="detail-head" style={vaultMaterialStyle(item.vaultId)}>
        <VaultBackdrop vaultId={item.vaultId} />
        <h2 id={titleId} className="detail-title">
          {payload ? payload.title || "（タイトルなし）" : "（復号できません）"}
        </h2>
        {payload && <p className="detail-sub">{host ?? kindLabel(payload.kind)}</p>}
      </header>

      {deleted && item.server.deleted_at !== null && (
        <Alert variant="default" role="status" className="mx-4 mt-4 w-auto py-3 @min-[560px]:mx-10">
          ゴミ箱 · {formatTime(item.server.deleted_at)}
        </Alert>
      )}
      {/* アイテムや版が変わったら作り直し、表示中の秘密の値を伏せた状態に戻す */}
      {payload ? (
        <PayloadView key={`${item.vaultId}/${item.id}/${item.server.version}`} payload={payload} otp>
          {!deleted && (
            <div className="value-row">
              <dt>履歴</dt>
              <dd className="flex flex-wrap items-center gap-x-7 gap-y-1 text-[14px] tabular-nums">
                <span>
                  <b className="mr-2">{formatDate(item.server.updated_at)}</b>現在
                </span>
                <button
                  type="button"
                  data-detail-history
                  aria-label="履歴"
                  aria-disabled={busy || undefined}
                  className={cn(
                    "h-10 cursor-pointer underline decoration-(--brand-well) underline-offset-[5px] hover:decoration-current",
                    disabled,
                  )}
                  onClick={() => !busy && onHistory()}
                >
                  以前のバージョン
                </button>
              </dd>
            </div>
          )}
        </PayloadView>
      ) : (
        <Alert variant="destructive" className="mx-4 mt-4 w-auto py-3 @min-[560px]:mx-10">
          このアイテムは復号できません。
        </Alert>
      )}
      <footer className="mt-auto flex flex-wrap gap-x-8 gap-y-1 px-6 pt-6 pb-7 text-[12px] text-on-surface-variant @min-[560px]:px-10">
        {payload && host !== null && <span>{kindLabel(payload.kind)}</span>}
        <span>{vaultName}</span>
        <span className="tabular-nums">更新 {formatTime(item.server.updated_at)}</span>
        <span className="tabular-nums">作成 {formatTime(item.server.created_at)}</span>
      </footer>
    </article>
  );
}

function formatDate(ms: number): string {
  const d = new Date(ms);
  const pad = (v: number) => String(v).padStart(2, "0");
  return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())}`;
}

/** 見出しの下に出すホスト名（最初の、リンクにできる URL のもの）。 */
function itemHost(payload: ItemPayload): string | null {
  for (const field of payload.sections.flatMap((s) => s.fields)) {
    if (field.type !== "url" || isSecretField(field)) continue;
    const href = linkableUrl(field.value);
    if (href !== null) return new URL(href).host;
  }
  return null;
}

/**
 * アイテムの中身（セクション・フィールド・タグ・メモ）。詳細と履歴の版で使う。
 * `otp` のときは、ワンタイムパスワードのフィールドに今のコードを出す（履歴の版では出さない）。
 */
export function PayloadView({
  payload,
  otp = false,
  children,
}: {
  payload: ItemPayload;
  otp?: boolean;
  /** 最後に足す行（詳細の［履歴］） */
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-col px-6 pt-5 pb-2 @min-[560px]:pr-7 @min-[560px]:pl-10">
      {payload.sections.map((section, si) => (
        // セクションはランドマーク（region）にせず、名前のあるまとまり（group）にする
        <div key={si} role="group" aria-label={section.name || undefined}>
          {section.name && <h3 className="pt-4 text-[14px] font-bold">{section.name}</h3>}
          <dl>
            {section.fields.map((field, fi) => (
              <FieldRow key={fi} field={field} otp={otp} />
            ))}
          </dl>
        </div>
      ))}
      {(payload.notes || payload.tags.length > 0 || children) && (
        <dl>
          {payload.notes && (
            <div className="value-row">
              <dt>メモ</dt>
              <dd className="py-2 text-[14px] whitespace-pre-wrap [overflow-wrap:anywhere]">{payload.notes}</dd>
            </div>
          )}
          {payload.tags.length > 0 && (
            <div className="value-row">
              <dt>タグ</dt>
              <dd>
                <ul className="flex flex-wrap gap-1.5" aria-label="タグ">
                  {payload.tags.map((tag) => (
                    <li
                      key={tag}
                      className="rounded-xs px-2 py-1 text-[13px] leading-tight shadow-[inset_0_0_0_1px_var(--brand-line)] [overflow-wrap:anywhere]"
                    >
                      {tag}
                    </li>
                  ))}
                </ul>
              </dd>
            </div>
          )}
          {children}
        </dl>
      )}
    </div>
  );
}

function typeLabel(field: Field): string {
  return FIELD_TYPES.find((t) => t.value === field.type)?.label ?? field.type;
}

/**
 * 1 つのフィールド：名前・値・［コピー］。秘密の型は値に蓋をし、蓋の［表示］を押したときだけ値を画面の文字にする。
 * 蓋を開いても取っ手が残り、もう一度押すと閉じる。値は属性（title・aria-label・data-*）には入れない。
 */
export function FieldRow({ field, otp = false }: { field: Field; otp?: boolean }) {
  if (otp && field.type === "totp") return <TotpFieldRow field={field} />;
  return <PlainFieldRow field={field} />;
}

function PlainFieldRow({ field }: { field: Field }) {
  const secret = isSecretField(field);
  const [revealed, setRevealed] = useState(false);
  const name = field.name || typeLabel(field);
  const block = field.type === "multiline" || field.type === "ssh_key";
  // http・https のときだけリンクにする（ほかのスキームは文字で出す、#221）。
  const href = field.type === "url" && !secret ? linkableUrl(field.value) : null;
  return (
    <div className="value-row">
      <dt>{name}</dt>
      <dd className="min-w-0">
        {secret ? (
          <SecretBox name={name} value={field.value} block={block} revealed={revealed} onToggle={() => setRevealed((r) => !r)} />
        ) : href !== null ? (
          <a
            href={href}
            target="_blank"
            rel="noreferrer noopener"
            className="text-[16px] underline underline-offset-4 [overflow-wrap:anywhere]"
          >
            {field.value}
          </a>
        ) : block ? (
          <pre className="max-h-48 overflow-auto py-2 font-mono text-[14px] whitespace-pre-wrap [overflow-wrap:anywhere]">
            {field.value}
          </pre>
        ) : (
          <span className="value-text">{field.value}</span>
        )}
      </dd>
      <dd className="flex items-center">
        <CopyButton icon value={field.value} label={`${name}をコピー`} />
      </dd>
    </div>
  );
}

function SecretBox({
  name,
  value,
  block,
  revealed,
  onToggle,
}: {
  name: string;
  value: string;
  block: boolean;
  revealed: boolean;
  onToggle: () => void;
}) {
  return (
    <div
      className="secret-box"
      data-short={(revealed && value.length <= 20) || undefined}
      data-long={(revealed && (block || value.length > 32)) || undefined}
    >
      {revealed &&
        (block ? <pre className="max-h-48 overflow-auto font-[inherit] whitespace-pre-wrap">{value}</pre> : <span>{value}</span>)}
      <button
        type="button"
        className="brand-lift brand-cover secret-cover"
        data-open={revealed || undefined}
        aria-label={revealed ? `${name}を非表示` : `${name}を表示`}
        onClick={onToggle}
      >
        <CoverGrip />
        <span className="brand-carved">表示</span>
      </button>
    </div>
  );
}

/**
 * ワンタイムパスワードのフィールド：今のコードと残りの秒数を出し、右の［コピー］でコードをコピーする。
 * コードの下にセットアップキーを伏せ字で出す。表示とコピーは別のボタンで、伏せたままでもコピーできる。
 * 値を読めなければ、理由の文（値を含まない）を出す。セットアップキーとコードは属性に入れない。
 */
function TotpFieldRow({ field }: { field: Field }) {
  const [revealed, setRevealed] = useState(false);
  const now = useNowEverySecond();
  const totp = totpCode(field.value, now);
  const name = field.name || typeLabel(field);
  return (
    <div className="value-row min-h-[140px]!">
      <dt>{name}</dt>
      <dd className="flex min-w-0 flex-col gap-2">
        {totp.ok ? (
          <span className="flex flex-wrap items-end gap-x-4 gap-y-2 pt-3">
            <span className="block">
              <span className="otp-code block">{groupCode(totp.code)}</span>
              <Ticks remaining={totp.remaining} period={totp.period} />
            </span>
            <span className="text-[14px] leading-none text-on-surface-variant tabular-nums" aria-hidden="true">
              <b className="mr-[3px] text-on-surface">{totp.remaining}</b>秒
            </span>
            <span className="sr-only">残り {totp.remaining} 秒</span>
          </span>
        ) : (
          <span className="text-body-medium text-error">{totp.reason}</span>
        )}
        <span className="flex min-w-0 flex-wrap items-center gap-x-1">
          <span className="mr-2 shrink-0 text-body-small text-on-surface-variant">セットアップキー</span>
          {revealed ? (
            <span className="min-w-0 font-mono text-body-small text-on-surface-variant [overflow-wrap:anywhere]">
              {field.value}
            </span>
          ) : (
            <span className="font-mono text-body-small tracking-[0.12em] text-on-surface-variant">{MASK}</span>
          )}
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={revealed ? `${name}のセットアップキーを非表示` : `${name}のセットアップキーを表示`}
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? <EyeOffIcon /> : <EyeIcon />}
          </Button>
          <CopyButton icon value={field.value} label={`${name}のセットアップキーをコピー`} />
        </span>
      </dd>
      <dd className="flex items-center gap-0.5">
        {totp.ok && <CopyButton icon value={totp.code} label={`${name}をコピー`} />}
      </dd>
    </div>
  );
}

/** 残り時間の目盛り。1 本が 1 秒（間隔が 30 秒より長いときは、30 本に割り当てる）。 */
function Ticks({ remaining, period }: { remaining: number; period: number }) {
  const count = Math.max(1, Math.min(30, period));
  const on = Math.ceil((remaining / period) * count);
  return (
    <span aria-hidden="true" className="otp-ticks">
      {Array.from({ length: count }, (_, i) => (
        <i key={i} data-on={i < on || undefined} />
      ))}
    </span>
  );
}
