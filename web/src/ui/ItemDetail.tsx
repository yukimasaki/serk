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
import { CopyButton } from "./CopyButton";
import {
  BackIcon,
  CloseIcon,
  EyeIcon,
  EyeOffIcon,
  HistoryIcon,
  KindIcon,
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
    <div className="sticky top-0 z-10 flex h-14 shrink-0 items-center gap-1 bg-surface px-2 min-[700px]:px-3">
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
      {title && <span className="min-w-0 truncate px-1 text-title-medium">{title}</span>}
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
  // 復号できないアイテムも、削除・復元・完全削除は ID と版で行えるので、操作は出す。
  return (
    <article className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <PaneTopBar onBack={onClose} onClose={onClose}>
        {deleted ? (
          <>
            <Button
              variant="tonal"
              data-detail-primary
              aria-disabled={busy || undefined}
              className="aria-disabled:cursor-default aria-disabled:opacity-38"
              onClick={act(onRestore)}
            >
              <RestoreIcon data-icon="inline-start" />
              復元
            </Button>
            <Button
              variant="text"
              aria-disabled={busy || undefined}
              className="text-error aria-disabled:cursor-default aria-disabled:opacity-38"
              onClick={act(onPurge)}
            >
              完全に削除
            </Button>
          </>
        ) : (
          <>
            {payload && (
              <>
                <Button
                  variant="tonal"
                  data-detail-primary
                  aria-disabled={busy || undefined}
                  className="aria-disabled:cursor-default aria-disabled:opacity-38"
                  onClick={() => !busy && onEdit()}
                >
                  <PencilIcon data-icon="inline-start" />
                  編集
                </Button>
                <Button
                  variant="ghost"
                  size="icon"
                  aria-label="履歴"
                  data-detail-history
                  aria-disabled={busy || undefined}
                  className="aria-disabled:cursor-default aria-disabled:opacity-38"
                  onClick={() => !busy && onHistory()}
                >
                  <HistoryIcon />
                </Button>
              </>
            )}
            <Button
              variant="ghost"
              size="icon"
              aria-label="削除"
              aria-disabled={busy || undefined}
              className="aria-disabled:cursor-default aria-disabled:opacity-38"
              onClick={act(onTrash)}
            >
              <TrashIcon />
            </Button>
          </>
        )}
      </PaneTopBar>

      <header className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-4 px-4 pt-1 pb-3 @min-[480px]:px-6">
        <span className="grid size-12 place-items-center rounded-lg bg-secondary-container text-on-secondary-container [&_svg]:size-6">
          <KindIcon kind={payload?.kind} />
        </span>
        <div className="min-w-0">
          <h2 id={titleId} className="text-title-large [overflow-wrap:anywhere]">
            {payload ? payload.title || "（タイトルなし）" : "（復号できません）"}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-body-medium text-on-surface-variant">
            <span>
              {payload ? `${kindLabel(payload.kind)} · ` : ""}
              {vaultName}
            </span>
            {payload?.tags.map((tag) => (
              <span key={tag} aria-hidden="true" className="rounded-sm bg-surface-container-highest px-2 text-label-medium">
                {tag}
              </span>
            ))}
          </div>
        </div>
      </header>

      {deleted && item.server.deleted_at !== null && (
        <Alert variant="default" role="status" className="mx-4 w-auto py-3 @min-[480px]:mx-6">
          ゴミ箱 · {formatTime(item.server.deleted_at)}
        </Alert>
      )}
      {/* アイテムや版が変わったら作り直し、表示中の秘密の値を伏せ字に戻す */}
      {payload ? (
        <PayloadView key={`${item.vaultId}/${item.id}/${item.server.version}`} payload={payload} otp />
      ) : (
        <Alert variant="destructive" className="mx-4 w-auto py-3 @min-[480px]:mx-6">
          このアイテムは復号できません。
        </Alert>
      )}
      <footer className="flex flex-wrap gap-x-4 gap-y-1 px-4 pt-4 pb-8 text-body-small text-on-surface-variant @min-[480px]:px-6">
        <span>
          更新 <span className="font-mono tabular-nums">{formatTime(item.server.updated_at)}</span>
        </span>
        <span>
          作成 <span className="font-mono tabular-nums">{formatTime(item.server.created_at)}</span>
        </span>
      </footer>
    </article>
  );
}

/**
 * アイテムの中身（セクション・フィールド・タグ・メモ）。詳細と履歴の版で使う。
 * `otp` のときは、ワンタイムパスワードのフィールドに今のコードを出す（履歴の版では出さない）。
 */
export function PayloadView({
  payload,
  showTags = false,
  otp = false,
}: {
  payload: ItemPayload;
  showTags?: boolean;
  otp?: boolean;
}) {
  return (
    <div className="flex flex-col px-2 pb-2 @min-[480px]:px-4">
      {payload.sections.map((section, si) => (
        // セクションはランドマーク（region）にせず、名前のあるまとまり（group）にする
        <div key={si} role="group" aria-label={section.name || undefined} className="pt-2">
          {section.name && <h3 className="px-2 pt-3 pb-1 text-title-small text-on-surface-variant">{section.name}</h3>}
          <dl className="flex flex-col">
            {section.fields.map((field, fi) => (
              <FieldRow key={fi} field={field} otp={otp} />
            ))}
          </dl>
        </div>
      ))}
      {showTags && payload.tags.length > 0 && (
        <ul className="flex flex-wrap gap-1 px-2 pt-3" aria-label="タグ">
          {payload.tags.map((tag) => (
            <li key={tag} className="rounded-sm bg-surface-container-highest px-2 text-label-medium text-on-surface-variant">
              {tag}
            </li>
          ))}
        </ul>
      )}
      {!showTags && payload.tags.length > 0 && (
        // 詳細では見出しの下にタグを並べる。ここは支援技術のための一覧（見た目は見出しの下と同じ内容）
        <ul className="sr-only" aria-label="タグ">
          {payload.tags.map((tag) => (
            <li key={tag}>{tag}</li>
          ))}
        </ul>
      )}
      {payload.notes && (
        <section className="px-2 pt-4">
          <h3 className="pb-1 text-title-small text-on-surface-variant">メモ</h3>
          <p className="text-body-medium whitespace-pre-wrap [overflow-wrap:anywhere]">{payload.notes}</p>
        </section>
      )}
    </div>
  );
}

function typeLabel(field: Field): string {
  return FIELD_TYPES.find((t) => t.value === field.type)?.label ?? field.type;
}

/**
 * 1 つのフィールド：名前・値・操作（表示と非表示・コピー）。秘密の型は伏せ字で出し、［表示］を押したときだけ
 * 値を画面の文字にする。値は属性（title・aria-label・data-*）には入れない。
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
  const masked = secret && !revealed;
  // http・https のときだけリンクにする（ほかのスキームは文字で出す、#221）。
  const href = field.type === "url" && !secret ? linkableUrl(field.value) : null;
  return (
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 rounded-sm px-2 py-1.5 hover:bg-surface-container-low @min-[480px]:grid-cols-[8rem_minmax(0,1fr)_auto] @min-[480px]:min-h-11">
      <dt className="col-span-full text-body-small text-on-surface-variant @min-[480px]:col-span-1 @min-[480px]:text-body-medium">
        {name}
      </dt>
      <dd className="min-w-0">
        {masked ? (
          <span className="font-mono text-body-medium tracking-[0.12em] text-on-surface-variant">{MASK}</span>
        ) : href !== null ? (
          <a
            href={href}
            target="_blank"
            rel="noreferrer noopener"
            className="text-body-medium text-primary underline-offset-4 [overflow-wrap:anywhere] hover:underline"
          >
            {field.value}
          </a>
        ) : block ? (
          <pre className="max-h-48 overflow-auto font-mono text-body-medium whitespace-pre-wrap [overflow-wrap:anywhere]">
            {field.value}
          </pre>
        ) : (
          <span className="font-mono text-body-medium [overflow-wrap:anywhere]">{field.value}</span>
        )}
      </dd>
      <dd className="flex items-center gap-0.5">
        {secret && (
          <Button
            variant="ghost"
            size="icon-sm"
            aria-label={revealed ? `${name}を非表示` : `${name}を表示`}
            onClick={() => setRevealed((r) => !r)}
          >
            {revealed ? <EyeOffIcon /> : <EyeIcon />}
          </Button>
        )}
        <CopyButton icon value={field.value} label={`${name}をコピー`} />
      </dd>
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
    <div className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-3 rounded-sm px-2 py-1.5 hover:bg-surface-container-low @min-[480px]:grid-cols-[8rem_minmax(0,1fr)_auto] @min-[480px]:min-h-11">
      <dt className="col-span-full text-body-small text-on-surface-variant @min-[480px]:col-span-1 @min-[480px]:text-body-medium">
        {name}
      </dt>
      <dd className="flex min-w-0 flex-col gap-0.5">
        {totp.ok ? (
          <span className="flex items-center gap-3">
            <span className="font-mono text-title-medium tracking-[0.08em] tabular-nums">{groupCode(totp.code)}</span>
            <Countdown remaining={totp.remaining} period={totp.period} />
          </span>
        ) : (
          <span className="text-body-medium text-error">{totp.reason}</span>
        )}
        <span className="flex min-w-0 items-center gap-1">
          <span className="shrink-0 text-body-small text-on-surface-variant">セットアップキー</span>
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

/** 残りの秒数の輪と数字。残り 5 秒以下はエラーの色にする。 */
function Countdown({ remaining, period }: { remaining: number; period: number }) {
  const r = 9;
  const length = 2 * Math.PI * r;
  const low = remaining <= 5;
  return (
    <span
      className={cn(
        "relative grid size-7 shrink-0 place-items-center",
        low ? "text-error" : "text-primary",
      )}
    >
      <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false" className="absolute inset-0 size-full -rotate-90">
        <circle cx="12" cy="12" r={r} fill="none" stroke="currentColor" strokeWidth="2" className="opacity-20" />
        <circle
          cx="12"
          cy="12"
          r={r}
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeDasharray={length}
          strokeDashoffset={length * (1 - remaining / period)}
        />
      </svg>
      <span aria-hidden="true" className="text-label-small tabular-nums">
        {remaining}
      </span>
      <span className="sr-only">残り {remaining} 秒</span>
    </span>
  );
}
