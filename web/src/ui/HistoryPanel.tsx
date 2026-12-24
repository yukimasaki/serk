import { useEffect, useId, useState } from "react";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { formatTime } from "../lib/format";
import type { ItemEntry, RevisionEntry, VaultSession } from "../vault/session";
import type { ItemPayload } from "../vault/types";
import { ChevronDownIcon, RestoreIcon } from "./icons";
import { PaneTopBar, PayloadView } from "./ItemDetail";

type State = { kind: "loading" } | { kind: "ready"; revisions: RevisionEntry[] } | { kind: "error" };

/**
 * アイテムの履歴。版を 1 行ずつ並べ、押した版を開いて中身を見せる（ワイヤーフレームの「履歴」）。
 * 開ける版は 1 つだけ。別の版を開くと、表示していた秘密の値は伏せ字に戻る（版ごとに作り直す）。
 */
export function HistoryPanel({
  session,
  item,
  onClose,
  onRestore,
}: {
  session: VaultSession;
  item: ItemEntry;
  /** 履歴を閉じて、アイテムの詳細に戻る */
  onClose: () => void;
  /** `baseVersion` は履歴を開いた時点の版。復元はこの版のときだけ行う。 */
  onRestore: (payload: ItemPayload, baseVersion: number) => Promise<void>;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [selected, setSelected] = useState<number | null>(null);
  /** 復元を送っているあいだ（二度押しで、同じ版を基に 2 回送らない） */
  const [restoring, setRestoring] = useState(false);
  // 履歴を開いた時点の版。あとから同期で版が進んでも、利用者が見た内容のまま上書きしないように使う。
  const [version] = useState(item.server.version);
  const titleId = useId();
  const bodyId = useId();

  useEffect(() => {
    let cancelled = false;
    session
      .revisions(item.vaultId, item.id)
      .then((revisions) => {
        if (!cancelled) setState({ kind: "ready", revisions });
      })
      .catch(() => {
        if (!cancelled) setState({ kind: "error" });
      });
    return () => {
      cancelled = true;
    };
  }, [session, item.vaultId, item.id, version]);

  return (
    <article className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <PaneTopBar onBack={onClose} backAlways autoFocusBack title="履歴" />
      <h2 id={titleId} className="px-6 pt-1 pb-4 text-[28px] leading-tight font-bold [overflow-wrap:anywhere] @min-[560px]:px-10">
        <span className="sr-only">履歴 · </span>
        {item.payload?.title}
      </h2>
      {state.kind === "loading" && (
        <p role="status" className="px-6 text-body-medium text-on-surface-variant">
          読み込み中…
        </p>
      )}
      {state.kind === "error" && (
        <Alert variant="destructive" className="mx-4 w-auto py-3 @min-[480px]:mx-6">
          履歴を読み込めませんでした。
        </Alert>
      )}
      {state.kind === "ready" && state.revisions.length === 0 && (
        <p className="px-6 text-body-medium text-on-surface-variant @min-[560px]:px-10">以前のバージョンはありません</p>
      )}
      {state.kind === "ready" && state.revisions.length > 0 && (
        <ol className="flex flex-col gap-0.5 px-3 pb-6 @min-[560px]:px-7" aria-label="バージョンの一覧">
          {state.revisions.map((r) => {
            const open = r.revisionNumber === selected;
            return (
              <li key={r.revisionNumber} className={cn("rounded-md", open && "bg-surface-container-low")}>
                <button
                  type="button"
                  data-slot="revision"
                  aria-expanded={open}
                  aria-controls={open ? bodyId : undefined}
                  onClick={() => setSelected(open ? null : r.revisionNumber)}
                  className="state-layer grid min-h-11 w-full cursor-pointer grid-cols-[3rem_minmax(0,1fr)_auto_auto] items-center gap-3 rounded-md px-2 text-left focus-ring-inset"
                >
                  <span className="text-[13px] tabular-nums text-on-surface-variant">v{r.revisionNumber}</span>
                  <span className="truncate text-[14px] font-bold">
                    {r.payload ? r.payload.title || "（タイトルなし）" : "（復号できません）"}
                  </span>
                  <span className="text-[13px] tabular-nums text-on-surface-variant">
                    {formatTime(r.createdAt)} まで
                  </span>
                  <ChevronDownIcon
                    className={cn("size-5 text-on-surface-variant transition-transform", open && "rotate-180")}
                  />
                </button>
                {open && (
                  <div id={bodyId} className="pb-3" aria-label={`v${r.revisionNumber} の内容`} role="group">
                    {r.payload ? (
                      // 版が変わったら作り直し、表示中の秘密の値を伏せ字に戻す
                      <PayloadView key={r.revisionNumber} payload={r.payload} />
                    ) : (
                      <p className="px-4 text-body-medium text-on-surface-variant">このバージョンは復号できません。</p>
                    )}
                    {r.payload && (
                      <div className="px-4 pt-2">
                        <Button
                          variant="tonal"
                          disabled={restoring}
                          onClick={async () => {
                            if (!r.payload) return;
                            setRestoring(true);
                            try {
                              await onRestore(r.payload, version);
                            } finally {
                              setRestoring(false);
                            }
                          }}
                        >
                          <RestoreIcon data-icon="inline-start" />
                          このバージョンに復元
                        </Button>
                      </div>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </article>
  );
}
