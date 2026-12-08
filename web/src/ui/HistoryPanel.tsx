import { useEffect, useState } from "react";
import type { ItemEntry, RevisionEntry, VaultSession } from "../vault/session";
import type { ItemPayload } from "../vault/types";
import { formatTime } from "../lib/format";
import { PayloadView } from "./ItemDetail";

type State =
  | { kind: "loading" }
  | { kind: "ready"; revisions: RevisionEntry[] }
  | { kind: "error" };

export function HistoryPanel({
  session,
  item,
  onClose,
  onRestore,
}: {
  session: VaultSession;
  item: ItemEntry;
  onClose: () => void;
  /** `baseVersion` は履歴を開いた時点の版。復元はこの版のときだけ行う。 */
  onRestore: (payload: ItemPayload, baseVersion: number) => Promise<void>;
}) {
  const [state, setState] = useState<State>({ kind: "loading" });
  const [selected, setSelected] = useState<number | null>(null);
  // 履歴を開いた時点の版。あとから同期で版が進んでも、利用者が見た内容のまま上書きしないように使う。
  const [version] = useState(item.server.version);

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

  const chosen = state.kind === "ready" ? state.revisions.find((r) => r.revisionNumber === selected) : undefined;

  return (
    <article className="history" aria-labelledby="history-title">
      <header className="detail-header">
        <h2 id="history-title">履歴 · {item.payload?.title}</h2>
        <button type="button" onClick={onClose}>
          戻る
        </button>
      </header>
      {state.kind === "loading" && <p role="status">読み込み中…</p>}
      {state.kind === "error" && (
        <p role="alert" className="notice notice-error">
          履歴を読み込めませんでした。
        </p>
      )}
      {state.kind === "ready" && state.revisions.length === 0 && <p className="empty">履歴はありません</p>}
      {state.kind === "ready" && state.revisions.length > 0 && (
        <ol className="revision-list" aria-label="版の一覧">
          {state.revisions.map((r) => (
            <li key={r.revisionNumber}>
              <button
                type="button"
                className={r.revisionNumber === selected ? "item-row active" : "item-row"}
                onClick={() => setSelected(r.revisionNumber)}
              >
                <span className="item-title">{r.payload ? r.payload.title || "（タイトルなし）" : "（復号できません）"}</span>
                <span className="item-sub muted">{formatTime(r.createdAt)} まで</span>
              </button>
            </li>
          ))}
        </ol>
      )}
      {chosen?.payload && (
        <section className="revision-preview" aria-label="選択した履歴">
          <div className="row">
            <button type="button" className="primary" onClick={() => chosen.payload && onRestore(chosen.payload, version)}>
              この版に復元
            </button>
          </div>
          <PayloadView key={chosen.revisionNumber} payload={chosen.payload} />
        </section>
      )}
    </article>
  );
}
