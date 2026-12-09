import { useMemo, useState, type FormEvent } from "react";
import { matches } from "../vault/search";
import {
  ConflictError,
  UserError,
  type ItemEntry,
  type Snapshot,
  type VaultDeletionTarget,
  type VaultSession,
} from "../vault/session";
import { emptyPayload, kindLabel, type ItemPayload } from "../vault/types";
import { HistoryPanel } from "./HistoryPanel";
import { ItemDetail } from "./ItemDetail";
import { ItemEditor } from "./ItemEditor";
import { SettingsPanel } from "./SettingsPanel";
import { AppShell } from "./shell/AppShell";
import { VaultHeader } from "./VaultHeader";
import { VirtualList } from "./VirtualList";

const TRASH = "__trash__";

/** 一覧の 1 行の高さ（px）。`.item-row` の 2 行ぶんの文字と余白に合わせる。 */
const ROW_HEIGHT = 64;

type Panel =
  | { kind: "none" }
  | { kind: "view"; vaultId: string; itemId: string }
  | { kind: "edit"; vaultId: string; itemId: string; baseVersion: number }
  | { kind: "new"; vaultId: string }
  | { kind: "history"; vaultId: string; itemId: string }
  | { kind: "settings" };

type Notice = { tone: "info" | "error"; text: string } | null;

function errorText(err: unknown): string {
  if (err instanceof UserError) return err.message;
  if (err instanceof TypeError) return "サーバに接続できません。";
  return "エラーが発生しました。もう一度やり直してください。";
}

export function VaultScreen({
  session,
  snapshot,
  onLogout,
}: {
  session: VaultSession;
  snapshot: Snapshot;
  onLogout: () => void;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [panel, setPanel] = useState<Panel>({ kind: "none" });
  const [notice, setNotice] = useState<Notice>(null);
  const [syncing, setSyncing] = useState(false);

  // 選んでいた Vault が削除されたら、先頭の Vault に戻す。
  const selectedExists = selected === TRASH || snapshot.vaults.some((v) => v.id === selected);
  const vaultId = (selectedExists ? selected : null) ?? snapshot.vaults[0]?.id ?? null;
  const inTrash = vaultId === TRASH;
  const vault = inTrash ? undefined : snapshot.vaults.find((v) => v.id === vaultId);
  const vaultNames = useMemo(
    () => new Map(snapshot.vaults.map((v) => [v.id, v.meta?.name ?? "（復号できません）"])),
    [snapshot.vaults],
  );

  const visible = useMemo(
    () =>
      snapshot.items.filter((item) => {
        const deleted = item.server.deleted_at !== null;
        if (inTrash ? !deleted : deleted || item.vaultId !== vaultId) return false;
        return query.trim() === "" || matches(item.index, query);
      }),
    [snapshot.items, inTrash, vaultId, query],
  );

  /**
   * 操作を始めた画面（`from`）がまだ表示されているときだけ、`next` に切り替える。
   * 保存を待つあいだに利用者が別のアイテムを開いていたら、その画面はそのままにする。
   */
  const replacePanel = (from: Panel, next: Panel) => setPanel((p) => (p === from ? next : p));

  /** 操作を実行し、エラーは画面の上に出す。競合したときは、操作を始めた画面を最新の内容の表示に戻す。 */
  const run = async (action: () => Promise<void>, done?: string, from?: Panel): Promise<boolean> => {
    setNotice(null);
    try {
      await action();
      if (done) setNotice({ tone: "info", text: done });
      return true;
    } catch (err) {
      setNotice({ tone: "error", text: errorText(err) });
      if (err instanceof ConflictError && from && (from.kind === "edit" || from.kind === "history")) {
        replacePanel(from, { kind: "view", vaultId: from.vaultId, itemId: from.itemId });
      }
      return false;
    }
  };

  const syncNow = async () => {
    setSyncing(true);
    await run(() => session.sync());
    setSyncing(false);
  };

  const current =
    panel.kind === "none" || panel.kind === "new" || panel.kind === "settings"
      ? undefined
      : session.item(panel.vaultId, panel.itemId);

  return (
    <AppShell
      detailOpen={panel.kind !== "none"}
      onBack={() => setPanel({ kind: "none" })}
      top={
        <>
          <span className="muted topbar-user">{session.email}</span>
          <button type="button" onClick={syncNow} disabled={syncing}>
            {syncing ? "同期中…" : "同期"}
          </button>
          <button
            type="button"
            aria-pressed={panel.kind === "settings"}
            onClick={() => setPanel(panel.kind === "settings" ? { kind: "none" } : { kind: "settings" })}
          >
            設定
          </button>
          <button type="button" onClick={() => session.lock()}>
            ロック
          </button>
          <button type="button" onClick={onLogout}>
            ログアウト
          </button>
        </>
      }
      banner={
        <>
          {snapshot.syncFailed && (
            <p role="alert" className="notice notice-error banner">
              同期に失敗しました
              <button type="button" className="small" onClick={syncNow} disabled={syncing}>
                再試行
              </button>
            </p>
          )}
          {snapshot.kdfNotice && (
            <p role="status" className="notice notice-info banner">
              {snapshot.kdfNotice}
              <button type="button" className="small" onClick={() => session.dismissKdfNotice()} aria-label="閉じる">
                ×
              </button>
            </p>
          )}
          {notice && (
            <p role={notice.tone === "error" ? "alert" : "status"} className={`notice notice-${notice.tone} banner`}>
              {notice.text}
              <button type="button" className="small" onClick={() => setNotice(null)} aria-label="閉じる">
                ×
              </button>
            </p>
          )}
        </>
      }
      nav={
        <nav className="sidebar" aria-label="Vault">
          <h2 className="sidebar-title">Vault</h2>
          <ul className="vault-list">
            {snapshot.vaults.map((v) => (
              <li key={v.id}>
                <button
                  type="button"
                  data-nav-pick
                  className={v.id === vaultId ? "nav-item active" : "nav-item"}
                  aria-current={v.id === vaultId ? "page" : undefined}
                  onClick={() => {
                    setSelected(v.id);
                    setPanel({ kind: "none" });
                  }}
                >
                  {vaultNames.get(v.id)}
                </button>
              </li>
            ))}
            <li>
              <button
                type="button"
                data-nav-pick
                className={inTrash ? "nav-item active" : "nav-item"}
                aria-current={inTrash ? "page" : undefined}
                onClick={() => {
                  setSelected(TRASH);
                  setPanel({ kind: "none" });
                }}
              >
                ゴミ箱
              </button>
            </li>
          </ul>
          <NewVaultForm
            onCreate={(name) =>
              run(async () => {
                const id = await session.createVault(name);
                setSelected(id);
              }, "Vault を作成しました。")
            }
          />
        </nav>
      }
      list={
        <section className="list" aria-label="アイテム">
          {vault && (
            <VaultHeader
              key={vault.id}
              vault={vault}
              onRename={async (name, baseVersion) => {
                let conflict = false;
                const ok = await run(async () => {
                  try {
                    await session.renameVault(vault.id, name, baseVersion);
                  } catch (err) {
                    conflict = err instanceof ConflictError;
                    throw err;
                  }
                }, "Vault の名前を変更しました。");
                return ok ? "ok" : conflict ? "conflict" : "error";
              }}
              onRotate={async (onProgress) => {
                await run(() => session.rotateVaultKey(vault.id, onProgress), "鍵をローテーションしました。");
              }}
              onPrepareDelete={async () => {
                let target: VaultDeletionTarget | null = null;
                await run(async () => {
                  target = await session.vaultDeletionTarget(vault.id);
                });
                return target;
              }}
              onDelete={async (target) => {
                const ok = await run(() => session.deleteVault(target), "Vault を削除しました。");
                if (ok) {
                  setSelected(null);
                  setPanel((p) => ("vaultId" in p && p.vaultId === vault.id ? { kind: "none" } : p));
                }
              }}
            />
          )}
          <div className="list-toolbar">
            <input
              type="search"
              placeholder="検索"
              aria-label="検索"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {!inTrash && vaultId && (
              <button type="button" className="primary" onClick={() => setPanel({ kind: "new", vaultId })}>
                新規アイテム
              </button>
            )}
          </div>
          {visible.length === 0 ? (
            query.trim() !== "" && <p className="empty">一致するアイテムがありません</p>
          ) : (
            <VirtualList
              label="アイテムの一覧"
              items={visible}
              rowHeight={ROW_HEIGHT}
              getKey={(item) => `${item.vaultId}/${item.id}`}
              renderRow={(item) => (
                <ItemRow
                  item={item}
                  vaultName={inTrash ? vaultNames.get(item.vaultId) : undefined}
                  active={current?.id === item.id && current.vaultId === item.vaultId}
                  onSelect={() => setPanel({ kind: "view", vaultId: item.vaultId, itemId: item.id })}
                />
              )}
            />
          )}
        </section>
      }
      detail={
        <section className="detail" aria-label="詳細">
          {panel.kind === "settings" && <SettingsPanel onClose={() => setPanel({ kind: "none" })} />}
          {panel.kind === "new" && (
            <ItemEditor
              key={`new/${panel.vaultId}`}
              mode="create"
              title="新規アイテム"
              initial={emptyPayload()}
              onCancel={() => setPanel({ kind: "none" })}
              onSave={async (payload: ItemPayload) => {
                const from = panel;
                let id = "";
                const ok = await run(
                  async () => {
                    id = await session.createItem(from.vaultId, payload);
                  },
                  "アイテムを作成しました。",
                  from,
                );
                if (ok) replacePanel(from, { kind: "view", vaultId: from.vaultId, itemId: id });
              }}
            />
          )}
          {panel.kind === "edit" && current?.payload && (
            <ItemEditor
              key={`edit/${panel.vaultId}/${panel.itemId}/${panel.baseVersion}`}
              mode="edit"
              title="編集"
              initial={current.payload}
              onCancel={() => setPanel({ kind: "view", vaultId: panel.vaultId, itemId: panel.itemId })}
              onSave={async (payload) => {
                const from = panel;
                const ok = await run(
                  () => session.updateItem(from.vaultId, from.itemId, payload, from.baseVersion),
                  "保存しました。",
                  from,
                );
                if (ok) replacePanel(from, { kind: "view", vaultId: from.vaultId, itemId: from.itemId });
              }}
            />
          )}
          {panel.kind === "history" && current?.payload && (
            <HistoryPanel
              key={`history/${panel.vaultId}/${panel.itemId}`}
              session={session}
              item={current}
              onClose={() => setPanel({ kind: "view", vaultId: panel.vaultId, itemId: panel.itemId })}
              onRestore={async (payload, baseVersion) => {
                const from = panel;
                const ok = await run(
                  () => session.updateItem(from.vaultId, from.itemId, payload, baseVersion),
                  "履歴から復元しました。",
                  from,
                );
                if (ok) replacePanel(from, { kind: "view", vaultId: from.vaultId, itemId: from.itemId });
              }}
            />
          )}
          {panel.kind === "view" && current && (
            <ItemDetail
              item={current}
              vaultName={vaultNames.get(current.vaultId) ?? ""}
              onEdit={() =>
                setPanel({ kind: "edit", vaultId: current.vaultId, itemId: current.id, baseVersion: current.server.version })
              }
              onHistory={() => setPanel({ kind: "history", vaultId: current.vaultId, itemId: current.id })}
              onTrash={() => run(() => session.trashItem(current.vaultId, current.id), "ゴミ箱に移動しました。")}
              onRestore={() => run(() => session.restoreItem(current.vaultId, current.id), "復元しました。")}
              onPurge={async () => {
                if (!window.confirm("完全に削除しますか？履歴も削除され、元に戻せません。")) return;
                const from = panel;
                const ok = await run(() => session.purgeItem(current.vaultId, current.id), "完全に削除しました。");
                if (ok) replacePanel(from, { kind: "none" });
              }}
            />
          )}
        </section>
      }
    />
  );
}

function ItemRow({
  item,
  vaultName,
  active,
  onSelect,
}: {
  item: ItemEntry;
  vaultName?: string;
  active: boolean;
  onSelect: () => void;
}) {
  const title = item.payload?.title || "（タイトルなし）";
  return (
    <button type="button" className={active ? "item-row active" : "item-row"} onClick={onSelect}>
      <span className="item-title">{item.payload ? title : "（復号できません）"}</span>
      <span className="item-sub muted">
        {item.payload ? kindLabel(item.payload.kind) : ""}
        {vaultName ? ` · ${vaultName}` : ""}
      </span>
    </button>
  );
}

function NewVaultForm({ onCreate }: { onCreate: (name: string) => Promise<boolean> }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);

  if (!open) {
    return (
      <button type="button" className="small new-vault" onClick={() => setOpen(true)}>
        新規 Vault
      </button>
    );
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const ok = await onCreate(name.trim());
    setBusy(false);
    if (ok) {
      setName("");
      setOpen(false);
    }
  };
  return (
    <form className="new-vault-form" onSubmit={submit}>
      <input aria-label="Vault 名" placeholder="Vault 名" required value={name} onChange={(e) => setName(e.target.value)} />
      <div className="row">
        <button type="submit" className="primary small" disabled={busy || name.trim() === ""}>
          作成
        </button>
        <button type="button" className="small" onClick={() => setOpen(false)}>
          キャンセル
        </button>
      </div>
    </form>
  );
}
