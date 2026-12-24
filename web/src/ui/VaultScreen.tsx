import { useEffect, useMemo, useRef, useState } from "react";
import { Button } from "@/components/m3e/button";
import { clipboardGuard } from "../lib/clipboard";
import { isEditable } from "../lib/dom";
import { getSettings } from "../lib/settings";
import { matches } from "../vault/search";
import {
  ConflictError,
  UserError,
  type ItemEntry,
  type ResetupNeeded,
  type Snapshot,
  type VaultDeletionTarget,
  type VaultSession,
} from "../vault/session";
import { emptyPayload, isSensitiveVault, type ItemPayload } from "../vault/types";
import { HistoryPanel } from "./HistoryPanel";
import { ItemDetail } from "./ItemDetail";
import { ItemEditor } from "./ItemEditor";
import { StepUpUnavailableError } from "../api/stepUp";
import { NoticeBar } from "./NoticeBar";
import { CONFIRM_RESTORE } from "./ServerRestore";
import { SettingsPanel, type AccountExit } from "./SettingsPanel";
import { AppShell } from "./shell/AppShell";
import { VaultHeader } from "./VaultHeader";
import { ImportPanel } from "./ImportPanel";
import { ItemListPane } from "./vault/ItemListPane";
import { primaryCopyField, tagCounts } from "./vault/itemSummary";
import { ALL, TRASH, VaultNav } from "./vault/VaultNav";

type Panel =
  | { kind: "none" }
  | { kind: "view"; vaultId: string; itemId: string }
  | { kind: "edit"; vaultId: string; itemId: string; baseVersion: number }
  | { kind: "new"; vaultId: string }
  | { kind: "history"; vaultId: string; itemId: string }
  | { kind: "settings" }
  | { kind: "import" };

/** `relogin` は、復旧コードでログインし直す操作を添える（step-up のパスキーで確かめられなかった）。 */
type Notice = { tone: "info" | "error"; text: string; relogin?: boolean } | null;

function errorText(err: unknown): string {
  if (err instanceof UserError) return err.message;
  if (err instanceof TypeError) return "サーバに接続できません。";
  return "エラーが発生しました。";
}

/** 古い形式のラップの設定し直しの案内（ADR 0017 の 1、ADR 0018 の 3）。当たるものだけを書く。 */
function resetupNotice({ passkey, recoveryKey }: ResetupNeeded): string | null {
  if (passkey && recoveryKey) return "パスキーでのロック解除と復旧キーの再設定が必要です";
  if (passkey) return "パスキーでのロック解除の再設定が必要です";
  if (recoveryKey) return "復旧キーの作り直しが必要です";
  return null;
}

export function VaultScreen({
  session,
  snapshot,
  onLogout,
  initialNotice = null,
  securityNotice = null,
  initialPanel = null,
  onRecoveryFocused,
  accountExit,
  onRelogin,
  onConfirmRestore,
}: {
  session: VaultSession;
  snapshot: Snapshot;
  onLogout: () => void;
  /** アカウントの削除のあとの扱い（設定の画面に渡す）。 */
  accountExit?: AccountExit;
  /** ログアウトしてから、復旧コードでログインし直す（ADR 0015 の 4）。 */
  onRelogin?: () => void;
  /** サーバの復元の確認の画面を開く（ADR 0019 の 7-1）。 */
  onConfirmRestore: () => void;
  /** ログインの直後に出すエラー（この端末に保存できなかった、など）。 */
  initialNotice?: string | null;
  securityNotice?: string | null;
  /**
   * ログインの直後に開くもの（`passkeys`：設定のパスキーの節。復旧コードでログインしたとき。`delete`：
   * 設定のアカウントの削除。削除のために復旧コードでログインし直したとき）。
   */
  initialPanel?: "passkeys" | "delete" | "recovery" | null;
  onRecoveryFocused?: () => void;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const [tag, setTag] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [panel, setPanel] = useState<Panel>(initialPanel !== null ? { kind: "settings" } : { kind: "none" });
  /** 非同期の操作のあとで、いま表示している画面を見るための参照 */
  const panelRef = useRef(panel);
  useEffect(() => {
    panelRef.current = panel;
    if (panel.kind !== "settings") session.discardRecoverySetup?.();
  }, [panel, session]);
  const [notice, setNotice] = useState<Notice>(initialNotice ? { tone: "error", text: securityNotice ? initialNotice + " " + securityNotice : initialNotice } : securityNotice ? { tone: "info", text: securityNotice } : null);
  const [syncing, setSyncing] = useState(false);
  // 設定を閉じるたびに取り直す（設定で直したら消える）。開いているあいだは、設定の各行に出す。
  const settingsOpen = panel.kind === "settings";
  const [resetup, setResetup] = useState<string | null>(null);
  useEffect(() => {
    if (settingsOpen || session.resetupNoticeDismissed) return;
    const controller = new AbortController();
    void session.resetupNeeded(controller.signal).then((needed) => {
      if (!controller.signal.aborted) setResetup(resetupNotice(needed));
    });
    return () => {
      controller.abort();
      setResetup(null);
    };
  }, [session, settingsOpen]);
  /** 詳細を閉じたときに、一覧の起点の行へフォーカスを戻す合図 */
  const [focusSignal, setFocusSignal] = useState(0);
  /**
   * 押したボタンが消える切り替え（履歴から戻る・復元・削除）のあとで、詳細の上のバーへフォーカスを移す合図。
   * 描画が済んでから移す。操作を待つあいだに利用者がほかへフォーカスを移していたら、何もしない。
   */
  const [detailFocus, setDetailFocus] = useState(0);
  useEffect(() => {
    if (detailFocus === 0) return;
    const detail = document.querySelector('[data-slot="app-shell-detail"]');
    const active = document.activeElement;
    if (active && active !== document.body && !detail?.contains(active)) return;
    const visible = (el: HTMLElement | null | undefined) => (el && getComputedStyle(el).display !== "none" ? el : null);
    (
      detail?.querySelector<HTMLElement>("[data-detail-history]") ??
      detail?.querySelector<HTMLElement>("[data-detail-primary]") ??
      visible(detail?.querySelector<HTMLElement>("[data-detail-back]")) ??
      detail?.querySelector<HTMLElement>("[data-detail-close]")
    )?.focus();
  }, [detailFocus]);

  // 選んでいた Vault が削除されたら、先頭の Vault（無ければ、すべてのアイテム）に戻す。
  const selectedExists = selected === TRASH || selected === ALL || snapshot.vaults.some((v) => v.id === selected);
  const vaultId = (selectedExists ? selected : null) ?? snapshot.vaults[0]?.id ?? ALL;
  const inTrash = vaultId === TRASH;
  const inAll = vaultId === ALL;
  const vault = inTrash || inAll ? undefined : snapshot.vaults.find((v) => v.id === vaultId);
  const vaultNames = useMemo(
    () => new Map(snapshot.vaults.map((v) => [v.id, v.meta?.name ?? "（復号できません）"])),
    [snapshot.vaults],
  );
  /** 高機密の印が付いた Vault の ID（一覧の Vault 名に印を出す） */
  const sensitiveVaults = useMemo(
    () => new Set(snapshot.vaults.filter((v) => isSensitiveVault(v.meta)).map((v) => v.id)),
    [snapshot.vaults],
  );

  /** 作成先に選べる Vault（復号できるものだけ。復号できない Vault には作れない） */
  const writableVaults = useMemo(
    () => snapshot.vaults.filter((v) => v.meta !== null).map((v) => ({ id: v.id, name: v.meta?.name ?? "" })),
    [snapshot.vaults],
  );
  const live = useMemo(() => snapshot.items.filter((i) => i.server.deleted_at === null), [snapshot.items]);
  const tags = useMemo(() => tagCounts(live.map((i) => i.payload)), [live]);
  const vaultCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const i of live) counts.set(i.vaultId, (counts.get(i.vaultId) ?? 0) + 1);
    return counts;
  }, [live]);

  const visible = useMemo(
    () =>
      snapshot.items
        .filter((item) => {
          const deleted = item.server.deleted_at !== null;
          if (inTrash ? !deleted : deleted) return false;
          if (!inTrash && !inAll && item.vaultId !== vaultId) return false;
          if (tag !== null && !inTrash && !item.payload?.tags.includes(tag)) return false;
          return query.trim() === "" || matches(item.index, query);
        })
        .sort((a, b) => b.server.updated_at - a.server.updated_at),
    [snapshot.items, inTrash, inAll, vaultId, tag, query],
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
      setNotice({ tone: "error", text: errorText(err), relogin: err instanceof StepUpUnavailableError });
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

  /** 一覧の行の［コピー］とキーボードの C。値は押したときだけ読み、時間がたったらクリップボードから消す。 */
  const copyFromRow = (item: ItemEntry) => {
    const field = item.payload ? primaryCopyField(item.payload) : null;
    if (!field) return;
    const name = field.name || "値";
    void run(() => clipboardGuard.copy(field.value, getSettings().clipboardClearSeconds * 1000), `${name}をコピーしました`);
  };

  // Esc で詳細（表示・履歴・設定・インポート）を閉じ、一覧の行に戻る。入力中と、編集・作成の画面では閉じない（入力を失わない）。
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      // IME の変換の取り消しの Esc では閉じない
      if (e.key !== "Escape" || e.defaultPrevented || e.isComposing || e.keyCode === 229) return;
      if (document.querySelector("dialog[open]")) return;
      // 検索欄の Esc は、検索語を消したあと（空のとき）だけここに届く。そのときは詳細を閉じ、フォーカスは検索欄に残す
      const inSearch =
        document.activeElement instanceof HTMLElement && document.activeElement.dataset.slot === "search-input";
      if (isEditable(document.activeElement) && !inSearch) return;
      if (panel.kind !== "view" && panel.kind !== "history" && panel.kind !== "settings" && panel.kind !== "import")
        return;
      e.preventDefault();
      setPanel({ kind: "none" });
      if (!inSearch) setFocusSignal((n) => n + 1);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [panel.kind]);

  const current =
    panel.kind === "none" || panel.kind === "new" || panel.kind === "settings" || panel.kind === "import"
      ? undefined
      : session.item(panel.vaultId, panel.itemId);
  const activeKey = "itemId" in panel ? `${panel.vaultId}/${panel.itemId}` : null;

  /** 詳細を閉じて、一覧の起点の行へフォーカスを戻す（閉じるボタンが消えて、フォーカスが落ちないように） */
  const closeDetail = () => {
    setPanel({ kind: "none" });
    setFocusSignal((n) => n + 1);
  };

  const select = (id: string, closePanel = true) => {
    setSelected(id);
    setTag(null);
    if (closePanel) setPanel({ kind: "none" });
  };

  const title = tag !== null ? `#${tag}` : inTrash ? "ゴミ箱" : inAll ? "すべてのアイテム" : (vaultNames.get(vaultId) ?? "");

  return (
    <AppShell
      detailOpen={panel.kind !== "none"}
      detailHasBack={
        (panel.kind === "view" && !!current) ||
        ((panel.kind === "history" || panel.kind === "edit") && !!current?.payload) ||
        panel.kind === "new" ||
        panel.kind === "settings" ||
        panel.kind === "import"
      }
      onBack={closeDetail}
      banner={
        <>
          {snapshot.syncFailed && (
            <NoticeBar
              tone="error"
              action={
                <Button variant="text" size="sm" className="text-current" onClick={syncNow} disabled={syncing}>
                  再試行
                </Button>
              }
            >
              同期に失敗しました
            </NoticeBar>
          )}
          {snapshot.rolledBack && (
            <NoticeBar
              tone="error"
              action={
                <Button variant="text" size="sm" className="text-current" onClick={onConfirmRestore}>
                  {CONFIRM_RESTORE}
                </Button>
              }
            >
              {snapshot.rolledBack.lostRevocations
                ? "失効した署名鍵が、サーバで有効に戻っています。CLI で serk account restore-vault-creators を実行してください"
                : "サーバのデータが、前回の確認より古くなっています"}
            </NoticeBar>
          )}
          {snapshot.restored?.confirmed && (
            <NoticeBar tone="info" onDismiss={() => session.dismissRestoreNotice()}>
              マスターパスワードも、復元した時点のものに戻っています
            </NoticeBar>
          )}
          {snapshot.restored?.signers !== undefined && (
            <NoticeBar tone="info">
              失効した署名鍵 {snapshot.restored.signers} 個が、有効に戻っています。CLI で serk account restore-vault-creators を実行してください
            </NoticeBar>
          )}
          {snapshot.restored?.accountKey && (
            <NoticeBar
              tone="info"
              action={
                <Button variant="text" size="sm" className="text-current" onClick={() => setPanel({ kind: "settings" })}>
                  設定を開く
                </Button>
              }
            >
              アカウントの鍵が、復元した時点のものに戻っています。再生成してください
            </NoticeBar>
          )}
          {snapshot.restored && !snapshot.restored.accountKey && snapshot.restored.vaults.length > 0 && (
            <NoticeBar
              tone="info"
              action={
                <Button variant="text" size="sm" className="text-current" onClick={() => select(snapshot.restored!.vaults[0]!)}>
                  Vault を開く
                </Button>
              }
            >
              {snapshot.restored.vaults.length} 個の Vault の鍵が、復元した時点のものに戻っています。ローテーションしてください
            </NoticeBar>
          )}
          {snapshot.accountKeyRotation && (
            <NoticeBar
              tone="info"
              action={
                <Button variant="text" size="sm" className="text-current" onClick={() => setPanel({ kind: "settings" })}>
                  続ける
                </Button>
              }
            >
              アカウントの鍵の再生成が完了していません（残り {snapshot.accountKeyRotation.remaining} 個の Vault）
            </NoticeBar>
          )}
          {resetup && (
            <NoticeBar
              tone="info"
              onDismiss={() => {
                session.dismissResetupNotice();
                setResetup(null);
              }}
              action={
                <Button variant="text" size="sm" className="text-current" onClick={() => setPanel({ kind: "settings" })}>
                  設定を開く
                </Button>
              }
            >
              {resetup}
            </NoticeBar>
          )}
          {snapshot.kdfNotice && (
            <NoticeBar tone="info" onDismiss={() => session.dismissKdfNotice()}>
              {snapshot.kdfNotice}
            </NoticeBar>
          )}
          {notice && (
            <NoticeBar
              tone={notice.tone}
              onDismiss={() => setNotice(null)}
              action={
                notice.relogin && onRelogin ? (
                  <Button variant="text" size="sm" className="text-current" onClick={onRelogin}>
                    復旧コードでログイン
                  </Button>
                ) : undefined
              }
            >
              {notice.text}
            </NoticeBar>
          )}
        </>
      }
      nav={
        <VaultNav
          vaults={snapshot.vaults.map((v) => ({
            id: v.id,
            name: vaultNames.get(v.id) ?? "",
            count: vaultCounts.get(v.id) ?? 0,
            sensitive: isSensitiveVault(v.meta),
          }))}
          selected={vaultId}
          onSelect={select}
          allCount={live.length}
          trashCount={snapshot.items.length - live.length}
          tags={tags}
          tag={tag}
          onTag={(t) => {
            setSelected(ALL);
            setTag(t);
            setPanel({ kind: "none" });
          }}
          email={session.email}
          settingsOpen={panel.kind === "settings"}
          onSettings={() => setPanel(panel.kind === "settings" ? { kind: "none" } : { kind: "settings" })}
          onLock={() => session.lock()}
          onLogout={onLogout}
          onCreateVault={(name, sensitive) =>
            run(async () => {
              const id = await session.createVault(name, { sensitive });
              // 作った Vault を選ぶ。詳細のペインは閉じない（作るのを待つあいだに開いた画面を消さない）
              setSelected(id);
              setTag(null);
            }, "Vault を作成しました。")
          }
        />
      }
      list={
        <ItemListPane
          title={title}
          header={
            vault && (
              <VaultHeader
                key={vault.id}
                vault={vault}
                onEdit={async (changes, baseVersion) => {
                  let conflict = false;
                  const ok = await run(async () => {
                    try {
                      await session.updateVault(vault.id, changes, baseVersion);
                    } catch (err) {
                      conflict = err instanceof ConflictError;
                      throw err;
                    }
                  }, "Vault を更新しました。");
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
            )
          }
          items={visible}
          vaultNames={vaultNames}
          sensitiveVaults={sensitiveVaults}
          showVault={!vault}
          activeKey={activeKey}
          query={query}
          onQuery={setQuery}
          tags={tags}
          tag={tag}
          onTag={(t) => {
            // nav のタグと同じく、すべての Vault のアイテムをそのタグで絞り込む（見出しと nav の選択を合わせる）
            if (t !== null) setSelected(ALL);
            setTag(t);
            setPanel({ kind: "none" });
          }}
          focusSignal={focusSignal}
          inTrash={inTrash}
          syncing={syncing}
          onSync={syncNow}
          onNew={
            // 作成先の Vault はフォームで選べるので、すべて・タグの表示からも作れる（ゴミ箱を除く）
            !inTrash && writableVaults.length > 0
              ? () =>
                  setPanel({
                    kind: "new",
                    vaultId: vault?.meta ? vault.id : writableVaults[0]!.id,
                  })
              : undefined
          }
          onImport={inTrash ? undefined : () => setPanel({ kind: "import" })}
          onOpen={(item) => setPanel({ kind: "view", vaultId: item.vaultId, itemId: item.id })}
          onCopy={copyFromRow}
        />
      }
      detail={
        <section className="h-full overflow-y-auto" aria-label="詳細">
          {panel.kind === "settings" && (
            <SettingsPanel
              session={session}
              onClose={closeDetail}
              focusPasskeys={initialPanel === "passkeys"}
              focusDelete={initialPanel === "delete"}
              focusRecovery={initialPanel === "recovery"}
              onRecoveryFocused={onRecoveryFocused}
              accountExit={accountExit}
              onRelogin={onRelogin}
            />
          )}
          {panel.kind === "import" && (
            <ImportPanel
              serverUrl={window.location.origin}
              email={session.email}
              vaultId={vault?.meta ? vault.id : null}
              onClose={closeDetail}
            />
          )}
          {panel.kind === "new" && (
            <ItemEditor
              key={`new/${panel.vaultId}`}
              mode="create"
              title="新規アイテム"
              initial={emptyPayload()}
              vaults={writableVaults}
              vaultId={panel.vaultId}
              onCancel={closeDetail}
              onSave={async (payload: ItemPayload, target) => {
                const from = panel;
                let id = "";
                const ok = await run(
                  async () => {
                    id = await session.createItem(target, payload);
                  },
                  "アイテムを作成しました。",
                  from,
                );
                if (!ok) return;
                replacePanel(from, { kind: "view", vaultId: target, itemId: id });
                // 選んでいる Vault と作成先が違えば、作ったアイテムが一覧に見えるよう作成先の Vault に切り替える
                // 保存を待つあいだに別の画面へ移っていたら、切り替えない
                if (vault && vault.id !== target && panelRef.current === from) select(target, false);
              }}
            />
          )}
          {panel.kind === "edit" && current?.payload && (
            <ItemEditor
              key={`edit/${panel.vaultId}/${panel.itemId}/${panel.baseVersion}`}
              mode="edit"
              title="編集"
              initial={current.payload}
              vaultId={panel.vaultId}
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
              onClose={() => {
                setPanel({ kind: "view", vaultId: panel.vaultId, itemId: panel.itemId });
                // 詳細に戻ったら、開いたボタン（履歴）にフォーカスを戻す
                setDetailFocus((n) => n + 1);
              }}
              onRestore={async (payload, baseVersion) => {
                const from = panel;
                const ok = await run(
                  () => session.updateItem(from.vaultId, from.itemId, payload, baseVersion),
                  "履歴から復元しました。",
                  from,
                );
                if (ok) {
                  replacePanel(from, { kind: "view", vaultId: from.vaultId, itemId: from.itemId });
                  // 押した［このバージョンに復元］は消えるので、詳細の［履歴］へフォーカスを移す
                  setDetailFocus((n) => n + 1);
                }
              }}
            />
          )}
          {panel.kind === "view" && current && (
            <ItemDetail
              key={`${current.vaultId}/${current.id}`}
              item={current}
              vaultName={vaultNames.get(current.vaultId) ?? ""}
              onClose={closeDetail}
              onEdit={() =>
                setPanel({ kind: "edit", vaultId: current.vaultId, itemId: current.id, baseVersion: current.server.version })
              }
              onHistory={() => setPanel({ kind: "history", vaultId: current.vaultId, itemId: current.id })}
              onTrash={async () => {
                // 上のバーのボタンが入れ替わるので、入れ替わったあとの主な操作（復元）へフォーカスを移す
                if (await run(() => session.trashItem(current.vaultId, current.id), "ゴミ箱に移動しました。"))
                  setDetailFocus((n) => n + 1);
              }}
              onRestore={async () => {
                if (await run(() => session.restoreItem(current.vaultId, current.id), "復元しました。"))
                  setDetailFocus((n) => n + 1);
              }}
              onPurge={async () => {
                if (!window.confirm("完全に削除しますか？元に戻せません。")) return;
                const from = panel;
                const ok = await run(() => session.purgeItem(current.vaultId, current.id), "完全に削除しました。");
                // 削除を待つあいだに別の画面を開いていたら、そのままにする
                if (ok && panelRef.current === from) closeDetail();
              }}
            />
          )}
        </section>
      }
    />
  );
}
