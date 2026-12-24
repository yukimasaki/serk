import { useId, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import type { VaultDeletionTarget, VaultEntry } from "../vault/session";
import { isSensitiveVault } from "../vault/types";
import { VaultDock, VaultId } from "../brand";
import { PencilIcon, RotateKeyIcon, TrashIcon } from "./icons";
import { MenuItem, MoreMenu } from "./MoreMenu";
import { SensitiveCheckbox, SensitiveMark } from "./SensitiveMark";

/** 編集の結果。`conflict` はほかのデバイスで変更されていた（最新の名前と設定は再取得してある）。 */
export type RenameResult = "ok" | "conflict" | "error";

/** 選んでいる Vault の図形・名前・ID と、編集（名前・高機密の設定）・鍵のローテーション・削除。 */
export function VaultHeader({
  vault,
  onEdit,
  onRotate,
  onPrepareDelete,
  onDelete,
}: {
  vault: VaultEntry;
  onEdit: (changes: { name: string; sensitive: boolean }, baseVersion: number) => Promise<RenameResult>;
  /** Vault Key をローテーションする。`onProgress` に暗号化し直したアイテムの数と全体の数を渡す。 */
  onRotate: (onProgress: (done: number, total: number) => void) => Promise<void>;
  /** 削除の確認に出す件数と照合する版を取る（同期が追いつくのを待つ）。取れなければ `null`。 */
  onPrepareDelete: () => Promise<VaultDeletionTarget | null>;
  onDelete: (target: VaultDeletionTarget) => Promise<void>;
}) {
  const [editing, setEditing] = useState<{ name: string; sensitive: boolean; baseVersion: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const sensitiveId = useId();
  const name = vault.meta?.name ?? null;
  const sensitive = isSensitiveVault(vault.meta);

  if (editing) {
    const submit = async (e: FormEvent) => {
      e.preventDefault();
      // 何も変えていなければ送らない（Vault の版を上げて、ほかのデバイスの編集と競合させない）
      if (editing.name.trim() === name && editing.sensitive === sensitive) {
        setEditing(null);
        return;
      }
      setBusy(true);
      const result = await onEdit({ name: editing.name.trim(), sensitive: editing.sensitive }, editing.baseVersion);
      setBusy(false);
      // 競合したとき（ほかのデバイスで変更された）も再送させずに閉じ、最新の名前を見せる。
      if (result !== "error") setEditing(null);
    };
    return (
      <form className="flex flex-wrap items-end gap-2 pr-5 pl-4" onSubmit={submit}>
        <TextField
          label="Vault 名"
          required
          autoFocus
          spellCheck={false}
          containerClassName="w-auto min-w-0 flex-1"
          value={editing.name}
          onChange={(e) => setEditing({ ...editing, name: e.target.value })}
        />
        <SensitiveCheckbox
          id={sensitiveId}
          checked={editing.sensitive}
          onChange={(checked) => setEditing({ ...editing, sensitive: checked })}
        />
        <Button type="submit" disabled={busy || editing.name.trim() === ""}>
          保存
        </Button>
        <Button type="button" variant="text" disabled={busy} onClick={() => setEditing(null)}>
          キャンセル
        </Button>
      </form>
    );
  }

  const remove = async () => {
    setBusy(true);
    try {
      // 同期が追いついたあとの件数で確認する（まだ取り込んでいないアイテムを数え漏らさない）。
      const target = await onPrepareDelete();
      if (!target) return;
      // 名前も、件数・版と同じ時点のもの（同期のあいだに変わっていても、削除するものの名前を出す）。
      const label = target.name ?? "（復号できません）";
      const message =
        target.itemCount > 0
          ? `Vault「${label}」を削除しますか？アイテム ${target.itemCount} 件も削除され、元に戻せません。`
          : `Vault「${label}」を削除しますか？元に戻せません。`;
      if (!window.confirm(message)) return;
      await onDelete(target);
    } finally {
      setBusy(false);
    }
  };

  const rotate = async () => {
    if (!window.confirm(`Vault「${name ?? ""}」の鍵をローテーションしますか？`)) return;
    setBusy(true);
    setProgress({ done: 0, total: 0 });
    try {
      await onRotate((done, total) => setProgress({ done, total }));
    } finally {
      setProgress(null);
      setBusy(false);
    }
  };

  return (
    <div className="flex items-center gap-5 pr-5 pl-4">
      <VaultDock key={vault.id} vaultId={vault.id} size={72} />
      <div className="min-w-0 flex-1">
        <h1 className="line-clamp-2 text-[28px] leading-[1.2] font-bold tracking-[0.01em] [overflow-wrap:anywhere] @max-[380px]:text-[22px]">
          {name ?? "（復号できません）"}
        </h1>
        {sensitive && <SensitiveMark className="block" />}
        <VaultId vaultId={vault.id} size="small" className="mt-1.5" />
        {progress && (
          <p role="status" className="mt-1 text-[12px] text-on-surface-variant">
            {progress.total > 0 ? `ローテーション中（${progress.done}/${progress.total}）` : "ローテーション中"}
          </p>
        )}
      </div>
      <MoreMenu label="Vault のメニュー" disabled={busy}>
        {name !== null && (
          <>
            <MenuItem
              icon={<PencilIcon />}
              onSelect={() => setEditing({ name, sensitive, baseVersion: vault.server.version })}
            >
              Vault を編集
            </MenuItem>
            <MenuItem icon={<RotateKeyIcon />} onSelect={() => void rotate()}>
              鍵をローテーション
            </MenuItem>
          </>
        )}
        <MenuItem icon={<TrashIcon />} onSelect={() => void remove()}>
          Vault を削除
        </MenuItem>
      </MoreMenu>
    </div>
  );
}
