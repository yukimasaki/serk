import { useState, type FormEvent } from "react";
import type { VaultEntry } from "../vault/session";

/** 選んでいる Vault の名前と、名前の変更・削除。 */
export function VaultHeader({
  vault,
  itemCount,
  onRename,
  onDelete,
}: {
  vault: VaultEntry;
  itemCount: number;
  onRename: (name: string, baseVersion: number) => Promise<boolean>;
  onDelete: () => Promise<void>;
}) {
  const [editing, setEditing] = useState<{ name: string; baseVersion: number } | null>(null);
  const [busy, setBusy] = useState(false);
  const name = vault.meta?.name ?? null;

  if (editing) {
    const submit = async (e: FormEvent) => {
      e.preventDefault();
      setBusy(true);
      const ok = await onRename(editing.name.trim(), editing.baseVersion);
      setBusy(false);
      // 競合したとき（ほかの端末で変更された）も閉じて、最新の名前を見せる。
      if (ok || vault.server.version !== editing.baseVersion) setEditing(null);
    };
    return (
      <form className="vault-header" onSubmit={submit}>
        <input
          aria-label="Vault 名"
          required
          autoFocus
          value={editing.name}
          onChange={(e) => setEditing({ ...editing, name: e.target.value })}
        />
        <button type="submit" className="primary small" disabled={busy || editing.name.trim() === ""}>
          保存
        </button>
        <button type="button" className="small" disabled={busy} onClick={() => setEditing(null)}>
          キャンセル
        </button>
      </form>
    );
  }

  const remove = async () => {
    const label = name ?? "（復号できません）";
    const message =
      itemCount > 0
        ? `Vault「${label}」を削除しますか？アイテム ${itemCount} 件と履歴も削除され、元に戻せません。`
        : `Vault「${label}」を削除しますか？元に戻せません。`;
    if (!window.confirm(message)) return;
    setBusy(true);
    await onDelete();
    setBusy(false);
  };

  return (
    <div className="vault-header">
      <h2 className="vault-name">{name ?? "（復号できません）"}</h2>
      {name !== null && (
        <button
          type="button"
          className="small"
          disabled={busy}
          onClick={() => setEditing({ name, baseVersion: vault.server.version })}
        >
          名前を変更
        </button>
      )}
      <button type="button" className="small danger" disabled={busy} onClick={remove}>
        Vault を削除
      </button>
    </div>
  );
}
