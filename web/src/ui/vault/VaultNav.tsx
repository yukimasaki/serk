import { useId, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { VaultMark, VaultSlot } from "../../brand";
import { LayersIcon, LockIcon, LogoutIcon, PlusIcon, SettingsIcon, TrashIcon } from "../icons";
import { useShellNav } from "../shell/AppShell";
import { SensitiveCheckbox, SensitiveMark } from "../SensitiveMark";

export const ALL = "__all__";
export const TRASH = "__trash__";

/**
 * 左の nav：Vault、すべてのアイテム・ゴミ箱、タグと、アカウントの操作。
 * 選んだ Vault は溝だけを残し、図形は一覧の見出しに出す（#414）。
 */
export function VaultNav({
  vaults,
  selected,
  onSelect,
  allCount,
  trashCount,
  tags,
  tag,
  onTag,
  email,
  settingsOpen,
  onSettings,
  onLock,
  onLogout,
  onCreateVault,
}: {
  vaults: { id: string; name: string; count: number; sensitive: boolean }[];
  /** 選んでいる Vault の ID か、`ALL`・`TRASH` */
  selected: string | null;
  onSelect: (id: string) => void;
  allCount: number;
  trashCount: number;
  tags: [string, number][];
  tag: string | null;
  onTag: (tag: string) => void;
  email: string;
  settingsOpen: boolean;
  onSettings: () => void;
  onLock: () => void;
  onLogout: () => void;
  onCreateVault: (name: string, sensitive: boolean) => Promise<boolean>;
}) {
  return (
    <div className="flex h-full min-h-0 flex-col pt-6 pr-3 pb-4 pl-5">
      <div className="px-2 pb-[26px] text-[25px] leading-none font-extrabold tracking-[-0.045em]">serk</div>
      <nav aria-label="Vault" className="-m-1 flex min-h-0 flex-1 flex-col overflow-y-auto p-1 [scrollbar-width:thin]">
        <ul>
          {vaults.map((v) => {
            const current = v.id === selected && tag === null;
            return (
              <li key={v.id}>
                <NavItem
                  vault
                  icon={
                    current ? <VaultSlot vaultId={v.id} size={38} /> : <VaultMark vaultId={v.id} size={38} />
                  }
                  label={v.name}
                  mark={v.sensitive ? <SensitiveMark inName className="block" /> : undefined}
                  count={v.count}
                  current={current}
                  onClick={() => onSelect(v.id)}
                />
              </li>
            );
          })}
        </ul>
        <NewVaultForm onCreate={onCreateVault} />
        <div className="mt-3 border-t border-outline-variant pt-3">
          <NavItem
            icon={<LayersIcon />}
            label="すべてのアイテム"
            count={allCount}
            current={selected === ALL && tag === null}
            onClick={() => onSelect(ALL)}
          />
          <NavItem
            icon={<TrashIcon />}
            label="ゴミ箱"
            count={trashCount}
            current={selected === TRASH}
            onClick={() => onSelect(TRASH)}
          />
        </div>
        {tags.length > 0 && (
          <>
            <h2 className="px-2 pt-4 pb-1 text-[12px] font-bold text-on-surface-variant">タグ</h2>
            <ul>
              {tags.map(([t, n]) => (
                <li key={t}>
                  <NavItem
                    icon={<span aria-hidden="true">#</span>}
                    label={t}
                    count={n}
                    current={tag === t}
                    onClick={() => onTag(t)}
                  />
                </li>
              ))}
            </ul>
          </>
        )}
      </nav>
      <div className="flex items-center pt-3 pl-2 text-[13px] text-on-surface-variant">
        <span className="min-w-0 flex-1 truncate" title={email}>
          {email}
        </span>
        <Button
          variant="ghost"
          size="icon"
          data-nav-pick
          className="w-8 max-[1099px]:w-10"
          aria-label="設定"
          title="設定"
          aria-pressed={settingsOpen}
          onClick={onSettings}
        >
          <SettingsIcon />
        </Button>
        <Button
          variant="ghost"
          size="icon"
          className="w-8 max-[1099px]:w-10"
          aria-label="ロック"
          title="ロック"
          onClick={onLock}
        >
          <LockIcon />
        </Button>
        <Button
          variant="ghost"
          size="icon"
          className="w-8 max-[1099px]:w-10"
          aria-label="ログアウト"
          title="ログアウト"
          onClick={onLogout}
        >
          <LogoutIcon />
        </Button>
      </div>
    </div>
  );
}

function NavItem({
  icon,
  label,
  mark,
  count,
  current,
  vault = false,
  onClick,
}: {
  icon: ReactNode;
  label: string;
  /** 名前の下に置く表示（高機密の Vault） */
  mark?: ReactNode;
  count?: number;
  current: boolean;
  /** Vault の行（図形を置く高さにする） */
  vault?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      data-slot="nav-item"
      data-vault={vault || undefined}
      data-nav-pick
      aria-current={current ? "page" : undefined}
      onClick={onClick}
      className="shelf-item"
    >
      <span className={vault ? undefined : "grid place-items-center [&_svg]:size-5"}>{icon}</span>
      <span className="min-w-0">
        <span className="line-clamp-2 [overflow-wrap:anywhere]">{label}</span>
        {mark}
      </span>
      {count !== undefined && (
        // 件数は見た目の補足。ボタンの名前（Vault 名）には含めない
        <span aria-hidden="true" className="shelf-count">
          {count}
        </span>
      )}
    </button>
  );
}

function NewVaultForm({ onCreate }: { onCreate: (name: string, sensitive: boolean) => Promise<boolean> }) {
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const [sensitive, setSensitive] = useState(false);
  const [busy, setBusy] = useState(false);
  const sensitiveId = useId();
  const { closeNav } = useShellNav();

  if (!open) {
    return (
      <Button variant="ghost" size="sm" className="mt-1 w-full justify-start gap-[23px] pl-[17px]!" onClick={() => setOpen(true)}>
        <PlusIcon data-icon="inline-start" />
        新規 Vault
      </Button>
    );
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const ok = await onCreate(name.trim(), sensitive);
    setBusy(false);
    if (ok) {
      setName("");
      setSensitive(false);
      setOpen(false);
      // 作った Vault の一覧が見えるように、引き出した nav を閉じる
      closeNav();
    }
  };
  return (
    <form className="mt-2 flex flex-col gap-2 px-1" onSubmit={submit}>
      <TextField label="Vault 名" required autoFocus spellCheck={false} value={name} onChange={(e) => setName(e.target.value)} />
      <SensitiveCheckbox id={sensitiveId} checked={sensitive} onChange={setSensitive} />
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={busy || name.trim() === ""}>
          作成
        </Button>
        <Button type="button" variant="text" size="sm" onClick={() => setOpen(false)}>
          キャンセル
        </Button>
      </div>
    </form>
  );
}

