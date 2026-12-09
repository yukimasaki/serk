import { useId, useState, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { Checkbox } from "@/components/m3e/checkbox";
import { TextField } from "@/components/m3e/text-field";
import { cn } from "@/lib/m3e/cn";
import { LayersIcon, LockIcon, LogoutIcon, PlusIcon, SettingsIcon, TrashIcon, VaultIcon } from "../icons";
import { useShellNav } from "../shell/AppShell";
import { SensitiveMark } from "../SensitiveMark";

export const ALL = "__all__";
export const TRASH = "__trash__";

/**
 * 左の nav（ワイヤーフレームの「サイドバー」）：すべてのアイテム・Vault・タグ・ゴミ箱と、アカウントの操作。
 * M3 の navigation drawer の項目の形（高さ 40、角は丸く、選んだ項目は secondary-container）にする。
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
    <div className="flex h-full min-h-0 flex-col px-3 pt-3 pb-2">
      <div className="px-4 pt-2 pb-4 text-title-large-emphasized">serk</div>
      <nav aria-label="Vault" className="flex min-h-0 flex-1 flex-col gap-0.5 overflow-y-auto">
        <NavItem
          icon={<LayersIcon />}
          label="すべてのアイテム"
          count={allCount}
          current={selected === ALL && tag === null}
          onClick={() => onSelect(ALL)}
        />
        <NavHeading>Vault</NavHeading>
        <ul className="flex flex-col gap-0.5">
          {vaults.map((v) => (
            <li key={v.id}>
              <NavItem
                icon={<VaultIcon />}
                label={v.name}
                mark={v.sensitive ? <SensitiveMark variant="icon" /> : undefined}
                count={v.count}
                current={v.id === selected && tag === null}
                onClick={() => onSelect(v.id)}
              />
            </li>
          ))}
        </ul>
        <NewVaultForm onCreate={onCreateVault} />
        {tags.length > 0 && (
          <>
            <NavHeading>タグ</NavHeading>
            <ul className="flex flex-col gap-0.5">
              {tags.map(([t, n]) => (
                <li key={t}>
                  <NavItem
                    icon={
                      <span aria-hidden="true" className="w-6 text-center font-mono">
                        #
                      </span>
                    }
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
      <div className="flex flex-col gap-1 border-t border-outline-variant pt-2">
        <NavItem
          icon={<TrashIcon />}
          label="ゴミ箱"
          count={trashCount}
          current={selected === TRASH}
          onClick={() => onSelect(TRASH)}
        />
        <div className="flex items-center gap-3 px-4 pt-1">
          <span
            aria-hidden="true"
            className="grid size-8 shrink-0 place-items-center rounded-full bg-primary-container text-label-large text-on-primary-container uppercase"
          >
            {email.slice(0, 1)}
          </span>
          <span className="min-w-0 flex-1 truncate text-body-medium text-on-surface-variant">{email}</span>
        </div>
        <div className="flex items-center gap-1 px-2">
          <Button
            variant="ghost"
            size="icon"
            data-nav-pick
            aria-label="設定"
            aria-pressed={settingsOpen}
            onClick={onSettings}
          >
            <SettingsIcon />
          </Button>
          <Button variant="ghost" size="icon" aria-label="ロック" onClick={onLock}>
            <LockIcon />
          </Button>
          <Button variant="ghost" size="icon" aria-label="ログアウト" onClick={onLogout}>
            <LogoutIcon />
          </Button>
        </div>
      </div>
    </div>
  );
}

function NavHeading({ children }: { children: ReactNode }) {
  return <h2 className="px-4 pt-4 pb-1 text-title-small text-on-surface-variant">{children}</h2>;
}

function NavItem({
  icon,
  label,
  mark,
  count,
  current,
  onClick,
}: {
  icon: ReactNode;
  label: string;
  /** 名前のあとに置く印（高機密の Vault） */
  mark?: ReactNode;
  count?: number;
  current: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      data-slot="nav-item"
      data-nav-pick
      aria-current={current ? "page" : undefined}
      onClick={onClick}
      className={cn(
        "state-layer flex h-10 w-full shrink-0 cursor-pointer items-center gap-3 rounded-full px-4 text-left text-label-large text-on-surface-variant focus-ring-inset transition-shape [&_svg]:size-5 [&_svg]:shrink-0",
        current && "bg-secondary-container text-on-secondary-container",
      )}
    >
      {icon}
      <span className="min-w-0 flex-1 truncate">{label}</span>
      {mark}
      {count !== undefined && (
        // 件数は見た目の補足。ボタンの名前（Vault 名）には含めない
        <span aria-hidden="true" className="font-mono text-label-medium tabular-nums">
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
      <Button variant="ghost" size="sm" className="mt-1 justify-start self-start px-4" onClick={() => setOpen(true)}>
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
      <TextField label="Vault 名" required autoFocus value={name} onChange={(e) => setName(e.target.value)} />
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

/** 高機密の印を付け外しするチェックボックス（Vault の作成と編集）。 */
export function SensitiveCheckbox({
  id,
  checked,
  onChange,
}: {
  id: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <label htmlFor={id} className="flex cursor-pointer items-center gap-3 py-1 pl-[11px] text-body-large">
      <Checkbox id={id} checked={checked} onCheckedChange={(c) => onChange(c)} />
      高機密
    </label>
  );
}
