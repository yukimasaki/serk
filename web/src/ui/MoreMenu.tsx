import type { ReactNode } from "react";
import { Menu } from "@base-ui/react/menu";
import { Button } from "@/components/m3e/button";
import { MoreIcon } from "./icons";

/** 「⋮」のボタンと、そのメニュー（Base UI のメニュー。矢印キーでの移動と、閉じたあとのフォーカスの戻りを含む）。 */
export function MoreMenu({
  label,
  disabled = false,
  children,
}: {
  label: string;
  disabled?: boolean;
  children: ReactNode;
}) {
  return (
    <Menu.Root>
      <Menu.Trigger
        disabled={disabled}
        render={<Button type="button" variant="ghost" size="icon" aria-label={label} className="shrink-0" />}
      >
        <MoreIcon />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner side="bottom" align="end" sideOffset={4} className="z-50">
          <Menu.Popup
            aria-label={label}
            className="brand-lift min-w-[232px] rounded-md bg-surface-container p-1.5 outline-none [--brand-h:14]"
          >
            {children}
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  );
}

export function MenuItem({
  icon,
  onSelect,
  disabled,
  children,
}: {
  icon: ReactNode;
  onSelect: () => void;
  disabled?: boolean;
  children: ReactNode;
}) {
  return (
    <Menu.Item
      disabled={disabled}
      onClick={onSelect}
      className="flex h-10 w-full cursor-pointer items-center gap-3 rounded-sm px-3 text-left text-[14px] text-on-surface outline-none select-none data-disabled:cursor-default data-disabled:opacity-45 data-highlighted:bg-(--brand-hover) [&_svg]:size-5 [&_svg]:text-on-surface-variant"
    >
      {icon}
      {children}
    </Menu.Item>
  );
}
