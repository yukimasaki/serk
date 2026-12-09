import { Checkbox } from "@/components/m3e/checkbox";
import { cn } from "@/lib/m3e/cn";
import { ShieldIcon } from "./icons";

/**
 * 高機密の Vault の印（#125）。琥珀の固定の色（`sensitive` のトークン、#93）で、承認の画面（#133）の印と同じ見た目にする。
 *
 * - `chip`：盾と「高機密」の文字（Vault の見出し）
 * - `icon`：盾だけ（nav の Vault のように幅の狭い所）。支援技術には名前の続きとして「（高機密）」と読ませる
 */
export function SensitiveMark({ variant = "chip", className }: { variant?: "chip" | "icon"; className?: string }) {
  if (variant === "icon") {
    return (
      <span
        data-slot="sensitive-mark"
        title="高機密"
        className={cn(
          "inline-grid size-6 shrink-0 place-items-center rounded-full bg-sensitive-container text-on-sensitive-container [&_svg]:size-4",
          className,
        )}
      >
        <ShieldIcon />
        <span className="sr-only">（高機密）</span>
      </span>
    );
  }
  return (
    <span
      data-slot="sensitive-mark"
      className={cn(
        "inline-flex shrink-0 items-center gap-1.5 rounded-sm bg-sensitive-container py-1 pr-3 pl-2 text-label-large text-on-sensitive-container [&_svg]:size-4.5",
        className,
      )}
    >
      <ShieldIcon />
      高機密
    </span>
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
