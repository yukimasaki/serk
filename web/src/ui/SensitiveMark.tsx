import { Checkbox } from "@/components/m3e/checkbox";
import { cn } from "@/lib/m3e/cn";

/**
 * 高機密の Vault の表示（#125）。警告の色の文字で出す（色だけに頼らない）。
 * `inName` は、Vault の名前のすぐ後ろに置くとき。支援技術には名前の続きとして「（高機密）」と読ませる。
 */
export function SensitiveMark({ inName = false, className }: { inName?: boolean; className?: string }) {
  return (
    <span
      data-slot="sensitive-mark"
      className={cn("text-[12px] leading-[1.3] font-bold text-(--brand-warning)", className)}
    >
      {inName && <span className="sr-only">（</span>}
      高機密
      {inName && <span className="sr-only">）</span>}
    </span>
  );
}

/** 「高機密」の設定を切り替えるチェックボックス（Vault の作成と編集）。 */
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
