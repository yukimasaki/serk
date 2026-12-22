import type { ReactNode } from "react";

export const input = "w-full rounded border border-gray-300 px-2 py-1 text-sm";
export const button = "rounded bg-gray-900 px-3 py-1 text-sm text-white disabled:opacity-50";
export const subtle = "rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50";

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="mb-2 block text-sm">
      <span className="mb-1 block">{label}</span>
      {children}
    </label>
  );
}

/** 承認の画面と見比べる、受取先の指紋（#135）。 */
export function Fingerprint({ value }: { value: string }) {
  return (
    <div className="mb-2 text-sm" role="status">
      <p className="text-xs text-gray-600">受取先の指紋</p>
      <p className="font-mono">{value}</p>
      <p className="mt-1">承認の画面と同じ指紋のときだけ［解錠］を押してください</p>
    </div>
  );
}
