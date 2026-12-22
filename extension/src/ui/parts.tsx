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
