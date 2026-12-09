/**
 * `cn` taught the M3 Expressive utilities, so it doesn't mistake
 * `text-label-large` (a font size) for a text color and drop `text-on-primary`.
 *
 * M3E components import it from here.
 *
 * serk: shadcn-m3e の版は `cn` パッケージ（cn/config の createCn）を使うが、実行時に表を組み立てる分だけ
 * JS が約 40 kB 大きくなるので、同じ設定を tailwind-merge の extendTailwindMerge で組む（#93）。
 */
import { clsx, type ClassValue } from "clsx"
import { extendTailwindMerge } from "tailwind-merge"

const TYPE_ROLES = ["display", "headline", "title", "body", "label"]
const TYPE_SIZES = ["large", "medium", "small"]
const typeScale = TYPE_ROLES.flatMap((r) =>
  TYPE_SIZES.flatMap((s) => [`${r}-${s}`, `${r}-${s}-emphasized`])
)

const twMerge = extendTailwindMerge<
  "state-layer" | "state-layer-color" | "ripple-color" | "motion"
>({
  extend: {
    classGroups: {
      "font-size": [{ text: typeScale }],
      shadow: [
        {
          shadow: [
            "elevation-0",
            "elevation-1",
            "elevation-2",
            "elevation-3",
            "elevation-4",
            "elevation-5",
          ],
        },
      ],
      "state-layer": ["state-layer", "state-layer-circle"],
      "state-layer-color": [{ "state-layer": [(v: string) => v !== "circle"] }],
      "ripple-color": [{ ripple: [() => true] }],
      motion: [
        {
          motion: [
            "spatial-fast",
            "spatial-default",
            "spatial-slow",
            "effects-fast",
            "effects-default",
            "effects-slow",
          ],
        },
      ],
    },
  },
})

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export { clsx }
