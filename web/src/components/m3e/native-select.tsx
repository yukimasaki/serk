import * as React from "react"
import { cn } from "@/lib/m3e/cn"

// serk: 上流は symbols（アイコンの部品）の ArrowDropDownIcon を使う。アイコンの部品は写さず、同じ形の SVG を置く
function ArrowDropDownIcon(props: React.ComponentProps<"svg">) {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" {...props}>
      <path d="M7 10l5 5 5-5z" />
    </svg>
  )
}

type NativeSelectProps = Omit<React.ComponentProps<"select">, "size"> & {
  size?: "sm" | "default"
}

function NativeSelect({
  className,
  size = "default",
  ...props
}: NativeSelectProps) {
  return (
    <div
      className={cn(
        "group/native-select relative w-fit has-[select:disabled]:opacity-50",
        className
      )}
      data-slot="native-select-wrapper"
      data-size={size}
    >
      <select
        data-slot="native-select"
        data-size={size}
        className="h-12 w-full min-w-0 appearance-none rounded-sm bg-(--brand-field) py-1 pr-11 pl-4 text-[16px] text-on-surface shadow-[inset_0_0_0_1px_var(--brand-field-line),inset_0_1px_2px_var(--brand-shade-2)] outline-none select-none focus-visible:outline-[2.5px] focus-visible:outline-offset-2 focus-visible:outline-(--brand-ink) disabled:pointer-events-none disabled:cursor-not-allowed aria-invalid:shadow-[inset_0_0_0_2px_var(--brand-warning)] data-[size=sm]:h-10 data-[size=sm]:text-[14px]"
        {...props}
      />
      <ArrowDropDownIcon
        className="pointer-events-none absolute top-1/2 right-3.5 size-5 -translate-y-1/2 text-on-surface-variant select-none"
        aria-hidden="true"
        data-slot="native-select-icon"
      />
    </div>
  )
}

function NativeSelectOption({
  className,
  ...props
}: React.ComponentProps<"option">) {
  return (
    <option
      data-slot="native-select-option"
      className={cn("bg-[Canvas] text-[CanvasText]", className)}
      {...props}
    />
  )
}

function NativeSelectOptGroup({
  className,
  ...props
}: React.ComponentProps<"optgroup">) {
  return (
    <optgroup
      data-slot="native-select-optgroup"
      className={cn("bg-[Canvas] text-[CanvasText]", className)}
      {...props}
    />
  )
}

export { NativeSelect, NativeSelectOptGroup, NativeSelectOption }
