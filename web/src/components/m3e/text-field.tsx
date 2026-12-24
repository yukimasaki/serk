import * as React from "react"
import { cn } from "@/lib/m3e/cn"

/*
 * 入力欄（#414）。ラベルは欄の上に置き、欄は溝の形にする。Props は M3E の部品のまま。
 */
type TextFieldProps = Omit<React.ComponentProps<"input">, "size" | "prefix"> & {
    label?: React.ReactNode
    supportingText?: React.ReactNode
    error?: boolean
    errorText?: React.ReactNode
    leadingIcon?: React.ReactNode
    trailingIcon?: React.ReactNode
    prefix?: React.ReactNode
    suffix?: React.ReactNode
    /** grow into a textarea */
    multiline?: boolean
    rows?: number
    containerClassName?: string
  }

function TextField({
  label,
  supportingText,
  error,
  errorText,
  leadingIcon,
  trailingIcon,
  prefix,
  suffix,
  multiline,
  rows = 3,
  className,
  containerClassName,
  id,
  disabled,
  placeholder,
  ...props
}: TextFieldProps) {
  const autoId = React.useId()
  const inputId = id ?? autoId
  const supportId = `${inputId}-support`
  const support = error && errorText ? errorText : supportingText

  const inputClass = cn(
    "w-full min-w-0 flex-1 bg-transparent px-4 py-3 text-[16px] leading-6 text-on-surface outline-none placeholder:text-on-surface-variant disabled:cursor-not-allowed",
    multiline && "field-sizing-content resize-none",
    className
  )

  const control = multiline ? (
    <textarea
      id={inputId}
      rows={rows}
      disabled={disabled}
      placeholder={placeholder}
      aria-invalid={error || undefined}
      aria-describedby={support ? supportId : undefined}
      className={inputClass}
      // ref differs per element; the multiline branch swaps input for textarea
      // oxlint-disable-next-line no-unsafe-type-assertion
      {...(props as React.ComponentProps<"textarea">)}
    />
  ) : (
    <input
      id={inputId}
      disabled={disabled}
      placeholder={placeholder}
      aria-invalid={error || undefined}
      aria-describedby={support ? supportId : undefined}
      className={inputClass}
      {...props}
    />
  )

  return (
    <div
      data-slot="text-field"
      data-error={error || undefined}
      data-disabled={disabled || undefined}
      className={cn("flex w-full flex-col gap-1.5", containerClassName)}
    >
      {label && (
        <label htmlFor={inputId} className="text-[13px] leading-[1.6] text-on-surface-variant">
          {label}
        </label>
      )}
      <div
        className={cn(
          "flex min-h-12 w-full items-center rounded-sm bg-(--brand-field) shadow-[inset_0_0_0_1px_var(--brand-field-line),inset_0_1px_2px_var(--brand-shade-2)] focus-within:outline-[2.5px] focus-within:outline-offset-2 focus-within:outline-(--brand-ink)",
          error && "shadow-[inset_0_0_0_2px_var(--brand-warning)]",
          disabled && "pointer-events-none opacity-45"
        )}
      >
        {leadingIcon && (
          <span className="flex shrink-0 items-center pl-3 text-on-surface-variant [&_svg]:size-5">{leadingIcon}</span>
        )}
        {prefix && <span className="shrink-0 pl-4 text-on-surface-variant">{prefix}</span>}
        {control}
        {suffix && <span className="shrink-0 pr-4 text-on-surface-variant">{suffix}</span>}
        {trailingIcon && (
          <span className="flex shrink-0 items-center pr-3 text-on-surface-variant [&_svg]:size-5">{trailingIcon}</span>
        )}
      </div>
      {support && (
        <p
          id={supportId}
          className={cn(
            "text-body-small text-on-surface-variant",
            error && "text-error"
          )}
        >
          {support}
        </p>
      )}
    </div>
  )
}

export { TextField }
