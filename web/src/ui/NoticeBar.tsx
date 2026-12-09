import type { ReactNode } from "react";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { CloseIcon } from "./icons";

/**
 * 画面の上（または下）に出す通知の帯。`tone` が error なら `role="alert"`、info なら `role="status"` にする。
 * `action` は文の右に置くボタン、`onDismiss` を渡すと右端に［通知を閉じる］を出す。
 */
export function NoticeBar({
  tone,
  children,
  action,
  onDismiss,
  className,
}: {
  tone: "info" | "error";
  children: ReactNode;
  action?: ReactNode;
  onDismiss?: () => void;
  className?: string;
}) {
  return (
    <Alert
      role={tone === "error" ? "alert" : "status"}
      variant={tone === "error" ? "destructive" : "info"}
      className={cn("flex min-h-12 items-center gap-2 rounded-none py-1 pr-2 pl-4 min-[700px]:pl-6", className)}
    >
      <span className="min-w-0 flex-1 py-2 [overflow-wrap:anywhere]">{children}</span>
      {action}
      {onDismiss && (
        <Button
          variant="ghost"
          size="icon-sm"
          className="text-current"
          aria-label="通知を閉じる"
          onClick={onDismiss}
        >
          <CloseIcon />
        </Button>
      )}
    </Alert>
  );
}
