import { useId } from "react";
import { cn } from "@/lib/m3e/cn";
import { CopyButton } from "./CopyButton";
import { PaneTopBar } from "./ItemDetail";
import { IMPORT_GUIDE_URL, agentPrompt, importCommands, loginCommand } from "./vault/importGuide";

/** 貼り付ける文字列の 1 区切り（見出し・中身・［コピー］）。 */
function CopyBlock({
  title,
  value,
  copyLabel,
  wrap,
}: {
  title: string;
  value: string;
  copyLabel: string;
  /** 折り返す（文）か、行のまま横にスクロールさせる（コマンド） */
  wrap: boolean;
}) {
  const titleId = useId();
  return (
    <section aria-labelledby={titleId} className="flex max-w-176 flex-col gap-2 px-4 py-3 @min-[480px]:px-6">
      <div className="flex items-center justify-between gap-2">
        <h3 id={titleId} className="text-title-medium">
          {title}
        </h3>
        <CopyButton value={value} label={copyLabel} keep />
      </div>
      <pre
        className={cn(
          "overflow-x-auto rounded-md bg-surface-container-high px-4 py-3 font-mono text-body-medium",
          wrap ? "whitespace-pre-wrap [overflow-wrap:anywhere]" : "whitespace-pre",
        )}
      >
        {value}
      </pre>
    </section>
  );
}

/**
 * インポートの画面。エージェントに貼る 1 行の指示と、手で進める人のための CLI のコマンドを出す。
 * 取り込みそのものは CLI（`serk import`）が行う。どちらにも秘密の値は入れない。
 */
export function ImportPanel({
  serverUrl,
  email,
  vaultId,
  onClose,
}: {
  serverUrl: string;
  email: string;
  /** 選んでいる Vault の ID（すべて・タグ・ゴミ箱の表示では `null`）。名前は重なることがあるので ID で指す */
  vaultId: string | null;
  onClose: () => void;
}) {
  const titleId = useId();
  return (
    <section className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <PaneTopBar onBack={onClose} onClose={onClose} />
      <h2 id={titleId} className="px-4 pt-1 pb-3 text-[28px] leading-tight font-bold @min-[480px]:px-6">
        インポート
      </h2>
      <div className="flex flex-col pb-6">
        <CopyBlock title="AI エージェントに貼り付け" value={agentPrompt(serverUrl)} copyLabel="AI エージェントへの指示をコピー" wrap />
        <CopyBlock title="CLI でログイン" value={loginCommand(serverUrl, email)} copyLabel="ログインのコマンドをコピー" wrap={false} />
        <CopyBlock title="CLI でインポート" value={importCommands(vaultId)} copyLabel="インポートのコマンドをコピー" wrap={false} />
        <p className="px-4 py-2 text-body-medium @min-[480px]:px-6">
          <a className="text-primary underline underline-offset-4" href={IMPORT_GUIDE_URL} target="_blank" rel="noreferrer">
            手順
          </a>
        </p>
      </div>
    </section>
  );
}
