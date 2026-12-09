import { useEffect, useId, useState, useSyncExternalStore, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { NativeSelect, NativeSelectOption } from "@/components/m3e/native-select";
import { clipboardGuard, clipboardReadPermission } from "../lib/clipboard";
import { AUTO_LOCK_CHOICES, CLIPBOARD_CLEAR_CHOICES, updateSettings, useSettings } from "../lib/settings";
import { PaneTopBar } from "./ItemDetail";

function minutesLabel(m: number): string {
  return m % 60 === 0 ? `${m / 60} 時間` : `${m} 分`;
}

function secondsLabel(s: number): string {
  return s % 60 === 0 ? `${s / 60} 分` : `${s} 秒`;
}

/**
 * 設定の 1 行。狭い幅では折り返し、注記は操作の下の行に置く。操作は行の幅を超えない（幅 320px でもはみ出さない）。
 */
function SettingsRow({
  label,
  labelId,
  note,
  children,
}: {
  label: ReactNode;
  labelId?: string;
  note?: ReactNode;
  children: ReactNode;
}) {
  return (
    <div
      data-slot="settings-row"
      className="flex min-h-14 max-w-176 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-2 @min-[480px]:px-6"
    >
      <span id={labelId} className="min-w-0 text-body-large">
        {label}
      </span>
      <span className="max-w-full">{children}</span>
      {note && <span className="basis-full text-body-small text-on-surface-variant">{note}</span>}
    </div>
  );
}

export function SettingsPanel({ onClose }: { onClose: () => void }) {
  const settings = useSettings();
  const titleId = useId();
  const lockId = useId();
  const clipId = useId();
  const clipNoteId = useId();
  const autoClearBlocked = useSyncExternalStore(clipboardGuard.subscribe, clipboardGuard.getAutoClearBlocked);

  return (
    <section className="@container flex min-h-full flex-col" aria-labelledby={titleId}>
      <PaneTopBar onBack={onClose} onClose={onClose} />
      <h2 id={titleId} className="px-4 pt-1 pb-3 text-title-large @min-[480px]:px-6">
        設定
      </h2>
      <div className="flex flex-col pb-6">
        <SettingsRow label={<label htmlFor={lockId}>自動ロック</label>}>
          <NativeSelect
            id={lockId}
            size="sm"
            className="w-32 max-w-full"
            value={settings.autoLockMinutes}
            onChange={(e) => updateSettings({ autoLockMinutes: Number(e.target.value) })}
          >
            {AUTO_LOCK_CHOICES.map((m) => (
              <NativeSelectOption key={m} value={m}>
                {minutesLabel(m)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </SettingsRow>
        <SettingsRow
          label={<label htmlFor={clipId}>クリップボードの消去</label>}
          note={autoClearBlocked && <span id={clipNoteId}>このブラウザでは自動で消去できません</span>}
        >
          <NativeSelect
            id={clipId}
            size="sm"
            className="w-32 max-w-full"
            aria-describedby={autoClearBlocked ? clipNoteId : undefined}
            value={settings.clipboardClearSeconds}
            onChange={(e) => updateSettings({ clipboardClearSeconds: Number(e.target.value) })}
          >
            {CLIPBOARD_CLEAR_CHOICES.map((s) => (
              <NativeSelectOption key={s} value={s}>
                {secondsLabel(s)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </SettingsRow>
        <ClipboardReadRow />
        <SettingsRow label="ライセンス">
          {/* ビルドのときに third-party/generate.mjs が public/ に作る（無いビルドでは開けない） */}
          <a
            href="/THIRD-PARTY-NOTICES.txt"
            target="_blank"
            rel="noopener noreferrer"
            className="text-body-medium text-primary underline"
          >
            第三者ライセンス
          </a>
        </SettingsRow>
      </div>
    </section>
  );
}

/**
 * クリップボードの読み取りの権限。許可すると、消す前に中身を確かめ、利用者が別のものを
 * コピーしていたら消さない。権限を問い合わせられないブラウザでは出さない。
 */
function ClipboardReadRow() {
  const labelId = useId();
  const [state, setState] = useState<PermissionState | "unsupported" | null>(null);
  useEffect(() => {
    let alive = true;
    void clipboardReadPermission().then((s) => {
      if (alive) setState(s);
    });
    return () => {
      alive = false;
    };
  }, []);
  if (state === null || state === "unsupported") return null;

  const request = async () => {
    try {
      // 読み取りを試すと、ブラウザが許可を求める。中身は使わない。
      await navigator.clipboard.readText();
    } catch {
      // 拒否された。
    }
    setState(await clipboardReadPermission());
  };

  return (
    <SettingsRow label="クリップボードの読み取り" labelId={labelId}>
      {state === "granted" && <span className="text-body-medium text-on-surface-variant">許可済み</span>}
      {state === "denied" && <span className="text-body-medium text-on-surface-variant">ブロック中</span>}
      {state === "prompt" && (
        <Button variant="tonal" size="sm" aria-describedby={labelId} onClick={request}>
          許可
        </Button>
      )}
    </SettingsRow>
  );
}
