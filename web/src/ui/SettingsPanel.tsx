import { useEffect, useId, useState, useSyncExternalStore } from "react";
import { clipboardGuard, clipboardReadPermission } from "../lib/clipboard";
import { AUTO_LOCK_CHOICES, CLIPBOARD_CLEAR_CHOICES, updateSettings, useSettings } from "../lib/settings";

function minutesLabel(m: number): string {
  return m % 60 === 0 ? `${m / 60} 時間` : `${m} 分`;
}

function secondsLabel(s: number): string {
  return s % 60 === 0 ? `${s / 60} 分` : `${s} 秒`;
}

export function SettingsPanel({ onClose }: { onClose: () => void }) {
  const settings = useSettings();
  const lockId = useId();
  const clipId = useId();
  const clipNoteId = useId();
  const autoClearBlocked = useSyncExternalStore(clipboardGuard.subscribe, clipboardGuard.getAutoClearBlocked);

  return (
    <section className="settings" aria-labelledby="settings-title">
      <header className="detail-header">
        <h2 id="settings-title">設定</h2>
        <button type="button" onClick={onClose}>
          閉じる
        </button>
      </header>
      <div className="settings-row">
        <label htmlFor={lockId}>自動ロック</label>
        <select
          id={lockId}
          value={settings.autoLockMinutes}
          onChange={(e) => updateSettings({ autoLockMinutes: Number(e.target.value) })}
        >
          {AUTO_LOCK_CHOICES.map((m) => (
            <option key={m} value={m}>
              {minutesLabel(m)}
            </option>
          ))}
        </select>
      </div>
      <div className="settings-row">
        <label htmlFor={clipId}>クリップボードの消去</label>
        {autoClearBlocked && (
          <span id={clipNoteId} className="settings-note">
            このブラウザでは自動で消去できません
          </span>
        )}
        <select
          id={clipId}
          aria-describedby={autoClearBlocked ? clipNoteId : undefined}
          value={settings.clipboardClearSeconds}
          onChange={(e) => updateSettings({ clipboardClearSeconds: Number(e.target.value) })}
        >
          {CLIPBOARD_CLEAR_CHOICES.map((s) => (
            <option key={s} value={s}>
              {secondsLabel(s)}
            </option>
          ))}
        </select>
      </div>
      <ClipboardReadRow />
      <div className="settings-row">
        <span>ライセンス</span>
        {/* ビルドのときに third-party/generate.mjs が public/ に作る（無いビルドでは開けない） */}
        <a href="/THIRD-PARTY-NOTICES.txt" target="_blank" rel="noopener noreferrer">
          第三者ライセンス
        </a>
      </div>
    </section>
  );
}

/**
 * クリップボードの読み取りの権限。許可すると、消す前に中身を確かめ、利用者が別のものを
 * コピーしていたら消さない。権限を問い合わせられないブラウザでは出さない。
 */
function ClipboardReadRow() {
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
    <div className="settings-row">
      <span>クリップボードの読み取り</span>
      {state === "granted" && <span className="muted">許可済み</span>}
      {state === "denied" && <span className="muted">ブロック中</span>}
      {state === "prompt" && (
        <button type="button" className="small" onClick={request}>
          許可
        </button>
      )}
    </div>
  );
}
