import type { ReactNode } from "react";
import { CoverGrip, VerificationCode, VerificationCodeBand } from "@web/brand";

export const input = "pop-input";
export const button = "pop-button pop-button-primary brand-lift";
export const subtle = "pop-button brand-lift";
export const link = "pop-link";

const ICONS = {
  back: <path d="M16 10H5M9.5 4.5L4 10l5.5 5.5" />,
  copy: (
    <>
      <rect x="7" y="7" width="9.5" height="9.5" rx="2" />
      <path d="M13 7V5.5a2 2 0 0 0-2-2H5.5a2 2 0 0 0-2 2V11a2 2 0 0 0 2 2H7" />
    </>
  ),
  done: <path d="M4 10.5l4 4 8-9" />,
  info: (
    <>
      <circle cx="10" cy="10" r="7" />
      <path d="M10 9.3v4M10 6.6v.1" />
    </>
  ),
  key: (
    <>
      <circle cx="7" cy="13" r="3.5" />
      <path d="M9.6 10.4L16.5 3.5M13.5 6.5l2.5 2.5" />
    </>
  ),
  lock: (
    <>
      <rect x="4" y="9" width="12" height="8" rx="2" />
      <path d="M6.5 9V6.5a3.5 3.5 0 0 1 7 0V9" />
    </>
  ),
  search: (
    <>
      <circle cx="9" cy="9" r="5.5" />
      <path d="M13.2 13.2L17 17" />
    </>
  ),
  settings: (
    <>
      <path d="M3 6h7M14 6h3M3 14h3M10 14h7" />
      <circle cx="12" cy="6" r="2" />
      <circle cx="8" cy="14" r="2" />
    </>
  ),
  sync: <path d="M16 8A6.3 6.3 0 0 0 4.6 6.6L3.5 8M4 12a6.3 6.3 0 0 0 11.4 1.4l1.1-1.4M3.5 4v4h4M16.5 16v-4h-4" />,
  user: (
    <>
      <circle cx="10" cy="6.5" r="3.2" />
      <path d="M3.8 16.8a6.3 6.3 0 0 1 12.4 0" />
    </>
  ),
  warning: (
    <>
      <path d="M10 3L18 16.5H2z" />
      <path d="M10 8.2v3.6M10 14.2v.1" />
    </>
  ),
};

export type IconName = keyof typeof ICONS;

export function Icon({ name }: { name: IconName }) {
  return (
    <svg className="pop-icon" viewBox="0 0 20 20" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

export function IconButton(props: { icon: IconName; label: string; disabled?: boolean; autoFocus?: boolean; onClick: () => void }) {
  return (
    <button
      type="button"
      className="pop-icon-button"
      aria-label={props.label}
      title={props.label}
      disabled={props.disabled}
      autoFocus={props.autoFocus}
      onClick={props.onClick}
    >
      <Icon name={props.icon} />
    </button>
  );
}

/** ポップアップの枠。`actions` は上の帯の右のボタン。 */
export function Shell({ actions, children }: { actions?: ReactNode; children: ReactNode }) {
  return (
    <main className="pop brand-root">
      <header className="pop-head">
        <h1 className="pop-logo">serk</h1>
        {actions}
      </header>
      <div className="pop-body">{children}</div>
    </main>
  );
}

/** 蓋。中に置いているあいだ、ポップアップの全体が蓋の色になる（`style.css`）。 */
export function Cover({ children }: { children: ReactNode }) {
  return (
    <div className="pop-cover">
      {children}
      <CoverGrip />
    </div>
  );
}

export function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="mb-3 block text-sm">
      <span className="mb-1 block font-bold">{label}</span>
      {children}
    </label>
  );
}

/** エラー（`alert`）と知らせ（`status`）。`role` を渡さなければ、読み上げの役割は中身で付ける。 */
export function Note({ role, warning, children }: { role?: "alert" | "status" | "note"; warning?: boolean; children: ReactNode }) {
  return (
    <div className={`pop-note ${warning ? "pop-note-warning" : ""}`}>
      <Icon name={warning ? "warning" : "info"} />
      <div role={role}>{children}</div>
    </div>
  );
}

/** 承認を待っている印。 */
export function Waiting() {
  return (
    <p className="pop-wait" role="status">
      <i className="pop-spinner" aria-hidden="true" />
      承認待ち
    </p>
  );
}

/** 蓋に彫った、承認ウィンドウか承認ページと見比べる確認コード。 */
export function CoverCode({ code, testId }: { code: string; testId?: string }) {
  const words = code.trim().split(/\s+/).length;
  return (
    <div className="pop-cover-code">
      <p className="text-sm">確認コード</p>
      <p data-testid={testId}>
        <VerificationCode code={code} lines={words > 1 ? 2 : 1} className={words > 1 ? undefined : "pop-code-long"} />
      </p>
    </div>
  );
}

/** 承認ウィンドウと見比べる確認コード（#135）の帯。ほかの画面に並べて出すときに使う。 */
export function CodeBand({ code }: { code: string }) {
  return (
    <div className="-mx-5 mb-3" role="status">
      <VerificationCodeBand code={code} />
    </div>
  );
}

/**
 * 高機密の Vault の印（#125）。
 */
export function SensitiveMark() {
  return (
    <span className="pop-sensitive">
      <Icon name="warning" />
      <span className="brand-sr-only">（</span>高機密<span className="brand-sr-only">）</span>
    </span>
  );
}
