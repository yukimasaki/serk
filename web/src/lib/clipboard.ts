/**
 * コピーした値を、決めた時間のあとにクリップボードから消す。
 *
 * 消す前に、利用者が別のものをコピーしていないかを確かめ、していたら消さない。
 *
 * - クリップボードを読める（`clipboard-read` の権限が許可済み）なら、中身がコピーした値のままのときだけ消す
 * - 読めない（権限が未許可・拒否、Firefox や Safari のように権限を問い合わせられない）なら、
 *   このページで `copy`・`cut` が起きていなければ消す。ほかのアプリでのコピーは見分けられないので、
 *   その場合も消す（秘密の値を残すより、利用者のコピーを消すほうを選ぶ）
 * - ブラウザは、フォーカスの無いページからクリップボードに書かせない。期限のときにフォーカスが
 *   無ければ、フォーカスが戻ったときに消す
 *
 * 時間は壁時計で数えるので、タブが隠れていたあいだも数えに入る。
 */

export type ClipboardDeps = {
  clipboard: () => Pick<Clipboard, "writeText"> & Partial<Pick<Clipboard, "readText">>;
  /** 許可を求める画面を出さずにクリップボードを読めるか。 */
  canRead: () => Promise<boolean>;
  now: () => number;
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
  target: Window;
};

type Pending = { value: string; deadline: number; copiedElsewhere: boolean };

export async function clipboardReadPermission(): Promise<PermissionState | "unsupported"> {
  try {
    const status = await navigator.permissions.query({ name: "clipboard-read" as PermissionName });
    return status.state;
  } catch {
    return "unsupported";
  }
}

function browserDeps(): ClipboardDeps {
  return {
    clipboard: () => navigator.clipboard,
    canRead: async () =>
      typeof navigator.clipboard?.readText === "function" && (await clipboardReadPermission()) === "granted",
    now: () => Date.now(),
    setTimeout: (fn, ms) => window.setTimeout(fn, ms),
    clearTimeout: (handle) => window.clearTimeout(handle as number),
    target: window,
  };
}

export class ClipboardGuard {
  private pending: Pending | null = null;
  private timer: unknown = null;
  private waitingForFocus = false;
  private listening = false;
  private readonly deps: ClipboardDeps;

  constructor(deps?: ClipboardDeps) {
    this.deps = deps ?? browserDeps();
  }

  /** 値をコピーし、`clearAfterMs` のあとに消す予定を入れる（前の予定は取り消す）。 */
  async copy(value: string, clearAfterMs: number): Promise<void> {
    await this.deps.clipboard().writeText(value);
    this.listen();
    this.pending = { value, deadline: this.deps.now() + clearAfterMs, copiedElsewhere: false };
    this.schedule(clearAfterMs);
  }

  /** 予定を早め、いますぐ消す（ロックしたとき）。 */
  expire(): Promise<void> {
    if (!this.pending) return Promise.resolve();
    this.pending.deadline = this.deps.now();
    return this.attempt();
  }

  /** 消す予定があるか（テスト用）。 */
  get hasPending(): boolean {
    return this.pending !== null;
  }

  private listen(): void {
    if (this.listening) return;
    this.listening = true;
    const doc = this.deps.target.document;
    const copied = () => {
      if (this.pending) this.pending.copiedElsewhere = true;
    };
    doc.addEventListener("copy", copied, true);
    doc.addEventListener("cut", copied, true);
    const retry = () => {
      if (this.waitingForFocus) void this.attempt();
    };
    this.deps.target.addEventListener("focus", retry);
    doc.addEventListener("visibilitychange", retry);
  }

  private schedule(ms: number): void {
    if (this.timer !== null) this.deps.clearTimeout(this.timer);
    this.timer = this.deps.setTimeout(() => {
      this.timer = null;
      void this.attempt();
    }, Math.max(0, ms));
  }

  private async attempt(): Promise<void> {
    const pending = this.pending;
    if (!pending) return;
    const left = pending.deadline - this.deps.now();
    if (left > 0) {
      this.schedule(left);
      return;
    }
    if (pending.copiedElsewhere) {
      this.finish(pending);
      return;
    }
    const clipboard = this.deps.clipboard();
    if (clipboard.readText && (await this.deps.canRead())) {
      try {
        const text = await clipboard.readText();
        if (this.pending !== pending) return;
        if (text !== pending.value) {
          // 利用者が別のものをコピーした。
          this.finish(pending);
          return;
        }
      } catch {
        // 読めなかった。読めないときの扱い（消す）に進む。
      }
    }
    if (this.pending !== pending) return;
    try {
      await clipboard.writeText("");
      this.finish(pending);
    } catch {
      // フォーカスが外れたなどで書けなかった。フォーカスが戻ったらやり直す。
      this.waitingForFocus = true;
    }
  }

  private finish(pending: Pending): void {
    if (this.pending !== pending) return;
    this.pending = null;
    this.waitingForFocus = false;
    if (this.timer !== null) {
      this.deps.clearTimeout(this.timer);
      this.timer = null;
    }
  }
}

/** 画面全体で 1 つの見張り。 */
export const clipboardGuard = new ClipboardGuard();
