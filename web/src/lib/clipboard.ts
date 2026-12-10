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
 * - Safari・Firefox のように、利用者の操作なしの書き込みを断るブラウザでは、フォーカスがあっても
 *   消せない。そのときは `needsManualClear` を立て、画面に［クリップボードを消去］を出す
 *   （利用者のクリックの中で `clearNow()` を呼べば書き込める）
 *
 * 時間は壁時計で数えるので、タブが隠れていたあいだも数えに入る。
 */

export type ClipboardDeps = {
  clipboard: () => Pick<Clipboard, "writeText"> & Partial<Pick<Clipboard, "readText">>;
  /** 許可を求める画面を出さずにクリップボードを読めるか。 */
  canRead: () => Promise<boolean>;
  hasFocus: () => boolean;
  now: () => number;
  setTimeout: (fn: () => void, ms: number) => unknown;
  clearTimeout: (handle: unknown) => void;
  target: Window;
};

type Pending = {
  value: string;
  deadline: number;
  copiedElsewhere: boolean;
  /** 書き込みが終わる前にロックなどで消すことになった。 */
  expireOnWrite: boolean;
};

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
    hasFocus: () => document.hasFocus(),
    now: () => Date.now(),
    setTimeout: (fn, ms) => window.setTimeout(fn, ms),
    clearTimeout: (handle) => window.clearTimeout(handle as number),
    target: window,
  };
}

export class ClipboardGuard {
  /** 書き込みが終わり、消す予定に入っているコピー。 */
  private pending: Pending | null = null;
  /** 書き込みを待っているコピー。 */
  private writing = new Set<Pending>();
  private timer: unknown = null;
  private waitingForFocus = false;
  private manual = false;
  /** このブラウザでは時間で消せないと分かった（一度でも、フォーカスがあるのに書けなかった）。 */
  private blocked = false;
  private listening = false;
  private listeners = new Set<() => void>();
  private readonly deps: ClipboardDeps;

  constructor(deps?: ClipboardDeps) {
    this.deps = deps ?? browserDeps();
  }

  /**
   * 値をコピーし、`clearAfterMs` のあとに消す予定を入れる。
   *
   * 前の予定（と手で消してもらう帯）は、新しい書き込みが成功するまで残す。書き込みが断られたら、
   * クリップボードには前の値が残っているので、前の予定のまま消す。
   */
  async copy(value: string, clearAfterMs: number): Promise<void> {
    this.listen();
    const copy: Pending = {
      value,
      deadline: this.deps.now() + clearAfterMs,
      copiedElsewhere: false,
      expireOnWrite: false,
    };
    // 書き込みを始めた時点で記録する。書き込みが終わる前のロックも消す対象にするため。
    this.writing.add(copy);
    try {
      await this.deps.clipboard().writeText(value);
    } finally {
      this.writing.delete(copy);
    }
    // クリップボードに残るのは、最後に書き込みが終わった値。その値を消す予定にする。
    if (this.pending) this.finish(this.pending);
    this.pending = copy;
    this.setManual(false);
    if (copy.expireOnWrite) {
      copy.deadline = this.deps.now();
      await this.attempt();
      return;
    }
    this.schedule(copy.deadline - this.deps.now());
  }

  /**
   * 秘密でない値（エージェントへの指示など）をコピーし、消す予定は入れない。
   * 書き込みが成功したら、前のコピーの消す予定を外す（新しい値まで消さないように）。
   * 断られたら、クリップボードには前の値が残っているので、前の予定のままにする。
   */
  async copyPlain(value: string): Promise<void> {
    await this.deps.clipboard().writeText(value);
    if (this.pending) this.finish(this.pending);
    this.pending = null;
    this.setManual(false);
  }

  /** 予定を早め、いますぐ消す（ロック・ログアウトのとき）。書き込み中のコピーは、書き込みが終わったらすぐ消す。 */
  expire(): Promise<void> {
    for (const copy of this.writing) copy.expireOnWrite = true;
    const pending = this.pending;
    if (!pending) return Promise.resolve();
    pending.deadline = this.deps.now();
    return this.attempt();
  }

  /**
   * 利用者の操作（クリック）の中で呼び、クリップボードをいますぐ空にする。
   * 自動で消せなかったブラウザ向け。消し終えるまでに新しいコピーが入っていたら、その予定は残す。
   */
  async clearNow(): Promise<void> {
    const target = this.pending;
    await this.deps.clipboard().writeText("");
    if (target && this.pending === target) this.finish(target);
    else if (!this.pending) this.setManual(false);
  }

  /** 消す予定があるか（テスト用）。 */
  get hasPending(): boolean {
    return this.pending !== null;
  }

  /** 自動で消せず、利用者の操作で消してもらう必要がある。 */
  get needsManualClear(): boolean {
    return this.manual;
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getNeedsManualClear = (): boolean => this.manual;

  /** このブラウザでは時間で消せない。 */
  getAutoClearBlocked = (): boolean => this.blocked;

  private setManual(value: boolean): void {
    const blocked = this.blocked || value;
    if (this.manual === value && this.blocked === blocked) return;
    this.manual = value;
    this.blocked = blocked;
    for (const l of this.listeners) l();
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
    // 権限の問い合わせや読み取りを待つあいだに、予定が替わったり、このページで別のコピーが
    // 起きたりしていたら消さない。
    if (this.pending !== pending) return;
    if (pending.copiedElsewhere) {
      this.finish(pending);
      return;
    }
    try {
      await clipboard.writeText("");
      this.finish(pending);
    } catch {
      // フォーカスが無ければ、戻ったときにやり直す。フォーカスがあっても書けないのは、
      // 利用者の操作なしの書き込みを断るブラウザ。利用者に消してもらう。
      this.waitingForFocus = true;
      if (this.pending === pending && this.deps.hasFocus()) this.setManual(true);
    }
  }

  private finish(pending: Pending): void {
    if (this.pending !== pending) return;
    this.pending = null;
    this.waitingForFocus = false;
    this.setManual(false);
    if (this.timer !== null) {
      this.deps.clearTimeout(this.timer);
      this.timer = null;
    }
  }
}

/** 画面全体で 1 つの見張り。 */
export const clipboardGuard = new ClipboardGuard();
