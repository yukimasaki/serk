/**
 * ポップアップでコピーした値を、決めた時間のあとにクリップボードから消す（ADR 0014 の 5、#430）。中身がコピーした
 * 値のままのときだけ消し、あとから別のものがコピーされていたら消さない。
 *
 * ポップアップは閉じると処理が止まるので、期限は service worker が持つ。service worker も止められるので、期限を
 * `chrome.storage.session` に置き、`chrome.alarms` で起こしてもらう。値は受け取らず、照合の値（`clipboardDigest.ts`）
 * だけを一緒に置く。中身を読んで比べるのは offscreen document の中（`offscreenClipboard.ts`）で、ここには結果だけが返る。
 *
 * - ポップアップは、書き込む前に `begin`、書き込みが終わったら `end` を送る（`begin` の応答を待ってから書き込む。
 *   書き込んだ直後にポップアップが閉じても、期限は残っている）
 * - 書き込みに失敗したら、クリップボードには前の値が残っているので、前の予定に戻す
 * - ロックとログアウトのときは、期限を待たずに、同じように比べてから消す（`expire`）
 */
import { parseDigest, type ClipboardDigest } from "./clipboardDigest";
import type { RestrictableArea } from "./storage";

/** コピーした値を消すまでの時間（WebUI の既定と同じ）。`chrome.alarms` の最短も 30 秒。 */
export const CLIPBOARD_CLEAR_MS = 30 * 1000;
/** 読めないか、消せなかったときに、やり直すのをやめるまでの時間。 */
export const CLIPBOARD_GIVE_UP_MS = 5 * 60 * 1000;
export const SESSION_CLIPBOARD = "clipboardClear";

export type ClipboardPlatform = {
  /**
   * クリップボードの中身が `digests` のどれかの値のままなら、空にする。違えば何もしない。中身を読めないか、
   * 書き込めなければ例外（そのときも消さない）。
   */
  clearIfMatches(digests: ClipboardDigest[]): Promise<void>;
  /** `at`（ミリ秒）に `check` を呼ぶよう予約する（`chrome.alarms`）。 */
  schedule(at: number): void;
  cancel(): void;
};

type Copy = {
  digest: ClipboardDigest;
  /** 消す時刻。 */
  at: number;
};

type Pending = Copy & {
  /** ポップアップが書き込んでいる最中。書き込めたかはまだ分からない。 */
  writing: boolean;
  /** 書き込みの前に入っていた、まだ消していないコピー。 */
  previous: Copy | null;
};

function parseCopy(value: unknown): Copy | null {
  if (typeof value !== "object" || value === null) return null;
  const { digest, at } = value as Record<string, unknown>;
  const parsed = parseDigest(digest);
  return parsed && typeof at === "number" ? { digest: parsed, at } : null;
}

function parsePending(value: unknown): Pending | null {
  const copy = parseCopy(value);
  if (!copy) return null;
  const { writing, previous } = value as Record<string, unknown>;
  if (typeof writing !== "boolean") return null;
  return { ...copy, writing, previous: parseCopy(previous) };
}

export class ClipboardClearer {
  /** 今の予定。`undefined` は、まだ保存場所から読んでいない。 */
  private pending: Pending | null | undefined;
  /** 読み書きと消去を 1 つずつ行う（消している途中に、新しいコピーを始めさせない）。 */
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly session: RestrictableArea,
    private readonly now: () => number,
    private readonly platform: ClipboardPlatform,
  ) {}

  /** ポップアップが値を書き込む前に呼ぶ。終わるまで書き込ませない。 */
  begin(digest: ClipboardDigest): Promise<void> {
    return this.enqueue(async () => {
      const pending = await this.load();
      const previous = pending === null ? null : pending.writing ? pending.previous : { digest: pending.digest, at: pending.at };
      await this.save({ digest, at: this.now() + CLIPBOARD_CLEAR_MS, writing: true, previous });
    });
  }

  /** 書き込みが終わった。`locked` なら、書き込んでいるあいだにロックされたので、すぐ消す。 */
  end(ok: boolean, locked: boolean): Promise<void> {
    return this.enqueue(async () => {
      const pending = await this.load();
      if (!pending?.writing) return;
      const left: Copy | null = ok ? pending : pending.previous;
      await this.save(left && { digest: left.digest, at: locked ? this.now() : left.at, writing: false, previous: null });
      await this.clearIfDue();
    });
  }

  /** 期限が来ていれば消す（アラームと、定期の確認から呼ぶ）。 */
  check(): Promise<void> {
    return this.enqueue(() => this.clearIfDue());
  }

  /** 期限を待たずに消す（ロックとログアウト）。消す予定が無ければ、何もしない。 */
  expire(): Promise<void> {
    // 呼び出し側がこのあと `chrome.storage.session` を消しても間に合うよう、読むのは待たせずに始める。
    const loaded = this.load();
    return this.enqueue(async () => {
      await loaded;
      const pending = await this.load();
      if (pending === null) return;
      if (pending.writing) {
        // このあと値が入るかもしれないので、予定は残しておく（`end` か、期限のときに消す）。
        await this.save(pending);
        await this.platform.clearIfMatches(digestsOf(pending)).catch(() => undefined);
        return;
      }
      await this.save({ ...pending, at: this.now() });
      await this.clearIfDue();
    });
  }

  private async clearIfDue(): Promise<void> {
    const pending = await this.load();
    if (pending === null || pending.at > this.now()) return;
    try {
      await this.platform.clearIfMatches(digestsOf(pending));
    } catch {
      // 次の定期の確認でやり直す。
      if (this.now() - pending.at < CLIPBOARD_GIVE_UP_MS) return;
    }
    await this.save(null);
  }

  private async load(): Promise<Pending | null> {
    if (this.pending === undefined) {
      const saved = parsePending((await this.session.get([SESSION_CLIPBOARD]))[SESSION_CLIPBOARD]);
      // 待っているあいだに決まっていたら、そちらを使う。
      if (this.pending === undefined) this.pending = saved;
    }
    return this.pending;
  }

  private async save(pending: Pending | null): Promise<void> {
    this.pending = pending;
    if (pending === null) {
      this.platform.cancel();
      await this.session.remove([SESSION_CLIPBOARD]);
    } else {
      this.platform.schedule(pending.at);
      await this.session.set({ [SESSION_CLIPBOARD]: pending });
    }
  }

  private enqueue<T>(work: () => Promise<T>): Promise<T> {
    const run = this.queue.then(work);
    this.queue = run.catch(() => undefined);
    return run;
  }
}

/** クリップボードに入っているかもしれない値。書き込めたか分からなければ、前のコピーも含める。 */
function digestsOf(pending: Pending): ClipboardDigest[] {
  return pending.previous ? [pending.digest, pending.previous.digest] : [pending.digest];
}
