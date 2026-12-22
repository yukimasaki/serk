/**
 * 確認済みの基準（`KnownRevisions`、WebUI と共有）を `chrome.storage.local` に置く。
 *
 * `KnownRevisions` は localStorage と同じ同期の読み書きを使うので、起きたときに読んだ値をメモリに
 * 持ち、書くたびに `chrome.storage.local` へ順に書き写す。拡張の基準を読み書きするのは service worker
 * だけなので、ほかの読み手との食い違いは起きない。
 *
 * 書き写しは `WriteQueue` に並べる。サーバの復元の確認（ADR 0019 の 7-1）も同じ列で書くので、待っていた古い
 * 書き写しが、作り直した基準のあとに届くことはない。
 */
import type { KnownStorage } from "@web/vault/knownRevisions";
import type { StorageArea } from "./storage";

/** 保存場所への書き込みを、頼まれた順に 1 つずつ行う。中で同じ列を待たないこと（終わらなくなる）。 */
export class WriteQueue {
  private tail: Promise<unknown> = Promise.resolve();

  run<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.tail.then(fn);
    this.tail = run.catch(() => undefined);
    return run;
  }
}

export class ChromeKnownStorage implements KnownStorage {
  private readonly values = new Map<string, string>();

  private constructor(
    private readonly area: StorageArea,
    private readonly writes: WriteQueue,
  ) {}

  /** `key` の今の値を読んでから使う。並んでいる書き込みが済むのを待って読む。 */
  static async open(area: StorageArea, key: string, writes: WriteQueue): Promise<ChromeKnownStorage> {
    const store = new ChromeKnownStorage(area, writes);
    const got = await writes.run(() => area.get([key]));
    const raw = got[key];
    if (typeof raw === "string") store.values.set(key, raw);
    return store;
  }

  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.values.set(key, value);
    void this.writes.run(() => this.area.set({ [key]: value })).catch(() => undefined);
  }

  /** 別に保存した値を、手元の写しにだけ入れる。 */
  adopt(key: string, value: string): void {
    this.values.set(key, value);
  }

  /** 書き写しが終わるのを待つ（テストと、ロックの前）。 */
  flush(): Promise<void> {
    return this.writes.run(async () => undefined);
  }
}
