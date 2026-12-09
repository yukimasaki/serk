/**
 * 確認済みの基準（`KnownRevisions`、WebUI と共有）を `chrome.storage.local` に置く。
 *
 * `KnownRevisions` は localStorage と同じ同期の読み書きを使うので、起きたときに読んだ値をメモリに
 * 持ち、書くたびに `chrome.storage.local` へ順に書き写す。拡張の基準を読み書きするのは service worker
 * だけなので、ほかの読み手との食い違いは起きない。
 */
import type { KnownStorage } from "@web/vault/knownRevisions";
import type { StorageArea } from "./storage";

export class ChromeKnownStorage implements KnownStorage {
  private readonly values = new Map<string, string>();
  private writing: Promise<void> = Promise.resolve();

  private constructor(private readonly area: StorageArea) {}

  /** `key` の今の値を読んでから使う。 */
  static async open(area: StorageArea, key: string): Promise<ChromeKnownStorage> {
    const store = new ChromeKnownStorage(area);
    const got = await area.get([key]);
    const raw = got[key];
    if (typeof raw === "string") store.values.set(key, raw);
    return store;
  }

  getItem(key: string): string | null {
    return this.values.get(key) ?? null;
  }

  setItem(key: string, value: string): void {
    this.values.set(key, value);
    this.writing = this.writing.then(
      () => this.area.set({ [key]: value }),
      () => this.area.set({ [key]: value }),
    );
  }

  /** 書き写しが終わるのを待つ（テストと、ロックの前）。 */
  flush(): Promise<void> {
    return this.writing.catch(() => undefined);
  }
}
