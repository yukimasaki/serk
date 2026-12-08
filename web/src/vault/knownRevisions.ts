/**
 * 確認済みのアイテムの版番号（巻き戻しを比べる基準、ADR 0006 の 2.1）。
 *
 * - AAD の検証を通った版番号（復号できたもの）だけで進め、サーバが申告しただけの版番号では進めない
 * - 削除の記録で消すのは、確認したあとの削除（`change_seq` が確認したときの `version` より大きい）だけ
 * - 410 の全件再同期・ロック・ページの読み込み直しでは消さない。アカウント（メールアドレス）ごとに
 *   localStorage に置き、ログインの初回の同期より前に読む
 *
 * 置くのは Vault とアイテムの ID、版番号、同期の変更番号だけ。平文や鍵は置かない。
 */

export type Known = {
  /** AAD の検証を通った版番号の最大値。 */
  revision: number;
  /** その版番号を確認したときの `version`（同期の変更番号）の最大値。 */
  seq: number;
};

type Stored = { v: 1; items: Record<string, [number, number]> };

const PREFIX = "serk.knownRevisions.";

export function storageKey(email: string): string {
  return PREFIX + email.toLowerCase();
}

function vaultOf(key: string): string {
  return key.slice(0, key.indexOf("/"));
}

export class KnownRevisions {
  private readonly map = new Map<string, Known>();
  private readonly storageKey: string | null;

  /** `storageKey` が `null` なら保存しない。 */
  constructor(storageKey: string | null) {
    this.storageKey = storageKey;
    this.load();
  }

  get(key: string): Known | undefined {
    return this.map.get(key);
  }

  /** 復号できた版番号を足す（下げない）。 */
  note(key: string, revision: number, seq: number): void {
    const prev = this.map.get(key);
    if (prev && prev.revision >= revision && prev.seq >= seq) return;
    this.map.set(key, {
      revision: Math.max(prev?.revision ?? 0, revision),
      seq: Math.max(prev?.seq ?? 0, seq),
    });
    this.save();
  }

  /** アイテムの削除の記録を当てる。確認したのが削除より前なら消す。 */
  forget(key: string, changeSeq: number): void {
    const known = this.map.get(key);
    if (known && known.seq < changeSeq) {
      this.map.delete(key);
      this.save();
    }
  }

  /** Vault の削除の記録を当てる。 */
  forgetVault(vaultId: string, changeSeq: number): void {
    let changed = false;
    for (const [key, known] of this.map) {
      if (vaultOf(key) === vaultId && known.seq < changeSeq) {
        this.map.delete(key);
        changed = true;
      }
    }
    if (changed) this.save();
  }

  /** 削除の記録を当てたあとの基準（`deleted` はアイテム・Vault の `change_seq`）。 */
  after(key: string, deletedItem: number | undefined, deletedVault: number | undefined): Known | undefined {
    const known = this.map.get(key);
    if (!known) return undefined;
    const removedAt = Math.max(deletedItem ?? -1, deletedVault ?? -1);
    return known.seq < removedAt ? undefined : known;
  }

  private load(): void {
    if (!this.storageKey) return;
    try {
      const raw = globalThis.localStorage?.getItem(this.storageKey);
      if (!raw) return;
      const parsed = JSON.parse(raw) as Stored;
      if (parsed.v !== 1 || typeof parsed.items !== "object" || parsed.items === null) return;
      for (const [key, value] of Object.entries(parsed.items)) {
        if (!Array.isArray(value) || value.length !== 2) continue;
        const [revision, seq] = value;
        if (Number.isSafeInteger(revision) && Number.isSafeInteger(seq) && key.includes("/")) {
          this.map.set(key, { revision, seq });
        }
      }
    } catch {
      // 壊れていれば読まない（一度も同期していない端末と同じ扱い）。
    }
  }

  private save(): void {
    if (!this.storageKey) return;
    const items: Stored["items"] = {};
    for (const [key, { revision, seq }] of this.map) items[key] = [revision, seq];
    try {
      globalThis.localStorage?.setItem(this.storageKey, JSON.stringify({ v: 1, items } satisfies Stored));
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
    }
  }
}
