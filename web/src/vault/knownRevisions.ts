/**
 * 確認済みのアイテムの版番号（巻き戻しを比べる基準、ADR 0006 の 2.1）。
 *
 * - AAD の検証を通った版番号（復号できたもの）だけで進め、サーバが申告しただけの版番号では進めない
 * - 削除の記録で消すのは、確認したあとの削除（`change_seq` が確認したときの `version` より大きい）だけ
 * - 410 の全件再同期・ロック・ページの読み込み直しでは消さない。アカウント（メールアドレス）ごとに
 *   localStorage に置き、ログインの初回の同期より前に読む
 *
 * Vault の鍵の世代（ラップ済み鍵の AAD に入っている `key_epoch`、ADR 0013）も同じ決まりで持つ。
 * 鍵を取り出せた（AAD の検証を通った）世代だけで進め、確かめた世代より古いラップ済み鍵は断る。
 *
 * 置くのは Vault とアイテムの ID、版番号・鍵の世代、同期の変更番号だけ。平文や鍵は置かない。
 *
 * ブラウザ拡張（`extension/`）も同じ決まりで使う。拡張は localStorage の代わりに、`chrome.storage.local`
 * に書き写す `KnownStorage` を渡す（ADR 0014 の 2）。
 */

/** 基準を置く場所（localStorage と同じ読み書き）。 */
export type KnownStorage = Pick<Storage, "getItem" | "setItem">;

function defaultStorage(): KnownStorage | null {
  try {
    return globalThis.localStorage ?? null;
  } catch {
    return null;
  }
}

export type Known = {
  /** AAD の検証を通った版番号の最大値。 */
  revision: number;
  /** その版番号を確認したときの `version`（同期の変更番号）の最大値。 */
  seq: number;
};

type Stored = {
  v: 1;
  items: Record<string, [number, number]>;
  vaults?: Record<string, [number, number]>;
  /** 当てた削除の記録（キー → 削除の変更番号）。タブ間で共有し、削除より前の確認結果を戻さない。 */
  removed?: { items: Record<string, number>; vaults: Record<string, number> };
};

/** タブ間で共有する削除の記録の件数の上限（古い削除の変更番号のものから捨てる）。 */
const MAX_REMOVED = 2000;

const PREFIX = "serk.knownRevisions.";

export function storageKey(email: string): string {
  return PREFIX + email.toLowerCase();
}

/**
 * 保存用の辞書（プロトタイプを持たない）。普通のオブジェクトに `obj["__proto__"] = …` と書くと
 * プロトタイプの設定になり、その ID の値が JSON に入らない。サーバは `__proto__` も ID として許す。
 */
function dict<T>(entries: Iterable<[string, T]>): Record<string, T> {
  const out = Object.create(null) as Record<string, T>;
  for (const [key, value] of entries) out[key] = value;
  return out;
}

function vaultOf(key: string): string {
  return key.slice(0, key.indexOf("/"));
}

export class KnownRevisions {
  private readonly map = new Map<string, Known>();
  /** Vault の ID → 確認済みの鍵の世代（`revision` に鍵の世代を入れる）。 */
  private readonly vaults = new Map<string, Known>();
  private readonly storageKey: string | null;
  private readonly storage: KnownStorage | null;

  /** 当てた削除の記録（キー → 削除の変更番号）。このタブのものと、ほかのタブが保存したもの。 */
  private readonly removedItems = new Map<string, number>();
  private readonly removedVaults = new Map<string, number>();
  /** 最後に読んだか書いた localStorage の値（変わっていなければ読み直さない）。 */
  private lastRaw: string | null = null;
  /** `batch` の中では保存を後にまとめる。 */
  private batching = 0;
  private dirty = false;

  /** `storageKey` が `null` なら保存しない。`storage` を省くと localStorage に置く。 */
  constructor(storageKey: string | null, storage: KnownStorage | null = defaultStorage()) {
    this.storageKey = storageKey;
    this.storage = storage;
    this.load();
  }

  get(key: string): Known | undefined {
    return this.map.get(key);
  }

  /**
   * ほかのタブが保存したものを取り込む（保存はしない）。照合の前に呼ぶ。
   *
   * 保存するときだけ取り込むと、ほかのタブが進めた鍵の世代を、このタブは次に保存するまで
   * 見ないので、そのあいだ古い鍵を開けてしまう（ADR 0013）。
   */
  refresh(): void {
    if (!this.storageKey) return;
    let raw: string | null;
    try {
      raw = this.storage?.getItem(this.storageKey) ?? null;
    } catch {
      return;
    }
    if (raw === this.lastRaw) return;
    this.mergeStored();
    this.lastRaw = raw;
  }

  /** `fn` のあいだの保存を 1 回にまとめる（同期の 1 ページの削除の記録など）。 */
  batch(fn: () => void): void {
    this.batching += 1;
    try {
      fn();
    } finally {
      this.batching -= 1;
      if (this.batching === 0 && this.dirty) {
        this.dirty = false;
        this.save();
      }
    }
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

  /**
   * アイテムの削除の記録を当てる。確認したのが削除より前なら消す。
   *
   * このタブに確認結果が無くても、削除の記録は残してほかのタブと共有する。ほかのタブが削除より
   * 前に確かめたものを、あとで合わせたときに戻さないため。
   */
  forget(key: string, changeSeq: number): void {
    const known = this.map.get(key);
    if (known && known.seq < changeSeq) this.map.delete(key);
    if ((this.removedItems.get(key) ?? -1) < changeSeq) this.removedItems.set(key, changeSeq);
    this.save();
  }

  /**
   * このタブで完全削除したアイテムの基準を、このタブの中だけで消す（削除の変更番号はまだ
   * 分からない）。削除の記録はこのあとの同期で届き、`forget` でほかのタブと共有する。
   */
  dropLocal(key: string): void {
    if (this.map.delete(key)) this.save();
  }

  /** 確認済みの鍵の世代。 */
  getVault(vaultId: string): Known | undefined {
    return this.vaults.get(vaultId);
  }

  /** 鍵を取り出せた（AAD の検証を通った）鍵の世代を足す（下げない）。 */
  noteVault(vaultId: string, keyEpoch: number, seq: number): void {
    const prev = this.vaults.get(vaultId);
    if (prev && prev.revision >= keyEpoch && prev.seq >= seq) return;
    this.vaults.set(vaultId, {
      revision: Math.max(prev?.revision ?? 0, keyEpoch),
      seq: Math.max(prev?.seq ?? 0, seq),
    });
    this.save();
  }

  /**
   * Vault の削除の記録を当てる（中のアイテムにも当たる）。このタブに確認結果が無くても、
   * 削除の記録は残してほかのタブと共有する（`forget` と同じ理由）。
   */
  forgetVault(vaultId: string, changeSeq: number): void {
    if ((this.removedVaults.get(vaultId) ?? -1) < changeSeq) this.removedVaults.set(vaultId, changeSeq);
    this.applyRemoved();
    this.save();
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
      const raw = this.storage?.getItem(this.storageKey);
      if (!raw) return;
      this.lastRaw = raw;
      const parsed = JSON.parse(raw) as Stored;
      if (parsed.v !== 1 || typeof parsed.items !== "object" || parsed.items === null) return;
      const read = (entries: Record<string, unknown>, into: Map<string, Known>, isKey: (k: string) => boolean) => {
        for (const [key, value] of Object.entries(entries)) {
          if (!Array.isArray(value) || value.length !== 2) continue;
          const [revision, seq] = value as unknown[];
          if (Number.isSafeInteger(revision) && Number.isSafeInteger(seq) && isKey(key)) {
            into.set(key, { revision: revision as number, seq: seq as number });
          }
        }
      };
      read(parsed.items, this.map, (k) => k.includes("/"));
      if (typeof parsed.vaults === "object" && parsed.vaults !== null) {
        read(parsed.vaults, this.vaults, (k) => k.length > 0 && !k.includes("/"));
      }
      const readRemoved = (entries: unknown, into: Map<string, number>) => {
        if (typeof entries !== "object" || entries === null) return;
        for (const [key, seq] of Object.entries(entries)) {
          if (Number.isSafeInteger(seq)) into.set(key, Math.max(into.get(key) ?? -1, seq as number));
        }
      };
      readRemoved(parsed.removed?.items, this.removedItems);
      readRemoved(parsed.removed?.vaults, this.removedVaults);
      this.applyRemoved();
    } catch {
      // 壊れていれば読まない（一度も同期していない端末と同じ扱い）。
    }
  }

  /** 削除の記録より前に確かめたものを消す（Vault の削除は、その中のアイテムにも当たる）。 */
  private applyRemoved(): void {
    for (const [key, k] of this.map) {
      const removedAt = Math.max(this.removedItems.get(key) ?? -1, this.removedVaults.get(vaultOf(key)) ?? -1);
      if (k.seq < removedAt) this.map.delete(key);
    }
    for (const [id, k] of this.vaults) {
      if (k.seq < (this.removedVaults.get(id) ?? -1)) this.vaults.delete(id);
    }
  }

  /**
   * 保存する前に、ほかのタブが保存したものを取り込む。
   *
   * 削除の記録は両方を合わせ、自分の分にもほかのタブの分にも当ててから、大きいほうを残す。
   * 古いスナップショットで上書きして、ほかのタブが進めた版番号や鍵の世代を下げないため。
   * 削除をまだ同期していないタブが持つ、削除より前の確認結果を戻さないため。
   */
  private mergeStored(): void {
    const theirs = new KnownRevisions(this.storageKey, this.storage);
    for (const [key, seq] of theirs.removedItems) {
      this.removedItems.set(key, Math.max(this.removedItems.get(key) ?? -1, seq));
    }
    for (const [key, seq] of theirs.removedVaults) {
      this.removedVaults.set(key, Math.max(this.removedVaults.get(key) ?? -1, seq));
    }
    this.applyRemoved();
    theirs.removedItems.clear();
    theirs.removedVaults.clear();
    for (const [key, seq] of this.removedItems) theirs.removedItems.set(key, seq);
    for (const [key, seq] of this.removedVaults) theirs.removedVaults.set(key, seq);
    theirs.applyRemoved();
    const merge = (mine: Map<string, Known>, other: Map<string, Known>) => {
      for (const [key, t] of other) {
        const m = mine.get(key);
        mine.set(key, { revision: Math.max(m?.revision ?? 0, t.revision), seq: Math.max(m?.seq ?? 0, t.seq) });
      }
    };
    merge(this.map, theirs.map);
    merge(this.vaults, theirs.vaults);
  }

  /** 削除の記録を上限までに減らす（古い削除の変更番号のものから捨てる）。 */
  private static trimmed(removed: Map<string, number>): Record<string, number> {
    const entries = [...removed.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_REMOVED);
    return dict(entries);
  }

  private save(): void {
    if (!this.storageKey) return;
    if (this.batching > 0) {
      this.dirty = true;
      return;
    }
    this.mergeStored();
    const items = dict([...this.map].map(([key, { revision, seq }]) => [key, [revision, seq] as [number, number]]));
    const vaults = dict([...this.vaults].map(([key, { revision, seq }]) => [key, [revision, seq] as [number, number]]));
    try {
      const removed = {
        items: KnownRevisions.trimmed(this.removedItems),
        vaults: KnownRevisions.trimmed(this.removedVaults),
      };
      const raw = JSON.stringify({ v: 1, items, vaults, removed } satisfies Stored);
      this.storage?.setItem(this.storageKey, raw);
      this.lastRaw = raw;
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
    }
  }
}
