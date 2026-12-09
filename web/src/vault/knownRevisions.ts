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
 */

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

function vaultOf(key: string): string {
  return key.slice(0, key.indexOf("/"));
}

export class KnownRevisions {
  private readonly map = new Map<string, Known>();
  /** Vault の ID → 確認済みの鍵の世代（`revision` に鍵の世代を入れる）。 */
  private readonly vaults = new Map<string, Known>();
  private readonly storageKey: string | null;

  /** 当てた削除の記録（キー → 削除の変更番号）。このタブのものと、ほかのタブが保存したもの。 */
  private readonly removedItems = new Map<string, number>();
  private readonly removedVaults = new Map<string, number>();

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
      this.removedItems.set(key, Math.max(this.removedItems.get(key) ?? -1, changeSeq));
      this.save();
    }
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

  /** Vault の削除の記録を当てたあとの鍵の世代の基準。 */
  vaultAfter(vaultId: string, deletedVault: number | undefined): Known | undefined {
    const known = this.vaults.get(vaultId);
    if (!known) return undefined;
    return known.seq < (deletedVault ?? -1) ? undefined : known;
  }

  /** Vault の削除の記録を当てる。 */
  forgetVault(vaultId: string, changeSeq: number): void {
    let changed = false;
    const vault = this.vaults.get(vaultId);
    if (vault && vault.seq < changeSeq) {
      this.vaults.delete(vaultId);
      this.removedVaults.set(vaultId, Math.max(this.removedVaults.get(vaultId) ?? -1, changeSeq));
      changed = true;
    }
    for (const [key, known] of this.map) {
      if (vaultOf(key) === vaultId && known.seq < changeSeq) {
        this.map.delete(key);
        this.removedItems.set(key, Math.max(this.removedItems.get(key) ?? -1, changeSeq));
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
    const theirs = new KnownRevisions(this.storageKey);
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
    return Object.fromEntries(entries);
  }

  private save(): void {
    if (!this.storageKey) return;
    this.mergeStored();
    const items: Stored["items"] = {};
    for (const [key, { revision, seq }] of this.map) items[key] = [revision, seq];
    const vaults: NonNullable<Stored["vaults"]> = {};
    for (const [key, { revision, seq }] of this.vaults) vaults[key] = [revision, seq];
    try {
      const removed = {
        items: KnownRevisions.trimmed(this.removedItems),
        vaults: KnownRevisions.trimmed(this.removedVaults),
      };
      globalThis.localStorage?.setItem(
        this.storageKey,
        JSON.stringify({ v: 1, items, vaults, removed } satisfies Stored),
      );
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
    }
  }
}
