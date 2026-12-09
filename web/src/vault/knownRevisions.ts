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

type Stored = { v: 1; items: Record<string, [number, number]>; vaults?: Record<string, [number, number]> };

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

  /** このタブで削除の記録を当てて消したもの（キー → 削除の変更番号）。 */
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
    } catch {
      // 壊れていれば読まない（一度も同期していない端末と同じ扱い）。
    }
  }

  /**
   * 保存する前に、ほかのタブが保存したものを取り込む（大きいほうを残す）。古いスナップショットで
   * 上書きして、ほかのタブが進めた版番号や鍵の世代を下げないため。このタブで削除の記録を当てて
   * 消したものは、消したときの変更番号より前に確かめたものだけ取り込まない。
   */
  private mergeStored(): void {
    const fromStorage = new KnownRevisions(this.storageKey);
    const merge = (mine: Map<string, Known>, theirs: Map<string, Known>, removed: Map<string, number>) => {
      for (const [key, t] of theirs) {
        if (t.seq < (removed.get(key) ?? -1)) continue;
        const m = mine.get(key);
        mine.set(key, { revision: Math.max(m?.revision ?? 0, t.revision), seq: Math.max(m?.seq ?? 0, t.seq) });
      }
    };
    merge(this.map, fromStorage.map, this.removedItems);
    merge(this.vaults, fromStorage.vaults, this.removedVaults);
  }

  private save(): void {
    if (!this.storageKey) return;
    this.mergeStored();
    const items: Stored["items"] = {};
    for (const [key, { revision, seq }] of this.map) items[key] = [revision, seq];
    const vaults: NonNullable<Stored["vaults"]> = {};
    for (const [key, { revision, seq }] of this.vaults) vaults[key] = [revision, seq];
    try {
      globalThis.localStorage?.setItem(this.storageKey, JSON.stringify({ v: 1, items, vaults } satisfies Stored));
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
    }
  }
}
