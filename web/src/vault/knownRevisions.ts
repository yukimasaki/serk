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
 *
 * サーバの復元の確認（ADR 0019 の 7-1）でだけ、版と鍵の世代を下げる（`reset`）。確認の番号（`resets`）の違う
 * 控えどうしは合わせない。
 */
import { readResets, syncByResets } from "./resets";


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
  /** 確認の番号（無ければ 0）。 */
  resets?: number;
};

/** 控えの中身。`items` は `Vault の ID/アイテムの ID`、`vaults` は Vault の ID（`revision` は鍵の世代）で引く。 */
export type RevisionsRecord = {
  resets: number;
  items: Map<string, Known>;
  vaults: Map<string, Known>;
  /** 当てた削除の記録（キー → 削除の変更番号）。 */
  removedItems: Map<string, number>;
  removedVaults: Map<string, number>;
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

function emptyRecord(): RevisionsRecord {
  return { resets: 0, items: new Map(), vaults: new Map(), removedItems: new Map(), removedVaults: new Map() };
}

/** 保存した値を読む。壊れていれば空の控え（一度も同期していない端末と同じ扱い）。 */
function parseRecord(raw: string | null): RevisionsRecord {
  const out = emptyRecord();
  if (!raw) return out;
  try {
    const parsed = JSON.parse(raw) as Stored;
    if (parsed.v !== 1 || typeof parsed.items !== "object" || parsed.items === null) return out;
    out.resets = readResets(parsed.resets);
    const read = (entries: Record<string, unknown>, into: Map<string, Known>, isKey: (k: string) => boolean) => {
      for (const [key, value] of Object.entries(entries)) {
        if (!Array.isArray(value) || value.length !== 2) continue;
        const [revision, seq] = value as unknown[];
        if (Number.isSafeInteger(revision) && Number.isSafeInteger(seq) && isKey(key)) {
          into.set(key, { revision: revision as number, seq: seq as number });
        }
      }
    };
    read(parsed.items, out.items, (k) => k.includes("/"));
    if (typeof parsed.vaults === "object" && parsed.vaults !== null) {
      read(parsed.vaults, out.vaults, (k) => k.length > 0 && !k.includes("/"));
    }
    const readRemoved = (entries: unknown, into: Map<string, number>) => {
      if (typeof entries !== "object" || entries === null) return;
      for (const [key, seq] of Object.entries(entries)) {
        if (Number.isSafeInteger(seq)) into.set(key, Math.max(into.get(key) ?? -1, seq as number));
      }
    };
    readRemoved(parsed.removed?.items, out.removedItems);
    readRemoved(parsed.removed?.vaults, out.removedVaults);
    applyRemoved(out);
  } catch {
    // 途中まで読めたものを使う。
  }
  return out;
}

/** 削除の記録より前に確かめたものを消す（Vault の削除は、その中のアイテムにも当たる）。 */
function applyRemoved(record: RevisionsRecord): void {
  for (const [key, k] of record.items) {
    const removedAt = Math.max(record.removedItems.get(key) ?? -1, record.removedVaults.get(vaultOf(key)) ?? -1);
    if (k.seq < removedAt) record.items.delete(key);
  }
  for (const [id, k] of record.vaults) {
    if (k.seq < (record.removedVaults.get(id) ?? -1)) record.vaults.delete(id);
  }
}

/**
 * 同じ確認の番号の控えを合わせる（`mine` に入れて返す）。
 *
 * 削除の記録は両方を合わせ、自分の分にもほかのタブの分にも当ててから、大きいほうを残す。
 * 古いスナップショットで上書きして、ほかのタブが進めた版番号や鍵の世代を下げないため。
 * 削除をまだ同期していないタブが持つ、削除より前の確認結果を戻さないため。
 */
function mergeRecords(mine: RevisionsRecord, theirs: RevisionsRecord): RevisionsRecord {
  const mergeRemoved = (into: Map<string, number>, other: Map<string, number>) => {
    for (const [key, seq] of other) into.set(key, Math.max(into.get(key) ?? -1, seq));
  };
  mergeRemoved(mine.removedItems, theirs.removedItems);
  mergeRemoved(mine.removedVaults, theirs.removedVaults);
  applyRemoved(mine);
  const other = { ...theirs, removedItems: mine.removedItems, removedVaults: mine.removedVaults };
  applyRemoved(other);
  const merge = (into: Map<string, Known>, from: Map<string, Known>) => {
    for (const [key, t] of from) {
      const m = into.get(key);
      into.set(key, { revision: Math.max(m?.revision ?? 0, t.revision), seq: Math.max(m?.seq ?? 0, t.seq) });
    }
  };
  merge(mine.items, other.items);
  merge(mine.vaults, other.vaults);
  return mine;
}

/** 控えの写し（元の控えを書き換えても変わらない）。 */
export function copyRevisions(record: RevisionsRecord): RevisionsRecord {
  return {
    resets: record.resets,
    items: new Map(record.items),
    vaults: new Map(record.vaults),
    removedItems: new Map(record.removedItems),
    removedVaults: new Map(record.removedVaults),
  };
}

/** 削除の記録を上限までに減らす（古い削除の変更番号のものから捨てる）。 */
function trimmed(removed: Map<string, number>): Record<string, number> {
  return dict([...removed.entries()].sort((a, b) => b[1] - a[1]).slice(0, MAX_REMOVED));
}

/** 保存する文字列にする。 */
export function serializeRevisions(record: RevisionsRecord): string {
  const entries = (known: Map<string, Known>) =>
    dict([...known].map(([key, { revision, seq }]) => [key, [revision, seq] as [number, number]]));
  return JSON.stringify({
    v: 1,
    items: entries(record.items),
    vaults: entries(record.vaults),
    removed: { items: trimmed(record.removedItems), vaults: trimmed(record.removedVaults) },
    ...(record.resets > 0 ? { resets: record.resets } : {}),
  } satisfies Stored);
}

export class KnownRevisions {
  private record = emptyRecord();
  private readonly storageKey: string | null;
  private readonly backing: KnownStorage | null;
  /** 最後に読んだか書いた localStorage の値（変わっていなければ読み直さない）。 */
  private lastRaw: string | null = null;
  /** `batch` の中では保存を後にまとめる。 */
  private batching = 0;
  private dirty = false;

  /** `storageKey` が `null` なら保存しない。`backing` を省くと localStorage に置く。 */
  constructor(storageKey: string | null, backing: KnownStorage | null = defaultStorage()) {
    this.storageKey = storageKey;
    this.backing = backing;
    this.load();
  }

  /** 確認の番号。`refresh` か保存で、ほかのタブの大きい番号を取り込むと進む。 */
  get resets(): number {
    return this.record.resets;
  }

  /** ほかのタブが保存したものを取り込んだ、今の控えの写し。 */
  snapshot(): RevisionsRecord {
    this.refresh();
    return copyRevisions(this.record);
  }

  /**
   * サーバの復元の確認で作り直した控えに替える。保存できなければ、手元も変えずに例外にする。
   * 前の控えに書き戻す関数を返す（続けて書くほかの控えに失敗したとき）。
   */
  reset(record: RevisionsRecord): () => void {
    const before = { record: this.record, lastRaw: this.lastRaw };
    const stored = this.storageKey ? (this.backing?.getItem(this.storageKey) ?? "") : "";
    const raw = serializeRevisions(record);
    if (this.storageKey) {
      this.backing?.setItem(this.storageKey, raw);
      this.lastRaw = raw;
    }
    this.record = copyRevisions(record);
    this.dirty = false;
    return () => {
      this.record = before.record;
      this.lastRaw = before.lastRaw;
      if (this.storageKey) this.backing?.setItem(this.storageKey, stored);
    };
  }

  get(key: string): Known | undefined {
    return this.record.items.get(key);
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
      raw = this.backing?.getItem(this.storageKey) ?? null;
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
    const prev = this.record.items.get(key);
    if (prev && prev.revision >= revision && prev.seq >= seq) return;
    this.record.items.set(key, {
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
    const known = this.record.items.get(key);
    if (known && known.seq < changeSeq) this.record.items.delete(key);
    if ((this.record.removedItems.get(key) ?? -1) < changeSeq) this.record.removedItems.set(key, changeSeq);
    this.save();
  }

  /**
   * このタブで完全削除したアイテムの基準を、このタブの中だけで消す（削除の変更番号はまだ
   * 分からない）。削除の記録はこのあとの同期で届き、`forget` でほかのタブと共有する。
   */
  dropLocal(key: string): void {
    if (this.record.items.delete(key)) this.save();
  }

  /** 確認済みの鍵の世代。 */
  getVault(vaultId: string): Known | undefined {
    return this.record.vaults.get(vaultId);
  }

  /** 鍵を取り出せた（AAD の検証を通った）鍵の世代を足す（下げない）。 */
  noteVault(vaultId: string, keyEpoch: number, seq: number): void {
    const prev = this.record.vaults.get(vaultId);
    if (prev && prev.revision >= keyEpoch && prev.seq >= seq) return;
    this.record.vaults.set(vaultId, {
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
    if ((this.record.removedVaults.get(vaultId) ?? -1) < changeSeq) this.record.removedVaults.set(vaultId, changeSeq);
    applyRemoved(this.record);
    this.save();
  }

  /** 削除の記録を当てたあとの基準（`deleted` はアイテム・Vault の `change_seq`）。 */
  after(key: string, deletedItem: number | undefined, deletedVault: number | undefined): Known | undefined {
    const known = this.record.items.get(key);
    if (!known) return undefined;
    const removedAt = Math.max(deletedItem ?? -1, deletedVault ?? -1);
    return known.seq < removedAt ? undefined : known;
  }

  private load(): void {
    if (!this.storageKey) return;
    let raw: string | null = null;
    try {
      raw = this.backing?.getItem(this.storageKey) ?? null;
    } catch {
      // 読めなければ、一度も同期していない端末と同じ扱いにする。
    }
    if (raw) this.lastRaw = raw;
    this.record = parseRecord(raw);
  }

  /** ほかのタブが保存したものを取り込む（番号の決まりは `syncByResets`、同じ番号なら `mergeRecords`）。 */
  private mergeStored(): void {
    let raw: string | null;
    try {
      raw = this.storageKey ? (this.backing?.getItem(this.storageKey) ?? null) : null;
    } catch {
      return;
    }
    this.record = syncByResets(this.record, parseRecord(raw), mergeRecords);
  }

  private save(): void {
    if (!this.storageKey) return;
    if (this.batching > 0) {
      this.dirty = true;
      return;
    }
    this.mergeStored();
    try {
      const raw = serializeRevisions(this.record);
      this.backing?.setItem(this.storageKey, raw);
      this.lastRaw = raw;
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
    }
  }
}
