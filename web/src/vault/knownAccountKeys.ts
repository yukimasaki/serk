/**
 * WebUI が見た Account Key の ID の控え（ADR 0019 の 7）。画面を開き直したあとでも、作り直しで捨てた古い
 * Account Key と取りやめた保留の Account Key を、サーバが今か保留の鍵として出し直したら、鍵を開く前に断る。
 * どの ID を使われなくなったとみなすかは、拡張の `trackAccountKeys`（`extension/src/core/accountKeys.ts`）と同じ。
 *
 * - 控えを進めるのは、Master Key のラップを開けたとき（AAD で ID を確かめたとき）と、この端末が作り直しの
 *   確定・取りやめ、版 2 への切り替えを終えたときだけ。サーバの申告や、PRF・復旧キーで開いただけの ID では
 *   進めない（v1 のラップの AAD には ID が入っていないので、サーバが嘘の ID を返して正しい ID を捨てさせられる）
 * - アカウントごとに localStorage に置く。置くのは ID だけで、鍵やラップは置かない
 * - 書く前に読み直し、捨てた ID はほかのタブのものと合わせる
 * - 控えを戻すのは、利用者がサーバの復元を確認したときだけ（ADR 0019 の 7-1、`serverRestore.ts`）。確認の番号
 *   （`resets`）の違う控えどうしは合わせない
 */
import type { ApiClient, KdfCost } from "../api/client";
import { webAccountKeysKey, type RecordStorage } from "./accountRecords";
import { readResets, syncByResets } from "./resets";
import { KEY_SETTINGS_ROLLED_BACK, UserError, readMasterState, type MasterState } from "./kdfState";

/** 控える、捨てた ID の数の上限（古いものから外す）。 */
export const MAX_RETIRED_ACCOUNT_KEYS = 32;

const ACCOUNT_KEY_ID = /^[0-9a-f]{32}$/;

/** サーバの復元の確認で、古いものに戻った鍵。作り直すまで案内を出す（今の鍵と比べて、変わっていれば出さない）。 */
export type RevertedKeys = {
  /** 戻った Account Key の ID。 */
  account: string | null;
  /** Vault の ID → 戻った鍵の世代。 */
  vaults: Record<string, number>;
};

/** 控えの中身。 */
export type AccountKeysRecord = {
  /** 確認の番号。 */
  resets: number;
  current: string | null;
  pending: string | null;
  retired: string[];
  /** 鍵の階層の版 1 に戻ったと確認した。版 2 の Account Key を確かめるまで、版 1 の応答を受け付ける。 */
  v1Confirmed: boolean;
  reverted: RevertedKeys;
};

/** 保存の形。`resets` から下は、復元を確認していなければ書かない。 */
type Stored = {
  v: 1;
  current: string | null;
  pending: string | null;
  retired: string[];
  resets?: number;
  v1Confirmed?: true;
  reverted?: RevertedKeys;
};

/** ある時点の控え。`live` は今と保留の ID、`retired` は捨てた ID。 */
type Seen = { live: ReadonlySet<string>; retired: ReadonlySet<string>; resets: number; v1Confirmed: boolean };

/** 控えと照らしたサーバの状態。`seen` は、サーバに聞く前の控え。 */
export type CheckedMasterState = MasterState & { target: KdfCost | null; seen: Seen };

/** サーバが、捨てた Account Key を今か保留の鍵として返した。 */
export class KeySettingsRolledBackError extends UserError {
  /** `email` は、入力していないメールアドレスのアカウント（パスキーだけのログイン）で止まったとき。 */
  constructor(readonly email: string | null = null) {
    super(KEY_SETTINGS_ROLLED_BACK);
    this.name = "KeySettingsRolledBackError";
  }
}

function isId(value: unknown): value is string {
  return typeof value === "string" && ACCOUNT_KEY_ID.test(value);
}

function emptyRecord(): AccountKeysRecord {
  return { resets: 0, current: null, pending: null, retired: [], v1Confirmed: false, reverted: { account: null, vaults: {} } };
}

function parseReverted(value: unknown): RevertedKeys {
  if (typeof value !== "object" || value === null) return { account: null, vaults: {} };
  const { account, vaults } = value as Partial<Record<keyof RevertedKeys, unknown>>;
  const entries = typeof vaults === "object" && vaults !== null ? Object.entries(vaults) : [];
  return {
    account: isId(account) ? account : null,
    vaults: Object.fromEntries(entries.filter((e): e is [string, number] => Number.isSafeInteger(e[1]))),
  };
}

/** 形の違う・壊れた値は無いものとして扱う。 */
function parse(raw: string | null): AccountKeysRecord | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<Stored> | null;
    if (typeof value !== "object" || value === null || value.v !== 1) return null;
    return {
      resets: readResets(value.resets),
      current: isId(value.current) ? value.current : null,
      pending: isId(value.pending) ? value.pending : null,
      retired: Array.isArray(value.retired) ? value.retired.filter(isId) : [],
      v1Confirmed: value.v1Confirmed === true,
      reverted: parseReverted(value.reverted),
    };
  } catch {
    return null;
  }
}

function serialize(record: AccountKeysRecord): string {
  const { resets, current, pending, retired, v1Confirmed, reverted } = record;
  return JSON.stringify({
    v: 1,
    current,
    pending,
    retired,
    ...(resets > 0 ? { resets } : {}),
    ...(v1Confirmed ? { v1Confirmed } : {}),
    ...(reverted.account !== null || Object.keys(reverted.vaults).length > 0 ? { reverted } : {}),
  } satisfies Stored);
}

/** 捨てた ID を今か保留として持たないようにし、捨てた ID を上限までにする。 */
function normalize(record: AccountKeysRecord): AccountKeysRecord {
  const current = record.current !== null && record.retired.includes(record.current) ? null : record.current;
  const pending =
    record.pending !== null && (record.pending === current || record.retired.includes(record.pending))
      ? null
      : record.pending;
  return { ...record, current, pending, retired: record.retired.slice(-MAX_RETIRED_ACCOUNT_KEYS) };
}

function idsOf(state: MasterState): string[] {
  return [state.account?.id, state.pending?.id].filter((id) => id != null);
}

/**
 * サーバの状態が控えと食い違うか：捨てた ID を今か保留の鍵として出しているか、版 2 から版 1 に戻っている
 * （版 1 に戻ったと確認した印があるあいだは、版 1 を受け付ける）。
 */
function conflicts(state: MasterState, seen: Seen): boolean {
  if (state.account === null) return !seen.v1Confirmed && (seen.live.size > 0 || seen.retired.size > 0);
  return idsOf(state).some((id) => seen.retired.has(id));
}

export class KnownAccountKeys {
  private readonly key: string | null;
  private readonly store: RecordStorage;
  /** このタブの控え。保存できないブラウザでは、これだけで動く。 */
  private record = emptyRecord();
  /** 最後の保存に失敗した。今と保留の ID は、保存してある古い値より手元を優先する。 */
  private unsaved = false;
  /** サーバの申告で使われなくなった ID。保存せず、このセッションのあいだだけ断る。 */
  private readonly sessionRetired = new Set<string>();

  /** `accountId` が `null`（`GET /account` の無い古いサーバ）なら保存しない。 */
  constructor(accountId: string | null, store: RecordStorage) {
    this.key = accountId === null ? null : webAccountKeysKey(accountId);
    this.store = store;
  }

  /** ほかのタブが保存したものを取り込んだ、今の控え。 */
  snapshot(): Seen {
    this.reload();
    const { current, pending, retired, resets, v1Confirmed } = this.record;
    return {
      live: new Set([current, pending].filter((id) => id !== null)),
      retired: new Set([...retired, ...this.sessionRetired]),
      resets,
      v1Confirmed,
    };
  }

  /** ほかのタブが保存したものを取り込んだ、今の控えの中身。 */
  read(): AccountKeysRecord {
    this.reload();
    return this.record;
  }

  /** サーバの復元の確認で作り直した控えに替える。保存できなければ、手元も変えずに例外にする。 */
  reset(record: AccountKeysRecord): void {
    const next = normalize(record);
    if (this.key !== null) this.store.setItem(this.key, serialize(next));
    this.record = next;
    this.unsaved = false;
    this.sessionRetired.clear();
  }

  /** 復元の確認で戻った鍵（作り直しを促す案内に使う）。 */
  get reverted(): RevertedKeys {
    return this.record.reverted;
  }

  /** 捨てた ID か。 */
  isRetired(id: string): boolean {
    return this.snapshot().retired.has(id);
  }

  /** サーバの状態が、捨てた ID を今か保留の鍵として出しているか。 */
  rejects(state: MasterState): boolean {
    const { retired } = this.snapshot();
    return idsOf(state).some((id) => retired.has(id));
  }

  /**
   * 確かめた ID で控えを進める。`verified` は、サーバの状態のうち ID を確かめたもの。前に控えた ID のうち、
   * 今の状態で使われていないものは、捨てた ID に移す。`replaced` は、この確定で置き換えた ID（控えに無くても捨てる）。
   *
   * 捨てるのは、サーバに聞く前から控えていた ID（`state.seen`）だけ。応答を待つあいだにほかのタブが控えた
   * 新しい ID を、古い応答で捨てると、正しい鍵で開けなくなる。サーバに聞いたあとに、ほかのタブが復元を確認して
   * いたら（番号が違う）、前の控えと照らした応答なので、何もしない。
   */
  advance(
    state: MasterState & { seen: Seen },
    verified: { account: boolean; pending: boolean },
    replaced: string | null = null,
  ): void {
    const ids = idsOf(state);
    if (state.account === null || this.rejects(state) || state.seen.resets !== this.record.resets) return;
    const record = { ...this.record, retired: [...this.record.retired] };
    const { live } = state.seen;
    const unseen = (id: string | null) => id !== null && !ids.includes(id) && !live.has(id);
    if (verified.account && unseen(record.current)) return;
    const retire = (id: string | null) => {
      if (id !== null && !ids.includes(id) && !record.retired.includes(id)) record.retired.push(id);
    };
    if (verified.account) {
      retire(record.current);
      record.current = state.account.id;
      // 版 2 の Account Key を確かめた。このあと版 1 に戻されたら、また断る。
      record.v1Confirmed = false;
    }
    const pending = state.pending?.id ?? null;
    if (!unseen(record.pending)) {
      retire(record.pending);
      record.pending = verified.pending || record.pending === pending ? pending : null;
    }
    retire(replaced);
    this.save(record);
  }

  /** この端末が取りやめた保留の ID を捨てる。 */
  retire(id: string): void {
    this.reload();
    const { retired } = this.record;
    this.save({ ...this.record, retired: retired.includes(id) ? retired : [...retired, id] });
  }

  /** `prev` から `next` に移って使われなくなった ID を、このセッションのあいだだけ断る（控えには残さない）。 */
  retireInSession(prev: MasterState, next: MasterState): void {
    const used = idsOf(next);
    for (const id of idsOf(prev)) if (!used.includes(id)) this.sessionRetired.add(id);
  }

  /** ほかのタブが保存したものを取り込む（番号の決まりは `syncByResets`）。 */
  private reload(): void {
    if (this.key === null) return;
    let stored: AccountKeysRecord | null;
    try {
      stored = parse(this.store.getItem(this.key));
    } catch {
      return;
    }
    if (stored === null) return;
    const { resets } = this.record;
    this.record = normalize(syncByResets(this.record, stored, (mine, theirs) => this.merge(mine, theirs)));
    if (this.record.resets !== resets) {
      // ほかのタブが復元を確認した。前の控えから作ったものは、手元だけのものも捨てる。
      this.unsaved = false;
      this.sessionRetired.clear();
    }
  }

  private merge(mine: AccountKeysRecord, stored: AccountKeysRecord): AccountKeysRecord {
    return {
      resets: mine.resets,
      current: this.unsaved ? mine.current : stored.current,
      pending: this.unsaved ? mine.pending : stored.pending,
      retired: [...new Set([...stored.retired, ...mine.retired])],
      // どちらかが版 2 を確かめていれば、版 1 はもう受け付けない。
      v1Confirmed: mine.v1Confirmed && stored.v1Confirmed,
      reverted: {
        account: stored.reverted.account ?? mine.reverted.account,
        vaults: { ...mine.reverted.vaults, ...stored.reverted.vaults },
      },
    };
  }

  private save(record: AccountKeysRecord): void {
    this.record = normalize(record);
    if (this.key === null) return;
    try {
      this.store.setItem(this.key, serialize(this.record));
      this.unsaved = false;
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
      this.unsaved = true;
    }
  }
}

/**
 * サーバの鍵の状態を読み、控えと照らす。捨てた ID が今か保留として届いたとき、版 2 で使ったことがある（控えに
 * ID がある）のに版 1 の応答が届いたときは `KeySettingsRolledBackError`。版 2 のアカウントは版 1 に戻らない。
 * 応答を待つあいだにほかのタブが控えた ID との食い違いなら、応答が古いだけかもしれないので読み直す。応答を待つ
 * あいだにほかのタブが復元を確認したときも、前の控えと照らした応答を使わずに読み直す。
 */
export async function readCheckedMasterState(api: ApiClient, keys: KnownAccountKeys): Promise<CheckedMasterState> {
  for (;;) {
    const seen = keys.snapshot();
    const state = await readMasterState(api);
    if (conflicts(state, seen)) throw new KeySettingsRolledBackError();
    const now = keys.snapshot();
    if (now.resets === seen.resets && !conflicts(state, now)) return { ...state, seen };
  }
}
