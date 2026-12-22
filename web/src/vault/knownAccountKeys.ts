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
 */
import type { ApiClient, KdfCost } from "../api/client";
import { webAccountKeysKey, type RecordStorage } from "./accountRecords";
import { KEY_SETTINGS_ROLLED_BACK, UserError, readMasterState, type MasterState } from "./kdfState";

/** 控える、捨てた ID の数の上限（古いものから外す）。 */
export const MAX_RETIRED_ACCOUNT_KEYS = 32;

const ACCOUNT_KEY_ID = /^[0-9a-f]{32}$/;

type Stored = { v: 1; current: string | null; pending: string | null; retired: string[] };

/** ある時点の控え。`live` は今と保留の ID、`retired` は捨てた ID。 */
type Seen = { live: ReadonlySet<string>; retired: ReadonlySet<string> };

/** 控えと照らしたサーバの状態。`seen` は、サーバに聞く前の控え。 */
export type CheckedMasterState = MasterState & { target: KdfCost | null; seen: Seen };

/** サーバが、捨てた Account Key を今か保留の鍵として返した。 */
export class KeySettingsRolledBackError extends UserError {
  constructor() {
    super(KEY_SETTINGS_ROLLED_BACK);
    this.name = "KeySettingsRolledBackError";
  }
}

function isId(value: unknown): value is string {
  return typeof value === "string" && ACCOUNT_KEY_ID.test(value);
}

/** 形の違う・壊れた値は無いものとして扱う。 */
function parse(raw: string | null): Stored | null {
  if (!raw) return null;
  try {
    const value = JSON.parse(raw) as Partial<Stored> | null;
    if (typeof value !== "object" || value === null || value.v !== 1) return null;
    return {
      v: 1,
      current: isId(value.current) ? value.current : null,
      pending: isId(value.pending) ? value.pending : null,
      retired: Array.isArray(value.retired) ? value.retired.filter(isId) : [],
    };
  } catch {
    return null;
  }
}

function idsOf(state: MasterState): string[] {
  return [state.account?.id, state.pending?.id].filter((id) => id != null);
}

/** サーバの状態が控えと食い違うか：捨てた ID を今か保留の鍵として出しているか、版 2 から版 1 に戻っている。 */
function conflicts(state: MasterState, seen: Seen): boolean {
  if (state.account === null) return seen.live.size > 0 || seen.retired.size > 0;
  return idsOf(state).some((id) => seen.retired.has(id));
}

export class KnownAccountKeys {
  private readonly key: string | null;
  private readonly store: RecordStorage;
  /** このタブの控え。保存できないブラウザでは、これだけで動く。 */
  private current: string | null = null;
  private pending: string | null = null;
  private retired: string[] = [];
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
    return {
      live: new Set([this.current, this.pending].filter((id) => id !== null)),
      retired: new Set([...this.retired, ...this.sessionRetired]),
    };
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
   * 新しい ID を、古い応答で捨てると、正しい鍵で開けなくなる。
   */
  advance(
    state: MasterState & { seen: Seen },
    verified: { account: boolean; pending: boolean },
    replaced: string | null = null,
  ): void {
    const ids = idsOf(state);
    if (state.account === null || this.rejects(state)) return;
    const { live } = state.seen;
    const unseen = (id: string | null) => id !== null && !ids.includes(id) && !live.has(id);
    if (verified.account && unseen(this.current)) return;
    const retire = (id: string | null) => {
      if (id !== null && !ids.includes(id) && !this.retired.includes(id)) this.retired.push(id);
    };
    if (verified.account) {
      retire(this.current);
      this.current = state.account.id;
    }
    const pending = state.pending?.id ?? null;
    if (!unseen(this.pending)) {
      retire(this.pending);
      this.pending = verified.pending || this.pending === pending ? pending : null;
    }
    retire(replaced);
    this.save();
  }

  /** この端末が取りやめた保留の ID を捨てる。 */
  retire(id: string): void {
    this.reload();
    if (!this.retired.includes(id)) this.retired.push(id);
    this.save();
  }

  /** `prev` から `next` に移って使われなくなった ID を、このセッションのあいだだけ断る（控えには残さない）。 */
  retireInSession(prev: MasterState, next: MasterState): void {
    const used = idsOf(next);
    for (const id of idsOf(prev)) if (!used.includes(id)) this.sessionRetired.add(id);
  }

  private reload(): void {
    if (this.key === null) return;
    let stored: Stored | null;
    try {
      stored = parse(this.store.getItem(this.key));
    } catch {
      return;
    }
    if (stored === null) return;
    if (!this.unsaved) {
      this.current = stored.current;
      this.pending = stored.pending;
    }
    this.retired = [...new Set([...stored.retired, ...this.retired])];
    this.normalize();
  }

  private save(): void {
    this.normalize();
    if (this.key === null) return;
    try {
      const { current, pending, retired } = this;
      this.store.setItem(this.key, JSON.stringify({ v: 1, current, pending, retired } satisfies Stored));
      this.unsaved = false;
    } catch {
      // 保存できない（プライベートブラウズなど）。このタブのあいだだけ使う。
      this.unsaved = true;
    }
  }

  private normalize(): void {
    if (this.current !== null && this.retired.includes(this.current)) this.current = null;
    if (this.pending !== null && (this.pending === this.current || this.retired.includes(this.pending))) {
      this.pending = null;
    }
    this.retired = this.retired.slice(-MAX_RETIRED_ACCOUNT_KEYS);
  }
}

/**
 * サーバの鍵の状態を読み、控えと照らす。捨てた ID が今か保留として届いたとき、版 2 で使ったことがある（控えに
 * ID がある）のに版 1 の応答が届いたときは `KeySettingsRolledBackError`。版 2 のアカウントは版 1 に戻らない。
 * 応答を待つあいだにほかのタブが控えた ID との食い違いなら、応答が古いだけかもしれないので読み直す。
 */
export async function readCheckedMasterState(api: ApiClient, keys: KnownAccountKeys): Promise<CheckedMasterState> {
  for (;;) {
    const seen = keys.snapshot();
    const state = await readMasterState(api);
    if (conflicts(state, seen)) throw new KeySettingsRolledBackError();
    if (!conflicts(state, keys.snapshot())) return { ...state, seen };
  }
}
