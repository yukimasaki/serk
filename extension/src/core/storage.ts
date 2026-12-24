/**
 * 拡張の保存場所（ADR 0014 の 5）。
 *
 * - `chrome.storage.session`（メモリの中だけ。ブラウザを閉じると消える）：選んだ Vault の Vault Key、
 *   アクセストークン、ロックの期限（最後に操作した時刻）
 * - `chrome.storage.local`（ディスク）：サーバの URL・メールアドレス・鍵導出のパラメータ（秘密ではない）、
 *   Secret Key（利用者が「置かない」を選ばなければ）、拡張用のセッションのリフレッシュトークンと ID、
 *   選んだ Vault の ID、確認済みの基準、復旧通知、設定
 *
 * Master Key とマスターパスワードは、どちらにも置かない。どちらの保存場所も、書く前に
 * `setAccessLevel` で `TRUSTED_CONTEXTS`（拡張のページと service worker）に絞る。
 */
import { isAccountEncryptionState, type AccountEncryptionState, type CreatorRegistry, type CreatorRegistryPin, type KdfParams, type MasterKdf } from "@web/api/client";
import type { RevertedKeys } from "@web/vault/knownAccountKeys";
import { readResets } from "@web/vault/resets";

/** `chrome.storage` の保存場所のうち、使う操作だけ（テストでは差し替える）。 */
export type StorageArea = {
  get(keys: string[]): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
  remove(keys: string[]): Promise<void>;
  clear(): Promise<void>;
};

export type RestrictableArea = StorageArea & {
  setAccessLevel(options: { accessLevel: "TRUSTED_CONTEXTS" | "TRUSTED_AND_UNTRUSTED_CONTEXTS" }): Promise<void>;
};

/** `chrome.storage.local` の `account`。 */
export type StoredAccount = {
  /** サーバの origin。 */
  serverUrl: string;
  email: string;
  /**
   * 鍵導出の第 1 段のパラメータ（ログインで受け取ったもの。ロックの解除ではサーバに聞き直さない）。
   * 常駐エージェントの承認によるログイン（ADR 0014 の 9-4）はマスターパスワードを使わないので `null`
   * （`agent` が真のときだけ許す）。
   */
  kdf: KdfParams | null;
  /** 確かめた第 2 段のパラメータ（これより低いコストはロックの解除で受け付けない）。v1 なら `null`。 */
  masterKdf: MasterKdf | null;
  /** Secret Key（16 バイトを数の配列で）。利用者が「置かない」を選んだら `null`。 */
  secretKey: number[] | null;
  /** 拡張用のセッションのリフレッシュトークン。失効したら `null`（ログインし直す）。 */
  refreshToken: string | null;
  /** 拡張用のセッションの ID（選び直したときに、古いセッションを失効させるため）。 */
  sessionId: string | null;
  /** 拡張に出す Vault の ID（名前は置かない）。 */
  vaultIds: string[];
  /**
   * 常駐エージェントにつなぐ形か（ADR 0014 の 6）。真なら、範囲は常駐エージェントのポリシーで決まり、鍵は
   * 常駐エージェントから受け取って保存場所に置かない。Secret Key も置かない。無ければ偽（拡張だけで解錠する形）。
   */
  agent?: boolean;
  /**
   * つなぐ形で、ログインのときに常駐エージェントのポリシーが拡張に出すとしていた Vault の ID（このアカウントに無いものを含む）。
   * ロックの解除のときにポリシーの一覧と比べ、変わっていれば範囲の変更を始める（`scopeChange.ts`）。
   */
  agentScope?: string[];
  /** ポリシーの一覧のうち、サーバが「このアカウントに無い」と返した ID。同じポリシーの版のあいだは数えない。 */
  scopeMissing?: ScopeMissing;
  /** 常駐サービスが形 2 に対応していなかったので、ログインで範囲から外した公開鍵ラップの Vault の ID。 */
  scopeUnsupported?: string[];
  /** 範囲の変更の途中であることと、その期限（ADR 0014 の 9-4）。ポーリングの秘密は session にだけ置く。 */
  scopeChange?: ScopeChangeMark;
  /**
   * 変更を取りやめたか期限が切れたときの、ポリシーの版。同じ版のあいだは、前の範囲のまま解錠できる
   * （利用者が選べば、変更を始め直せる）。
   */
  scopeDeclined?: number;
  /** ポリシーから外れた Vault を、今のセッションの範囲から外す要求の控え。サーバに届くまで残し、送り直す。 */
  scopeShrink?: ScopeShrink;
  /**
   * ログインのときにサーバの `GET /account` で取った `account_id`（ADR 0016 の 3-3）。確認済みの基準の置き場所と、
   * 前のアカウントと同じかの判定に使う。`null` は `GET /account` の無い古いサーバ。無ければ（この版より前に
   * ログインした）まだ移していない。
   */
  accountId?: string | null;
  /** 通常セッションで取得した公開鍵と封印済み秘密鍵。スコープ付きセッションの再解錠で使う。 */
  accountEncryption?: AccountEncryptionState;
  creatorRegistry?: CreatorRegistry;
  /**
   * 解錠のときに見た今の Account Key の ID と、作り直し（ADR 0019）の保留の Account Key の ID（鍵の階層の版 2）。
   * 次に見た状態で使われなくなっていたら、`retiredAccountKeyIds` に移す。
   */
  accountKeyId?: string | null;
  pendingAccountKeyId?: string | null;
  /**
   * 使われなくなった Account Key の ID（作り直しの確定で置き換わった古い ID、取りやめた保留の ID）。サーバが
   * これを今か保留の鍵として出し直しても受け付けない。
   */
  retiredAccountKeyIds?: string[];
  /** サーバの復元を確認した番号（ADR 0019 の 7-1。無ければ 0）。番号の違う控えどうしは合わせない（`resets.ts`）。 */
  resets?: number;
  /** 鍵の階層の版 1 に戻ったと確認した。版 2 の Account Key を開くまで、版 1 の応答を受け付ける。 */
  v1Confirmed?: true;
  /** 復元の確認で、古いものに戻った鍵。作り直すまで案内を出す。 */
  reverted?: RevertedKeys;
  /** 最初の要求がまだ成功していないセッションの控え。無ければ確定済み（この欄の無い古い記録も）。 */
  unconfirmed?: UnconfirmedSession;
};

/** `reverted` の形か。違えば、この項目だけを捨てる。 */
export function isRevertedKeys(value: unknown): value is RevertedKeys {
  if (!isObject(value) || !isObject(value.vaults)) return false;
  return (value.account === null || typeof value.account === "string") && Object.values(value.vaults).every(Number.isSafeInteger);
}

export type ScopeMissing = { policyVersion: number; ids: string[] };

export type ScopeShrink = {
  /** 外れたことに気づいたときのポリシーの版。 */
  policyVersion: number;
  /** 範囲に残す Vault の ID（1 つ以上）。 */
  keep: string[];
  /**
   * サーバに届かないまま、変更を取りやめたか期限が切れた（ポップアップに［再試行］を出す）。`scopeDeclined` では
   * 決めない。版の番号が前と重なると、この控えの前に取りやめたものと見分けられないため。
   */
  declined?: true;
};

export type ScopeChangeMark = {
  /** 変更を始めたときのポリシーの版。 */
  policyVersion: number;
  /** 承認の要求の期限（ミリ秒）。 */
  expiresAt: number;
  /** ポリシーから外れた Vault があるか。取りやめと期限切れのとき、前のセッションを失効させるかを、縮める要求の控えと合わせて決める。 */
  dropped: boolean;
};

/**
 * パスキーの承認（ログインと範囲の変更）で受け取り、最初の要求がまだ成功していないセッションの控え
 * （ADR 0014 の 9-4「応答が失われたとき」）。成功したら前のセッションを失効させて消し、401 なら前の記録に戻す。
 */
export type UnconfirmedSession = {
  /**
   * 置き換える前のアカウントの記録（トークン・セッションの ID・範囲・鍵導出のパラメータ）。使えるセッションが
   * 無かったら `null`。ただし、拡張だけで解錠する形の記録は、セッションが無くても Secret Key を失わないように持つ。別のアカウントのものは戻さず、失効させるためだけに持つ（Secret Key は外して置く）。
   * 確定しないまま次の承認が済んだときは、この記録も控えを持つ。
   */
  previous: StoredAccount | null;
  /**
   * 範囲の変更で発行されたセッション。最初の要求（`/auth/logout` を含む）で、サーバが前のセッションを失効させる
   * ので、前のセッションを残したまま失効を送らない（期限切れを待つ）。
   */
  scopeChange?: true;
};

/** 控えにある、前のセッションの記録（新しい順）。 */
export function heldAccounts(account: StoredAccount | null): StoredAccount[] {
  const out: StoredAccount[] = [];
  for (let held = account?.unconfirmed?.previous; held; held = held.unconfirmed?.previous) out.push(held);
  return out;
}

/**
 * 次の控えに置く記録を、`parseAccount` が読める深さに収める。超えたら、新しい段と、いちばん古い段（確定している
 * セッション）を残し、あいだの段を外す。確定していないセッションは短い期限で使えなくなるので、戻り先として
 * 残す値打ちがいちばん低い。外した段は、呼び出し側が失効させる。
 */
export function limitHeld(account: StoredAccount): { kept: StoredAccount; dropped: StoredAccount[] } {
  const all = [account, ...heldAccounts(account)];
  if (all.length <= MAX_HELD_DEPTH) return { kept: account, dropped: [] };
  let kept = all.at(-1)!;
  for (const a of all.slice(0, MAX_HELD_DEPTH - 1).reverse()) kept = { ...a, unconfirmed: { ...a.unconfirmed, previous: kept } };
  return { kept, dropped: all.slice(MAX_HELD_DEPTH - 1, -1) };
}

/** 別のアカウントの記録を、失効させるためだけに控えに置く形にする（どの段の Secret Key も外す）。 */
export function forRevocation(account: StoredAccount): StoredAccount {
  const out: StoredAccount = { ...account, secretKey: null };
  if (out.unconfirmed?.previous) out.unconfirmed = { ...out.unconfirmed, previous: forRevocation(out.unconfirmed.previous) };
  return out;
}

/** 控えを外した記録（セッションが確定したか、使えなくなったとき）。 */
export function withoutHeld(account: StoredAccount): StoredAccount {
  const out = { ...account };
  delete out.unconfirmed;
  return out;
}

/** 範囲の変更の途中の印と、取りやめた印を外した記録（変更が済んだか、始め直すとき）。 */
export function withoutScopeChange(account: StoredAccount): StoredAccount {
  const out = { ...account };
  delete out.scopeChange;
  delete out.scopeDeclined;
  return out;
}

/**
 * 拡張だけで解錠する形の記録を、つなぐ形にする（ADR 0014 の 9-4「拡張だけで解錠する形からの切り替え」）。
 * つなぐ形で使わない Secret Key と、公開鍵ラップの Vault を拡張の中で開くための鍵の記録を外す。
 */
export function asAgentAccount(account: StoredAccount): StoredAccount {
  const out: StoredAccount = { ...account, secretKey: null, agent: true };
  delete out.accountEncryption;
  delete out.creatorRegistry;
  return out;
}

/** 範囲を縮める要求の控えを外した記録（済んだか、要らなくなったとき）。 */
export function withoutScopeShrink(account: StoredAccount): StoredAccount {
  const out = { ...account };
  delete out.scopeShrink;
  return out;
}

/** `chrome.storage.session` の `unlock`（拡張だけで解錠した形）。 */
export type StoredUnlock = {
  mode: "standalone";
  creatorPin?: CreatorRegistryPin;
  /** Vault の ID → Vault Key（32 バイトを数の配列で）と、その鍵の世代。 */
  vaultKeys: Record<string, { key: number[]; keyEpoch: number; publicWrap?: string }>;
};

export type StoredSettings = {
  autoLockMinutes: number;
};

export const LOCAL_ACCOUNT = "account";
export const LOCAL_SETTINGS = "settings";
/**
 * アイテムごとの入力の設定（`<Vault の ID>/<アイテムの ID>` → 設定）。この端末の拡張だけの設定で、
 * サーバには送らない（アイテムの中身は変えない）。
 */
export const LOCAL_ITEM_OPTIONS = "itemOptions";

export type ItemOptions = {
  /** 入れるだけにする（送らない）。 */
  fillOnly: boolean;
  /** ホストが完全に一致したときだけ候補にする。 */
  hostOnly: boolean;
};

export function parseItemOptions(value: unknown): Map<string, ItemOptions> {
  const out = new Map<string, ItemOptions>();
  if (typeof value !== "object" || value === null || Array.isArray(value)) return out;
  for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v !== "object" || v === null) continue;
    const o = v as Record<string, unknown>;
    if (typeof o.fillOnly !== "boolean" || typeof o.hostOnly !== "boolean") continue;
    out.set(key, { fillOnly: o.fillOnly, hostOnly: o.hostOnly });
  }
  return out;
}
/** 失効させるセッション（失効の要求がまだ届いていないもの）。 */
export const LOCAL_REVOCATIONS = "revocations";

/**
 * 承認でのログインと範囲の変更（ADR 0014 の 9-4）で、まだ済んでいない要求。service worker が止まっても
 * 続けられるように `chrome.storage.session` に置く（ディスクには書かない）。ポップアップを閉じても、
 * 開き直したときに確認コードの表示と問い合わせを再開できるよう、再開に要る項目も持つ。
 */
export const SESSION_AGENT_APPROVAL = "agentApproval";

export type StoredAgentApproval = {
  /** 新しい拡張のログインか、範囲の変更か。 */
  kind: "login" | "scopeChange";
  /** 範囲の変更を始めたセッションの ID。今のセッションと違えば、この要求は使わない。 */
  sessionId?: string | null;
  serverUrl: string;
  email: string;
  scope: string[];
  /** `scope` を読んだときのポリシーの版。 */
  policyVersion?: number;
  /** 承認の要求の ID（問い合わせと取り消しで送る）。 */
  pendingId?: string;
  /** 問い合わせと取り消しで送る秘密の値。 */
  pollSecret?: string;
  /** 承認の画面に出る確認コード。 */
  userCode?: string;
  /** 承認の画面の URL（サーバの origin の承認の画面として確かめたもの。通らなければ `""`）。 */
  verificationUri?: string;
  /** 承認の要求の期限（ミリ秒）。過ぎたものは使わない。 */
  expiresAt?: number;
  /** 問い合わせの間隔（秒。1〜25 に丸めたもの）。 */
  interval?: number;
};

export function parseAgentApproval(value: unknown): StoredAgentApproval | null {
  if (!isObject(value)) return null;
  const { serverUrl, email, scope } = value;
  if (typeof serverUrl !== "string" || typeof email !== "string") return null;
  if (!Array.isArray(scope) || !scope.every((id) => typeof id === "string")) return null;
  for (const key of ["pendingId", "pollSecret", "userCode", "verificationUri"] as const) {
    if (value[key] !== undefined && typeof value[key] !== "string") return null;
  }
  for (const key of ["expiresAt", "interval", "policyVersion"] as const) {
    if (value[key] !== undefined && (typeof value[key] !== "number" || !Number.isFinite(value[key]))) return null;
  }
  // 期限切れのログインの要求は使わない（問い合わせても 410 になるだけ）。範囲の変更は、終わりをサーバの 410 で決める。
  if (value.kind !== "scopeChange" && typeof value.expiresAt === "number" && Date.now() >= value.expiresAt) return null;
  // 種類の無い控えは、範囲の変更ができる前の版のもの（ログインだけだった）
  if (value.kind !== undefined && value.kind !== "login" && value.kind !== "scopeChange") return null;
  if (value.sessionId !== undefined && value.sessionId !== null && typeof value.sessionId !== "string") return null;
  const pending: StoredAgentApproval = { kind: value.kind ?? "login", serverUrl, email, scope: [...scope] };
  if (value.sessionId !== undefined) pending.sessionId = value.sessionId;
  if (typeof value.policyVersion === "number") pending.policyVersion = value.policyVersion;
  if (typeof value.pendingId === "string") pending.pendingId = value.pendingId;
  if (typeof value.pollSecret === "string") pending.pollSecret = value.pollSecret;
  if (typeof value.userCode === "string") pending.userCode = value.userCode;
  if (typeof value.verificationUri === "string") pending.verificationUri = value.verificationUri;
  if (typeof value.expiresAt === "number") pending.expiresAt = value.expiresAt;
  if (typeof value.interval === "number") pending.interval = value.interval;
  return pending;
}

/**
 * 失効させるセッション（拡張用のセッションだけ。普通のセッションのトークンはディスクに置かない。
 * ADR 0014 の 2）。`addedAt` は置いた時刻（ミリ秒）。古すぎるものは送り直さずに消す。
 */
export type PendingRevocation = { serverUrl: string; refreshToken: string; addedAt: number };

export function parseRevocations(value: unknown): PendingRevocation[] {
  if (!Array.isArray(value)) return [];
  return value.filter(
    (r): r is PendingRevocation =>
      typeof r === "object" &&
      r !== null &&
      typeof r.serverUrl === "string" &&
      typeof r.refreshToken === "string" &&
      typeof r.addedAt === "number",
  );
}
/** サーバが拡張用のセッションを失効させた理由（401 `session_revoked`）。ログインし直すまで残す（ADR 0018 の 6）。 */
export const LOCAL_REVOKED = "revoked";

export type StoredRevoked = { serverUrl: string; reason: "recovery" | "password_changed"; at: number };

export function parseRevoked(value: unknown): StoredRevoked | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Record<string, unknown>;
  if (typeof v.serverUrl !== "string") return null;
  if (v.reason !== "recovery" && v.reason !== "password_changed") return null;
  if (typeof v.at !== "number" || !Number.isSafeInteger(v.at) || v.at < 0 || v.at > 8_640_000_000_000_000) return null;
  return { serverUrl: v.serverUrl, reason: v.reason, at: v.at };
}

export const SESSION_UNLOCK = "unlock";
/** サーバの復元を確認したあとの案内を、まだ閉じていない印。 */
export const SESSION_RESTORE_CONFIRMED = "restoreConfirmed";
export const SESSION_ACCESS_TOKEN = "accessToken";
/** 最後に操作した時刻（ミリ秒）。ロックの期限は、これと設定の分数で決める。 */
export const SESSION_LAST_ACTIVE = "lastActiveAt";

/**
 * メールアドレスを鍵にした確認済みの基準の置き場所（`GET /account` の無い古いサーバと、この版より前の記録）。
 * 新しいサーバでは `accountKnownKey` を使い、ここの古い記録は写さずに残す（ADR 0016 の 3-3）。
 */
export function knownKey(serverUrl: string, email: string): string {
  return `known:${serverUrl}|${email.toLowerCase()}`;
}

/** 確認済みの基準を置くキー（サーバと `account_id` ごと。`account_id` は base64url なので `@` を含まない）。 */
export function accountKnownKey(serverUrl: string, accountId: string): string {
  return `known:${serverUrl}|${accountId}`;
}

/**
 * 見た Account Key の ID の控え（`accountKeys.ts`）を置くキー（サーバと `account_id` ごと）。アカウントの記録とは別に
 * 置き、ログアウトと、記録を作り直すログイン（つなぐ形）のあとも残す。
 */
export function accountKeyIdsKey(serverUrl: string, accountId: string): string {
  return `accountKeys:${serverUrl}|${accountId}`;
}

/** 復旧キーでの再設定の通知を、サーバとアカウントごとに保存するキー。 */
export function recoveryNoticeKey(serverUrl: string, accountId: string): string {
  return `recoveryNotice:${serverUrl}|${accountId}`;
}

export type StoredRecoveryNotice = {
  at: number;
  device: string | null;
  acknowledged: boolean;
};

export function parseRecoveryNotice(value: unknown): StoredRecoveryNotice | null {
  // 旧版が「表示した時刻」として保存した数値は、既読操作がないので再表示する。
  const saved = typeof value === "number" ? { at: value, device: null, acknowledged: false } : value;
  if (!isObject(saved)) return null;
  const { at, device, acknowledged } = saved;
  if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0 || at > 8_640_000_000_000_000) return null;
  if (device !== null && typeof device !== "string") return null;
  if (typeof acknowledged !== "boolean") return null;
  return { at, device, acknowledged };
}

/** アカウントの印（`account_id` の一覧と、メールアドレスごとの `account_id`）を置くキー（サーバごと）。 */
export function accountMarkersKey(serverUrl: string): string {
  return `accounts:${serverUrl}`;
}

/** アカウントの基準のキー。 */
export function knownKeyOf(account: Pick<StoredAccount, "serverUrl" | "email" | "accountId">): string {
  return typeof account.accountId === "string"
    ? accountKnownKey(account.serverUrl, account.accountId)
    : knownKey(account.serverUrl, account.email);
}

/**
 * 両方の保存場所を `TRUSTED_CONTEXTS` に絞る。service worker が起きるたびに、何かを書く前に呼ぶ。
 * 絞れなければ例外（そのときは何も書かない）。
 */
export async function restrictAccess(local: RestrictableArea, session: RestrictableArea): Promise<void> {
  await session.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  await local.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((v) => typeof v === "string");
}

function isByteArray(value: unknown, length: number): value is number[] {
  return Array.isArray(value) && value.length === length && value.every((b) => Number.isInteger(b) && b >= 0 && b <= 255);
}

/**
 * 控え（`unconfirmed.previous`）の入れ子を読む深さの上限。控えは普通 1 段で、2 段以上になるのは
 * 確定しないまま承認が続いたときだけ。壊れた値や細工された値で読み続けないよう、ここで止める。
 */
export const MAX_HELD_DEPTH = 8;

/** 読んだ値の形を確かめる。違えば `null`（壊れた値は使わない）。 */
export function parseAccount(value: unknown): StoredAccount | null {
  return parseAccountAt(value, 0);
}

function isScopeShrink(value: unknown): value is ScopeShrink {
  if (!isObject(value) || !Number.isSafeInteger(value.policyVersion)) return false;
  return isStringArray(value.keep) && value.keep.length > 0 && (value.declined === undefined || value.declined === true);
}

function parseAccountAt(value: unknown, depth: number): StoredAccount | null {
  if (!isObject(value)) return null;
  const a = { ...value };
  // 範囲を縮める要求の控えは、失っても作り直せる。形が違えば、この項目だけを捨てる
  if (!isScopeShrink(a.scopeShrink)) delete a.scopeShrink;
  // 復元の確認の控えも同じ。番号を失えば確認の前の控えとして扱うので、また止まる
  if (readResets(a.resets) === 0) delete a.resets;
  if (a.v1Confirmed !== true) delete a.v1Confirmed;
  if (!isRevertedKeys(a.reverted)) delete a.reverted;
  if (typeof a.serverUrl !== "string" || typeof a.email !== "string") return null;
  if (a.agent !== undefined && typeof a.agent !== "boolean") return null;
  // つなぐ形（承認でのログイン）は鍵導出のパラメータを持たない。持たない（null）のを許すのは、つなぐ形だけ
  if (a.kdf === null ? a.agent !== true : !isObject(a.kdf)) return null;
  if (a.secretKey !== null && !isByteArray(a.secretKey, 16)) return null;
  if (a.refreshToken !== null && typeof a.refreshToken !== "string") return null;
  if (a.sessionId !== null && typeof a.sessionId !== "string") return null;
  if (!Array.isArray(a.vaultIds) || !a.vaultIds.every((id) => typeof id === "string")) return null;
  if (a.masterKdf !== null && !isObject(a.masterKdf)) return null;
  // つなぐ形では Secret Key を置かない。置いてあれば読まない（書き換えられた値を使わない）
  if (a.agent === true && a.secretKey !== null) return null;
  if (a.agentScope !== undefined && (!Array.isArray(a.agentScope) || !a.agentScope.every((id) => typeof id === "string"))) {
    return null;
  }
  if (a.scopeMissing !== undefined) {
    if (!isObject(a.scopeMissing) || !Number.isSafeInteger(a.scopeMissing.policyVersion)) return null;
    if (!isStringArray(a.scopeMissing.ids)) return null;
  }
  if (a.scopeUnsupported !== undefined && !isStringArray(a.scopeUnsupported)) return null;
  if (a.scopeChange !== undefined) {
    const mark = a.scopeChange;
    if (!isObject(mark) || !Number.isSafeInteger(mark.policyVersion) || !Number.isFinite(mark.expiresAt)) return null;
    if (typeof mark.dropped !== "boolean") return null;
  }
  if (a.scopeDeclined !== undefined && !Number.isSafeInteger(a.scopeDeclined)) return null;
  if (a.accountId !== undefined && a.accountId !== null && (typeof a.accountId !== "string" || a.accountId === "")) return null;
  if (a.accountEncryption !== undefined && !isAccountEncryptionState(a.accountEncryption)) return null;
  for (const key of ["accountKeyId", "pendingAccountKeyId"] as const) {
    if (a[key] !== undefined && a[key] !== null && typeof a[key] !== "string") return null;
  }
  if (
    a.retiredAccountKeyIds !== undefined &&
    (!Array.isArray(a.retiredAccountKeyIds) || !a.retiredAccountKeyIds.every((id) => typeof id === "string"))
  ) {
    return null;
  }
  if (a.unconfirmed !== undefined) {
    if (!isObject(a.unconfirmed)) return null;
    if (a.unconfirmed.scopeChange !== undefined && a.unconfirmed.scopeChange !== true) return null;
    const { previous } = a.unconfirmed;
    if (previous !== null) {
      if (depth >= MAX_HELD_DEPTH) return null;
      const parsed = parseAccountAt(previous, depth + 1);
      if (parsed === null) return null;
      a.unconfirmed = { ...a.unconfirmed, previous: parsed };
    }
  }
  return a as unknown as StoredAccount;
}

export function parseUnlock(value: unknown): StoredUnlock | null {
  if (!isObject(value) || value.mode !== "standalone" || !isObject(value.vaultKeys)) return null;
  for (const entry of Object.values(value.vaultKeys)) {
    if (!isObject(entry) || !isByteArray(entry.key, 32) || !Number.isSafeInteger(entry.keyEpoch)) return null;
    if (entry.publicWrap !== undefined && typeof entry.publicWrap !== "string") return null;
  }
  return value as unknown as StoredUnlock;
}

/** WebUI と同じ自動ロックの選択肢（分）。 */
export const AUTO_LOCK_CHOICES = [1, 5, 15, 30, 60, 240] as const;
export const DEFAULT_AUTO_LOCK_MINUTES = 15;

/**
 * 選べる自動ロックの時間（分）。`unlockTimeoutSecs` は、常駐エージェントが解錠からロックするまでの時間（つなぐ形だけ）。
 * それより長い時間を選んでも先にロックされるので、代わりに `unlockTimeoutSecs` を最も長い選択肢にする。
 */
export function autoLockChoices(unlockTimeoutSecs: number | null): number[] {
  return [...new Set(AUTO_LOCK_CHOICES.map((m) => effectiveAutoLock(m, unlockTimeoutSecs)))];
}

/**
 * 実際に使う自動ロックの時間（分）。設定と常駐エージェントの時間の短いほう。保存した値は書き換えない
 * （拡張だけで解錠する形に戻したときに、元の設定を使うため）。
 */
export function effectiveAutoLock(minutes: number, unlockTimeoutSecs: number | null): number {
  return unlockTimeoutSecs === null ? minutes : Math.min(minutes, unlockTimeoutSecs / 60);
}

export function parseSettings(value: unknown): StoredSettings {
  const minutes = isObject(value) ? value.autoLockMinutes : undefined;
  return {
    autoLockMinutes:
      typeof minutes === "number" && (AUTO_LOCK_CHOICES as readonly number[]).includes(minutes)
        ? minutes
        : DEFAULT_AUTO_LOCK_MINUTES,
  };
}
