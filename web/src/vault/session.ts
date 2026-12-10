/**
 * ログインしているあいだの、鍵・同期・暗号化・編集をまとめるセッション。
 *
 * - 鍵は Web Worker の WASM の `Keyring` の中にだけある（`RemoteKeyring` が呼び出しを送る）。
 *   鍵の導出・暗号化・復号は Worker で行うので、画面のスレッドは止まらない。ロックとログアウトでは
 *   鍵束をゼロ化して捨て、復号した平文（Vault の名前、アイテム）もメモリから外す
 * - 平文や鍵を Web Storage・IndexedDB に置かない。リロードすればログインからやり直しになる。
 *   例外は Secret Key だけで、利用者がログインのときに「この端末に保存」を選んだら、メールアドレスと
 *   一緒に localStorage に置く（`lib/deviceAccount.ts`、ADR 0003 の 2-2）。マスターパスワード・Master Key・
 *   Vault Key・復号した平文は、どこにも置かない
 * - 同期は `GET /api/v1/sync` を `has_more` が `false` になるまで呼び、各ページで
 *   `deleted` → `vaults` → `items` の順に当てる。応答に継続トークン（`continuation`）があれば、
 *   続きのページで送る。410 を受けたら全件を取り直し、取り直しの途中の 410 では最初から
 *   やり直す。410 が続くときは `MAX_FULL_RESYNCS` 回で止める
 *
 * JavaScript の文字列はゼロ化できないので、画面に出すために復号した値は、参照を外したあと
 * ガベージコレクションに任せる。WASM から受け取った平文の `Uint8Array` はすぐに `fill(0)` する。
 */
import {
  ApiClient,
  ApiError,
  MalformedResponseError,
  type AccountInfo,
  type KdfCost,
  type KdfParams,
  type MasterKdf,
  type PasswordChange,
  type PendingLogin,
  type RotationPiece,
  type ServerItem,
  type ServerVault,
  type SyncPage,
  type VaultRewrap,
} from "../api/client";
import { fromBase64Url, jsonBytes, randomBytes, randomId, readJsonAndWipe, toBase64Url, utf8 } from "../lib/encoding";
import { forgetDeviceAccount, renameDeviceAccount, savedSecretKey } from "../lib/deviceAccount";
import { formatSecretKey, parseSecretKey } from "../lib/secretKey";
import {
  PasskeyCancelledError,
  PasskeyConfigError,
  PasskeyExistsError,
  PasskeyUnsupportedError,
  getPasskeyWithPrf,
  localRequestOptions,
  type ServerRequestOptions,
} from "../lib/webauthn";
import { withStepUp } from "../api/stepUp";
import {
  KdfUnavailableError,
  WasmLoadError,
  generate_master_kdf_salt,
  generate_secret_key,
  loadWasm,
  master_kdf_cost_min,
  prf_unlock_input,
} from "../wasm";
import type { MasterKdfArgs } from "../wasm/keyringHost";
import { keyringClient, type KeyringClient, type RemoteFirstStage, type RemoteKeyring } from "../wasm/remoteKeyring";
import { atLeast, costChecks, sameCost } from "./kdfPolicy";
import {
  COST_LOWERED,
  COST_OUT_OF_RANGE,
  SALT_BYTES,
  UserError,
  isCost,
  readMasterState,
  sameHierarchy,
  isKeySettingsRollback,
  KEY_SETTINGS_ROLLED_BACK,
  wrapBinding,
  type AccountKeyRef,
  type MasterState,
} from "./kdfState";

export { UserError, type MasterState };
import {
  SERVER_OUTDATED,
  WEB_MARKERS_KEY,
  checkAccount,
  forgetAccount,
  pairedAccountId,
  recordAccount,
  renameAccount,
  webLegacyRecords,
  webRevisionsKey,
  webStorage,
  type AccountConfirmation,
  type RecordStorage,
} from "./accountRecords";
import { KnownRevisions, storageKey, type Known } from "./knownRevisions";
import { RotationBatcher } from "./rotationBatch";
import { searchableText } from "./search";
import { isSensitiveVault, type ItemPayload, type VaultMetadata } from "./types";

export type VaultEntry = {
  id: string;
  server: ServerVault;
  meta: VaultMetadata | null;
};

export type ItemEntry = {
  id: string;
  vaultId: string;
  server: ServerItem;
  /** 復号できなければ `null`。 */
  payload: ItemPayload | null;
  /** 検索用に正規化した文字列（秘密の型の値は含めない）。 */
  index: string;
};

export type RevisionEntry = {
  revisionNumber: number;
  createdAt: number;
  payload: ItemPayload | null;
};

/** Vault の削除で、利用者に確認する件数と、サーバで照合する版。 */
export type VaultDeletionTarget = {
  vaultId: string;
  /** 確認に出す Vault の名前（件数・版と同じ時点）。復号できなければ `null`。 */
  name: string | null;
  /** 中のアイテムの件数（ゴミ箱の分も含む）。 */
  itemCount: number;
  version: number;
  syncCursor: number;
  generation: number;
};

export type Snapshot = {
  locked: boolean;
  /** 直近の同期に失敗した（変更そのものは保存済み）。次の同期に成功すれば `false` に戻る。 */
  syncFailed: boolean;
  /** ロックした理由（利用者がロックしたときは `null`）。ロック解除の画面に出す。 */
  lockReason: string | null;
  /** 鍵導出の第 2 段の切り替えを見送ったときの案内。閉じるまで出す。 */
  kdfNotice: string | null;
  vaults: VaultEntry[];
  items: ItemEntry[];
};

/** ほかの端末が第 2 段を切り替えたので、ロックしてパスワードを聞き直すときの理由。 */
export const KEY_SETTINGS_CHANGED = "ほかの端末で鍵の設定が変わりました。";

/** 保留中の Vault Key のローテーションがあって、第 2 段の切り替えを見送ったときの案内。 */
export const ROTATION_PENDING_NOTICE = "鍵のローテーションが完了していない Vault があります";

/**
 * Vault Key のラップを書く要求で、包んだ鍵が今のアカウントの鍵と違うと断られたときの 409 の理由
 * （Master Key の世代、鍵の階層の版、Account Key の ID。ADR 0012 の 5-1、ADR 0017 の 1）。
 */
const KEY_CHANGED_CODES = new Set(["master_key_changed", "key_hierarchy_changed", "account_key_changed"]);

/** 利用者に見せるエラー。`message` をそのまま画面に出す。 */
/** 1 回の同期で、410 を受けて全件の取り直しを始める回数の上限。 */
export const MAX_FULL_RESYNCS = 3;


/** 保存しようとした版が古かった（ほかの端末で変更された）。最新の内容は取り直してある。 */
/**
 * アカウントの保存の上限（#192）で断られたときの文言。ほかのエラーなら `null`。
 * ゴミ箱のアイテムも数えるので、空けるには完全に削除する。
 */
export function quotaMessage(err: unknown): string | null {
  if (!(err instanceof ApiError && err.status === 409)) return null;
  if (err.code === "item_limit_exceeded") {
    return "アイテム数が上限に達しました。不要なアイテムを完全に削除してください。";
  }
  if (err.code === "storage_limit_exceeded") {
    return "保存容量が上限に達しました。不要なアイテムを完全に削除してください。";
  }
  if (err.code === "staging_limit_exceeded") {
    return "一時保存の容量が上限に達しました。途中の鍵のローテーションやパスワードの変更を完了するか、キャンセルしてください。";
  }
  return null;
}

export class ConflictError extends UserError {
  constructor(message: string) {
    super(message);
    this.name = "ConflictError";
  }
}


const COLLATOR = new Intl.Collator("ja");

const CONFLICT_MESSAGE = "ほかの端末で変更されたため、実行できませんでした。";

/** 同期のページと Master Key の世代が合わず、ページを取り直す回数の上限（1 回の同期あたり）。 */
const MAX_GENERATION_REFETCHES = 3;

/** 第 2 段の切り替え（ADR 0012 の 4 節）を、断られてからやり直す回数の上限。 */
const MASTER_KDF_ROUNDS = 4;

/** 切り替えが「そろっていない」で断られたとき、送り直して切り替え直す回数の上限。 */
const ROTATION_ROUNDS = 5;

/**
 * ローテーションで履歴を取る 1 ページの件数（CLI と同じ）。履歴の暗号文は 1 つで最大 1.5 MiB あり、
 * 1 つのアイテムの履歴をまとめて取って Worker に渡すと、メモリが足りなくなることがあるため。
 */
export const ROTATION_REVISIONS_PAGE = 16;

function itemKey(vaultId: string, itemId: string): string {
  return `${vaultId}/${itemId}`;
}

/**
 * 手元で確認済みの版番号より古い中身が返ってきた（サーバによる巻き戻しの疑い）。
 *
 * 版番号はサーバの申告なので、古い暗号文を新しい版番号で返されたときは復号（AAD）で検知する。
 * 古い暗号文を古い版番号のまま返されたときは、ここで検知する。
 */
/**
 * Vault Key を開き直すか。ラップ済み鍵が変わったときに加え、鍵の世代だけが変わったときも開き直す。
 * 世代はラップ済み鍵の AAD に入っているので、開き直して確かめてから確認済みとして残す（ADR 0013）。
 */
function keyChangedFrom(prev: { server: ServerVault } | undefined, v: ServerVault): boolean {
  return !prev || prev.server.wrapped_key !== v.wrapped_key || prev.server.key_epoch !== v.key_epoch;
}

function isRollback(known: Known | undefined, next: ServerItem): boolean {
  return known !== undefined && next.revision < known.revision;
}

/** 認証器が PRF の値を返さなかった（このブラウザ・端末では、このパスキーでロック解除できない）。 */
export const PRF_NOT_RETURNED = "このパスキーではロック解除できません。";
/** サーバがパスキーを確かめられなかった（パスキーだけのログイン）。 */
export const PASSKEY_NOT_VERIFIED = "パスキーを確認できませんでした。";
/** PRF のラップを開けなかった（PRF の値が変わった・Secret Key が違う）。 */
export const PRF_UNOPENED = "このパスキーではロック解除できませんでした。";

/** パスキーと 2 段階認証の API のエラー（ADR 0015）。 */
const PASSKEY_ERRORS: Record<string, string> = {
  second_factor_failed: "パスキーか復旧コードが正しくありません。",
  login_expired: "ログインの有効期限が切れました。もう一度ログインしてください。",
  reauthentication_failed: "マスターパスワードか Secret Key が正しくありません。",
  passkey_not_configured: "このサーバではパスキーを使えません。",
  passkey_unlock_disabled: "このサーバではパスキーでログインできません。",
  key_hierarchy_disabled: "このサーバではパスキーでログインできません。",
  wrong_passkey: "選んだパスキーが違います。",
  prf_not_enabled: PRF_NOT_RETURNED,
  reauthentication_required: "マスターパスワードを入力してください。",
  account_key_changed: "ほかの端末で鍵の設定が変わりました。もう一度お試しください。",
  credential_exists: "この認証器のパスキーは登録済みです。",
  too_many_passkeys: "登録できるパスキーの上限に達しました。",
  registration_state_changed: "パスキーの登録状況が変わりました。もう一度お試しください。",
  login_not_pending: "このログインは承認済みか、有効期限が切れています。",
  invalid_challenge: "確認の有効期限が切れました。もう一度お試しください。",
  step_up_required: "パスキーでの確認の有効期限が切れました。もう一度お試しください。",
};

/** 認証まわりの API のエラーを、利用者に見せる文にする。 */
export function describeAuthError(err: unknown): string {
  if (err instanceof RegistrationNotSentError) return describeAuthError(err.cause);
  if (
    err instanceof UserError ||
    err instanceof WasmLoadError ||
    err instanceof KdfUnavailableError ||
    err instanceof PasskeyCancelledError ||
    err instanceof PasskeyExistsError ||
    err instanceof PasskeyConfigError ||
    err instanceof PasskeyUnsupportedError
  ) {
    return err.message;
  }
  if (err instanceof ApiError) {
    const byCode = PASSKEY_ERRORS[err.code];
    if (byCode !== undefined) return byCode;
    switch (err.status) {
      case 401:
        return "メールアドレス、マスターパスワード、Secret Key のいずれかが正しくありません。";
      case 403:
        if (err.code === "registration_closed") {
          return "このサーバはアカウントの登録を受け付けていません。";
        }
        if (err.code === "invite_invalid") return "招待コードが正しくありません。";
        if (err.code === "invite_required") return "招待コードが必要です。";
        return `サーバでエラーが発生しました（${err.code}）。`;
      case 409:
        if (err.code === "kdf_target_changed") {
          return "サーバの鍵導出の設定が変わりました。もう一度お試しください。";
        }
        return "このメールアドレスは登録済みです。";
      case 429:
        return "ログインの試行回数が上限に達しました。しばらくしてからやり直してください。";
      case 503:
        return "サーバが混み合っています。しばらくしてからやり直してください。";
      default:
        return `サーバでエラーが発生しました（${err.code}）。`;
    }
  }
  if (err instanceof TypeError) return "サーバに接続できません。";
  if (err instanceof MalformedResponseError) return "サーバから想定しない応答が返りました。しばらくしてからやり直してください。";
  return "エラーが発生しました。";
}

async function sha256(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>);
  return toBase64Url(new Uint8Array(digest));
}

/** Master Key の世代と、その世代の第 2 段のパラメータ（`null` は v1）。 */



/**
 * マスターパスワードと Secret Key から、鍵導出の第 1 段を計算する（Worker で導出する。ADR 0012）。
 *
 * 第 1 段のコスト（`kdf-params` の応答）は、導出の前に `serk-core` の範囲で検査する。入力のバイト列は
 * Worker へ移し、Worker が使い終わったらゼロで埋める。結果はパスワードを持たない。
 */
async function deriveFirstStage(
  client: KeyringClient,
  password: string,
  secretKeyText: string,
  kdf: KdfParams,
): Promise<RemoteFirstStage> {
  // Secret Key の解釈とコストの検査は serk-wasm（serk-core）が行う。読み込み済みならすぐ返る。
  await loadWasm();
  if (!costChecks().base(kdf)) throw new UserError(COST_OUT_OF_RANGE);
  const secretKey = parseSecretKey(secretKeyText);
  if (!secretKey) throw new UserError("Secret Key の形式が正しくありません。");
  const passwordBytes = utf8(password);
  try {
    return await client.deriveFirstStage(passwordBytes, secretKey, kdf, fromBase64Url(kdf.salt));
  } finally {
    // Worker へ移したバッファは空（長さ 0）になっている。移せなかったとき（例外）のために埋めておく。
    if (passwordBytes.byteLength > 0) passwordBytes.fill(0);
    if (secretKey.byteLength > 0) secretKey.fill(0);
  }
}

/** 第 1 段から Auth Key を取り出し、base64url と、ロック解除の照合に使う SHA-256 を返す。 */
async function takeAuthKey(stage: RemoteFirstStage): Promise<{ encoded: string; digest: string }> {
  const authKey = await stage.takeAuthKey();
  try {
    return { encoded: toBase64Url(authKey), digest: await sha256(authKey) };
  } finally {
    authKey.fill(0);
  }
}




/**
 * パスワードの変更での新しい第 2 段のパラメータ（ADR 0016 の 2-2 の表）。ソルトは必ず新しく作る。
 * コストは、目標があれば目標、無ければ今のコスト、v1 なら `serk-core` の第 2 段の下限。
 */
function passwordMasterKdf(state: { kdf: MasterKdf | null; target: KdfCost | null }): MasterKdf {
  let cost: KdfCost;
  if (state.target !== null) cost = state.target;
  else if (state.kdf !== null) cost = state.kdf;
  else {
    const [memory_kib, iterations, parallelism] = master_kdf_cost_min();
    cost = { memory_kib: memory_kib!, iterations: iterations!, parallelism: parallelism! };
  }
  return {
    memory_kib: cost.memory_kib,
    iterations: cost.iterations,
    parallelism: cost.parallelism,
    salt: toBase64Url(generate_master_kdf_salt()),
  };
}

/** Account Key を開けなかった（サーバの値が壊れているか、ほかの端末の変更と行き違った）。 */
export const ACCOUNT_KEY_UNOPENED = "鍵を開けませんでした。もう一度お試しください。";

/**
 * 鍵の階層の版 2 なら、Master Key で包んだ Account Key を開いて鍵束に入れる（ADR 0017 の 1・5）。
 * 版 1 では何もしない。Worker が止まったときの例外はそのまま返す。
 */
async function openAccountKey(keyring: RemoteKeyring, master: MasterState): Promise<void> {
  if (master.account === null) return;
  try {
    await keyring.unlockAccountKey(master.account.id, master.account.wrapped);
  } catch (err) {
    if (err instanceof WasmLoadError || err instanceof KdfUnavailableError) throw err;
    throw new UserError(ACCOUNT_KEY_UNOPENED);
  }
}

function masterArgs(kdf: MasterKdf | null): MasterKdfArgs {
  if (kdf === null) return null;
  return {
    memoryKib: kdf.memory_kib,
    iterations: kdf.iterations,
    parallelism: kdf.parallelism,
    salt: fromBase64Url(kdf.salt),
  };
}

/** 入力された Secret Key を、表記の形（`XXXXX-…`）にそろえる。形が違えば `null`。WASM を読み込んでから呼ぶ。 */
export function normalizeSecretKey(text: string): string | null {
  const bytes = parseSecretKey(text);
  if (!bytes) return null;
  try {
    return formatSecretKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

/** 新しい Secret Key を作り、表記した文字列で返す（登録の前に利用者に保管してもらう）。 */
export function newSecretKey(): string {
  const bytes = generate_secret_key();
  try {
    return formatSecretKey(bytes);
  } finally {
    bytes.fill(0);
  }
}

/**
 * このサーバで新しいアカウントを登録できるかを、Secret Key を作る前に確かめる（ADR 0016 の 1-1）。
 *
 * 登録を閉じたサーバは 403 `registration_closed` を返すので、そのまま投げる。`registration-params` を
 * 知らない古いサーバ（404）は、`ApiClient.registrationParams` が第 2 段なしとして返すので、登録できる
 * ものとして扱う（`registerAccount` も同じ扱いで登録する）。
 */
export async function checkSignupsOpen(
  api: ApiClient,
  {
    signal,
    timeoutMs = SIGNUPS_CHECK_TIMEOUT_MS,
    invite = null,
  }: {
    signal?: AbortSignal;
    timeoutMs?: number;
    /** 招待制のサーバ（ADR 0016 の 1-2）で確かめる招待コードとメールアドレス。 */
    invite?: { code: string; email: string } | null;
  } = {},
): Promise<KdfCost | null> {
  // 応答が返らないまま待ち続けると、利用者は登録の画面でやり直せない。時間で切り、通信も中止する
  // （残った通信が同じオリジンの接続の枠を使い続けないように）。呼び出し元の中止（画面を離れた）にも従う。
  const controller = new AbortController();
  const abort = () => controller.abort();
  if (signal?.aborted) abort();
  signal?.addEventListener("abort", abort);
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    return invite === null
      ? await api.registrationParams(controller.signal)
      : await api.registrationParamsWithInvite(invite.code, invite.email, controller.signal);
  } catch (err) {
    if (timedOut) throw new UserError(SIGNUPS_CHECK_TIMEOUT);
    throw err;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", abort);
  }
}

/** 登録できるかの確かめを待つ上限。 */
export const SIGNUPS_CHECK_TIMEOUT_MS = 15_000;
const SIGNUPS_CHECK_TIMEOUT = "サーバから応答がありません。しばらくしてからやり直してください。";

/**
 * 登録の第 2 段の目標が、serk-core の範囲に入っているかを確かめる（ADR 0012 の 2-2）。範囲の外なら
 * `UserError`。WASM を読み込んだあとに呼ぶ。
 */
export function checkRegistrationTarget(target: KdfCost | null): void {
  if (target !== null && (!isCost(target) || !costChecks().master(target))) throw new UserError(COST_OUT_OF_RANGE);
}

/** 招待制のサーバの断り（403 `invite_required`。招待コードを聞く）か。 */
export function isInviteRequired(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && err.code === "invite_required";
}

/** 登録を閉じたサーバの断り（403 `registration_closed`）か。 */
export function isRegistrationClosed(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && err.code === "registration_closed";
}

/**
 * 利用者が保管した Secret Key で、新しいアカウントを登録する。
 *
 * 第 1 段の KDF のコストは、サーバが `kdf-params` で返す既定の値に合わせ、ソルトはここで新しく作る。
 * サーバに第 2 段の目標（`registration-params`）があれば、最初から第 2 段を持つアカウントにする
 * （ADR 0012 の 7 節）。その前に、この端末でそのコストの鍵を導出できることを確かめる（導出できない
 * アカウントを作らない）。目標が登録のあいだに変わったら（409 `kdf_target_changed`）、1 回だけ
 * 取り直してやり直す。
 *
 * 応答が失われたときも、同じ Secret Key で呼び直せる（登録済みなら 409 になり、その Secret Key で
 * ログインできる）。
 */
export async function registerAccount(
  api: ApiClient,
  email: string,
  password: string,
  secretKey: string,
  client: KeyringClient = keyringClient(),
  inviteCode: string | null = null,
): Promise<void> {
  // 登録の API の結果が分からない失敗と、送る前の失敗（確かめ・鍵導出など）を分ける。送る前の
  // 失敗では、登録されていないと言えるので、画面は Secret Key を作り直せる状態に戻してよい。
  let registering = false;
  try {
    await registerOnce(api, email, password, secretKey, client, inviteCode, () => {
      registering = true;
    });
  } catch (err) {
    if (!registering) throw new RegistrationNotSentError(err);
    throw err;
  }
}

/**
 * `registerAccount` の中で、登録の API を送る前に失敗した。`cause` が元のエラー。
 * 登録の要求は送っていないので、アカウントは作られていない。
 */
export class RegistrationNotSentError extends Error {
  constructor(readonly cause: unknown) {
    super("登録の要求を送る前に失敗しました");
    this.name = "RegistrationNotSentError";
  }
}

async function registerOnce(
  api: ApiClient,
  email: string,
  password: string,
  secretKey: string,
  client: KeyringClient,
  inviteCode: string | null,
  sending: () => void,
): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    const defaults = await api.kdfParams(email);
    // 招待制のサーバでは、登録の直前の取り直しも招待コードで確かめる（ADR 0016 の 1-2）。
    const target =
      inviteCode === null
        ? await api.registrationParams()
        : await api.registrationParamsWithInvite(inviteCode, email);
    await loadWasm();
    let masterKdf: MasterKdf | null = null;
    if (target !== null) {
      checkRegistrationTarget(target);
      masterKdf = {
        memory_kib: target.memory_kib,
        iterations: target.iterations,
        parallelism: target.parallelism,
        salt: toBase64Url(generate_master_kdf_salt()),
      };
    }
    const kdf: KdfParams = { ...defaults, salt: toBase64Url(randomBytes(SALT_BYTES)) };
    const stage = await deriveFirstStage(client, password, secretKey, kdf);
    try {
      const { encoded } = await takeAuthKey(stage);
      // この端末で Master Key を導出できることを、登録の前に確かめる。
      (await stage.keyring(masterArgs(masterKdf))).free();
      sending();
      await api.register(email, kdf, encoded, masterKdf, inviteCode);
      return;
    } catch (err) {
      if (attempt === 0 && err instanceof ApiError && err.code === "kdf_target_changed") continue;
      throw err;
    } finally {
      stage.free();
    }
  }
}

/** 状態に当てる前に復号しておいたもの。 */
type Prepared = () => void;

function decodeItem(bytes: Uint8Array | null | undefined): ItemPayload | null {
  if (!bytes) return null;
  try {
    return readJsonAndWipe<ItemPayload>(bytes);
  } catch {
    return null;
  }
}

/**
 * 保留中のログイン（ADR 0015 の 3-1）を、パスキーか復旧コードで終える関数。終えたら（`ApiClient`
 * がトークンを持ったら）解決する。利用者がやめたら例外を投げる。
 */
export type SecondFactor = (pending: PendingLogin) => Promise<void>;

/**
 * パスキーだけのログインで、その端末に Secret Key を保存していないときに聞く（ADR 0017 の 3）。`email` は
 * ログインしたアカウント。入力した Secret Key を返す。`null` ならキャンセル。
 */
export type AskSecretKey = (email: string) => Promise<string | null>;

/** パスキーだけでログインしたセッションの、ロック解除に使うパスキー（ADR 0017 の 5）。 */
type PasskeyLock = {
  /** `PasskeyInfo.id`。 */
  id: number;
  /** クレデンシャル ID（秘密ではない）。 */
  credentialId: Uint8Array;
  /** ログインの challenge の RP ID（手元の challenge で `get()` を呼ぶときに使う）。 */
  rpId: string;
  /** PRF Wrap Key で包んだ Account Key と、その ID。 */
  accountKeyId: string;
  wrapped: string;
};


/**
 * バイト列を 0 で埋める。Worker へ移した（転送した）バッファは切り離されていて `fill` が例外になるので、
 * 切り離されていないときだけ埋める（移したバッファは、Worker が使い終わったら埋める）。
 */
function wipeBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes && bytes.buffer.byteLength > 0) bytes.fill(0);
}

/** Secret Key を聞く。キャンセルされたら PRF の値を 0 で埋めて `UserError`。 */
async function askSecretKeyOrWipe(ask: AskSecretKey, email: string, prf: Uint8Array): Promise<string> {
  const entered = await ask(email);
  if (entered === null) {
    wipeBytes(prf);
    throw new UserError("ログインをキャンセルしました。");
  }
  return entered;
}

/** サーバの確かめのオプションの RP ID（無ければ、このページのホスト名）。 */
function rpIdOf(options: ServerRequestOptions): string {
  const rpId = (options.publicKey as { rpId?: unknown }).rpId;
  return typeof rpId === "string" && rpId !== "" ? rpId : window.location.hostname;
}

/**
 * PRF の値と Secret Key で、PRF のラップから Account Key を開いた鍵束を作る（ADR 0017 の 4・5）。
 * PRF の値と Secret Key のバッファは Worker へ移し、移せなかったら 0 で埋める。開けなければ `PRF_UNOPENED`。
 */
async function openWithPrf(
  client: KeyringClient,
  prf: Uint8Array,
  secretKeyText: string,
  credentialId: Uint8Array,
  accountKeyId: string,
  wrapped: string,
): Promise<RemoteKeyring> {
  const secretKey = parseSecretKey(secretKeyText);
  let keyring: RemoteKeyring | null = null;
  try {
    if (!secretKey) throw new UserError("Secret Key の形式が正しくありません。");
    keyring = await client.empty();
    try {
      await keyring.unlockAccountKeyWithPrf(prf, secretKey, credentialId, accountKeyId, wrapped);
    } catch (err) {
      if (err instanceof WasmLoadError || err instanceof KdfUnavailableError) throw err;
      throw new UserError(PRF_UNOPENED);
    }
    return keyring;
  } catch (err) {
    keyring?.free();
    throw err;
  } finally {
    // Worker へ移したバッファは長さ 0 になっている。移せなかったときだけ、ここで消える。
    wipeBytes(prf);
    wipeBytes(secretKey);
  }
}

function refuseSecondFactor(): Promise<void> {
  return Promise.reject(new UserError("このアカウントは 2 段階認証が必要です。"));
}

/**
 * 同期を始める前に、利用者に確かめる関数（ADR 0016 の 3-3）。続けるなら `true`。
 * 既定は確かめずに断る（画面の無い呼び出し元）。
 */
export type ConfirmAccount = (kind: AccountConfirmation) => Promise<boolean>;

function refuseConfirmation(): Promise<boolean> {
  return Promise.resolve(false);
}

/** ログインしたアカウントの、端末の記録の扱い。 */
type ResolvedAccount = {
  /** サーバが返した `account_id`。`GET /account` の無い古いサーバでは `null`。 */
  accountId: string | null;
  /** サーバの今のメールアドレス（古いサーバでは入力した値）。 */
  email: string;
  /** 確認済みの基準の置き場所。 */
  revisionsKey: string;
};

/** localStorage を使えないときの、そのページの中だけの置き場所。 */
function memoryStorage(): RecordStorage {
  const map = new Map<string, string>();
  return {
    getItem: (key) => map.get(key) ?? null,
    setItem: (key, value) => void map.set(key, value),
    removeItem: (key) => void map.delete(key),
  };
}

let recordStorage: RecordStorage | null = null;

function records(): RecordStorage {
  recordStorage ??= webStorage() ?? memoryStorage();
  return recordStorage;
}

/**
 * 初回の同期が済んだアカウントを印に残す（ADR 0016 の 3-3）。確かめに答えたあとにログインが失敗したら残さず、
 * 次のログインでも確かめる（残すと、確かめずに空の基準で始まり、巻き戻しの検出が抜ける）。
 */
function recordResolved(account: ResolvedAccount): void {
  if (account.accountId !== null) recordAccount(records(), WEB_MARKERS_KEY, account.email, account.accountId);
}

/**
 * 認証のあと、初回の同期より前に `GET /account` を呼び、確認済みの基準をどのアカウントの記録で引くかを
 * 決める（ADR 0016 の 3-3）。確かめが要るときは `confirm` に聞き、断られたら `UserError`。
 */
async function resolveAccount(api: ApiClient, email: string, confirm: ConfirmAccount): Promise<ResolvedAccount> {
  const info: AccountInfo | null = await api.account();
  const storage = records();
  const check = checkAccount(storage, WEB_MARKERS_KEY, email, info, webLegacyRecords(webStorage(), email));
  switch (check.kind) {
    case "legacy":
      return { accountId: null, email, revisionsKey: storageKey(email) };
    case "outdated":
      throw new UserError(SERVER_OUTDATED);
    case "rebuild":
    case "newAccount":
    case "changed":
      if (!(await confirm(check.kind))) throw new UserError("ログインをキャンセルしました。");
      break;
    case "known":
    case "first":
      break;
  }
  return { accountId: check.accountId, email: info!.email, revisionsKey: webRevisionsKey(check.accountId) };
}

/**
 * アカウントの操作（パスワード・メールアドレスの変更、削除）で、step-up が要ったときにパスキーで確かめて
 * やり直す関数（画面が `withStepUp` を渡す）。既定はそのまま送る。
 */
export type StepUp = <T>(run: () => Promise<T>) => Promise<T>;

const noStepUp: StepUp = (run) => run();

/** 送ったが、サーバで確定したかを確かめられなかった（通信の切断、5xx）。 */
export class OutcomeUnknownError extends UserError {
  constructor(message: string) {
    super(message);
    this.name = "OutcomeUnknownError";
  }
}

/** パスワードを変えた。変えたあとの緊急キットの印刷に、入力した Secret Key を使う。 */
export const PASSWORD_OUTCOME_UNKNOWN =
  "パスワードを変更できたか確認できません。新しいパスワードでログインし、通らなければ前のパスワードでログインしてください。";

export const DELETE_OUTCOME_UNKNOWN = "削除できたか確認できません";

/** パスキーで確かめられず、削除に要る step-up ができない（ADR 0016 の 5-1）。 */
export const DELETE_NEEDS_RECOVERY = "パスキーで確認できませんでした";

/** 結果が分からない失敗か（送ったあとの通信の切断、5xx）。 */
function outcomeUnknown(err: unknown): boolean {
  if (err instanceof ApiError) return err.status >= 500;
  return err instanceof TypeError || err instanceof MalformedResponseError;
}

/** アカウントの操作の、本人の確かめとサーバの断りの文。 */
export function describeAccountError(err: unknown): string {
  if (err instanceof ApiError) {
    switch (err.code) {
      case "reauthentication_failed":
        return "マスターパスワードか Secret Key が正しくありません。";
      case "credentials_changed":
        return "ほかの端末でパスワードが変わりました。もう一度入力してください。";
      case "email_taken":
        return "このメールアドレスは使われています。";
      case "invalid_email":
        return "メールアドレスの形式が正しくありません。";
      case "step_up_required":
        return "パスキーで確認できませんでした。";
      case "rotation_pending":
        return ROTATION_PENDING_NOTICE;
    }
    if (err.status === 429) return "試行回数が上限に達しました。しばらくしてからやり直してください。";
  }
  return describeAuthError(err);
}

/** 1 回のパスワードの変更で、同期し直してやり直す回数の上限。 */
const PASSWORD_CHANGE_ROUNDS = 3;

export class VaultSession {
  readonly api: ApiClient;
  /** サーバの今のメールアドレス（このセッションで変えたら新しい値）。 */
  private currentEmail: string;
  /**
   * サーバが返した `account_id`（ADR 0016 の 3-3）。`GET /account` の無い古いサーバでは `null` で、
   * アカウントの機能（パスワード・メールアドレスの変更、削除）は出さない。
   */
  readonly accountId: string | null;
  private keyring: RemoteKeyring | null;
  /**
   * 鍵導出の第 1 段の結果（Worker の中。パスワードは持たない）。ログインとロック解除の処理のあいだ
   * （初回の同期と第 2 段の切り替えまで）だけ持ち、終わったらゼロ化して捨てる（ADR 0012 の 6-2）。
   * そのあとでほかの端末の切り替えに気づいたら、ロックしてパスワードを聞き直す。
   */
  private stage: RemoteFirstStage | null;
  /** 鍵束の Master Key の世代と、その第 2 段のパラメータ。 */
  private master: MasterState;
  /** 鍵束を置く Worker。鍵導出のあいだに止まったら、ロック解除のときに作り直す。 */
  private client: KeyringClient;
  /**
   * 第 2 段の切り替えの候補の鍵束（Worker の中）。ロックとログアウトで、今の鍵束と一緒に捨てる
   * （切り替えの応答を待つあいだにロックされても、候補の Master Key を Worker に残さない）。
   */
  private readonly candidates = new Set<RemoteKeyring>();
  /** 第 2 段の切り替えのあいだに Worker が止まった。このセッションでは、もう切り替えない。 */
  private upgradeBrokeWorker = false;
  private readonly kdf: KdfParams;
  /**
   * ロック解除の照合に使う Auth Key のダイジェスト。パスワードを変えたら新しい値に入れ替える。パスキーだけで
   * ログインしたセッションでは、マスターパスワードを一度確かめるまで `null`（ADR 0017 の 5）。
   */
  private authDigest: string | null;
  /**
   * パスキーだけでログインしたセッションの、ロック解除に使うパスキー（ADR 0017 の 5）。それ以外と、その
   * パスキーのロック解除を無効にした・消したあとは `null`。
   */
  private passkey: PasskeyLock | null;
  /** パスキーだけでログインしたセッション（認証の設定を変える操作に、マスターパスワードも求める）。 */
  private readonly passkeyLogin: boolean;
  /**
   * 今の鍵束を PRF で開いた（Master Key を持たない）。パスワードの変更で Master Key を移さず、第 2 段の
   * 自動の切り替えもしない。
   */
  private keyringViaPrf = false;
  /** パスワードの変更のあいだ、同期を止める（ADR 0016 の 2-6）。 */
  private hold: Promise<void> | null = null;
  /** 結果の分からない操作のあとに鍵を捨ててログアウトした理由（画面がログインの画面に戻して出す）。 */
  abandonedReason: string | null = null;
  private vaults = new Map<string, VaultEntry>();
  private items = new Map<string, ItemEntry>();
  /**
   * 確認済みの版番号（巻き戻しを比べる基準）。アイテムの一覧とは別に持ち、AAD の検証を通った
   * 版番号だけで進める。410 の全件再同期・ロックでも消さず、アカウントごとに保存する
   * （`knownRevisions.ts`、ADR 0006 の 2.1）。
   */
  private readonly knownRevisions: KnownRevisions;
  /** ローテーション中の Vault（同じ Vault のローテーションを重ねない）。 */
  private readonly rotating = new Set<string>();
  /** Vault Key を開けた Vault（Worker の鍵束の中身と同じになるように保つ）。 */
  private openVaults = new Set<string>();
  /**
   * Worker の鍵束が今持っている Vault Key の、ラップ済み鍵と鍵の世代（`gateVault` だけが書き換える）。
   * 開いてある鍵を使い回すのは、これと同じラップ済み鍵・世代のときだけ。
   */
  private openedAs = new Map<string, { keyEpoch: number; wrappedKey: string }>();
  private cursor = 0;
  /** 全件の取り直しの続きのトークン（直近のページの応答のもの）。 */
  private continuation: string | null = null;
  private syncing: Promise<void> | null = null;
  private syncFailed = false;
  /** ロックとログアウトのたびに進める。進む前に始めた同期とロック解除の結果は捨てる。 */
  private epoch = 0;
  private loggedOut = false;
  /**
   * 状態（Vault・アイテム・カーソル）の書き換えを 1 つずつ順に行うための列。
   * 復号は Worker で非同期に行うので、復号を待つあいだにほかの書き換えが割り込まないようにする。
   */
  private queue: Promise<unknown> = Promise.resolve();
  private listeners = new Set<() => void>();
  private lockReason: string | null = null;
  private kdfNotice: string | null = null;
  private snapshot: Snapshot = {
    locked: false,
    syncFailed: false,
    lockReason: null,
    kdfNotice: null,
    vaults: [],
    items: [],
  };

  private constructor(
    api: ApiClient,
    account: ResolvedAccount,
    kdf: KdfParams,
    client: KeyringClient,
    stage: RemoteFirstStage | null,
    keyring: RemoteKeyring,
    master: MasterState,
    authDigest: string | null,
    passkey: PasskeyLock | null = null,
  ) {
    this.api = api;
    this.currentEmail = account.email;
    this.accountId = account.accountId;
    this.kdf = kdf;
    this.client = client;
    this.stage = stage;
    this.keyring = keyring;
    this.master = master;
    this.authDigest = authDigest;
    this.passkey = passkey;
    this.passkeyLogin = passkey !== null;
    this.keyringViaPrf = passkey !== null;
    // 初回の同期より前に、前回までに確認した版番号を読む。
    this.knownRevisions = new KnownRevisions(account.revisionsKey);
  }

  get email(): string {
    return this.currentEmail;
  }

  /**
   * `kdf-params` → 第 1 段の導出 → `login` → 第 2 段のパラメータ → Master Key の導出 → 初回の同期
   * までを 1 つの処理として行う。途中で失敗したら、発行されたセッションを失効させ、鍵を捨てる。
   *
   * そのあと、第 2 段のコストがサーバの目標より低ければ切り替える（ADR 0012 の 4 節）。切り替えられ
   * なくても（この端末で目標のコストを導出できない、など）、今の値のままログインする。
   */
  static async login(
    api: ApiClient,
    email: string,
    password: string,
    secretKey: string,
    deviceName = "WebUI",
    client: KeyringClient = keyringClient(),
    secondFactor: SecondFactor = refuseSecondFactor,
    confirmAccount: ConfirmAccount = refuseConfirmation,
  ): Promise<VaultSession> {
    const kdf = await api.kdfParams(email);
    const stage = await deriveFirstStage(client, password, secretKey, kdf);
    let session: VaultSession;
    let account!: ResolvedAccount;
    let keyring = null as RemoteKeyring | null;
    try {
      const { encoded, digest } = await takeAuthKey(stage);
      const result = await api.login(email, encoded, deviceName);
      // パスキーを登録したアカウント：画面でパスキーか復旧コードを求め、トークンを受け取るまで待つ。
      // 導出した鍵は、そのあいだ Worker に置いたまま（パスワードを聞き直さない）。
      if (result.kind === "secondFactor") await secondFactor(result.pending);
      if (!api.signedIn) throw new UserError("ログインをキャンセルしました。");
      try {
        account = await resolveAccount(api, email, confirmAccount);
        const { generation, kdf: masterKdf, account: accountKey } = await readMasterState(api);
        const master: MasterState = { generation, kdf: masterKdf, account: accountKey };
        keyring = await stage.keyring(masterArgs(masterKdf));
        // 版 2 では、Vault Key を開く前に Account Key を開く（ADR 0017 の 1）。
        await openAccountKey(keyring, master);
        session = new VaultSession(api, account, kdf, client, stage, keyring, master, digest);
      } catch (err) {
        await api.logout().catch(() => undefined);
        throw err;
      }
    } catch (err) {
      keyring?.free();
      stage.free();
      throw err;
    }
    try {
      await session.sync();
      recordResolved(account);
    } catch (err) {
      await session.logout();
      throw err;
    }
    try {
      await session.upgradeMasterKdf();
    } finally {
      session.releaseStage(stage);
    }
    if (session.locked) {
      // 切り替えのあいだに Worker が止まり、鍵を失った。パスワードはまだ手元にあるので、新しい
      // Worker で今の世代の鍵束を作り直す（もう切り替えない）。作り直せなければログインを失敗にする。
      try {
        await session.unlock(password, secretKey);
      } catch (err) {
        await session.logout();
        throw err;
      }
    }
    return session;
  }

  /**
   * パスキーだけでログインする（ADR 0017 の 4）。メールアドレスもマスターパスワードも聞かない。
   *
   * 1. サーバの challenge で、PRF の入力を付けて `get()` を呼ぶ（`allowCredentials` は空）。PRF の値が
   *    返らなければ、サーバに送らずに `PRF_NOT_RETURNED`
   * 2. `POST /auth/passkey-unlock` でトークンと PRF のラップを受け取る
   * 3. その端末に保存した Secret Key（無ければ `askSecretKey`）と PRF の値で、Account Key を開く
   * 4. 初回の同期
   *
   * 途中で失敗したら、発行されたセッションを失効させ、鍵を捨てる。PRF の値は使ったら 0 で埋める。
   */
  static async loginWithPasskey(
    api: ApiClient,
    askSecretKey: AskSecretKey,
    deviceName = "WebUI",
    client: KeyringClient = keyringClient(),
    confirmAccount: ConfirmAccount = refuseConfirmation,
  ): Promise<VaultSession> {
    await loadWasm();
    const { challenge_id, options } = await api.passkeyUnlockOptions();
    const assertion = await getPasskeyWithPrf(options, prf_unlock_input());
    const prf = assertion.prf;
    if (!prf) throw new UserError(PRF_NOT_RETURNED);
    let result;
    try {
      result = await api.passkeyUnlock(challenge_id, assertion.body, deviceName);
    } catch (err) {
      wipeBytes(prf);
      // サーバがパスキーを確かめられなかった（challenge が切れた・登録の無いパスキー）。
      if (err instanceof ApiError && err.status === 401) throw new UserError(PASSKEY_NOT_VERIFIED);
      throw err;
    }
    let keyring: RemoteKeyring | null = null;
    let session: VaultSession;
    let account: ResolvedAccount;
    try {
      // 保存した Secret Key は、このメールアドレスで確かめたアカウントが、このアカウントのときだけ使う
      // （同じメールアドレスで作り直したアカウントに、古い Secret Key を使わない）。
      const saved =
        pairedAccountId(records(), WEB_MARKERS_KEY, result.email) === result.account_id
          ? savedSecretKey(result.email)
          : null;
      const secretKey = saved ?? (await askSecretKeyOrWipe(askSecretKey, result.email, prf));
      keyring = await openWithPrf(
        client,
        prf,
        secretKey,
        assertion.rawId,
        result.prf_account_key_id,
        result.prf_wrapped_account_key,
      );
      account = await resolveAccount(api, result.email, confirmAccount);
      const state = await readMasterState(api);
      // PRF で開いた Account Key が、アカウントの今の Account Key か。
      if (state.account === null || state.account.id !== result.prf_account_key_id) {
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
      const master: MasterState = { generation: state.generation, kdf: state.kdf, account: state.account };
      const lock: PasskeyLock = {
        id: result.passkey_id,
        credentialId: assertion.rawId,
        rpId: rpIdOf(options),
        accountKeyId: result.prf_account_key_id,
        wrapped: result.prf_wrapped_account_key,
      };
      session = new VaultSession(api, account, result.kdf, client, null, keyring, master, null, lock);
    } catch (err) {
      wipeBytes(prf);
      keyring?.free();
      await api.logout().catch(() => undefined);
      throw err;
    }
    try {
      await session.sync();
      // 初回の同期を終えられなかった（同期のあいだに鍵の設定が変わり、ロックした）なら、ログインを失敗にする。
      if (session.locked) throw new UserError(KEY_SETTINGS_CHANGED);
      recordResolved(account);
    } catch (err) {
      await session.logout();
      throw err;
    }
    return session;
  }

  /** 鍵の階層の版 2 のアカウントか（パスキーでロック解除できるのは版 2 だけ。ADR 0017 の 2）。 */
  get hasAccountKey(): boolean {
    return this.master.account !== null;
  }

  /** パスキーだけでログインしたセッションか（認証の設定を変える操作に、マスターパスワードも求める）。 */
  get isPasskeySession(): boolean {
    return this.passkeyLogin;
  }

  /** ログインに使ったパスキーでロックを解除できるか。 */
  get canUnlockWithPasskey(): boolean {
    return this.passkey !== null;
  }

  /**
   * そのパスキーのロック解除を無効にした・消した。このセッションでも、そのパスキーでロックを解除させない
   * （サーバは操作をしたセッションを残すので、手元で外す）。
   */
  forgetPasskeyUnlock(passkeyId: number): void {
    if (this.passkey?.id === passkeyId) {
      this.passkey = null;
      this.emit();
    }
  }

  /** この端末に、このアカウントの Secret Key を保存しているか。 */
  get hasSavedSecretKey(): boolean {
    return savedSecretKey(this.currentEmail) !== null;
  }

  /**
   * ログインに使ったパスキーでロックを解除する（ADR 0017 の 5）。challenge は手元の乱数で、サーバには
   * 送らない。PRF の値と Secret Key（保存していなければ `askSecretKey`）で Account Key を開き直し、全件を
   * 同期し直す。
   */
  async unlockWithPasskey(secretKey: string | null): Promise<void> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    const lock = this.passkey;
    if (!lock) throw new UserError(PRF_NOT_RETURNED);
    const epoch = this.epoch;
    const cancelled = () => epoch !== this.epoch || this.loggedOut || this.keyring !== null;
    if (this.client.broken) this.client = keyringClient();
    await loadWasm();
    const assertion = await getPasskeyWithPrf(localRequestOptions(lock.rpId, lock.credentialId), prf_unlock_input());
    const prf = assertion.prf;
    if (!prf) throw new UserError(PRF_NOT_RETURNED);
    let keyring: RemoteKeyring | null = null;
    let master: MasterState;
    try {
      // 手で入れた Secret Key を、保存したものより先に使う（保存したものが古いとき）。
      const secret = secretKey ?? savedSecretKey(this.currentEmail);
      if (secret === null) throw new UserError("Secret Key を入力してください。");
      keyring = await openWithPrf(this.client, prf, secret, lock.credentialId, lock.accountKeyId, lock.wrapped);
      const state = await readMasterState(this.api);
      if (isKeySettingsRollback(this.master, state)) throw new UserError(KEY_SETTINGS_ROLLED_BACK);
      // ロックのあいだに Account Key が作り直された（PRF のラップは消えている）。
      if (state.account === null || state.account.id !== lock.accountKeyId) {
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
      master = { generation: state.generation, kdf: state.kdf, account: state.account };
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
    } catch (err) {
      wipeBytes(prf);
      keyring?.free();
      throw err;
    }
    this.keyring = keyring;
    this.keyringViaPrf = true;
    this.master = master;
    this.lockReason = null;
    this.emit();
    await this.sync();
  }

  /**
   * パスワードの確かめ（ロック解除・本人の確かめ）。ログインのときの Auth Key のダイジェストと比べる。
   * パスキーだけでログインしたセッション（ダイジェストを持たない）では、入力から作った Master Key で、
   * Master Key で包んだ Account Key を開けたら正しいとし、ダイジェストを覚える（ADR 0017 の 5）。
   */
  private async matchesPassword(stage: RemoteFirstStage, digest: string): Promise<boolean> {
    if (this.authDigest !== null) return digest === this.authDigest;
    const state = await readMasterState(this.api);
    if (state.account === null || state.account.id !== this.master.account?.id) return false;
    const probe = await stage.keyring(masterArgs(state.kdf));
    try {
      await probe.unlockAccountKey(state.account.id, state.account.wrapped);
    } catch (err) {
      if (err instanceof WasmLoadError || err instanceof KdfUnavailableError) throw err;
      return false;
    } finally {
      probe.free();
    }
    this.authDigest = digest;
    return true;
  }

  /**
   * このパスキーでロック解除できるようにする（ADR 0017 の 2-1）。`allowCredentials` を空にした `get()` を
   * PRF の入力付きで呼び、返った PRF の値と Secret Key で Account Key を包み、開き直して確かめてから送る。
   * PRF の値が返らなければ送らない（`PRF_NOT_RETURNED`）。`secretKey` は保存していない端末で入力したもの、
   * `authKey` はパスキーだけでログインしたセッションで要る Auth Key（`reauthenticate` で作る）。
   */
  async enablePasskeyUnlock(passkeyId: number, secretKey: string | null, authKey: string | null): Promise<void> {
    const keyring = this.requireKeyring();
    const accountKeyId = this.master.account?.id;
    if (!accountKeyId) throw new UserError(PRF_NOT_RETURNED);
    const secret = secretKey ?? savedSecretKey(this.currentEmail);
    if (secret === null) throw new UserError("Secret Key を入力してください。");
    const { challenge_id, options } = await this.api.prfOptions(passkeyId);
    await loadWasm();
    const assertion = await getPasskeyWithPrf(options, prf_unlock_input());
    const prf = assertion.prf;
    if (!prf) throw new UserError(PRF_NOT_RETURNED);
    const secretBytes = parseSecretKey(secret);
    let wrapped: string;
    try {
      if (!secretBytes) throw new UserError("Secret Key の形式が正しくありません。");
      wrapped = await keyring.wrapAccountKeyWithPrf(prf, secretBytes, assertion.rawId);
    } finally {
      wipeBytes(prf);
      wipeBytes(secretBytes);
    }
    await this.api.enablePrf(
      passkeyId,
      { challenge_id, assertion: assertion.body, prf_wrapped_account_key: wrapped, account_key_id: accountKeyId },
      authKey,
    );
  }

  // ---- 状態の購読（`useSyncExternalStore` 用） ----

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };

  getSnapshot = (): Snapshot => this.snapshot;

  private emit(): void {
    // `localeCompare(…, "ja")` は呼ぶたびに照合の表を作るので、数千件を並べると遅い。1 つを使い回す。
    const compare = COLLATOR.compare;
    this.snapshot = {
      locked: this.keyring === null,
      syncFailed: this.syncFailed,
      lockReason: this.keyring === null ? this.lockReason : null,
      kdfNotice: this.kdfNotice,
      vaults: [...this.vaults.values()].sort((a, b) => compare(a.meta?.name ?? a.id, b.meta?.name ?? b.id)),
      items: [...this.items.values()].sort((a, b) => compare(a.payload?.title ?? "", b.payload?.title ?? "")),
    };
    for (const l of this.listeners) l();
  }

  get locked(): boolean {
    return this.keyring === null;
  }

  private requireKeyring(): RemoteKeyring {
    if (!this.keyring) throw new UserError("ロックされています。");
    return this.keyring;
  }

  /**
   * 状態の書き換えを列に並べて行う。`prepare` は Worker での復号などを済ませ、状態に当てる関数を返す。
   * 待っているあいだにロック・ログアウトがあったら当てずに `false` を返す。
   */
  private exclusive(epoch: number, prepare: (keyring: RemoteKeyring) => Promise<Prepared>): Promise<boolean> {
    const run = this.queue.then(async () => {
      const keyring = this.keyring;
      if (epoch !== this.epoch || !keyring) return false;
      let apply: Prepared;
      try {
        apply = await prepare(keyring);
      } catch (err) {
        // ロックで鍵束を捨てたので、Worker での処理が失敗した。
        if (epoch !== this.epoch) return false;
        throw err;
      }
      if (epoch !== this.epoch || this.keyring !== keyring) return false;
      // 当てるあいだの確認済みの版番号の保存は 1 回にまとめる（ローテーションのあとの同期では、
      // ページのアイテムすべての版番号を残すので、1 件ごとに保存すると画面が止まる）。
      this.knownRevisions.batch(apply);
      this.emit();
      return true;
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  /**
   * 鍵と復号した内容を捨てる。トークンは残すので、ロック解除ではログインし直さない。
   * 進行中の同期の応答は捨て、ロック解除ではカーソル 0 から同期し直す。
   */
  lock(reason: string | null = null): void {
    this.lockReason = reason;
    this.kdfNotice = null;
    this.epoch += 1;
    if (this.keyring) {
      this.keyring.free();
      this.keyring = null;
    }
    if (this.stage) {
      this.stage.free();
      this.stage = null;
    }
    for (const candidate of this.candidates) candidate.free();
    this.candidates.clear();
    this.vaults.clear();
    this.items.clear();
    this.openVaults.clear();
    this.openedAs.clear();
    this.cursor = 0;
    this.continuation = null;
    this.syncing = null;
    this.syncFailed = false;
    this.emit();
  }

  /**
   * 入力したマスターパスワードと Secret Key が、このアカウントのものかを手元で確かめる（緊急キットを
   * 出す前の本人の確かめ。ADR 0016 の 4-1）。第 1 段を導出して Auth Key のダイジェストをログインの
   * ときの値と比べるだけで、サーバには何も送らない。
   */
  /**
   * 入力したマスターパスワードと Secret Key がこのアカウントのものなら、Auth Key（base64url）を返す。
   * 最初のパスキーの登録で、サーバに照らし直してもらう（ADR 0015 の 4）。違えば `UserError`。
   */
  async reauthenticate(password: string, secretKey: string): Promise<string> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    if (this.client.broken) {
      if (this.keyring !== null) this.lock();
      throw new UserError("ロックしました。ロックを解除してから、もう一度お試しください。");
    }
    const epoch = this.epoch;
    let stage: RemoteFirstStage;
    try {
      stage = await deriveFirstStage(this.client, password, secretKey, this.kdf);
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    }
    try {
      const { encoded, digest } = await takeAuthKey(stage);
      if (!(await this.matchesPassword(stage, digest))) {
        throw new UserError("マスターパスワードか Secret Key が正しくありません。");
      }
      return encoded;
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    } finally {
      stage.free();
    }
  }

  async verifyCredentials(password: string, secretKey: string): Promise<boolean> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    // Worker が止まっていたら、ここで作り直さない（鍵束は止まった Worker を指したままになる）。
    // ほかの経路と同じくロックし、ロックの解除で鍵束ごと作り直す（ADR 0012 の 6-2）。
    if (this.client.broken) {
      if (this.keyring !== null) this.lock();
      throw new UserError("ロックしました。ロックを解除してから、もう一度お試しください。");
    }
    const epoch = this.epoch;
    let stage: RemoteFirstStage;
    try {
      stage = await deriveFirstStage(this.client, password, secretKey, this.kdf);
    } catch (err) {
      // 鍵導出のあいだに Worker が止まったら、ほかの経路と同じくロックする。
      this.lockIfWorkerBroke(epoch);
      throw err;
    }
    try {
      return await this.matchesPassword(stage, (await takeAuthKey(stage)).digest);
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    } finally {
      stage.free();
    }
  }

  // ---- アカウントの操作（ADR 0016 の 2・3・5） ----

  /** アカウントの操作を始めてよいかを確かめる。 */
  private ensureAccountOperation(): void {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    if (this.accountId === null) throw new UserError("このサーバでは使えません。");
    if (this.client.broken) {
      if (this.keyring !== null) this.lock();
      throw new UserError("ロックしました。ロックを解除してから、もう一度お試しください。");
    }
    this.requireKeyring();
  }

  /**
   * マスターパスワードを変える（ADR 0016 の 2）。
   *
   * 今のパスワードと Secret Key を手元で照らしてから、新しいパスワードで第 1 段と第 2 段を導出し、全 Vault の
   * Vault Key を新しい Master Key でラップし直して送る（Vault Key は変えない）。送るあいだは同期を止め、
   * 確定したら、鍵束の Master Key・世代と第 2 段のパラメータ・ロック解除の照合の値を入れ替えてから同期を
   * 再開する。サーバはこのセッションも失効させるので、返ったトークンに入れ替える。
   *
   * 結果が分からない（送ったあとの切断、5xx）ときは、鍵と平文を捨ててログアウトし、`OutcomeUnknownError`。
   */
  async changePassword(currentPassword: string, secretKey: string, newPassword: string, stepUp: StepUp = noStepUp): Promise<void> {
    this.ensureAccountOperation();
    const accountId = this.accountId!;
    const epoch = this.epoch;
    const cancelled = () => new UserError("ロックされたため、取り消しました。");
    let current: RemoteFirstStage | null = null;
    let next: RemoteFirstStage | null = null;
    try {
      current = await deriveFirstStage(this.client, currentPassword, secretKey, this.kdf);
      const cur = await takeAuthKey(current);
      if (!(await this.matchesPassword(current, cur.digest))) {
        throw new UserError("マスターパスワードか Secret Key が正しくありません。");
      }
      // 第 1 段のソルトとコストは変えない（ADR 0016 の 2-1）。
      next = await deriveFirstStage(this.client, newPassword, secretKey, this.kdf);
      const nxt = await takeAuthKey(next);
      for (let round = 0; ; round++) {
        if (epoch !== this.epoch || this.accountId !== accountId) throw cancelled();
        // 手元を最新にしてから（進行中の同期を待ち、取り直す）ラップし直す。
        await this.syncing?.catch(() => undefined);
        await this.sync();
        // ここから確定まで、同期を止める（同期を終えてから止めるまでに await を挟まない）。
        let adopted = false;
        let candidate: RemoteKeyring | null = null;
        let release = () => {};
        this.hold = new Promise<void>((resolve) => {
          release = resolve;
        });
        let committed: { generation: number; masterKdf: MasterKdf; keyring: RemoteKeyring } | null = null;
        try {
          const state = await readMasterState(this.api);
          if (epoch !== this.epoch) throw cancelled();
          if (state.generation !== this.master.generation) {
            if (round + 1 >= PASSWORD_CHANGE_ROUNDS) throw new UserError("ほかの端末の変更と重なりました。もう一度お試しください。");
            continue;
          }
          const masterKdf = passwordMasterKdf(state);
          if (!costChecks().master(masterKdf)) throw new UserError(COST_OUT_OF_RANGE);
          candidate = await next.keyring(masterArgs(masterKdf));
          if (!this.track(epoch, candidate)) {
            candidate = null;
            throw cancelled();
          }
          // 鍵の階層が、このセッションで確かめたものから変わっていたら（ほかの端末が版 2 にした）、同期で
          // 気づいてロックする今の作りに任せ、ここでは送らない。
          if (!sameHierarchy(state, this.master)) {
            if (round + 1 >= PASSWORD_CHANGE_ROUNDS) throw new UserError("ほかの端末の変更と重なりました。もう一度お試しください。");
            continue;
          }
          // 版 1 は全 Vault をラップし直す。版 2 は Vault のラップを変えず、新しい Master Key で包み直した
          // Account Key だけを送る（ADR 0017 の 1、ADR 0016 の 2-4）。
          let body: PasswordChange;
          let nextAccount: AccountKeyRef | null = null;
          if (state.account === null) {
            const rewraps = await this.rewrapAll(epoch, candidate);
            if (epoch !== this.epoch) throw cancelled();
            if (rewraps === null) throw new UserError("開けない Vault があるため、パスワードを変更できません。");
            body = {
              current_auth_key: cur.encoded,
              new_auth_key: nxt.encoded,
              expected_generation: state.generation,
              master_kdf: masterKdf,
              vaults: rewraps,
            };
          } else {
            const wrapped = await this.wrapAccountKeyFor(epoch, candidate);
            if (epoch !== this.epoch || wrapped === null) throw cancelled();
            nextAccount = { id: state.account.id, wrapped };
            body = {
              current_auth_key: cur.encoded,
              new_auth_key: nxt.encoded,
              expected_generation: state.generation,
              master_kdf: masterKdf,
              vaults: [],
              key_hierarchy: 2,
              account_key_id: state.account.id,
              wrapped_account_key: wrapped,
            };
          }
          let generation: number;
          try {
            generation = await this.sendPasswordChange(body, stepUp);
          } catch (err) {
            if (
              err instanceof ApiError &&
              err.status === 409 &&
              ["version_conflict", "master_key_changed", "kdf_target_changed", "key_hierarchy_changed", "account_key_changed"].includes(
                err.code,
              ) &&
              round + 1 < PASSWORD_CHANGE_ROUNDS
            ) {
              continue;
            }
            if (outcomeUnknown(err)) {
              this.abandon(PASSWORD_OUTCOME_UNKNOWN);
              throw new OutcomeUnknownError(PASSWORD_OUTCOME_UNKNOWN);
            }
            throw err;
          }
          // 確定した。ロック解除は新しいパスワードで照らす。ロックされていても、次のロック解除のために入れ替える。
          this.authDigest = nxt.digest;
          this.master = { generation, kdf: masterKdf, account: nextAccount };
          committed = { generation, masterKdf, keyring: candidate };
          try {
            const target = candidate;
            // PRF で開いた鍵束は Master Key を持たない。Vault Key は Account Key で開いてあるので、新しい
            // Master Key は移さずに、そのまま使い続ける（候補の鍵束は下で捨てる）。
            if (!this.keyringViaPrf) {
              await this.exclusive(epoch, async (keyring) => {
                adopted = true;
                await keyring.adoptMaster(target);
                return () => undefined;
              });
            }
          } catch {
            // サーバでは変わったので、失敗にしない。鍵束を入れ替えられなかったので、ロックして新しいパスワードで
            // 開き直してもらう（Worker が止まった、など）。
            if (epoch === this.epoch && this.keyring !== null) this.lock();
          }
        } finally {
          this.hold = null;
          release();
          if (candidate) {
            this.candidates.delete(candidate);
            if (!adopted) candidate.free();
          }
        }
        if (committed && !this.locked) await this.syncAfterChange();
        return;
      }
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    } finally {
      current?.free();
      next?.free();
    }
  }

  /** パスワードの変更を送る。Vault が多ければ、`switchChunk` 件ずつ預けてから確定する。 */
  private async sendPasswordChange(body: PasswordChange, stepUp: StepUp): Promise<number> {
    const chunk = VaultSession.switchChunk;
    let sent = body;
    if (body.vaults.length > chunk) {
      // 預けるだけではサーバの状態は変わらないので、ここの切断や 5xx は「結果が分からない」にしない。
      try {
        for (let i = 0; i < body.vaults.length; i += chunk) {
          await this.api.stagePasswordVaults(body.expected_generation, body.master_kdf, body.vaults.slice(i, i + chunk));
        }
      } catch (err) {
        if (outcomeUnknown(err)) throw new UserError("送信に失敗しました");
        throw err;
      }
      sent = { ...body, vaults: [] };
    }
    return stepUp(() => this.api.changePassword(sent));
  }

  /**
   * メールアドレスを変える（ADR 0016 の 3）。鍵とラップは変わらない。マスターパスワードと Secret Key を
   * 照らし直し、確定したら、この端末の記録（アカウントの印、保存したアカウント）を新しいメールアドレスに移す。
   * 正規化した新しいメールアドレスを返す。
   */
  async changeEmail(password: string, secretKey: string, newEmail: string, stepUp: StepUp = noStepUp): Promise<string> {
    this.ensureAccountOperation();
    const accountId = this.accountId!;
    const authKey = await this.reauthenticate(password, secretKey);
    let email: string;
    try {
      email = await stepUp(() => this.api.changeEmail(authKey, newEmail));
    } catch (err) {
      if (!outcomeUnknown(err)) throw err;
      // 結果が分からない。サーバの今のメールアドレスで確かめる。
      const info = await this.api.account().catch(() => null);
      if (!info || info.account_id !== accountId || info.email.toLowerCase() !== newEmail.trim().toLowerCase()) {
        throw new UserError("メールアドレスを変更できたか確認できません");
      }
      email = info.email;
    }
    const old = this.currentEmail;
    this.currentEmail = email;
    renameAccount(records(), WEB_MARKERS_KEY, old, email, accountId);
    await renameDeviceAccount(old, email);
    this.emit();
    return email;
  }

  /**
   * アカウントとすべてのデータを削除する（ADR 0016 の 5）。削除の 204 を受け取ったら、この端末のその
   * アカウントの記録（確認済みの基準、印、保存した Secret Key）を消し、鍵を捨ててログアウトの状態にする。
   * 結果が分からないときは `OutcomeUnknownError`（何も消さない。`forgetKeys` で鍵だけを捨てる）。
   */
  async deleteAccount(password: string, secretKey: string, stepUp: StepUp = noStepUp): Promise<void> {
    this.ensureAccountOperation();
    const accountId = this.accountId!;
    const authKey = await this.reauthenticate(password, secretKey);
    try {
      await stepUp(() => this.api.deleteAccount(authKey));
    } catch (err) {
      if (outcomeUnknown(err)) throw new OutcomeUnknownError(DELETE_OUTCOME_UNKNOWN);
      throw err;
    }
    const email = this.currentEmail;
    this.abandon();
    forgetAccount(records(), WEB_MARKERS_KEY, accountId, webRevisionsKey(accountId));
    await forgetDeviceAccount(email);
  }

  /**
   * 鍵と平文を捨て、トークンも捨てる（サーバには送らない）。確認済みの基準は残す。結果の分からない
   * パスワードの変更・削除のあとに使う（元のセッションはサーバで失効しているかもしれない）。
   */
  forgetKeys(): void {
    this.abandon();
  }

  private abandon(reason: string | null = null): void {
    this.abandonedReason = reason;
    this.loggedOut = true;
    this.lock();
    this.api.clearTokens();
  }

  /**
   * マスターパスワードと Secret Key で鍵を導出し直し、全件を同期し直す。第 2 段のパラメータは
   * サーバから取り直す（ロックのあいだにほかの端末が切り替えていることがある）。そのあと、
   * ログインと同じく、目標より低ければ切り替える。
   */
  async unlock(password: string, secretKey: string): Promise<void> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    const epoch = this.epoch;
    // 待っているあいだにログアウト・ロック・別のロック解除があったら、この結果は使わない。
    const cancelled = () => epoch !== this.epoch || this.loggedOut || this.keyring !== null;
    // 鍵導出のあいだに止まった Worker は使えないので、作り直す。
    if (this.client.broken) this.client = keyringClient();
    const stage = await deriveFirstStage(this.client, password, secretKey, this.kdf);
    let keyring = null as RemoteKeyring | null;
    let master: MasterState;
    try {
      const digest = (await takeAuthKey(stage)).digest;
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
      if (!(await this.matchesPassword(stage, digest))) {
        throw new UserError("マスターパスワードか Secret Key が正しくありません。");
      }
      const state = await readMasterState(this.api);
      // ロックの前に確かめたコストより低い第 2 段は受け付けない（目標は上がるだけ）。
      if (this.master.kdf !== null && (state.kdf === null || !atLeast(state.kdf, this.master.kdf))) {
        throw new UserError(COST_LOWERED);
      }
      // 版 2 から版 1 への巻き戻し・Account Key の ID の変更・世代の巻き戻しは受け付けない（CLI の
      // `reconcile` と同じ。古いラップで古い Master Key の Vault を開かせない）。
      if (isKeySettingsRollback(this.master, state)) {
        throw new UserError(KEY_SETTINGS_ROLLED_BACK);
      }
      master = { generation: state.generation, kdf: state.kdf, account: state.account };
      keyring = await stage.keyring(masterArgs(master.kdf));
      // 版 2 では、今の世代の Master Key で包んだ Account Key を開く（ADR 0017 の 5）。
      await openAccountKey(keyring, master);
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
    } catch (err) {
      keyring?.free();
      stage.free();
      throw err;
    }
    this.stage = stage;
    this.keyring = keyring;
    this.keyringViaPrf = false;
    this.master = master;
    this.lockReason = null;
    this.emit();
    try {
      await this.sync();
      await this.upgradeMasterKdf();
    } finally {
      this.releaseStage(stage);
    }
  }

  /** ログインとロック解除の処理が終わったら、第 1 段の結果を捨てる（その処理のものだけ）。 */
  private releaseStage(stage: RemoteFirstStage): void {
    stage.free();
    if (this.stage === stage) this.stage = null;
  }

  /** 第 2 段の切り替えを見送ったときの案内を閉じる。 */
  dismissKdfNotice(): void {
    if (this.kdfNotice === null) return;
    this.kdfNotice = null;
    this.emit();
  }

  /** サーバのセッションを失効させ、鍵と内容を捨てる。進行中のロック解除は取り消す。 */
  async logout(): Promise<void> {
    this.loggedOut = true;
    this.lock();
    await this.api.logout().catch(() => undefined);
  }

  // ---- 同期 ----

  /** 前回の続きから差分を取り込む。同時に呼ばれたら 1 回にまとめる。 */
  sync(): Promise<void> {
    if (!this.syncing) {
      const epoch = this.epoch;
      const run: Promise<void> = this.runSync(epoch)
        .then(
          () => this.setSyncFailed(epoch, false),
          (err: unknown) => {
            this.setSyncFailed(epoch, true);
            this.lockIfWorkerBroke(epoch);
            throw err;
          },
        )
        .finally(() => {
          if (this.syncing === run) this.syncing = null;
        });
      this.syncing = run;
    }
    return this.syncing;
  }

  /**
   * 鍵束を置く Worker が止まっていたら（ほかの端末の切り替えに追従する導出で、ブラウザがメモリ不足で
   * 止めた、など）、Worker の中の鍵は失われているのでロックする。次のロック解除で Worker を作り直す。
   */
  private lockIfWorkerBroke(epoch: number): void {
    if (this.client.broken && epoch === this.epoch && this.keyring !== null) this.lock();
  }

  private setSyncFailed(epoch: number, failed: boolean): void {
    if (epoch !== this.epoch || this.syncFailed === failed) return;
    this.syncFailed = failed;
    this.emit();
  }

  /**
   * 変更を保存したあとの同期。進行中の同期（保存より前に取った応答かもしれない）が終わってから
   * 取り直す。失敗しても変更そのものは保存済みなので、例外にせず `syncFailed` で知らせる。
   */
  private async syncAfterChange(): Promise<void> {
    await this.syncing?.catch(() => undefined);
    await this.sync().catch(() => undefined);
  }

  private async runSync(epoch: number): Promise<void> {
    let resyncs = 0;
    let refetches = 0;
    for (;;) {
      // パスワードの変更のあいだは、同期と鍵束の入れ替えを重ねない（ADR 0016 の 2-6）。
      while (this.hold) await this.hold;
      if (epoch !== this.epoch) return;
      let page: SyncPage;
      try {
        page = await this.api.sync(this.cursor, this.continuation);
      } catch (err) {
        if (epoch !== this.epoch) return;
        if (err instanceof ApiError && err.status === 410 && this.cursor !== 0) {
          // サーバの同期カウンタより先にいる（DB を戻したなど）か、カーソルより後の削除記録が
          // 消えている。全件を取り直す。取り直しの途中で削除記録の掃除が走ると、続きも 410 に
          // なるので、最初からやり直す。
          if (resyncs >= MAX_FULL_RESYNCS) {
            throw new UserError(
              "同期に失敗しました。",
            );
          }
          resyncs += 1;
          const reset = await this.exclusive(epoch, async () => () => {
            this.vaults.clear();
            this.items.clear();
            this.cursor = 0;
            this.continuation = null;
          });
          if (!reset) return;
          continue;
        }
        throw err;
      }
      // ほかの端末が第 2 段を切り替えた。このページの新しいラップを開く前に、新しい世代の
      // Master Key に入れ替える（ADR 0012 の 6 節）。
      if (page.master_key_generation !== undefined && page.master_key_generation !== this.master.generation) {
        if (!(await this.followMasterKey(epoch))) return;
        // ページを取ったあとに、さらに次の世代へ切り替わっていた（追従した世代とページの世代が
        // 違う）。このページのラップは、手元の Master Key で開けないことがあるので、当てずに
        // 同じカーソルから取り直す。
        if (page.master_key_generation !== this.master.generation) {
          if (++refetches > MAX_GENERATION_REFETCHES) {
            throw new UserError("同期に失敗しました。");
          }
          continue;
        }
      }
      // 取っているあいだにロックされた（ロック解除のあとでも、ロック前の応答は当てない）。
      const applied = await this.exclusive(epoch, (keyring) => this.preparePage(keyring, page));
      if (!applied || !page.has_more) return;
    }
  }

  /**
   * サーバの Master Key の世代に追従する（ほかの端末が第 2 段を切り替えた。ADR 0012 の 6 節）。
   *
   * `GET /account/master-kdf` で新しい世代のパラメータを取り、手元の第 1 段から Master Key を導出し、
   * 鍵束の Master Key だけを入れ替える。Vault Key は変わらないので、開いてある鍵はそのまま使える。
   * サーバの世代が手元より新しくなければ何もしない。ロックされたら `false`。
   */
  private async followMasterKey(epoch: number): Promise<boolean> {
    if (epoch !== this.epoch) return false;
    if (this.keyringViaPrf) {
      // PRF で開いた鍵束は Master Key を持たず、Vault Key を Account Key で開く。Account Key が同じなら、
      // 世代（ほかの端末のパスワードの変更・第 2 段の切り替え）だけを追いかけて同期を続ける。
      const state = await readMasterState(this.api);
      if (epoch !== this.epoch) return false;
      if (state.generation <= this.master.generation) return true;
      if (!sameHierarchy(state, this.master)) {
        this.lock(KEY_SETTINGS_CHANGED);
        return false;
      }
      this.master = { generation: state.generation, kdf: state.kdf, account: state.account };
      return true;
    }
    const stage = this.stage;
    if (!stage) {
      // 第 1 段を持っていない（ログイン・ロック解除の処理のあと）。パスワードを聞き直すため、
      // ロックする。ロック解除で、サーバの今の第 2 段から導出し直す。
      this.lock(KEY_SETTINGS_CHANGED);
      return false;
    }
    const state = await readMasterState(this.api);
    if (epoch !== this.epoch) return false;
    if (state.generation <= this.master.generation) return true;
    // 鍵の階層が変わった（版 2 への切り替え・Account Key の作り直し）。Vault Key を包む鍵ごと
    // 変わるので、Master Key だけを入れ替えても開けない。ロックし、ロック解除で開き直す。
    if (!sameHierarchy(state, this.master)) {
      this.lock(KEY_SETTINGS_CHANGED);
      return false;
    }
    // 同じセッションのあいだに、サーバが第 2 段のコストを下げることは無い（目標は上がるだけ）。
    const current = this.master.kdf;
    if (current !== null && (state.kdf === null || !atLeast(state.kdf, current))) {
      throw new UserError(COST_LOWERED);
    }
    const next: MasterState = { generation: state.generation, kdf: state.kdf, account: state.account };
    const candidate = await stage.keyring(masterArgs(state.kdf));
    if (!this.track(epoch, candidate)) return false;
    let adopted = false;
    try {
      // 版 2：新しい世代の Master Key で、同じ Account Key を開けることを確かめる。鍵束の Account Key は
      // 同じ ID のものなので、入れ替えるのは Master Key だけ。
      try {
        await openAccountKey(candidate, next);
      } catch (err) {
        // 待つあいだにロックされ、候補の鍵束を捨てた。
        if (epoch !== this.epoch) return false;
        throw err;
      }
      return await this.exclusive(epoch, async (keyring) => {
        // 待つあいだに、ほかの経路（切り替えの応答など）がもう追従していた。
        if (state.generation <= this.master.generation) return () => undefined;
        adopted = true;
        await keyring.adoptMaster(candidate);
        return () => {
          this.master = next;
        };
      });
    } finally {
      this.candidates.delete(candidate);
      if (!adopted) candidate.free();
    }
  }

  /**
   * 同期の 1 ページを当てる準備をする。`deleted` → `vaults` → `items` の順に当てたときと同じ結果に
   * なるように、Vault Key の開き直しと復号を Worker で済ませてから、当てる関数を返す。
   */
  private async preparePage(keyring: RemoteKeyring, page: SyncPage): Promise<Prepared> {
    const deletedVaults = new Set(page.deleted.filter((d) => d.item_id === null).map((d) => d.vault_id));
    const deletedItems = new Set(
      page.deleted.filter((d) => d.item_id !== null).map((d) => itemKey(d.vault_id, d.item_id!)),
    );
    // 削除の記録の同期の変更番号（確認済みの版番号は、確認したあとの削除でだけ消す）。
    const deletedItemSeq = new Map<string, number>();
    const deletedVaultSeq = new Map<string, number>();
    for (const d of page.deleted) {
      const [map, key] = d.item_id === null ? [deletedVaultSeq, d.vault_id] : [deletedItemSeq, itemKey(d.vault_id, d.item_id)];
      map.set(key, Math.max(map.get(key) ?? -1, d.change_seq));
    }
    const knownAt = (key: string, vaultId: string) =>
      this.knownRevisions.after(key, deletedItemSeq.get(key), deletedVaultSeq.get(vaultId));
    const prevVault = (id: string) => (deletedVaults.has(id) ? undefined : this.vaults.get(id));
    const prevItem = (key: string, vaultId: string) =>
      deletedVaults.has(vaultId) || deletedItems.has(key) ? undefined : this.items.get(key);

    // 削除された Vault の鍵を捨てる（同じページで作り直された Vault は、このあと開き直す）。
    for (const id of deletedVaults) {
      await keyring.forgetVault(id);
      this.openedAs.delete(id);
    }
    // 削除の記録は、鍵の世代を照らす前に当てる（作り直された Vault を、削除より前の世代と比べない）。
    // 当てるのはサーバの削除の記録なので、このページを当てずに終わっても（ロック）正しい。
    this.knownRevisions.batch(() => {
      for (const [key, seq] of deletedItemSeq) this.knownRevisions.forget(key, seq);
      for (const [id, seq] of deletedVaultSeq) this.knownRevisions.forgetVault(id, seq);
    });

    const vaultUpdates: { v: ServerVault; opened: boolean; meta: VaultMetadata | null; reopened: boolean }[] = [];
    // Vault Key を開き直したので、手元の暗号文から復号し直すアイテム。
    const redecrypt = new Set<string>();
    // このページで照らす Vault と、削除された Vault（鍵は上で捨てた）は、あとの `revokeStale` で照らさない。
    const inPageVaults = new Set([...page.vaults.map((v) => v.id), ...deletedVaults]);
    for (const v of page.vaults) {
      const prev = prevVault(v.id);
      if (prev && prev.server.sync_cursor > v.sync_cursor) continue;
      // 鍵が変わっていなくても照らす（ほかのタブが確かめた世代が上がっているかもしれない）。
      const reused = !!prev && !keyChangedFrom(prev, v) && this.openVaults.has(v.id);
      const opened = await this.gateVault(keyring, v, "open");
      const keyChanged = !reused || !opened;
      let meta = prev?.meta ?? null;
      if (keyChanged || prev?.server.encrypted_metadata !== v.encrypted_metadata) {
        meta = opened ? await this.decryptMeta(keyring, v) : null;
      }
      vaultUpdates.push({ v, opened, meta, reopened: prev !== undefined && keyChanged });
      if (prev && keyChanged) redecrypt.add(v.id);
    }
    // このページに無い Vault の、開いてある鍵も照らす（ほかのタブが進めた世代より古ければ捨てる）。
    const revoked = await this.revokeStale(keyring, inPageVaults);

    // 復号するアイテムを集め、Worker でまとめて復号する。
    const itemUpdates: ServerItem[] = [];
    const toDecrypt: ServerItem[] = [];
    const inPage = new Set(page.items.map((i) => itemKey(i.vault_id, i.id)));
    // 確認済みより古い版番号の中身（巻き戻し）は、復号せずに復号できない扱いにする。
    // Vault Key を開き直して手元の暗号文から復号し直すときも同じ。
    const rolledBack = new Set<ServerItem>();
    for (const [key, item] of this.items) {
      if (redecrypt.has(item.vaultId) && !inPage.has(key) && prevItem(key, item.vaultId)) {
        if (isRollback(knownAt(key, item.vaultId), item.server)) rolledBack.add(item.server);
        else toDecrypt.push(item.server);
      }
    }
    for (const i of page.items) {
      const key = itemKey(i.vault_id, i.id);
      const prev = prevItem(key, i.vault_id);
      if (prev && prev.server.version > i.version) continue;
      itemUpdates.push(i);
      if (isRollback(knownAt(key, i.vault_id), i)) {
        rolledBack.add(i);
      } else if (
        !prev ||
        prev.server.encrypted_payload !== i.encrypted_payload ||
        prev.server.revision !== i.revision ||
        prev.payload === null ||
        redecrypt.has(i.vault_id)
      ) {
        toDecrypt.push(i);
      }
    }
    const decrypted = await this.decryptItems(keyring, toDecrypt);

    return () => {
      for (const id of deletedVaults) this.removeVault(id);
      for (const key of deletedItems) this.items.delete(key);
      revoked();
      for (const { v, opened, meta } of vaultUpdates) {
        if (opened) this.openVaults.add(v.id);
        else this.openVaults.delete(v.id);
        this.vaults.set(v.id, { id: v.id, server: v, meta });
      }
      for (const { v, reopened } of vaultUpdates) {
        if (!reopened) continue;
        for (const [key, item] of this.items) {
          if (item.vaultId === v.id && !inPage.has(key)) {
            const payload = rolledBack.has(item.server) ? null : (decrypted.get(item.server) ?? null);
            if (payload) this.knownRevisions.note(key, item.server.revision, item.server.version);
            this.items.set(key, this.entry(item.server, payload));
          }
        }
      }
      for (const i of itemUpdates) {
        const key = itemKey(i.vault_id, i.id);
        const payload = rolledBack.has(i)
          ? null
          : decrypted.has(i)
            ? decrypted.get(i)!
            : (this.items.get(key)?.payload ?? null);
        // 復号できた（AAD の検証を通った）版番号だけで基準を進める。
        if (payload) this.knownRevisions.note(key, i.revision, i.version);
        this.items.set(key, this.entry(i, payload));
      }
      this.cursor = page.cursor;
      this.continuation = page.continuation ?? null;
    };
  }

  /** サーバの Vault を 1 つ当てる準備（変更の API の結果）。手元より古ければ何もしない。 */
  private async prepareVault(keyring: RemoteKeyring, v: ServerVault): Promise<Prepared> {
    const prev = this.vaults.get(v.id);
    if (prev && prev.server.sync_cursor > v.sync_cursor) return () => undefined;
    const reused = !!prev && !keyChangedFrom(prev, v) && this.openVaults.has(v.id);
    const opened = await this.gateVault(keyring, v, "open");
    const keyChanged = !reused || !opened;
    const revoked = await this.revokeStale(keyring, new Set([v.id]));
    let meta = prev?.meta ?? null;
    if (keyChanged || prev?.server.encrypted_metadata !== v.encrypted_metadata) {
      meta = opened ? await this.decryptMeta(keyring, v) : null;
    }
    const redecrypt = prev && keyChanged ? [...this.items.values()].filter((i) => i.vaultId === v.id) : [];
    // 確認済みより古い版番号のもの（巻き戻しとして拒否したもの）は、開き直した鍵でも復号しない。
    const rolledBack = new Set(
      redecrypt.filter((i) => isRollback(this.knownRevisions.get(itemKey(i.vaultId, i.id)), i.server)),
    );
    const decrypted = await this.decryptItems(
      keyring,
      redecrypt.filter((i) => !rolledBack.has(i)).map((i) => i.server),
    );
    return () => {
      revoked();
      if (opened) this.openVaults.add(v.id);
      else this.openVaults.delete(v.id);
      this.vaults.set(v.id, { id: v.id, server: v, meta });
      for (const item of redecrypt) {
        const key = itemKey(item.vaultId, item.id);
        const payload = rolledBack.has(item) ? null : (decrypted.get(item.server) ?? null);
        if (payload) this.knownRevisions.note(key, item.server.revision, item.server.version);
        this.items.set(key, this.entry(item.server, payload));
      }
    };
  }

  /** サーバのアイテムを 1 つ当てる準備（変更の API の結果）。手元より古い版なら何もしない。 */
  private async prepareItem(keyring: RemoteKeyring, i: ServerItem): Promise<Prepared> {
    const key = itemKey(i.vault_id, i.id);
    const prev = this.items.get(key);
    if (prev && prev.server.version > i.version) return () => undefined;
    // 開いてある鍵を使う前に、ほかのタブが進めた鍵の世代と照らす。
    const revoked = await this.revokeStale(keyring, new Set());
    const rolledBack = isRollback(this.knownRevisions.get(key), i);
    const needs =
      !rolledBack &&
      (!prev ||
        prev.server.encrypted_payload !== i.encrypted_payload ||
        prev.server.revision !== i.revision ||
        prev.payload === null);
    const decrypted = needs ? await this.decryptItems(keyring, [i]) : null;
    return () => {
      revoked();
      // 復号を待つあいだに同期が新しい版を当てていたら戻さない。
      const current = this.items.get(key);
      if (current && current.server.version > i.version) return;
      // 復号を待つあいだに基準が上がっていたら、それと比べ直す。Vault の鍵を捨てた（照合に
      // 通らなかった）なら、前の平文を使い回さない。
      const rejected = rolledBack || isRollback(this.knownRevisions.get(key), i) || !this.openVaults.has(i.vault_id);
      const payload = rejected
        ? null
        : decrypted
          ? (decrypted.get(i) ?? null)
          : (current?.payload ?? prev?.payload ?? null);
      // 復号できた（AAD の検証を通った）版番号だけで基準を進める。
      if (payload) this.knownRevisions.note(key, i.revision, i.version);
      this.items.set(key, this.entry(i, payload));
    };
  }

  /**
   * Vault Key を開く・使う前に必ず通す（ADR 0013）。
   *
   * 1. ほかのタブが保存した確認済みの鍵の世代を読み直し、`v` の鍵の世代がそれより古ければ
   *    （鍵の巻き戻し）、開かず、開いてある鍵も捨てて `false` を返す
   * 2. Worker がすでに `v` と同じラップ済み鍵・世代の鍵を持っていれば、それを使う
   * 3. `mode` が `"open"` なら、ラップ済み鍵を開く（AAD に入っている鍵の世代を確かめる）。
   *    開けたら、確認済みの鍵の世代としてすぐ残す。`"use"` なら開かずに `false` を返す
   *
   * 同期・変更の API の応答・暗号化と復号・ローテーションのどの経路も、Vault Key を使う前に
   * これを通す。経路ごとに照合を書くと、照合の漏れる経路が出るため。
   */
  private async gateVault(keyring: RemoteKeyring, v: ServerVault, mode: "open" | "use"): Promise<boolean> {
    this.knownRevisions.refresh();
    const known = this.knownRevisions.getVault(v.id);
    if (known && v.key_epoch < known.revision) {
      if (this.openedAs.has(v.id)) {
        // 古い鍵だけを捨てる。Vault の削除ではないので、ローテーション中の新しい鍵は残す
        // （ほかのタブが新しい世代を確かめたあとに、このタブの切り替えの応答が届くことがある）。
        await keyring.closeVault(v.id);
        this.openedAs.delete(v.id);
      }
      return false;
    }
    const held = this.openedAs.get(v.id);
    if (held && held.keyEpoch === v.key_epoch && held.wrappedKey === v.wrapped_key) return true;
    if (mode === "use") return false;
    this.openedAs.delete(v.id);
    const opened = await keyring.openVault(v.id, v.key_epoch, v.wrapped_key);
    // 開くのを待つあいだにロックされた（鍵束を捨てた）。
    if (this.keyring !== keyring) return false;
    if (opened) {
      this.openedAs.set(v.id, { keyEpoch: v.key_epoch, wrappedKey: v.wrapped_key });
      this.knownRevisions.noteVault(v.id, v.key_epoch, v.version);
    }
    return opened;
  }

  /**
   * 開いてある鍵のうち、ほかのタブが進めた鍵の世代より古いものを `gateVault` で捨て、その Vault を
   * 復号できない扱いにする関数を返す（`skip` の Vault は呼び出し側で照らす）。状態の列の中で呼ぶ。
   */
  private async revokeStale(keyring: RemoteKeyring, skip: Set<string>): Promise<Prepared> {
    const revoked: string[] = [];
    // 開けたことになっている Vault を照らす（状態の列の中では、`openedAs` と同じ鍵を指している）。
    for (const id of [...this.openVaults]) {
      const v = this.vaults.get(id)?.server;
      if (skip.has(id) || !v) continue;
      if (!(await this.gateVault(keyring, v, "use"))) revoked.push(id);
    }
    return () => {
      for (const id of revoked) {
        this.openVaults.delete(id);
        const entry = this.vaults.get(id);
        if (entry) this.vaults.set(id, { ...entry, meta: null });
        for (const [key, item] of this.items) {
          if (item.vaultId === id) this.items.set(key, this.entry(item.server, null));
        }
      }
    };
  }

  /**
   * 開いてある Vault Key を、暗号化・復号に使う前に照らす（`gateVault` の `"use"`）。使えなければ、
   * その Vault を復号できない扱いにしてから `UserError` にする。
   */
  private async useVault(vaultId: string): Promise<RemoteKeyring> {
    const keyring = this.requireKeyring();
    const v = this.vaults.get(vaultId)?.server;
    if (!v) throw new UserError("Vault が見つかりません。");
    if (this.openVaults.has(vaultId) && (await this.gateVault(keyring, v, "use"))) return keyring;
    await this.exclusive(this.epoch, (k) => this.revokeStale(k, new Set()));
    throw new UserError("この Vault は復号できません。");
  }

  /**
   * 手元から Vault と中のアイテムを外す（Vault Key と `openedAs` は呼び出し側が、鍵束を
   * 書き換えるときに一緒に直す。同じページで作り直された Vault の鍵を消さないため）。
   */
  private removeVault(vaultId: string): void {
    this.vaults.delete(vaultId);
    this.openVaults.delete(vaultId);
    for (const [key, item] of this.items) {
      if (item.vaultId === vaultId) this.items.delete(key);
    }
  }

  private entry(i: ServerItem, payload: ItemPayload | null): ItemEntry {
    return { id: i.id, vaultId: i.vault_id, server: i, payload, index: payload ? searchableText(payload) : "" };
  }

  private async decryptMeta(keyring: RemoteKeyring, v: ServerVault): Promise<VaultMetadata | null> {
    try {
      return readJsonAndWipe<VaultMetadata>(await keyring.decryptVaultMetadata(v.id, v.encrypted_metadata));
    } catch {
      return null;
    }
  }

  /** Worker でまとめて復号する。復号できないものは `null`。 */
  private async decryptItems(keyring: RemoteKeyring, list: ServerItem[]): Promise<Map<ServerItem, ItemPayload | null>> {
    const out = new Map<ServerItem, ItemPayload | null>();
    if (list.length === 0) return out;
    const results = await keyring.decryptItems(
      list.map((i) => ({ vaultId: i.vault_id, itemId: i.id, revision: i.revision, envelope: i.encrypted_payload })),
    );
    list.forEach((i, n) => out.set(i, decodeItem(results[n])));
    return out;
  }

  // ---- 取得 ----

  item(vaultId: string, itemId: string): ItemEntry | undefined {
    return this.items.get(itemKey(vaultId, itemId));
  }

  // ---- 変更 ----
  //
  // 変更の API が返した結果をその場で当て、そのあと同期する。同期に失敗しても、変更は成功として扱う。

  /**
   * 保存の結果（アイテム）を当てる。結果の版が、当て終えた同期のカーソル以下なのに手元に無ければ、
   * 同期がそのあとの削除（完全削除・Vault の削除）を当てたということなので、当てない。
   */
  private applyItemResult(i: ServerItem): Promise<boolean> {
    return this.exclusive(this.epoch, async (keyring) => {
      if (!this.items.has(itemKey(i.vault_id, i.id)) && i.version <= this.cursor) return () => undefined;
      return this.prepareItem(keyring, i);
    });
  }

  /** 変更の API の 409 を扱う。最新の内容を取り直してから、利用者向けのエラーにする。 */
  private async conflict(err: unknown): Promise<never> {
    const quota = quotaMessage(err);
    if (quota) throw new UserError(quota);
    if (err instanceof ApiError && err.status === 409) {
      await this.syncAfterChange();
      if (err.code === "vault_generation_mismatch") {
        throw new ConflictError("Vault がほかの端末で作り直されたため、保存できませんでした。");
      }
      if (err.code === "vault_key_changed") {
        throw new ConflictError("Vault の鍵がほかの端末でローテーションされたため、保存できませんでした。");
      }
      if (KEY_CHANGED_CODES.has(err.code)) {
        throw new ConflictError("ほかの端末で鍵の設定が変わったため、保存できませんでした。もう一度お試しください。");
      }
      throw new ConflictError(CONFLICT_MESSAGE);
    }
    if (err instanceof ApiError && err.status === 413) {
      throw new UserError("アイテムが大きすぎるため保存できません。");
    }
    throw err;
  }

  /**
   * Vault を作る。Vault Key は、鍵束の今の世代の Master Key でラップし、その世代をサーバに照らさせる
   * （ADR 0012 の 5-1）。ほかの端末が第 2 段を切り替えていて断られたら（409 `master_key_changed`）、
   * 同期で気づいてロックし、パスワードを聞き直す。
   */
  async createVault(name: string, options: { sensitive?: boolean } = {}): Promise<string> {
    const keyring = this.requireKeyring();
    const id = randomId();
    let vault: ServerVault;
    try {
      // 世代（版 2 は Account Key の ID）はラップする前に読む（ラップのあいだに追従しても、古い値を
      // 送って断られるだけ）。
      const binding = wrapBinding(this.master);
      const wrapped = await keyring.createVaultKey(id);
      const encryptedMetadata = await keyring.encryptVaultMetadata(
        id,
        jsonBytes({ name, description: "", sensitive: options.sensitive === true } satisfies VaultMetadata),
      );
      vault = await this.api.createVault({
        id,
        encrypted_metadata: encryptedMetadata,
        wrapped_key: wrapped,
        ...binding,
      });
    } catch (err) {
      if (this.keyring === keyring) await keyring.forgetVault(id).catch(() => undefined);
      this.openedAs.delete(id);
      // ほかの端末が第 2 段や鍵の階層を切り替えていた。同期で気づいてロックし、`ConflictError` にする。
      if (err instanceof ApiError && KEY_CHANGED_CODES.has(err.code)) return this.conflict(err);
      const quota = quotaMessage(err);
      if (quota) throw new UserError(quota);
      throw err;
    }
    await this.exclusive(this.epoch, async (k) => {
      // 同期がすでにこの Vault の削除を当てていたら、作成の結果で戻さない。
      if (!this.vaults.has(vault.id) && vault.sync_cursor <= this.cursor) return () => undefined;
      return this.prepareVault(k, vault);
    });
    await this.syncAfterChange();
    return id;
  }

  /**
   * Vault の名前を変える。説明・高機密の印などほかのメタデータは変えない。
   * `baseVersion` は利用者が名前の変更を始めた時点の Vault の `version`。
   */
  async renameVault(vaultId: string, name: string, baseVersion?: number): Promise<void> {
    return this.updateVault(vaultId, { name }, baseVersion);
  }

  /**
   * Vault の名前と高機密の印（#125）を変える。渡さなかったものと説明は変えない。
   * `baseVersion` は利用者が編集を始めた時点の Vault の `version`。
   */
  async updateVault(
    vaultId: string,
    changes: { name?: string; sensitive?: boolean },
    baseVersion?: number,
  ): Promise<void> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    if (!vault.meta) throw new UserError("この Vault は復号できません。");
    const version = vault.server.version;
    if (baseVersion !== undefined && baseVersion !== version) {
      throw new ConflictError(CONFLICT_MESSAGE);
    }
    const meta: VaultMetadata = {
      ...vault.meta,
      name: changes.name ?? vault.meta.name,
      sensitive: changes.sensitive ?? isSensitiveVault(vault.meta),
    };
    const encryptedMetadata = await (await this.useVault(vaultId)).encryptVaultMetadata(vaultId, jsonBytes(meta));
    let updated: ServerVault;
    try {
      updated = await this.api.updateVault(vaultId, version, {
        encrypted_metadata: encryptedMetadata,
        key_epoch: vault.server.key_epoch,
      });
    } catch (err) {
      return this.conflict(err);
    }
    await this.exclusive(this.epoch, async (keyring) => {
      // 同期がすでにこの Vault の削除を当てていたら、名前の変更の結果で戻さない。
      if (!this.vaults.has(updated.id)) return () => undefined;
      return this.prepareVault(keyring, updated);
    });
    await this.syncAfterChange();
  }

  /**
   * Vault の削除を確認する前に呼び、確認に出す件数と、削除で照合する版を返す。
   *
   * Vault の `sync_cursor`（Vault と中のアイテムの最終変更）は、名前の変更などの結果を当てると、
   * アイテムの同期より先に進むことがある。そのまま削除すると、まだ取り込んでいないアイテムまで
   * 消してしまう。アイテムに当て終えた同期のカーソルが追いつくまで同期し、追いつけなければ断る。
   */
  async vaultDeletionTarget(vaultId: string): Promise<VaultDeletionTarget> {
    for (let attempt = 0; ; attempt++) {
      const vault = this.vaults.get(vaultId);
      if (!vault) throw new UserError("Vault が見つかりません。");
      if (vault.server.sync_cursor <= this.cursor) {
        return {
          vaultId,
          name: vault.meta?.name ?? null,
          itemCount: [...this.items.values()].filter((i) => i.vaultId === vaultId).length,
          version: vault.server.version,
          syncCursor: vault.server.sync_cursor,
          generation: vault.server.generation,
        };
      }
      // 進行中の同期は、Vault の変更より前のページを取っていることがあるので、もう一度取り直す。
      if (attempt >= 2) throw new UserError("同期に失敗したため、削除できませんでした。もう一度お試しください。");
      await this.syncing?.catch(() => undefined);
      await this.sync().catch(() => undefined);
    }
  }

  /**
   * Vault を中のアイテムと履歴ごと消す。`target` は `vaultDeletionTarget` が返し、利用者が確認したもの。
   *
   * サーバは、利用者が確認した Vault の `version` と `sync_cursor` を照合する。ほかの端末で
   * Vault か中のアイテムが変わっていれば 409 になり、最新の内容を取り直して `ConflictError` にする
   * （利用者がまだ見ていないアイテムを消さない）。
   */
  async deleteVault(target: VaultDeletionTarget): Promise<void> {
    const { vaultId } = target;
    if (target.syncCursor > this.cursor) {
      throw new UserError("同期に失敗したため、削除できませんでした。もう一度お試しください。");
    }
    try {
      // パスキーのあるアカウントでは、完全な削除に step-up が要る（#193）。求められたらパスキーで確かめる。
      await withStepUp(this.api, () => this.api.deleteVault(vaultId, target.version, target.syncCursor));
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // ほかの端末ですでに消されていた。同期で削除を取り込む。
        await this.syncAfterChange();
        return;
      }
      return this.conflict(err);
    }
    await this.exclusive(this.epoch, async (keyring) => {
      // 応答を待つあいだに、ほかの端末が同じ ID で Vault を作り直し、同期で取り込んでいたら、
      // その新しい Vault と鍵は消さない。
      if (this.vaults.get(vaultId)?.server.generation !== target.generation) return () => undefined;
      await keyring.forgetVault(vaultId);
      this.openedAs.delete(vaultId);
      return () => this.removeVault(vaultId);
    });
    await this.syncAfterChange();
  }

  async createItem(vaultId: string, payload: ItemPayload): Promise<string> {
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    const id = randomId();
    const encrypted = await (await this.useVault(vaultId)).encryptItem(vaultId, id, 1, jsonBytes(payload));
    let item: ServerItem;
    try {
      item = await this.api.createItem(vaultId, {
        id,
        encrypted_payload: encrypted,
        revision: 1,
        vault_generation: vault.server.generation,
        key_epoch: vault.server.key_epoch,
      });
    } catch (err) {
      return this.conflict(err);
    }
    await this.applyItemResult(item);
    await this.syncAfterChange();
    return id;
  }

  /**
   * アイテムを上書きする。新しい中身は次の版番号（更新前の `revision` + 1）を AAD に入れて
   * 暗号化し、更新前の中身は更新前の `revision` を AAD に入れて履歴用に暗号化し直して一緒に送る
   * （ADR 0006 / 0008）。
   *
   * `baseVersion` は、利用者が編集や履歴を開いた時点の版。手元の版がそれより進んでいたら、
   * 送らずに `ConflictError` にする（ほかの端末の変更を知らずに上書きしない）。
   */
  async updateItem(vaultId: string, itemId: string, payload: ItemPayload, baseVersion?: number): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current?.payload) throw new UserError("アイテムが見つかりません。");
    const version = current.server.version;
    if (baseVersion !== undefined && baseVersion !== version) {
      throw new ConflictError(CONFLICT_MESSAGE);
    }
    const keyring = await this.useVault(vaultId);
    const keyEpoch = this.vaults.get(vaultId)!.server.key_epoch;
    const previous = current.server.revision;
    const next = previous + 1;
    const [encrypted, revision] = await Promise.all([
      keyring.encryptItem(vaultId, itemId, next, jsonBytes(payload)),
      keyring.encryptItemRevision(vaultId, itemId, previous, jsonBytes(current.payload)),
    ]);
    let item: ServerItem;
    try {
      item = await this.api.updateItem(vaultId, itemId, version, {
        encrypted_payload: encrypted,
        revision: next,
        encrypted_revision: revision,
        key_epoch: keyEpoch,
      });
    } catch (err) {
      return this.conflict(err);
    }
    await this.applyItemResult(item);
    await this.syncAfterChange();
  }

  /**
   * Vault Key を新しい鍵に替え、中のアイテム（ゴミ箱のものを含む）と履歴を暗号化し直す（ADR 0013）。
   *
   * 途中で止まったローテーションがあれば、保留中の鍵で続きから行う。暗号化し直しは Worker の中で
   * 行い、平文は画面のスレッドに出さない。切り替えるまではサーバの今の鍵と暗号文が正のまま残るので、
   * どこで止まっても失われない。`onProgress` には、暗号化し直したアイテムの数と全体の数を渡す。
   */
  async rotateVaultKey(vaultId: string, onProgress?: (done: number, total: number) => void): Promise<void> {
    // 同じ Vault のローテーションは、画面の状態にかかわらず、このセッションで 1 つずつにする。
    if (this.rotating.has(vaultId)) throw new UserError("この Vault の鍵はローテーション中です。");
    this.rotating.add(vaultId);
    try {
      await this.runRotation(vaultId, onProgress);
    } finally {
      this.rotating.delete(vaultId);
    }
  }

  private async runRotation(vaultId: string, onProgress?: (done: number, total: number) => void): Promise<void> {
    await this.sync();
    const vault = this.vaults.get(vaultId);
    if (!vault) throw new UserError("Vault が見つかりません。");
    if (!vault.meta) throw new UserError("この Vault は復号できません。");
    const keyring = await this.useVault(vaultId);
    const base = vault.server;
    const nextEpoch = base.key_epoch + 1;
    // 新しい鍵は、このローテーションだけのハンドルで Worker に持つ。
    const handle = randomId();
    let done: ServerVault | null = null;
    try {
      const pending = await this.api.rotation(vaultId);
      let rotationId: string;
      if (pending && pending.key_epoch === nextEpoch && pending.base_version === base.version) {
        await keyring.resumeRotation(handle, vaultId, nextEpoch, pending.wrapped_key);
        rotationId = pending.rotation_id;
      } else {
        // 新しい鍵をラップする Master Key の世代（版 2 は Account Key の ID）を、サーバに照らさせる
        // （ADR 0012 の 5-2、ADR 0017 の 1）。鍵束は、Account Key を開いていれば Account Key で包む。
        const binding = wrapBinding(this.master);
        const wrapped = await keyring.beginRotation(handle, vaultId, nextEpoch);
        const metadata = await keyring.reencryptVaultMetadata(handle, base.encrypted_metadata);
        // 確定すると古い鍵で読めなくなるので、パスキーのあるアカウントには step-up を求める（ADR 0015 の 4）。
        const begun = await withStepUp(this.api, () =>
          this.api.beginRotation(vaultId, base.version, {
            key_epoch: nextEpoch,
            wrapped_key: wrapped,
            encrypted_metadata: metadata,
            ...binding,
          }),
        );
        rotationId = begun.rotation_id;
      }
      for (let round = 0; round < ROTATION_ROUNDS && !done; round++) {
        if (round > 0) await this.sync();
        const current = this.vaults.get(vaultId)?.server;
        if (!current || current.version !== base.version || current.key_epoch !== base.key_epoch) {
          throw new ConflictError("鍵のローテーションのあいだに Vault が変わりました。もう一度実行してください。");
        }
        const status = await this.api.rotation(vaultId);
        if (!status) throw new UserError("鍵のローテーションはキャンセルされました。");
        if (status.rotation_id !== rotationId) {
          throw new ConflictError("ほかの端末がこの Vault の鍵のローテーションを始め直しました。もう一度実行してください。");
        }
        await this.stageRotation(keyring, handle, base, rotationId, status.missing, onProgress);
        try {
          // 始めてから 5 分を過ぎていれば、確定の前にもう一度パスキーで確かめる。
          done = await withStepUp(this.api, () => this.api.commitRotation(vaultId, base.version, rotationId));
        } catch (err) {
          if (!(err instanceof ApiError && err.code === "rotation_incomplete")) throw err;
        }
      }
      if (!done) {
        throw new ConflictError(
          "鍵のローテーションのあいだにアイテムが変更され続けたため、完了できませんでした。もう一度実行してください。",
        );
      }
      // 切り替えの応答が、頼んだ Vault・次の鍵の世代・このローテーションの新しい鍵かを、
      // 新しい鍵を捨てる前に確かめる。確かめたら、確認済みの鍵の世代として同期とは別に残す。
      const matches =
        done.id === vaultId &&
        done.key_epoch === nextEpoch &&
        (await keyring.rotationMatches(handle, vaultId, nextEpoch, done.wrapped_key));
      if (!matches) {
        throw new UserError("鍵のローテーションに失敗しました。");
      }
      this.knownRevisions.noteVault(vaultId, nextEpoch, done.version);
    } catch (err) {
      const quota = quotaMessage(err);
      if (quota) throw new UserError(quota);
      throw err;
    } finally {
      if (this.keyring === keyring) await keyring.forgetRotation(handle).catch(() => undefined);
    }
    await this.syncAfterChange();
  }

  /**
   * ローテーションで暗号化し直す前に、今の鍵が始めたときの鍵（`base`）のままで、`gateVault` の
   * 照合に通ることを確かめる。通らなければ、その Vault を復号できない扱いにして止める。
   */
  private async ensureRotationBase(keyring: RemoteKeyring, base: ServerVault): Promise<void> {
    const current = this.vaults.get(base.id)?.server;
    const same =
      current !== undefined &&
      current.version === base.version &&
      current.key_epoch === base.key_epoch &&
      current.wrapped_key === base.wrapped_key &&
      this.openVaults.has(base.id);
    if (same && (await this.gateVault(keyring, current, "use"))) return;
    await this.exclusive(this.epoch, (k) => this.revokeStale(k, new Set()));
    throw new ConflictError("鍵のローテーションのあいだに Vault の鍵が変わりました。もう一度実行してください。");
  }

  // ---- 鍵導出の第 2 段の切り替え（ADR 0012 の 4 節・6-2） ----

  /**
   * 第 2 段のコストがサーバの目標より低ければ、目標のコストに切り替える。ログインとロック解除の
   * あとに呼ぶ。失敗しても例外にせず、今の値のまま使う（ログインは止めない）。
   *
   * 1. 目標を `serk-core` の範囲で検査する（範囲の外なら切り替えない）
   * 2. 新しいソルトで、同じ第 1 段から目標のコストの Master Key を導出する。この端末で作業領域を
   *    確保できなければ切り替えない
   * 3. 全 Vault の Vault Key を新しい Master Key でラップし直し、取り出して元の鍵と一致することを
   *    Worker の中で確かめる。AAD（`vault_id`、鍵の世代）は変えない
   * 4. 1 つの要求で送る（多ければ預けてから確定する）。成功したら鍵束の Master Key を入れ替える
   *
   * 断られたら、理由に合わせてやり直す（同期のやり直し、目標の取り直し、ほかの端末の切り替えへの
   * 追従）。保留中の Vault Key のローテーションがあれば、終えも取りやめもせず、切り替えを見送って
   * 案内する（`ROTATION_PENDING_NOTICE`）。
   */
  private async upgradeMasterKdf(): Promise<void> {
    // パスキーだけで始めたセッションでは切り替えない（サーバが Auth Key を求めるため。ADR 0017 の 4）。
    if (this.upgradeBrokeWorker || this.passkeyLogin) return;
    const epoch = this.epoch;
    let failure: unknown = null;
    try {
      await this.runMasterKdfUpgrade(epoch);
    } catch (err) {
      // 切り替えは次のログイン・ロック解除でやり直す。サーバは、確定しなかった切り替えで何も
      // 変えない（ADR 0012 の 5 節）ので、今の Master Key のまま開ける。
      failure = err;
    }
    // 認証が切れた（トークンを更新できなかった）なら、切り替えの失敗ではない。切り替えのあとの同期
    // （失敗を握りつぶす）で切れたときも含め、鍵と平文を捨てて伝える（ログインは失敗にする）。
    if (!this.api.signedIn && !this.loggedOut) {
      await this.logout();
      throw failure instanceof ApiError && failure.status === 401 ? failure : new ApiError(401, { error: "unauthorized" });
    }
    if (this.client.broken && epoch === this.epoch) {
      // 目標のコストの導出で Worker が止まった（ブラウザがメモリ不足で止めた）。Worker の中の鍵は
      // 失われたので、ロックして鍵の導出からやり直させる。このセッションでは、もう切り替えない。
      this.upgradeBrokeWorker = true;
      this.lockIfWorkerBroke(epoch);
    }
  }

  /** 第 2 段の切り替えで、1 つの要求に入れる Vault の数の上限。超えたら預けてから確定する。 */
  static switchChunk = 5_000;

  private async runMasterKdfUpgrade(epoch: number): Promise<void> {
    for (let round = 0; round < MASTER_KDF_ROUNDS; round++) {
      const stage = this.stage;
      if (epoch !== this.epoch || !stage) return;
      const state = await readMasterState(this.api);
      if (epoch !== this.epoch) return;
      if (state.generation !== this.master.generation) {
        // 手元が古い（ほかの端末が切り替えた）。同期で新しい世代に追従し、切り替えで進んだ Vault の
        // `version` と新しいラップも取り込んでから、目標と比べ直す。
        await this.sync();
        if (epoch !== this.epoch || state.generation > this.master.generation) return;
        continue;
      }
      // 鍵の階層が変わっていた（世代は同じでも）。ロックし、ロック解除で開き直す。
      if (!sameHierarchy(state, this.master)) {
        this.lock(KEY_SETTINGS_CHANGED);
        return;
      }
      const target = state.target;
      if (target === null || (state.kdf !== null && sameCost(state.kdf, target))) return;
      // 版 1：開けない Vault があると、その Vault を新しい Master Key でラップし直せない。版 2 は
      // Account Key のラップだけを置き換えるので、Vault を開けなくても切り替えられる（ADR 0017 の 1）。
      const account = this.master.account;
      if (account === null && [...this.vaults.keys()].some((id) => !this.openVaults.has(id))) return;

      const masterKdf: MasterKdf = {
        memory_kib: target.memory_kib,
        iterations: target.iterations,
        parallelism: target.parallelism,
        salt: toBase64Url(generate_master_kdf_salt()),
      };
      let candidate: RemoteKeyring;
      try {
        candidate = await stage.keyring(masterArgs(masterKdf));
      } catch (err) {
        // この端末では目標のコストを導出できない。切り替えずに今の値のまま使う。
        if (err instanceof KdfUnavailableError) return;
        throw err;
      }
      if (!this.track(epoch, candidate)) return;
      let adopted = false;
      try {
        let generation: number;
        // 版 2 では、新しい Master Key で包み直した Account Key（`wrapped_account_key`）だけを送る。
        let next: MasterState;
        try {
          if (account === null) {
            const rewraps = await this.rewrapAll(epoch, candidate);
            if (rewraps === null) return;
            generation = await this.sendMasterKdfSwitch(state.generation, masterKdf, rewraps);
            next = { generation, kdf: masterKdf, account: null };
          } else {
            const wrapped = await this.wrapAccountKeyFor(epoch, candidate);
            if (wrapped === null) return;
            generation = await this.api.switchMasterKdf(state.generation, masterKdf, [], {
              key_hierarchy: 2,
              account_key_id: account.id,
              wrapped_account_key: wrapped,
            });
            next = { generation, kdf: masterKdf, account: { id: account.id, wrapped } };
          }
        } catch (err) {
          if (!(err instanceof ApiError && err.status === 409)) throw err;
          switch (err.code) {
            case "rotation_pending":
              // 終えも取りやめもせず、見送って案内する（ローテーションは利用者が続けるか取りやめる）。
              if (epoch === this.epoch) {
                this.kdfNotice = ROTATION_PENDING_NOTICE;
                this.emit();
              }
              return;
            case "version_conflict":
              await this.sync();
              continue;
            // 目標が変わった・ほかの端末が先に切り替えた（版 2 では鍵の階層を変えた）。次の回の初めに、
            // 取り直した値と比べ、世代が進んでいれば追従し、鍵の階層が変わっていればロックする。
            case "kdf_target_changed":
            case "master_key_changed":
            case "kdf_up_to_date":
            case "key_hierarchy_changed":
            case "account_key_changed":
              continue;
            default:
              throw err;
          }
        }
        // 確定した。鍵束の Master Key を新しい世代のものに入れ替える。待つあいだに同期が先に
        // 追従していたら（同じ Master Key を導出し直してある）、そのままにする。
        await this.exclusive(epoch, async (keyring) => {
          if (generation <= this.master.generation) return () => undefined;
          adopted = true;
          await keyring.adoptMaster(candidate);
          return () => {
            this.master = next;
          };
        });
        await this.syncAfterChange();
        return;
      } finally {
        this.candidates.delete(candidate);
        if (!adopted) candidate.free();
      }
    }
  }

  /**
   * 切り替えの候補の鍵束を、ロックで捨てられるように覚える。導出を待つあいだにロックされていたら、
   * 捨てて `false` を返す。
   */
  private track(epoch: number, candidate: RemoteKeyring): boolean {
    if (epoch !== this.epoch) {
      candidate.free();
      return false;
    }
    this.candidates.add(candidate);
    return true;
  }

  /**
   * 手元の全 Vault の Vault Key を、`candidate` の Master Key でラップし直す。状態の列の中で、同期を
   * 当て終えた時点の Vault の一覧を使う。開けない Vault があれば（ロックされたときも）`null`。
   */
  private async rewrapAll(epoch: number, candidate: RemoteKeyring): Promise<VaultRewrap[] | null> {
    const out: { list: VaultRewrap[] | null } = { list: null };
    await this.exclusive(epoch, async (keyring) => {
      const vaults = [...this.vaults.values()].map((v) => v.server).sort((a, b) => (a.id < b.id ? -1 : 1));
      for (const v of vaults) {
        // ほかのタブが進めた鍵の世代と照らしてから使う（ADR 0013）。古い鍵を捨てたら、その Vault を
        // 復号できない扱いにして、表示している平文も外す（`revokeStale` と同じ）。
        if (!this.openVaults.has(v.id)) return () => undefined;
        if (!(await this.gateVault(keyring, v, "use"))) return this.revokeStale(keyring, new Set());
      }
      const wrapped = await keyring.rewrapVaults(
        candidate,
        vaults.map((v) => ({ vaultId: v.id, keyEpoch: v.key_epoch })),
      );
      out.list = vaults.map((v, n) => ({
        vault_id: v.id,
        generation: v.generation,
        version: v.version,
        key_epoch: v.key_epoch,
        wrapped_key: wrapped[n]!,
      }));
      return () => undefined;
    });
    return out.list;
  }

  /**
   * 開いてある Account Key を、`candidate` の Master Key で包む（版 2 の第 2 段の切り替え）。状態の列の
   * 中で行う（ロックで鍵束を捨てたあとに包まない）。ロックされたら `null`。
   */
  private async wrapAccountKeyFor(epoch: number, candidate: RemoteKeyring): Promise<string | null> {
    const out: { wrapped: string | null } = { wrapped: null };
    await this.exclusive(epoch, async (keyring) => {
      out.wrapped = await keyring.wrapAccountKeyFor(candidate);
      return () => undefined;
    });
    return out.wrapped;
  }

  /** 切り替えを送る。Vault が多ければ、`switchChunk` 件ずつ預けてから確定する。 */
  private async sendMasterKdfSwitch(
    expectedGeneration: number,
    masterKdf: MasterKdf,
    rewraps: VaultRewrap[],
  ): Promise<number> {
    const chunk = VaultSession.switchChunk;
    if (rewraps.length <= chunk) return this.api.switchMasterKdf(expectedGeneration, masterKdf, rewraps);
    // 失敗しても預けたラップは消さない。消す API はアカウントの全部を消すので、ほかの端末が預けた
    // 分まで消してしまう。残ったものは、違うソルトで預け直すときと、サーバの定期処理（1 日）が消す。
    for (let i = 0; i < rewraps.length; i += chunk) {
      await this.api.stageMasterKdfVaults(expectedGeneration, masterKdf, rewraps.slice(i, i + chunk));
    }
    return this.api.switchMasterKdf(expectedGeneration, masterKdf, []);
  }

  /** 途中で止まった鍵のローテーションを取りやめる。 */
  async abortVaultKeyRotation(vaultId: string): Promise<void> {
    await this.api.abortRotation(vaultId);
  }

  /** 足りないアイテムの現行と履歴を Worker で暗号化し直し、まとめて送る。 */
  private async stageRotation(
    keyring: RemoteKeyring,
    handle: string,
    base: ServerVault,
    rotationId: string,
    missing: string[],
    onProgress?: (done: number, total: number) => void,
  ): Promise<void> {
    const vaultId = base.id;
    // 送るまとまりは、JSON 本文のバイト数で分ける。
    const batcher = new RotationBatcher(rotationId, async (pieces) => {
      await this.api.stageRotation(vaultId, rotationId, pieces);
    });
    const add = (piece: RotationPiece) => batcher.add(piece);
    let count = 0;
    for (const id of missing) {
      const entry = this.items.get(itemKey(vaultId, id));
      // 同期のあとで消えたアイテムは、サーバの「足りない」からも外れる。
      if (!entry) continue;
      // 復号できない（巻き戻しとして拒否した）アイテムを、新しい鍵で正しいものとして暗号化し直さない。
      if (!entry.payload) {
        throw new UserError("復号できないアイテムがあるため、鍵をローテーションできません。");
      }
      // 履歴はページに分けて取り、ページごとに Worker で暗号化し直して送る。
      let before: number | null = null;
      for (let first = true; ; first = false) {
        let page;
        try {
          page = await this.api.revisionsPage(vaultId, id, before, ROTATION_REVISIONS_PAGE);
        } catch (err) {
          // 同期のあとで完全削除された。消えたアイテムは、サーバの切り替えの条件からも外れる
          // （途中まで送ったかけらも、切り替えでは使われない）。
          if (err instanceof ApiError && err.status === 404) break;
          throw err;
        }
        // Worker に渡す直前に、今の鍵が始めたときの鍵のままで、確認済みの世代（ほかのタブの分を
        // 含む）より古くないことを照らす。履歴のページを待つあいだに変わっていることがある。
        await this.ensureRotationBase(keyring, base);
        const out = await keyring.reencryptItems(handle, [
          ...(first
            ? [{ itemId: id, revision: entry.server.revision, history: false, envelope: entry.server.encrypted_payload }]
            : []),
          ...page.revisions.map((r) => ({
            itemId: id,
            revision: r.revision_number,
            history: true,
            envelope: r.encrypted_payload,
          })),
        ]);
        const offset = first ? 1 : 0;
        if (first) await add({ id, version: entry.server.version, encrypted_payload: out[0]! });
        for (const [n, r] of page.revisions.entries()) {
          await add({
            id,
            version: entry.server.version,
            revision_number: r.revision_number,
            encrypted_payload: out[n + offset]!,
          });
        }
        const last = page.revisions.at(-1);
        if (!page.hasMore || !last) break;
        before = last.revision_number;
      }
      onProgress?.(++count, missing.length);
    }
    await batcher.flush();
  }

  async trashItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    let item: ServerItem | undefined;
    try {
      item = await this.api.deleteItem(vaultId, itemId, current.server.version);
    } catch (err) {
      return this.conflict(err);
    }
    if (item) await this.applyItemResult(item);
    await this.syncAfterChange();
  }

  async restoreItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    let item: ServerItem;
    try {
      item = await this.api.restoreItem(vaultId, itemId, current.server.version);
    } catch (err) {
      return this.conflict(err);
    }
    await this.applyItemResult(item);
    await this.syncAfterChange();
  }

  async purgeItem(vaultId: string, itemId: string): Promise<void> {
    const current = this.item(vaultId, itemId);
    if (!current) throw new UserError("アイテムが見つかりません。");
    try {
      await withStepUp(this.api, () => this.api.deleteItem(vaultId, itemId, current.server.version, true));
    } catch (err) {
      return this.conflict(err);
    }
    await this.exclusive(this.epoch, async () => () => {
      this.items.delete(itemKey(vaultId, itemId));
      // 自分で完全削除した。同じ ID で作り直すと版番号は 1 から数え直す。
      this.knownRevisions.dropLocal(itemKey(vaultId, itemId));
    });
    await this.syncAfterChange();
  }

  /** 履歴を取り、版番号を AAD に入れて復号する（新しい順）。 */
  async revisions(vaultId: string, itemId: string): Promise<RevisionEntry[]> {
    const list = await this.api.revisions(vaultId, itemId);
    const results = await (await this.useVault(vaultId)).decryptItemRevisions(
      vaultId,
      itemId,
      list.map((r) => ({ revision: r.revision_number, envelope: r.encrypted_payload })),
    );
    return list.map((r, n) => ({
      revisionNumber: r.revision_number,
      createdAt: r.created_at,
      payload: decodeItem(results[n]),
    }));
  }
}
