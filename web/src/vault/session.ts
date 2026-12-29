import { localCheckpointTransport } from "../lib/creatorCheckpointTransfer";
import {
  clearLegacyLocalPairing, legacyLocalPairing, readLocalPairing, readLocalPairingDraft, saveLocalPairing, saveLocalPairingDraft, readLocalPairingReplacement, saveLocalPairingReplacement,
  type LocalTransferOffer, type LocalTransferScope, type LocalTransferSubject,
} from "./localTransfer";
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
  RefreshUnavailableError,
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
  type AccountEncryptionKey,
  type AccountEncryptionState,
  type CreatorRegistry,
  type CreatorRegistryPin,
  type VaultRewrap,
  type WrapBinding,
  WRAP_FORMAT,
  type PasskeyInfo,
} from "../api/client";
import {
  completeRecovery, recoveryKeyNeedsResetup, recoveryKeyStatus, recoveryParams, stageRecoveryKey,
  type RecoveryAttempt, type RecoveryMaterial,
} from "../api/recovery";
import { fromBase64Url, jsonBytes, randomBytes, randomId, readJsonAndWipe, toBase64Url, utf8 } from "../lib/encoding";
import { forgetDeviceAccount, forgetDeviceAccountIf, renameDeviceAccount, savedSecretKey } from "../lib/deviceAccount";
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
  format_recovery_key,
  generate_key_id,
  generate_recovery_key,
  is_recovery_key_text,
  parse_recovery_key,
  recovery_auth_key,
  loadWasm,
  master_kdf_cost_min,
  prf_unlock_input,
} from "../wasm";
import type { MasterKdfArgs } from "../wasm/keyringHost";
import { keyringClient, type KeyringClient, type RemoteFirstStage, type RemoteKeyring, type RemoteWebuiPairing } from "../wasm/remoteKeyring";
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
  HIERARCHY_UNSUPPORTED,
  KEY_SETTINGS_ROLLED_BACK,
  wrapBinding,
  type AccountKeyRef,
  type MasterState,
} from "./kdfState";

export { UserError, type MasterState };
import {
  ACCOUNT_CHANGED,
  SERVER_OUTDATED,
  WEB_MARKERS_KEY,
  checkAccount,
  forgetAccount,
  forgetChangedPair,
  pairedAccountId,
  recordAccount,
  renameAccount,
  webLegacyRecords,
  webAccountKeysKey,
  webRevisionsKey,
  webStorage,
  type RecordStorage,
} from "./accountRecords";
import { KeySettingsRolledBackError, KnownAccountKeys, readCheckedMasterState, type CheckedMasterState } from "./knownAccountKeys";
import { KnownRevisions, storageKey, type Known } from "./knownRevisions";
import {
  RESTORE_CONFLICT, RESTORE_VAULTS_MISSING, RESTORE_WRONG_PASSWORD, ensureScopeShown, isOlderCreatorPin, readServer, rebuildRecords, rolledBackScope,
  type RestoreScope,
} from "./serverRestore";
import { RotationBatcher } from "./rotationBatch";
import { searchableText } from "./search";
import {
  LOST_REVOCATIONS, stillValid, browserCreatorPin, browserCreatorRegistry, clearBrowserCreatorTrust, parseCreatorPin, resetBrowserCreatorPin,
  resetBrowserCreatorRegistry, sameCreatorPin, saveBrowserCreatorPin, saveBrowserCreatorRegistry,
} from "../wasm/creatorPin";
import { createdVaultSubject, isSymmetricVaultWrap, publicVaultRecipient } from "../wasm/publicVaultWrap";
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
  /**
   * Account Key の作り直し（ADR 0019）の途中なら、まだ保留の Account Key に切り替えていない Vault の数。
   * 作り直しの途中でなければ `null`。
   */
  accountKeyRotation: { remaining: number } | null;
  /** 前に確かめたものより古いため開けない Vault とアイテムの数（直近の同期の結果）。無ければ `null`。 */
  rolledBack: RolledBack | null;
  /** サーバの復元を確認したあとの案内。無ければ `null`。 */
  restored: Restored | null;
  vaults: VaultEntry[];
  items: ItemEntry[];
};

export type RolledBack = {
  vaults: number;
  items: number;
  /** 前に失効させた署名鍵が、サーバの一覧で有効に戻っているか消えている（#401）。 */
  lostRevocations?: true;
};

export type Restored = {
  /** このセッションで復元を確認した。マスターパスワードも戻っていることを、閉じるまで知らせる。 */
  confirmed: boolean;
  /** 今の Account Key は、復元で戻った古いもの。作り直すまで出す。 */
  accountKey: boolean;
  /** 今の鍵が、復元で戻った古い世代の Vault の ID。ローテーションするまで出す。 */
  vaults: string[];
  /** 確認した一覧で有効に戻った、失効した署名鍵の数。閉じるまで知らせる。 */
  signers?: number;
};

/** ほかのタブがサーバの復元を確認したので、前の控えで開いた鍵を捨てたときの理由。 */
export const RESTORED_IN_OTHER_TAB = "ほかのタブでサーバの復元を確認しました。";

/** 作り直した控えを保存できなかった。 */
export const RESTORE_NOT_SAVED = "このブラウザに保存できませんでした。もう一度お試しください。";

/** ほかの端末が第 2 段を切り替えたので、ロックしてパスワードを聞き直すときの理由。 */
export const KEY_SETTINGS_CHANGED = "ほかのデバイスで鍵の設定が変わりました。";

/** 保留中の Vault Key のローテーションがあって、第 2 段の切り替えを見送ったときの案内。 */
export const ROTATION_PENDING_NOTICE = "鍵のローテーションが完了していない Vault があります";

/** Account Key の作り直し（ADR 0019）の途中で、断られた操作の理由。 */
export const ACCOUNT_KEY_ROTATION_IN_PROGRESS = "アカウントの鍵の再生成が完了していません";

/** 作り直しを始める要求の応答が届かなかった（始まっていれば、このセッションは失効している）。 */
export const ACCOUNT_KEY_ROTATION_OUTCOME_UNKNOWN = "再生成の状態を確認できませんでした。もう一度ログインしてください。";

/** 作り直しの確定の応答が届かず、状態も取り直せなかった。 */
export const ACCOUNT_KEY_FINALIZE_UNKNOWN = "再生成を完了できたか確認できません。もう一度お試しください。";

/** 1 つでも Vault を切り替えたあとの取りやめ（409 `account_key_rotation_started`）。 */
export const ACCOUNT_KEY_ROTATION_STARTED = "Vault の切り替えが始まっているため、キャンセルできません。";

/** 作り直しを続けようとしたら、ほかの端末が取りやめていた。 */
export const ACCOUNT_KEY_ROTATION_ABORTED = "アカウントの鍵の再生成はキャンセルされました。";

/** 入力したマスターパスワードか Secret Key が、このアカウントのものでない。 */
const WRONG_CREDENTIALS = "マスターパスワードか Secret Key が正しくありません。";

/** ほかのタブが復元を確認したあとのロック解除で、入力したパスワードを手元で確かめられない。 */
const RELOGIN_AFTER_RESTORE = "ログアウトして、復元した時点のマスターパスワードでログインし直してください。";

/** Account Key の作り直しで、ほかの端末の変更と重なり続けた。 */
const ACCOUNT_KEY_CONFLICT = "ほかのデバイスの変更と重なりました。もう一度お試しください。";

/** 版 2 への切り替えで、断られたあと状態を取り直してやり直す 409 の理由。 */
const KEY_HIERARCHY_RETRY_CODES = new Set([
  "master_key_changed",
  "kdf_target_changed",
  "key_hierarchy_changed",
  "account_key_changed",
  "version_conflict",
]);

/** Account Key の作り直しで、Vault のローテーションと確定をやり直す回数の上限。 */
const ACCOUNT_KEY_ROTATION_ROUNDS = 3;

/** 作り直しの進み具合（画面に出す）。アイテムの数は、今ローテーションしている Vault のもの。 */
export type AccountKeyRotationProgress = {
  vaultsDone: number;
  vaultsTotal: number;
  items: { done: number; total: number } | null;
};

/**
 * 作り直しの今の状態。`switched` は保留の Account Key に切り替えた Vault の数。`started` は、切り替えた Vault か、
 * 保留の Account Key で始めたローテーションがある（取りやめられない）。
 */
export type AccountKeyRotationState = { pendingId: string; switched: number; total: number; started: boolean };

/** 版 2 への切り替えの試みの ID（16 バイトの乱数の小文字の 16 進。サーバが照らす形）。 */
function randomKeyId(): string {
  return Array.from(randomBytes(16), (b) => b.toString(16).padStart(2, "0")).join("");
}

/** 第 2 段のパラメータが同じ（同じ Master Key になる）か。 */
function sameMasterKdf(a: MasterKdf | null, b: MasterKdf | null): boolean {
  if (a === null || b === null) return a === b;
  return sameCost(a, b) && a.salt === b.salt;
}

/**
 * Vault Key のラップを書く要求で、包んだ鍵が今のアカウントの鍵と違うと断られたときの 409 の理由
 * （Master Key の世代、鍵の階層の版、Account Key の ID。ADR 0012 の 5-1、ADR 0017 の 1）。
 */
const KEY_CHANGED_CODES = new Set(["master_key_changed", "key_hierarchy_changed", "account_key_changed"]);

/** 鍵の設定が変わったため保存しなかったときの文。 */
const KEY_CHANGED_MESSAGE = "ほかのデバイスで鍵の設定が変わったため、保存できませんでした。もう一度お試しください。";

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

const CONFLICT_MESSAGE = "ほかのデバイスで変更されたため、実行できませんでした。";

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
function sameVaultKey(a: ServerVault, b: ServerVault): boolean {
  return a.generation === b.generation && a.key_epoch === b.key_epoch && a.wrapped_key === b.wrapped_key
    && a.account_key_id === b.account_key_id && a.key_wrap_kind === b.key_wrap_kind
    && a.recipient_key_id === b.recipient_key_id && a.recipient_key_generation === b.recipient_key_generation;
}

function keyChangedFrom(prev: { server: ServerVault } | undefined, v: ServerVault): boolean {
  return !prev || !sameVaultKey(prev.server, v);
}

function sameRolledBack(a: RolledBack | null, b: RolledBack | null): boolean {
  return a?.vaults === b?.vaults && a?.items === b?.items && a?.lostRevocations === b?.lostRevocations;
}

function isRollback(known: Known | undefined, next: ServerItem): boolean {
  return known !== undefined && next.revision < known.revision;
}

/** 認証器が PRF の値を返さなかった（このブラウザ・端末では、このパスキーでロック解除できない）。 */
export const PRF_NOT_RETURNED = "このパスキーではロック解除できません。";
/** サーバにこのパスキーの PRF のラップが無い（ロック解除を有効にしていない。`prf_not_enabled`）。 */
export const PRF_NOT_ENABLED = "このパスキーはロック解除が無効です。";
/** サーバがパスキーを確かめられなかった（パスキーだけのログイン）。 */
export const PASSKEY_NOT_VERIFIED = "パスキーを確認できませんでした。";
/** PRF のラップを開けなかった（PRF の値が変わった・Secret Key が違う）。 */
export const PRF_UNOPENED = "このパスキーではロック解除できませんでした。";
/** パスキーだけのログインで、PRF のラップを開けなかった（上の理由のほか、読まなくなった古い形式。ADR 0017 の 1）。 */
export const PRF_LOGIN_UNOPENED =
  "このパスキーではロック解除できませんでした。マスターパスワードでログインし、設定でロック解除を設定し直してください。";
/** 上と同じで、Secret Key を入力したとき。打ち間違いを区別できないので、先に Secret Key を確かめてもらう。 */
export const PRF_LOGIN_UNOPENED_ENTERED =
  "このパスキーではロック解除できませんでした。Secret Key を確認してください。正しい場合は、マスターパスワードでログインし、設定でロック解除を設定し直してください。";
/**
 * 復旧キーのラップを開けなかった。復旧キーと Secret Key はサーバが先に確かめているので、入力の誤りではなく、
 * ラップが古い形式か、今の Account Key のものでない（ADR 0018 の 2）。
 */
export const RECOVERY_UNOPENED =
  "この復旧キーでは再設定できませんでした。マスターパスワードでログインし、復旧キーを再生成してください。";

/** パスキーと 2 段階認証の API のエラー（ADR 0015）。 */
const PASSKEY_ERRORS: Record<string, string> = {
  second_factor_failed: "パスキーか復旧コードが正しくありません。",
  login_expired: "ログインの有効期限が切れました。もう一度ログインしてください。",
  reauthentication_failed: "マスターパスワードか Secret Key が正しくありません。",
  passkey_not_configured: "このサーバではパスキーを使えません。",
  passkey_unlock_disabled: "このサーバではパスキーでログインできません。",
  key_hierarchy_disabled: "このサーバではパスキーでログインできません。",
  wrong_passkey: "選んだパスキーが違います。",
  prf_not_enabled: PRF_NOT_ENABLED,
  reauthentication_required: "マスターパスワードを入力してください。",
  account_key_changed: "ほかのデバイスで鍵の設定が変わりました。もう一度お試しください。",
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
  if (!secretKey) throw new UserError(is_recovery_key_text(secretKeyText) ? "これは復旧キーです。" : "Secret Key の形式が正しくありません。");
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
 * Account Key の作り直しの途中なら、保留の Account Key も開く（ADR 0019 の 5）。
 * 版 1 では何もしない。Worker が止まったときの例外はそのまま返す。
 */
async function openAccountKey(keyring: RemoteKeyring, master: MasterState): Promise<void> {
  if (master.account === null) return;
  try {
    await keyring.unlockAccountKey(master.account.id, master.account.wrapped);
    if (master.pending) await keyring.unlockNextAccountKey(master.pending.id, master.pending.wrapped);
  } catch (err) {
    if (err instanceof WasmLoadError || err instanceof KdfUnavailableError) throw err;
    throw new UserError(ACCOUNT_KEY_UNOPENED);
  }
}

/** 作り直しの始めに控えた、署名鍵の一覧の確認値の置き場所（保留の Account Key ごと）。 */
function rotationCreatorPinKey(accountId: string, pending: string): string {
  return `serk/creation-rotation/${accountId}/${pending}`;
}

/** 復元の確認で確かめた今の Account Key の ID と、その一覧で有効に戻った、失効した署名鍵の ID。 */
type ReturnedSigners = { accountKeyId: string | null; lost: string[] };

/**
 * サーバの復元の確認の本体（ADR 0019 の 7-1）。`stage`（入力したマスターパスワードと Secret Key の第 1 段）で
 * サーバの今の鍵を開け、開けて確かめたものだけから、このアカウントの控えを作り直す。開けない・通信に失敗した・
 * ほかのタブと重なったときは、控えを変えずに例外にする。
 *
 * 控えは、サーバの復元を疑って止まった状態を解くものなので、`readCheckedMasterState` ではなく、照らす前の応答を使う。
 * `shown` は、確認の画面に出した範囲。確かめた結果に、それより重い巻き戻しがあれば、書かずに `RestoreScopeError`。
 * `opened` は、このセッションが前に開いた鍵の状態と、入力がそのときのマスターパスワードと違うか（ログインの前なら
 * `null`）。控えに無い ID への巻き戻しと、変える前のマスターパスワードへの巻き戻しは、これと比べて見つける。世代は
 * サーバの申告で、ラップの AAD に入っていないので、世代だけに頼らない。
 * `authenticated` は、パスワードをほかの方法で確かめてあるか（開くものが 1 つも無いときに要る）。`beforeWrite` は、
 * 書く直前に呼ぶ（取り消されていれば例外を投げる）。
 */
async function confirmServerState(
  api: ApiClient,
  stage: RemoteFirstStage,
  accountId: string | null,
  accountKeys: KnownAccountKeys,
  knownRevisions: KnownRevisions,
  shown: RestoreScope,
  opened: { master: MasterState; passwordChanged: boolean } | null,
  authenticated: boolean,
  beforeWrite: () => void = () => undefined,
): Promise<ReturnedSigners> {
  const local = () => ({ accountKeys: accountKeys.read(), revisions: knownRevisions.snapshot() });
  const before = local();
  const master = await readMasterState(api);
  const { account, pending } = master;
  const keyring = await stage.keyring(masterArgs(master.kdf));
  try {
    try {
      await openAccountKey(keyring, master);
    } catch (err) {
      if (err instanceof UserError) throw new UserError(RESTORE_WRONG_PASSWORD);
      throw err;
    }
    const currentPin = () => (accountId === null || account === null ? null : browserCreatorPin(accountId, account.id));
    const knownPin = currentPin();
    const copy = accountId === null || account === null ? null : browserCreatorRegistry(accountId, account.id);
    const { server, pin, registry, lost } = await readServer(api, keyring, master, accountId, knownPin !== null, copy);
    if (!authenticated && account === null && server.vaults.size === 0) {
      throw new UserError(server.returnedVaults === 0 ? RESTORE_VAULTS_MISSING : RESTORE_WRONG_PASSWORD);
    }
    beforeWrite();
    // ここから書き終えるまで待たない（ほかの書き込みを挟まない）。
    const now = local();
    const next = rebuildRecords(before, now, server);
    if (pin !== null && !sameCreatorPin(knownPin, currentPin())) throw new UserError(RESTORE_CONFLICT);
    const found = rolledBackScope(now, server, isOlderCreatorPin(pin, knownPin) || lost.length > 0);
    const olderMaster = opened !== null && (opened.passwordChanged || isKeySettingsRollback(opened.master, master));
    ensureScopeShown(shown, { ...found, accountKey: found.accountKey || olderMaster });
    const used = opened?.master.account ? [opened.master.account.id, opened.master.pending?.id] : null;
    if (account !== null && used !== null && !used.includes(account.id)) {
      // 控えに今の ID が無くても（パスキーだけのログイン）、開いていた鍵と違えば、再生成の案内を出す。
      next.accountKeys.reverted = { ...next.accountKeys.reverted, account: account.id };
    }
    const undo: (() => void)[] = [];
    try {
      if (accountId !== null && pin !== null) undo.push(resetBrowserCreatorPin(pin));
      // 前の写しを残すと、確認したあとも、失効が消えたとして止まり続ける。
      if (registry !== null) undo.push(resetBrowserCreatorRegistry(registry));
      if (accountId !== null && pending) {
        // 作り直しの途中に戻った。保留の Account Key の一覧は確定のときに作り直すので、前の確定の確認値と写しは使わない。
        undo.push(clearBrowserCreatorTrust(accountId, pending.id));
        const frozenKey = rotationCreatorPinKey(accountId, pending.id);
        const frozen = localStorage.getItem(frozenKey);
        if (frozen !== null) {
          localStorage.removeItem(frozenKey);
          undo.push(() => localStorage.setItem(frozenKey, frozen));
        }
      }
      // Account Key の控えを最後に書く。あいだでタブが閉じても、鍵の設定が食い違ったままなら、また止まってやり直せる。
      undo.push(knownRevisions.reset(next.revisions));
      accountKeys.reset(next.accountKeys);
    } catch {
      // 途中まで書いたものを、前の値に書き戻す。
      for (const restore of undo.reverse()) {
        try {
          restore();
        } catch {
          // 書き戻せないものは残る（ADR 0019 の 7-1）。ほかの控えは続けて書き戻す。
        }
      }
      throw new UserError(RESTORE_NOT_SAVED);
    }
    return { accountKeyId: account?.id ?? null, lost };
  } finally {
    keyring.free();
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
 * PRF の値と Secret Key のバッファは Worker へ移し、移せなかったら 0 で埋める。開けなければ `unopened` の文で
 * 例外。
 */
async function openWithPrf(
  client: KeyringClient,
  prf: Uint8Array,
  secretKeyText: string,
  credentialId: Uint8Array,
  accountKeyId: string,
  wrapped: string,
  unopened: string,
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
      throw new UserError(unopened);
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
 * このメールアドレスで前にログインしたアカウントと、違う `account_id` が返った（ADR 0016 の 3-3 の `changed`）。
 * 同期を始めずにログインを止める。`forgetChangedAccount` で前のアカウントの記録を消すと、ログインし直せる。
 */
export class AccountChangedError extends UserError {
  /** `previousId` は、止めたときにこのメールアドレスと組だった前の `account_id`。 */
  constructor(
    readonly email: string,
    readonly previousId: string,
  ) {
    super(ACCOUNT_CHANGED);
    this.name = "AccountChangedError";
  }
}

export const RECOVERY_OUTCOME_UNKNOWN = "再設定の結果を確認できませんでした。新しいマスターパスワードでログインしてください。";

export class RecoverySignInError extends UserError {
  /** `reason` は、再設定のあとのログインを止めた理由のうち、利用者に伝えるもの。 */
  constructor(readonly reason: string | null = null) {
    super("マスターパスワードを再設定しました。");
  }
}

/** 古い形式のラップが残っていて、設定し直しが要るもの（`VaultSession.resetupNeeded`）。 */
export type ResetupNeeded = { passkey: boolean; recoveryKey: boolean };

export type RecoveryKeyDraft = { id: string; text: string; createdAt: Date };

type RecoveryCredentials = { recoveryKey: string; secretKey: string };

function parseRecoveryKeys(credentials: RecoveryCredentials) {
  const recovery = parse_recovery_key(credentials.recoveryKey);
  if (!recovery) throw new UserError("復旧キーを入力してください（RK- で始まるキー）。");
  const secret = parseSecretKey(credentials.secretKey);
  if (!secret) {
    recovery.fill(0);
    throw new UserError(is_recovery_key_text(credentials.secretKey) ? "これは復旧キーです。" : "Secret Key の形式が正しくありません。");
  }
  if (recovery.every((value, index) => value === secret[index])) {
    recovery.fill(0);
    secret.fill(0);
    throw new UserError("復旧キーと Secret Key に同じ値は使えません。");
  }
  return { recovery, secret };
}

export async function recoveryAuthKey(credentials: RecoveryCredentials): Promise<string> {
  await loadWasm();
  const { recovery, secret } = parseRecoveryKeys(credentials);
  let auth: Uint8Array | undefined;
  try {
    auth = recovery_auth_key(recovery, secret);
    return toBase64Url(auth);
  } finally {
    recovery.fill(0);
    secret.fill(0);
    auth?.fill(0);
  }
}

/**
 * 復旧キーで開く Account Key が、このメールアドレスで前に使ったアカウントの、捨てた Account Key なら断る。
 * 応答に `account_id` が無いので、メールアドレスから引く。控えが無ければ確かめずに進める。
 */
function refuseRetiredRecovery(email: string, material: RecoveryMaterial): void {
  const accountId = pairedAccountId(records(), WEB_MARKERS_KEY, email);
  if (accountId !== null && new KnownAccountKeys(accountId, records()).isRetired(material.account_key_id)) {
    throw new KeySettingsRolledBackError();
  }
}

/** `email` は復旧するアカウントのメールアドレス。鍵を開く前に、捨てた Account Key でないかを控えと照らすのに使う。 */
export async function openRecoveryKey(
  credentials: RecoveryCredentials,
  material: RecoveryMaterial,
  signal: AbortSignal,
  email: string,
): Promise<{ keyring: RemoteKeyring; client: KeyringClient }> {
  refuseRetiredRecovery(email, material);
  await loadWasm();
  const { recovery, secret } = parseRecoveryKeys(credentials);
  let keyring: RemoteKeyring | undefined;
  try {
    signal.throwIfAborted();
    const client = keyringClient();
    keyring = await client.empty();
    await keyring.unlockAccountKeyWithRecovery(recovery, secret, material.recovery_key_id,
      material.account_key_id, material.recovery_wrapped_account_key);
    signal.throwIfAborted();
    return { keyring, client };
  } catch (err) {
    keyring?.free();
    if (signal.aborted || err instanceof WasmLoadError) throw err;
    throw new UserError(RECOVERY_UNOPENED);
  } finally {
    wipeBytes(recovery);
    wipeBytes(secret);
  }
}

/** ログインしたアカウントの、端末の記録の扱い。 */
type ResolvedAccount = {
  /** サーバが返した `account_id`。`GET /account` の無い古いサーバでは `null`。 */
  accountId: string | null;
  /** サーバの今のメールアドレス（古いサーバでは入力した値）。 */
  email: string;
  /** 確認済みの基準の置き場所。 */
  revisionsKey: string;
  recovery?: { at: number; device: string | null };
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

/** アカウントの控えを開く。サーバの鍵の状態を聞く前（同じ番号の控えと照らすため）に呼ぶ。 */
function openRecords(account: ResolvedAccount): { accountKeys: KnownAccountKeys; knownRevisions: KnownRevisions } {
  return {
    accountKeys: new KnownAccountKeys(account.accountId, records()),
    knownRevisions: new KnownRevisions(account.revisionsKey, records()),
  };
}

/**
 * 初回の同期が済んだアカウントを印に残す（ADR 0016 の 3-3）。初回の同期の前にログインが失敗したら残さない
 * （次のログインも、印の無いアカウントとして始める）。
 */
function recordResolved(account: ResolvedAccount): void {
  if (account.accountId !== null) recordAccount(records(), WEB_MARKERS_KEY, account.email, account.accountId);
}

/**
 * 認証のあと、初回の同期より前に `GET /account` を呼び、確認済みの基準をどのアカウントの記録で引くかを
 * 決める（ADR 0016 の 3-3）。前と違うアカウント（`changed`）なら `AccountChangedError`。
 */
async function resolveAccount(api: ApiClient, email: string): Promise<ResolvedAccount> {
  const info: AccountInfo | null = await api.account();
  const storage = records();
  const check = checkAccount(storage, WEB_MARKERS_KEY, email, info, webLegacyRecords(webStorage(), email));
  switch (check.kind) {
    case "legacy":
      return { accountId: null, email, revisionsKey: storageKey(email) };
    case "outdated":
      throw new UserError(SERVER_OUTDATED);
    case "changed":
      throw new AccountChangedError(email, pairedAccountId(storage, WEB_MARKERS_KEY, email)!);
    // 前の版の記録から作り直す・このブラウザで初めてのアカウントは、確かめずに空の基準で始める（ADR 0016 の
    // 3-3。最初の同期で 1 回だけ巻き戻しを見逃しうる）。
    case "rebuild":
    case "newAccount":
    case "known":
    case "first":
      break;
  }
  if (info === null) throw new MalformedResponseError("account");
  const at = info.recovery_used_at;
  return {
    accountId: check.accountId,
    email: info.email,
    revisionsKey: webRevisionsKey(check.accountId),
    recovery: typeof at === "number" && Number.isSafeInteger(at) && at >= 0 && at <= 8_640_000_000_000_000
      ? { at, device: typeof info.recovery_used_device === "string" ? info.recovery_used_device : null }
      : undefined,
  };
}

/**
 * `changed` で止めたアカウントの、このブラウザの記録を消す（［この端末から削除］）。このメールアドレスと止めたときの
 * 前の `account_id`（`previousId`）の組を外し、その ID をほかのメールアドレスで使っていなければ、ID の印と確認済みの
 * 基準も消す（`forgetChangedPair`）。このメールアドレスで保存した Secret Key も消す。消したあとのログインは、
 * 印の無いアカウントとして（`newAccount` か `first`）始まる。途中で失敗したら `failed`。もう一度呼ぶと続きから消す。
 *
 * 止めたあとに、ほかのタブでこのメールアドレスが別のアカウントと組になっていたら（前の記録を消して新しい
 * アカウントでログインし直した）、新しいアカウントの記録と保存は消さない（`stale`）。
 */
export async function forgetChangedAccount(email: string, previousId: string): Promise<"removed" | "stale" | "failed"> {
  let paired: string | null;
  try {
    const store = records();
    paired = pairedAccountId(store, WEB_MARKERS_KEY, email);
    forgetChangedPair(store, WEB_MARKERS_KEY, email, previousId, webRevisionsKey(previousId),
      webAccountKeysKey(previousId));
  } catch {
    return "failed";
  }
  if (paired !== null && paired !== previousId) return "stale";
  // 保存した Secret Key は、保存のロックを取ったあとに組を照らし直してから消す（照らしてから消すまでに、ほかの
  // タブが同じメールアドレスで新しいアカウントにログインして保存したら、その保存は消さない。新しいアカウントの
  // 組は、保存より前の初回の同期のあとに残る）。保存しているのが別のメールアドレスのアカウントなら、そのまま残す。
  const result = await forgetDeviceAccountIf(email, () => {
    const now = pairedAccountId(records(), WEB_MARKERS_KEY, email);
    return now === null || now === previousId;
  });
  return result === "failed" ? "failed" : result === "skipped" ? "stale" : "removed";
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

/**
 * 結果が分からない失敗か（送ったあとの通信の切断、5xx）。トークンを取り替えられなかっただけなら、要求は 401 で
 * 断られていて実行されていないので、含めない（鍵とログインを捨てない）。
 */
function outcomeUnknown(err: unknown): boolean {
  if (err instanceof RefreshUnavailableError) return false;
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
        return "ほかのデバイスでパスワードが変わりました。もう一度入力してください。";
      case "email_taken":
        return "このメールアドレスは使われています。";
      case "invalid_email":
        return "メールアドレスの形式が正しくありません。";
      case "step_up_required":
        return "パスキーで確認できませんでした。";
      case "rotation_pending":
        return ROTATION_PENDING_NOTICE;
      case "account_key_rotation_pending":
        return ACCOUNT_KEY_ROTATION_IN_PROGRESS;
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
  private recoveryEvent: ResolvedAccount["recovery"];
  private recoverySetup: { authKey: string; secretKey: string } | null = null;
  /**
   * サーバが返した `account_id`（ADR 0016 の 3-3）。`GET /account` の無い古いサーバでは `null` で、
   * アカウントの機能（パスワード・メールアドレスの変更、削除）は出さない。
   */
  readonly accountId: string | null;
  private keyring: RemoteKeyring | null;
  /**
   * 進行中の WebUI のペアリング（#277）。ロック・ログアウトで捨てる（使い捨ての秘密鍵と rA は
   * WASM の中でゼロ化される）。
   */
  private webuiPairing: RemoteWebuiPairing | null;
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
  private resetupDismissed = false;
  /** パスキーだけでログインしたセッション（認証の設定を変える操作に、マスターパスワードも求める）。 */
  private readonly passkeyLogin: boolean;
  /**
   * 今の鍵束を PRF で開いた（Master Key を持たない）。第 2 段の自動の切り替えをしない。Account Key を包む
   * 操作の前に、`reauthenticateForWrap` で Master Key を確かめて移すと `false` になる。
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
  /**
   * 見た Account Key の ID の控え。使われなくなった ID（作り直しの確定で置き換わった古い ID、取りやめた
   * 保留の ID）を、サーバが今か保留の鍵として出し直しても受け付けない（ADR 0019、`knownAccountKeys.ts`）。
   */
  private readonly accountKeys: KnownAccountKeys;
  /**
   * 今の鍵束と `master` を確かめたときの、復元の確認の番号（2 つの控えの大きいほう）。控えの番号がこれより
   * 大きければ、ほかのタブが復元を確認しているので、ロックして開き直させる（ADR 0019 の 7-1）。
   */
  private resets: number;
  /** このセッションで復元を確認し、まだ案内を閉じていない。 */
  private restoreConfirmed = false;
  /** 復元の確認で有効に戻った、失効した署名鍵の ID と、その一覧の Account Key（作り直したら、もう使われない）。 */
  private returnedSigners: ReturnedSigners = { accountKeyId: null, lost: [] };
  private rolledBack: RolledBack | null = null;
  /** 届いた署名鍵の一覧が、確かめた一覧より古い（公開鍵ラップの Vault を開けない）。 */
  private creatorRolledBack = false;
  /** 前に失効させた署名鍵が、サーバの一覧で失効になっていない（#401）。 */
  private lostRevocations = false;
  /** 作り直しの確定を送り、まだ結果を確かめていない保留の Account Key の ID。 */
  private finalizingAccountKey: string | null = null;
  /** 作り直しを進めている（このセッションで 1 つずつにする）。 */
  private accountKeyRotating = false;
  private accountKeyStarting = false;
  private startingCreatorPin: CreatorRegistryPin | null = null;
  private creatorRegistrationAuth: string | undefined;
  /** Vault Key を開けた Vault（Worker の鍵束の中身と同じになるように保つ）。 */
  private openVaults = new Set<string>();
  /**
   * Worker の鍵束が今持っている Vault Key の、ラップ済み鍵と鍵の世代（`gateVault` だけが書き換える）。
   * 開いてある鍵を使い回すのは、これと同じラップ済み鍵・世代のときだけ。
   */
  private openedAs = new Map<string, ServerVault>();
  private accountEncryption: AccountEncryptionState | null = null;
  private creatorRegistry: CreatorRegistry | null = null;
  private openedCreator = new Map<string, { snapshot: string; pin: CreatorRegistryPin }>();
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
    accountKeyRotation: null,
    rolledBack: null,
    restored: null,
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
    accountKeys: KnownAccountKeys,
    knownRevisions: KnownRevisions,
    resets: number,
    passkey: PasskeyLock | null = null,
  ) {
    this.accountKeys = accountKeys;
    this.api = api;
    this.currentEmail = account.email;
    this.accountId = account.accountId;
    this.recoveryEvent = account.recovery;
    this.kdf = kdf;
    this.client = client;
    this.stage = stage;
    this.keyring = keyring;
    this.webuiPairing = null;
    this.master = master;
    this.authDigest = authDigest;
    this.passkey = passkey;
    this.passkeyLogin = passkey !== null;
    this.keyringViaPrf = passkey !== null;
    this.knownRevisions = knownRevisions;
    this.resets = Math.max(resets, knownRevisions.resets);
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
   *
   * `confirmRestore` は、利用者がサーバの復元を確認したとき（ADR 0019 の 7-1）に、画面に出した範囲。控えと照らす前に、サーバの今の
   * 鍵を開けて控えを作り直す。そのあとは普通のログインと同じく、作り直した控えと照らす。
   */
  static async login(
    api: ApiClient,
    email: string,
    password: string,
    secretKey: string,
    deviceName = "WebUI",
    client: KeyringClient = keyringClient(),
    secondFactor: SecondFactor = refuseSecondFactor,
    creatorRegistration = false,
    confirmRestore: RestoreScope | null = null,
  ): Promise<VaultSession> {
    const kdf = await api.kdfParams(email);
    const stage = await deriveFirstStage(client, password, secretKey, kdf);
    let session: VaultSession;
    let account!: ResolvedAccount;
    let authKey: string;
    let keyring = null as RemoteKeyring | null;
    try {
      const { encoded, digest } = await takeAuthKey(stage);
      authKey = encoded;
      const result = await api.login(email, encoded, deviceName).catch((err: unknown) => {
        // 復元で、前のマスターパスワードに戻っていることがある。
        if (confirmRestore && err instanceof ApiError && err.status === 401) throw new UserError(RESTORE_WRONG_PASSWORD);
        throw err;
      });
      // パスキーを登録したアカウント：画面でパスキーか復旧コードを求め、トークンを受け取るまで待つ。
      // 導出した鍵は、そのあいだ Worker に置いたまま（パスワードを聞き直さない）。
      if (result.kind === "secondFactor") await secondFactor(result.pending);
      if (!api.signedIn) throw new UserError("ログインをキャンセルしました。");
      try {
        account = await resolveAccount(api, email);
        const { accountKeys, knownRevisions } = openRecords(account);
        let returnedSigners: ReturnedSigners | null = null;
        if (confirmRestore) {
          // パスワードを確かめたのはサーバの申告だが、これが効くのは、控えにもサーバにも Vault の無い版 1（開いて
          // 確かめるものも、守るものも無い）のときだけ。それ以外は、鍵を開けることで確かめる。
          returnedSigners = await confirmServerState(api, stage, account.accountId, accountKeys, knownRevisions, confirmRestore, null, true);
        }
        const state = await readCheckedMasterState(api, accountKeys);
        const { generation, kdf: masterKdf, account: accountKey, pending } = state;
        const master: MasterState = { generation, kdf: masterKdf, account: accountKey, pending };
        keyring = await stage.keyring(masterArgs(masterKdf));
        // 版 2 では、Vault Key を開く前に Account Key を開く（ADR 0017 の 1）。
        await openAccountKey(keyring, master);
        accountKeys.advance(state, { account: true, pending: true });
        session = new VaultSession(api, account, kdf, client, stage, keyring, master, digest, accountKeys, knownRevisions, state.seen.resets);
        session.restoreConfirmed = confirmRestore !== null;
        if (returnedSigners) session.returnedSigners = returnedSigners;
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
      await session.prepareAccountEncryptionKeyOnUnlock(authKey);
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
    if (creatorRegistration) session.creatorRegistrationAuth = authKey;
    return session;
  }

  static async recover(
    api: ApiClient,
    request: {
      email: string;
      password: string;
      secretKey: string;
      ref: RecoveryAttempt;
      material: RecoveryMaterial;
      opened: Awaited<ReturnType<typeof openRecoveryKey>>;
      signal: AbortSignal;
    },
  ): Promise<VaultSession> {
    const { email, password, secretKey, ref, material, opened, signal } = request;
    const { client, keyring } = opened;
    const stage = await deriveFirstStage(client, password, secretKey, material.kdf);
    let candidate: RemoteKeyring | undefined;
    let completed = false;
    try {
      const { encoded, digest } = await takeAuthKey(stage);
      let params = material;
      for (let attempt = 0; ; attempt++) {
        const cost = params.master_kdf_target ?? params.master_kdf_cost;
        if (!cost || !costChecks().master(cost)) throw new UserError(COST_OUT_OF_RANGE);
        const kdf = { ...cost, salt: toBase64Url(generate_master_kdf_salt()) };
        candidate = await stage.keyring(masterArgs(kdf));
        const wrapped = await keyring.wrapAccountKeyFor(candidate);
        signal.throwIfAborted();
        // 鍵を開いてから新しいパスワードを決めるまでに、ほかのタブが作り直したかもしれない。送る前に照らし直す。
        refuseRetiredRecovery(email, material);
        try {
          const result = await completeRecovery(api, {
            ...ref,
            new_auth_key: encoded,
            expected_generation: params.master_key_generation,
            master_kdf: kdf,
            wrapped_account_key: wrapped,
            account_key_id: material.account_key_id,
          }, signal);
          completed = true;
          signal.throwIfAborted();
          api.restoreTokens({ accessToken: result.session.access_token, refreshToken: result.session.refresh_token });
          // 前の版の記録から作り直す・このブラウザで初めてのアカウントは、確かめずに始める。前と違うアカウント
          // （`changed`）は `AccountChangedError` で止める（ADR 0016 の 3-3）。
          const account = await resolveAccount(api, email);
          const { accountKeys, knownRevisions } = openRecords(account);
          const master = await readCheckedMasterState(api, accountKeys);
          if (master.generation !== result.master_key_generation || master.account?.id !== material.account_key_id ||
              master.account.wrapped !== wrapped) throw new UserError(ACCOUNT_KEY_CONFLICT);
          // このラップは、復旧キーのラップの ID のまま作ったもの。サーバが「古い ID ＋ 古いラップ」を返していても
          // 開くので、控えは進めない。
          await openAccountKey(candidate, master);
          const session = new VaultSession(
            api, account, material.kdf, client, null, candidate, master, digest, accountKeys, knownRevisions,
            master.seen.resets,
          );
          await session.sync();
          signal.throwIfAborted();
          recordResolved(account);
          session.recoverySetup = { authKey: encoded, secretKey };
          candidate = undefined;
          return session;
        } catch (err) {
          if (!completed && attempt === 0 && err instanceof ApiError &&
              (err.code === "kdf_target_changed" || err.code === "master_key_changed")) {
            candidate?.free();
            candidate = undefined;
            params = { ...material, ...await recoveryParams(api, ref, signal) };
            continue;
          }
          // 再設定は済んだ。前と違うアカウントなら、その理由のまま返す（画面が［この端末から削除］を出す）。
          if (completed) {
            if (err instanceof AccountChangedError) throw err;
            throw new RecoverySignInError(err instanceof KeySettingsRolledBackError ? err.message : null);
          }
          if (!(err instanceof ApiError) || err.status >= 500) throw new UserError(RECOVERY_OUTCOME_UNKNOWN);
          throw err;
        }
      }
    } finally {
      stage.free();
      if (candidate) {
        candidate.free();
        if (completed && api.signedIn) await api.logout(AbortSignal.timeout(5_000)).catch(() => undefined);
      }
    }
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
      // 鍵を開く前に、捨てた Account Key でないかを控えと照らす。「古い ID ＋ 古いラップ」の組は開くので、
      // 開けても控えは進めない。
      account = await resolveAccount(api, result.email);
      const { accountKeys, knownRevisions } = openRecords(account);
      const state = await readCheckedMasterState(api, accountKeys);
      if (accountKeys.isRetired(result.prf_account_key_id)) throw new KeySettingsRolledBackError();
      // PRF で開く Account Key が、アカウントの今の Account Key か。
      if (state.account === null || state.account.id !== result.prf_account_key_id) {
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
      keyring = await openWithPrf(
        client,
        prf,
        secretKey,
        assertion.rawId,
        result.prf_account_key_id,
        result.prf_wrapped_account_key,
        saved === null ? PRF_LOGIN_UNOPENED_ENTERED : PRF_LOGIN_UNOPENED,
      );
      const master: MasterState = { generation: state.generation, kdf: state.kdf, account: state.account };
      const lock: PasskeyLock = {
        id: result.passkey_id,
        credentialId: assertion.rawId,
        rpId: rpIdOf(options),
        accountKeyId: result.prf_account_key_id,
        wrapped: result.prf_wrapped_account_key,
      };
      session = new VaultSession(
        api, account, result.kdf, client, null, keyring, master, null, accountKeys, knownRevisions, state.seen.resets, lock,
      );
    } catch (err) {
      wipeBytes(prf);
      keyring?.free();
      await api.logout().catch(() => undefined);
      // 復元の確認は、このアカウントのマスターパスワードで行う。入力していないので、メールアドレスを添える。
      throw err instanceof KeySettingsRolledBackError ? new KeySettingsRolledBackError(result.email) : err;
    }
    try {
      await session.sync();
      // 初回の同期を終えられなかった（同期のあいだに鍵の設定が変わり、ロックした）なら、ログインを失敗にする。
      if (session.locked) throw new UserError(KEY_SETTINGS_CHANGED);
      await session.prepareAccountEncryptionKeyOnUnlock();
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
    return this.passkey !== null && !this.master.pending;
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

  /** そのパスキーのロック解除が古い形式のラップで、設定し直しが要るか（ADR 0017 の 1）。 */
  passkeyNeedsResetup(passkey: PasskeyInfo): boolean {
    return passkey.prf_enabled === true && passkey.prf_wrap_format === null;
  }

  /** 古い形式のラップが残っていて、設定し直しが要るもの。状態を取れなかったものは `false` にする。 */
  async resetupNeeded(signal?: AbortSignal): Promise<ResetupNeeded> {
    if (this.master.account === null || this.accountId === null) return { passkey: false, recoveryKey: false };
    const [passkeys, recovery] = await Promise.allSettled([
      this.api.passkeys(),
      recoveryKeyStatus(this.api, signal),
    ]);
    return {
      passkey: passkeys.status === "fulfilled" && passkeys.value.some((p) => this.passkeyNeedsResetup(p)),
      recoveryKey: recovery.status === "fulfilled" && recoveryKeyNeedsResetup(recovery.value),
    };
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
    let checked: { resets: number; superseded: boolean };
    try {
      // 手で入れた Secret Key を、保存したものより先に使う（保存したものが古いとき）。
      const secret = secretKey ?? savedSecretKey(this.currentEmail);
      if (secret === null) throw new UserError("Secret Key を入力してください。");
      // 鍵を開く前に、サーバの今の状態を確かめる。
      const known = this.readResets();
      const state = await this.readMaster();
      checked = this.checkedResets(known, state);
      if (!checked.superseded && isKeySettingsRollback(this.master, state)) throw new KeySettingsRolledBackError();
      // ロックのあいだに Account Key が作り直された・作り直しが始まった（どちらも PRF のラップは消えている。
      // 作り直しのあいだは、保留の Account Key で切り替えた Vault を PRF の鍵束では開けない。ADR 0019 の 5）。
      if (state.account === null || state.account.id !== lock.accountKeyId || state.pending) {
        if (this.passkey === lock) this.passkey = null;
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
      keyring = await openWithPrf(
        this.client, prf, secret, lock.credentialId, lock.accountKeyId, lock.wrapped, PRF_UNOPENED,
      );
      master = { generation: state.generation, kdf: state.kdf, account: state.account };
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
    } catch (err) {
      wipeBytes(prf);
      keyring?.free();
      throw err;
    }
    this.keyring = keyring;
    this.keyringViaPrf = true;
    // 復元で、マスターパスワードも戻っていることがある。次に入力したときに、今のラップで確かめ直す。
    if (checked.superseded) this.authDigest = null;
    this.resets = checked.resets;
    this.master = master;
    this.lockReason = null;
    this.emit();
    await this.sync();
    await this.prepareAccountEncryptionKeyOnUnlock();
  }

  /**
   * パスワードの確かめ（ロック解除・本人の確かめ）。ログインのときの Auth Key のダイジェストと比べる。
   * パスキーだけでログインしたセッション（ダイジェストを持たない）では、入力から作った Master Key で、
   * Master Key で包んだ Account Key を開けたら正しいとし、ダイジェストを覚える（ADR 0017 の 5）。
   */
  private async matchesPassword(stage: RemoteFirstStage, digest: string): Promise<boolean> {
    if (this.authDigest !== null) return digest === this.authDigest;
    const state = await this.readMaster();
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
    this.accountKeys.advance(state, { account: true, pending: false });
    this.authDigest = digest;
    return true;
  }

  /**
   * このパスキーでロック解除できるようにする（ADR 0017 の 2-1）。`allowCredentials` を空にした `get()` を
   * PRF の入力付きで呼び、返った PRF の値と Secret Key で Account Key を包み、開き直して確かめてから送る。
   * PRF の値が返らなければ送らない（`PRF_NOT_RETURNED`）。`secretKey` は保存していない端末で入力したもの、
   * `authKey` はパスキーだけでログインしたセッションで要る Auth Key（`reauthenticateForWrap` で作る）。
   * すでに有効なパスキーで呼ぶと、ラップを置き換える（古い形式のラップの設定し直し）。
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
      {
        challenge_id,
        assertion: assertion.body,
        prf_wrapped_account_key: wrapped,
        wrap_format: WRAP_FORMAT,
        account_key_id: accountKeyId,
      },
      authKey,
    );
    // このセッションのロック解除にも、置き換えたラップを使う。
    if (this.passkey?.id === passkeyId) this.passkey = { ...this.passkey, accountKeyId, wrapped };
  }

  /** 版 2 のアカウントだけが復旧キーを作成できる。 */
  get recoveryKeyAvailable(): boolean {
    return this.accountId !== null && this.master.account !== null && this.master.pending === null;
  }

  get hasRecoverySetup(): boolean {
    return this.recoverySetup !== null;
  }

  discardRecoverySetup(): void {
    this.recoverySetup = null;
  }

  async prepareRecoveryKey(
    expectedId: string | null,
    entered: { password: string; secretKey: string } | null,
    signal: AbortSignal,
  ): Promise<RecoveryKeyDraft> {
    this.ensureAccountOperation();
    const accountId = this.master.account?.id;
    if (!accountId || this.master.pending) throw new UserError(ACCOUNT_KEY_ROTATION_IN_PROGRESS);
    const epoch = this.epoch;
    const recovered = this.recoverySetup;
    const secretText = entered?.secretKey ?? recovered?.secretKey;
    const authKey = entered ? await this.reauthenticateForWrap(entered.password, entered.secretKey) : recovered?.authKey;
    if (!secretText || !authKey) throw new UserError("マスターパスワードと Secret Key を入力してください。");
    this.discardRecoverySetup();
    signal.throwIfAborted();
    if (epoch !== this.epoch) throw new UserError("ロックされています。");
    const keyring = this.requireKeyring();
    if (await keyring.accountKeyId() !== accountId) throw new UserError(ACCOUNT_KEY_CONFLICT);
    const secret = parseSecretKey(secretText);
    if (!secret) throw new UserError("Secret Key の形式が正しくありません。");
    let recovery: Uint8Array | undefined;
    let auth: Uint8Array | undefined;
    try {
      recovery = generate_recovery_key();
      const id = generate_key_id();
      const text = format_recovery_key(recovery);
      auth = recovery_auth_key(recovery, secret);
      const encoded = toBase64Url(auth);
      auth.fill(0);
      const wrapped = await keyring.wrapAccountKeyWithRecovery(recovery, secret, id);
      await withStepUp(this.api, () => {
        signal.throwIfAborted();
        if (epoch !== this.epoch) throw new UserError("ロックされています。");
        return stageRecoveryKey(this.api, {
          current_auth_key: authKey,
          expected_recovery_key_id: expectedId,
          recovery_key_id: id,
          recovery_wrapped_account_key: wrapped,
          wrap_format: WRAP_FORMAT,
          account_key_id: accountId,
          recovery_auth_key: encoded,
        }, signal);
      });
      return { id, text, createdAt: new Date() };
    } finally {
      wipeBytes(recovery);
      wipeBytes(secret);
      wipeBytes(auth);
    }
  }

  takeRecoveryNotice(): string | null {
    const event = this.recoveryEvent;
    this.recoveryEvent = undefined;
    if (!event || !this.accountId) return null;
    const key = "serk.recoveryNotice." + this.accountId;
    try {
      const storage = records();
      if (Number(storage.getItem(key) ?? -1) >= event.at) return null;
      storage.setItem(key, String(event.at));
    } catch {
      // 保存できないブラウザでも通知する。
    }
    const device = event.device ? ` ${event.device} から` : "";
    return `${new Date(event.at).toLocaleString("ja-JP")} に${device}、復旧キーでマスターパスワードが再設定されました。`;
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
      accountKeyRotation: this.accountKeyRotationSnapshot(),
      rolledBack: this.keyring === null ? null : this.rolledBack,
      restored: this.restoredSnapshot(),
      vaults: [...this.vaults.values()].sort((a, b) => compare(a.meta?.name ?? a.id, b.meta?.name ?? b.id)),
      items: [...this.items.values()].sort((a, b) => compare(a.payload?.title ?? "", b.payload?.title ?? "")),
    };
    for (const l of this.listeners) l();
  }

  get locked(): boolean {
    return this.keyring === null;
  }

  // ---- サーバの復元の確認（ADR 0019 の 7-1、#339） ----

  private restoredSnapshot(): Restored | null {
    if (this.keyring === null) return null;
    const { account, vaults } = this.accountKeys.reverted;
    const reverted = [...this.vaults.values()].filter((v) => v.server.key_epoch <= (vaults[v.id] ?? 0)).map((v) => v.id);
    const accountKey = account !== null && account === this.master.account?.id;
    if (!this.restoreConfirmed && !accountKey && reverted.length === 0) return null;
    // 確認のあとに失効し直した（CLI で一覧を戻した）ものは数えない。
    const { accountKeyId, lost } = this.returnedSigners;
    const signers = this.restoreConfirmed && accountKeyId === this.master.account?.id ? stillValid(lost, this.creatorRegistry).length : 0;
    return { confirmed: this.restoreConfirmed, accountKey, vaults: reverted.sort(), ...(signers > 0 && { signers }) };
  }

  /** 復元を確認したあとの、マスターパスワードの案内を閉じる（鍵の作り直しの案内は、作り直すまで残る）。 */
  dismissRestoreNotice(): void {
    this.restoreConfirmed = false;
    this.emit();
  }

  /** 控えを読み直し、復元の確認の番号を返す。 */
  private readResets(): number {
    this.knownRevisions.refresh();
    return Math.max(this.knownRevisions.resets, this.accountKeys.snapshot().resets);
  }

  /** ロック解除で読んだ状態の番号と、ロックのあとに復元が確認されたか（前の `master` と比べない）。 */
  private checkedResets(known: number, state: CheckedMasterState): { resets: number; superseded: boolean } {
    const resets = Math.max(known, state.seen.resets);
    return { resets, superseded: resets > this.resets };
  }

  /**
   * ほかのタブが復元を確認していたら、前の控えで開いた鍵を捨ててロックし、`true` を返す。鍵を使う前と、ほかの
   * タブが localStorage を書いたとき（画面の `storage` イベント）に呼ぶ。
   */
  lockIfRestoredElsewhere(): boolean {
    if (this.keyring === null || this.readResets() <= this.resets) return false;
    this.lock(RESTORED_IN_OTHER_TAB);
    return true;
  }

  /**
   * 利用者がサーバの復元を確認した。マスターパスワードでサーバの今の鍵を開けて控えを作り直し、ロックを解除し直す。
   * ロック中でも、開いているとき（一部の Vault かアイテムだけが止まっている）でも呼べる。控えを書くまでに失敗したら、
   * 控えもこのセッションの状態も変えない。`shown`（確認の画面に出した範囲）より重い巻き戻しが見つかったら、
   * `RestoreScopeError`。
   */
  async confirmServerRestore(password: string, secretKey: string, shown: RestoreScope): Promise<void> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    if (this.client.broken) {
      if (this.keyring !== null) this.lock();
      this.client = keyringClient();
    }
    const epoch = this.epoch;
    const stage = await deriveFirstStage(this.client, password, secretKey, this.kdf);
    let digest: string;
    let confirmed: ReturnedSigners;
    try {
      ({ digest } = await takeAuthKey(stage));
      confirmed = await confirmServerState(
        this.api, stage, this.accountId, this.accountKeys, this.knownRevisions, shown,
        { master: this.master, passwordChanged: this.authDigest !== null && digest !== this.authDigest },
        digest === this.authDigest,
        () => {
          if (epoch !== this.epoch || this.loggedOut) throw new UserError("サーバの復元の確認をキャンセルしました。");
        },
      );
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    } finally {
      stage.free();
    }
    // サーバの鍵を開けたパスワードなので、このあとの確かめはこれと比べる。
    this.authDigest = digest;
    this.restoreConfirmed = true;
    // 前の確認で写しを替えたので、そのとき有効に戻ったものは、もう `lost` に出ない。同じ鍵の一覧なら、足して残す。
    const before = confirmed.accountKeyId === this.returnedSigners.accountKeyId ? this.returnedSigners.lost : [];
    this.returnedSigners = { ...confirmed, lost: [...new Set([...before, ...confirmed.lost])] };
    this.lock();
    await this.unlock(password, secretKey);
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
      if (epoch !== this.epoch || !keyring || this.lockIfRestoredElsewhere()) return false;
      let apply: Prepared;
      try {
        apply = await prepare(keyring);
      } catch (err) {
        // ロックで鍵束を捨てたので、Worker での処理が失敗した。
        if (epoch !== this.epoch) return false;
        throw err;
      }
      if (epoch !== this.epoch || this.keyring !== keyring || this.lockIfRestoredElsewhere()) return false;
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
    this.discardRecoverySetup();
    this.lockReason = reason;
    this.creatorRegistrationAuth = undefined;
    this.kdfNotice = null;
    this.epoch += 1;
    // ペアリングの途中の状態（使い捨ての秘密鍵と rA）も捨てる。
    this.webuiPairing?.clear();
    this.webuiPairing = null;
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
    this.accountEncryption = null;
    this.creatorRegistry = null;
    this.openedCreator.clear();
    this.rolledBack = null;
    this.creatorRolledBack = false;
    this.lostRevocations = false;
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

  /**
   * `reauthenticate` と同じ確かめをし、Account Key を包み直せる鍵束にする（PRF と復旧キーのラップを作る前、
   * パスワードの変更の前）。パスキーの PRF で開いた鍵束では、導出した Master Key でサーバの Account Key の
   * ラップを開き、鍵束の鍵と同じことを確かめて移す。
   */
  async reauthenticateForWrap(password: string, secretKey: string): Promise<string> {
    if (this.loggedOut) throw new UserError("ログアウトしました。");
    return this.keyringViaPrf
      ? this.reauthenticateIntoMaster(password, secretKey)
      : this.reauthenticate(password, secretKey);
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

  async prepareLocalPairing(replace = false): Promise<{ code: string; sealed: string }> {
    const { keyring, accountId, accountKeyId } = this.localTransferAccount();
    const origin = window.location.origin;
    const replacement = readLocalPairingReplacement(accountId, accountKeyId);
    let sealed = replacement;
    if (sealed === null && !replace) {
      sealed = (await this.currentLocalPairing(keyring, accountId, accountKeyId)) ?? readLocalPairingDraft(accountId, accountKeyId);
    }
    if (sealed === null && !replace) {
      const legacyDraft = legacyLocalPairing(accountId, true);
      if (legacyDraft && await keyring.checkLocalPairingEnvelope(origin, accountId, legacyDraft)) {
        sealed = legacyDraft;
      }
    }
    const draft = sealed === null
      ? await keyring.prepareLocalPairing(origin, accountId)
      : { code: await keyring.resumeLocalPairing(origin, accountId, sealed), sealed };
    if (keyring !== this.keyring) throw new UserError("登録中にロックされました。");
    if (replace || replacement) {
      saveLocalPairingReplacement(accountId, accountKeyId, draft.sealed);
    } else {
      saveLocalPairingDraft(accountId, accountKeyId, draft.sealed);
      clearLegacyLocalPairing(accountId, true);
    }
    return draft;
  }

  async saveLocalPairing(sealed: string, receipt: string): Promise<void> {
    const { keyring, accountId, accountKeyId } = this.localTransferAccount();
    await keyring.verifyLocalPairing(window.location.origin, accountId, sealed, receipt.trim());
    if (keyring !== this.keyring) throw new UserError("登録中にロックされました。");
    saveLocalPairing(accountId, accountKeyId, sealed);
  }

  // ---- WebUI と Windows サービスのペアリング（#277） ----

  /**
   * ペアリングを始め、サービスへ送る C（約束の値）を base64url で返す。`servicePublic` は URL の
   * `#` の後ろで受け取ったサービスの公開鍵 B。状態は WASM（Worker）の中にだけ置き、K は外に出さない。
   */
  async beginWebuiPairing(requestId: string, servicePublic: Uint8Array, replace: boolean): Promise<string> {
    const { keyring, accountId } = this.localTransferAccount();
    const epoch = this.epoch;
    this.clearWebuiPairing();
    const pairing = await this.client.webuiPairing(requestId, window.location.origin, accountId, servicePublic, replace);
    if (epoch !== this.epoch || keyring !== this.keyring) {
      pairing.clear();
      throw new UserError("登録中にロックされました。");
    }
    this.webuiPairing = pairing;
    try {
      return toBase64Url(await pairing.commit());
    } catch (err) {
      this.clearWebuiPairing();
      throw err;
    }
  }

  /**
   * サービスの返事を読み、A・rA・確認コードと、K を Account Key で封じた値を返す。ペアリングの
   * 状態は使い切る（成否によらず）。
   */
  async respondWebuiPairing(reply: unknown): Promise<{ code: string; browserPublic: string; browserRandom: string; sealed: string }> {
    const pairing = this.webuiPairing;
    if (!pairing) throw new UserError("ペアリングの状態がありません。");
    const { keyring, accountKeyId } = this.localTransferAccount();
    const epoch = this.epoch;
    this.webuiPairing = null;
    const response = await pairing.respond(keyring, JSON.stringify(reply));
    if (epoch !== this.epoch || keyring !== this.keyring || this.master.account?.id !== accountKeyId) {
      throw new UserError("登録中にロックされました。");
    }
    return {
      code: response.code,
      browserPublic: toBase64Url(response.browser_public),
      browserRandom: toBase64Url(response.browser_random),
      sealed: response.sealed,
    };
  }

  /** 進行中のペアリングの状態を捨てる（取りやめ・ページを離れるとき）。 */
  clearWebuiPairing(): void {
    this.webuiPairing?.clear();
    this.webuiPairing = null;
  }

  private async currentLocalPairing(keyring: RemoteKeyring, accountId: string, accountKeyId: string): Promise<string | null> {
    const current = readLocalPairing(accountId, accountKeyId);
    if (current) return current;
    // 旧形式の封印は、現行 Account Key で開けた場合だけその ID の保存先へ移す。
    const legacy = legacyLocalPairing(accountId);
    if (!legacy || !(await keyring.checkLocalPairingEnvelope(window.location.origin, accountId, legacy))) return null;
    if (keyring !== this.keyring || this.master.account?.id !== accountKeyId) {
      throw new UserError(KEY_SETTINGS_CHANGED);
    }
    saveLocalPairing(accountId, accountKeyId, legacy);
    clearLegacyLocalPairing(accountId);
    return legacy;
  }

  private localTransferAccount(): { keyring: RemoteKeyring; accountId: string; accountKeyId: string } {
    this.ensureAccountOperation();
    const accountKeyId = this.master.account?.id;
    if (!this.accountId || !accountKeyId || this.master.pending) {
      throw new UserError("鍵階層をバージョン 2 にして、アカウントの鍵の再生成を完了してください。");
    }
    return { keyring: this.requireKeyring(), accountId: this.accountId, accountKeyId };
  }

  private async localTransferContext(subject: LocalTransferSubject): Promise<{
    keyring: RemoteKeyring;
    expected: LocalTransferScope;
    sealed: string;
  }> {
    const { keyring, accountId, accountKeyId } = this.localTransferAccount();
    const sealed = await this.currentLocalPairing(keyring, accountId, accountKeyId);
    if (!sealed) throw new UserError("このブラウザを Windows サービスに登録してください。");
    const expected = { origin: window.location.origin, account_id: accountId, account_key_id: accountKeyId, subject };
    return { keyring, expected, sealed };
  }

  private async inspectLocalVaultTransfer(offer: LocalTransferOffer): Promise<{
    keyring: RemoteKeyring;
    expected: LocalTransferScope;
    sealed: string;
    vaultName: string;
    vault: ServerVault;
    extension: boolean | null;
  }> {
    const requested = offer.request.scope.subject;
    if (requested.purpose !== "vault_key" && requested.purpose !== "created_vault_key") {
      throw new UserError("Vault の鍵を保存する要求が必要です。");
    }
    const entry = this.vaults.get(requested.vault_id);
    if (!entry?.meta) throw new UserError("指定した Vault のロックを解除してください。");
    const vault = entry.server;
    // 要求の値ではなく、手元の Vault の行から組み立てて照らす。拡張に出せるかだけは、サービスの答えを使う
    // （要求の全体は、ペアリング鍵で認証してから画面に出す）。
    const subject = requested.purpose === "created_vault_key"
      ? await createdVaultSubject(vault, requested.extension)
      : { purpose: "vault_key" as const, vault_id: vault.id, generation: vault.generation, key_epoch: vault.key_epoch };
    if (subject === null) throw new UserError("この Vault の鍵は WebUI から保存できません。");
    const { keyring, expected, sealed } = await this.localTransferContext(subject);
    if (vault.account_key_id !== expected.account_key_id
        || (subject.purpose === "vault_key"
          && (vault.key_wrap_kind === "hpke" || !vault.wrapped_key.startsWith("v1:xchacha20poly1305:")))) {
      throw new UserError("この Vault の鍵は WebUI から保存できません。");
    }
    if ((await this.useVault(vault.id)) !== keyring) throw new UserError("登録中にロックの状態か Vault が変更されました。");
    await keyring.verifyLocalOffer(JSON.stringify(offer), JSON.stringify(expected), sealed);
    if (keyring !== this.keyring || this.vaults.get(vault.id)?.server !== vault) throw new UserError("登録中にロックの状態か Vault が変更されました。");
    const extension = subject.purpose === "created_vault_key" ? subject.extension : null;
    return { keyring, expected, sealed, vaultName: entry.meta.name, vault, extension };
  }

  /** `extension` は、預けた鍵をブラウザ拡張に出せるか（対称ラップの Vault では `null`）。 */
  async localVaultOffer(
    id: string,
  ): Promise<{ offer: LocalTransferOffer; vaultId: string; vaultName: string; extension: boolean | null }> {
    if (!/^[A-Za-z0-9_-]{22}$/.test(id)) throw new UserError("鍵の保存の要求が不正です。");
    await this.sync();
    if (this.getSnapshot().syncFailed) throw new UserError("同期に失敗しました。");
    const offer = await this.api.request<LocalTransferOffer>("GET", `/local-transfer/${id}`);
    if (offer.request.request_id !== id) throw new UserError("鍵の保存の要求が一致しません。");
    const { vault, vaultName, extension } = await this.inspectLocalVaultTransfer(offer);
    return { offer, vaultId: vault.id, vaultName, extension };
  }

  async submitLocalVault(offer: LocalTransferOffer): Promise<void> {
    await this.sync();
    if (this.getSnapshot().syncFailed) throw new UserError("同期に失敗しました。");
    const { keyring, expected, sealed, vault: inspected } = await this.inspectLocalVaultTransfer(offer);
    const reply = expected.subject.purpose === "created_vault_key"
      ? await this.sealCreatedVault(keyring, offer, expected, sealed, inspected)
      : await keyring.sealLocalVault(JSON.stringify(offer), JSON.stringify(expected), sealed, inspected.wrapped_key);
    if (keyring !== this.keyring) throw new UserError("登録中にロックの状態か Vault が変更されました。");
    const vault = this.vaults.get(inspected.id)?.server;
    if (!vault || vault.generation !== inspected.generation || vault.key_epoch !== inspected.key_epoch
        || vault.wrapped_key !== inspected.wrapped_key) {
      throw new UserError("鍵の保存中に Vault の鍵が変更されました。");
    }
    const id = encodeURIComponent(offer.request.request_id);
    await this.api.request<void>("POST", `/local-transfer/${id}/reply`, { body: JSON.parse(reply) as unknown });
  }

  /** サーバの今の署名鍵一覧を確かめてから、公開鍵ラップの Vault の鍵を封じる。 */
  private async sealCreatedVault(
    keyring: RemoteKeyring, offer: LocalTransferOffer, expected: LocalTransferScope, sealed: string, vault: ServerVault,
  ): Promise<string> {
    const pin = await this.verifiedCreatorCheckpoint();
    const registry = await this.api.creatorRegistry();
    const recipient = publicVaultRecipient(vault, this.accountId, this.accountEncryption);
    if (!registry || !recipient) throw new UserError("この Vault の鍵は WebUI から保存できません。");
    if (await this.losesRevocations(keyring, registry)) throw new UserError(LOST_REVOCATIONS);
    if (keyring !== this.keyring) throw new UserError("登録中にロックの状態か Vault が変更されました。");
    return keyring.sealLocalCreatedVault(
      JSON.stringify(offer), JSON.stringify(expected), sealed, vault.wrapped_key, recipient.key, registry, pin,
    );
  }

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
    let next: RemoteFirstStage | null = null;
    try {
      const currentAuthKey = await this.reauthenticateForWrap(currentPassword, secretKey);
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
          const state = await this.readMaster();
          if (epoch !== this.epoch) throw cancelled();
          if (state.generation !== this.master.generation) {
            if (round + 1 >= PASSWORD_CHANGE_ROUNDS) throw new UserError("ほかのデバイスの変更と重なりました。もう一度お試しください。");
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
            if (round + 1 >= PASSWORD_CHANGE_ROUNDS) throw new UserError("ほかのデバイスの変更と重なりました。もう一度お試しください。");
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
              current_auth_key: currentAuthKey,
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
              current_auth_key: currentAuthKey,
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
            await this.exclusive(epoch, async (keyring) => {
              adopted = true;
              await keyring.adoptMaster(target);
              return () => undefined;
            });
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
    forgetAccount(records(), WEB_MARKERS_KEY, accountId, webRevisionsKey(accountId),
      webAccountKeysKey(accountId));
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
    let authKey: string;
    let digest: string;
    let checked: { resets: number; superseded: boolean };
    try {
      ({ encoded: authKey, digest } = await takeAuthKey(stage));
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
      const known = this.readResets();
      // ロックのあとに復元が確認されていれば、マスターパスワードも戻っていることがあるので、前の値と比べず、
      // サーバの今の Account Key を開けることで確かめる（下）。
      const restored = known > this.resets;
      if (!restored && !(await this.matchesPassword(stage, digest))) throw new UserError(WRONG_CREDENTIALS);
      const state = await this.readMaster();
      checked = this.checkedResets(known, state);
      if (checked.superseded && state.account === null && digest !== this.authDigest) {
        // 版 1 には、パスワードを確かめるラップが無い。
        throw new UserError(RELOGIN_AFTER_RESTORE);
      }
      // 版 2 から版 1 への巻き戻し・Account Key の ID の変更・世代の巻き戻しは受け付けない（CLI の
      // `reconcile` と同じ。古いラップで古い Master Key の Vault を開かせない）。復元が確認されていれば、
      // 前の状態とは比べず、作り直した控えとだけ照らす（`readMaster`）。
      if (!checked.superseded && isKeySettingsRollback(this.master, state)) throw new KeySettingsRolledBackError();
      // ロックの前に確かめたコストより低い第 2 段は受け付けない（目標は上がるだけ）。
      if (!checked.superseded && this.master.kdf !== null && (state.kdf === null || !atLeast(state.kdf, this.master.kdf))) {
        throw new UserError(COST_LOWERED);
      }
      master = { generation: state.generation, kdf: state.kdf, account: state.account, pending: state.pending };
      keyring = await stage.keyring(masterArgs(master.kdf));
      // 版 2 では、今の世代の Master Key で包んだ Account Key を開く（ADR 0017 の 5）。
      try {
        await openAccountKey(keyring, master);
      } catch (err) {
        if (checked.superseded && err instanceof UserError) throw new UserError(RESTORE_WRONG_PASSWORD);
        throw err;
      }
      this.accountKeys.advance(state, { account: true, pending: true });
      if (cancelled()) throw new UserError("ロック解除をキャンセルしました。");
    } catch (err) {
      keyring?.free();
      stage.free();
      throw err;
    }
    this.stage = stage;
    this.keyring = keyring;
    this.keyringViaPrf = false;
    if (checked.superseded) this.authDigest = digest;
    else this.accountKeys.retireInSession(this.master, master);
    this.resets = checked.resets;
    this.master = master;
    this.lockReason = null;
    this.emit();
    try {
      await this.sync();
      await this.upgradeMasterKdf();
      await this.prepareAccountEncryptionKeyOnUnlock(authKey);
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

  /** 設定し直しの案内を、このセッションのあいだ閉じる（設定の画面の各行には出し続ける）。 */
  dismissResetupNotice(): void {
    this.resetupDismissed = true;
  }

  get resetupNoticeDismissed(): boolean {
    return this.resetupDismissed;
  }

  private async prepareAccountEncryptionKeyOnUnlock(authKey?: string): Promise<void> {
    // 古いサーバや step-up が切れたセッションでも、既存の Vault は開ける。
    // 公開鍵が必要なセットアップでは、失敗を利用者に返す。
    if (this.accountId && this.master.account && !this.master.pending && this.keyring) {
      await this.prepareAccountEncryptionKey(authKey).catch(() => undefined);
    }
  }

  async prepareAccountEncryptionKey(authKey?: string): Promise<AccountEncryptionKey> {
    const keyring = this.requireKeyring();
    const accountId = this.accountId;
    const accountKeyId = this.master.account?.id;
    const epoch = this.epoch;
    const ensureCurrent = () => {
      if (epoch !== this.epoch || this.keyring !== keyring || this.master.account?.id !== accountKeyId || this.master.pending) {
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
    };
    if (!accountId || !accountKeyId) throw new UserError(KEY_SETTINGS_CHANGED);
    ensureCurrent();

    let state = await this.api.accountEncryptionKey();
    ensureCurrent();
    const validateIdentity = () => {
      if (state.account_id !== accountId
          || (state.key && state.key.account_key_id !== accountKeyId)
          || (this.accountEncryption && state.last_generation < this.accountEncryption.last_generation)) {
        throw new UserError(KEY_SETTINGS_CHANGED);
      }
    };
    validateIdentity();
    if (state.key === null) {
      const generation = state.last_generation + 1;
      if (!Number.isSafeInteger(generation)) throw new UserError(KEY_SETTINGS_CHANGED);
      const proposed = await keyring.createAccountEncryptionKey(accountId, accountKeyId, generation);
      ensureCurrent();
      try {
        state = await this.api.putAccountEncryptionKey(proposed, authKey);
        if (state.key?.key_id !== proposed.key_id || state.last_generation !== generation) {
          throw new UserError(KEY_SETTINGS_CHANGED);
        }
      } catch (err) {
        if (!(err instanceof ApiError) || err.status !== 409 || err.code !== "account_encryption_key_exists") throw err;
        state = await this.api.accountEncryptionKey();
        if (state.last_generation !== generation) throw new UserError(KEY_SETTINGS_CHANGED);
      }
      ensureCurrent();
      validateIdentity();
    }
    if (!state.key || !(await keyring.verifyAccountEncryptionKey(accountId, state.key))) {
      throw new UserError("アカウントの公開鍵を確認できません。");
    }
    ensureCurrent();
    validateIdentity();
    this.accountEncryption = state;
    return state.key;
  }

  get acceptsCreatorCheckpoint(): boolean {
    return this.accountId !== null && this.master.account !== null;
  }

  async importCreatorCheckpoint(contents: string): Promise<void> {
    const pin = contents.length <= 4096 ? parseCreatorPin(contents) : null;
    const current = this.master.account?.id;
    if (!pin || pin.account_id !== this.accountId || pin.account_key_id !== current) {
      throw new UserError("署名鍵のチェックポイントが、このアカウントと一致しません。");
    }
    const existing = browserCreatorPin(pin.account_id, pin.account_key_id);
    if (existing && (existing.version > pin.version || (existing.version === pin.version && !sameCreatorPin(existing, pin)))) {
      throw new UserError("署名鍵のチェックポイントを更新できません。");
    }
    // 確認値には一覧の中身が無い。写しがあれば、サーバの一覧で確かめてから進める。取れなければ、写しを残した
    // まま進め、次の同期で比べる。
    if (browserCreatorRegistry(pin.account_id, pin.account_key_id)) {
      const keyring = this.requireKeyring();
      const registry = await this.api.creatorRegistry().catch(() => null);
      const verified = registry && await keyring.verifyCreatorRegistry(pin.account_id, registry, pin);
      if (verified && await this.losesRevocations(keyring, registry)) throw new UserError(LOST_REVOCATIONS);
      if (keyring !== this.keyring) throw new UserError(KEY_SETTINGS_CHANGED);
    }
    if (!saveBrowserCreatorPin(pin)) throw new UserError("署名鍵のチェックポイントを更新できません。");
    await this.refreshCreatorVaults();
  }

  /**
   * MAC を確かめた `registry` で、このブラウザで前に確かめた失効が消えているか。写しが無ければ `false`（版と
   * ダイジェストだけで比べる）。一覧を受け入れて確認値を進める前に、どの経路でも通す（#401）。比べるのを待つ
   * あいだに、ほかのタブが写しを替えたら、比べ直す。
   */
  private async losesRevocations(keyring: RemoteKeyring, registry: CreatorRegistry): Promise<boolean> {
    const read = () => browserCreatorRegistry(registry.account_id, registry.account_key_id);
    for (let copy = read(); copy !== null; ) {
      if ((await keyring.lostCreatorRevocations(registry.account_id, copy, registry)).length > 0) return true;
      const now = read();
      if (JSON.stringify(now) === JSON.stringify(copy)) return false;
      copy = now;
    }
    return false;
  }

  private async refreshCreatorVaults(): Promise<void> {
    await this.exclusive(this.epoch, (keyring) => this.revokeStale(keyring, new Set()));
    await this.syncing?.catch(() => undefined);
    this.creatorRegistry = null;
    await this.sync();
  }

  /** 独立した経路から引き継ぐ場合も、手元の確認値と一覧の MAC を照合してから渡す。 */
  async verifiedCreatorCheckpoint(): Promise<CreatorRegistryPin> {
    const pin = this.accountId && this.master.account
      ? browserCreatorPin(this.accountId, this.master.account.id)
      : null;
    if (!pin) throw new UserError("信頼済みのデバイスから署名鍵のチェックポイントをインポートしてください。");
    return this.verifyCreatorCheckpoint(pin);
  }

  async registerLocalCreator(offer: LocalTransferOffer): Promise<void> {
    const { keyring, accountId, accountKeyId } = this.localTransferAccount();
    const subject = offer.request.scope.subject;
    if (subject.purpose !== "creator_registration" && subject.purpose !== "creator_registration_key_states") {
      throw new UserError("Vault 作成用の登録要求がありません。");
    }
    const expected: LocalTransferScope = {
      origin: window.location.origin, account_id: accountId, account_key_id: accountKeyId, subject,
    };
    const pairing = await this.currentLocalPairing(keyring, accountId, accountKeyId);
    if (!pairing) throw new UserError("WebUI を Windows サービスに登録してください。");
    const offerJson = JSON.stringify(offer);
    const scopeJson = JSON.stringify(expected);
    await keyring.verifyLocalOffer(offerJson, scopeJson, pairing);
    const authKey = this.creatorRegistrationAuth;
    this.creatorRegistrationAuth = undefined;
    const key = await withStepUp(this.api, () => this.prepareAccountEncryptionKey(authKey));
    const previous = await this.api.creatorRegistry();
    const journal = `serk/creator-registration/${accountId}/${accountKeyId}`;
    let known = browserCreatorPin(accountId, accountKeyId);
    if (previous && !known) {
      // 前回 PUT の応答が失われたときは、その PUT に添えた一覧だけを信頼の起点にできる。
      const pending = parseCreatorPin(localStorage.getItem(journal));
      if (pending && sameCreatorPin(pending, parseCreatorPin(await keyring.verifyCreatorRegistry(accountId, previous, pending)))) {
        known = pending;
      }
    }
    if (!previous && (!subject.initialize || known)) {
      throw new UserError("信頼済みの署名鍵一覧を確認できません。");
    }
    if (previous && await this.losesRevocations(keyring, previous)) throw new UserError(LOST_REVOCATIONS);
    const [registry, pin] = JSON.parse(await keyring.prepareLocalCreatorRegistry(
      offerJson, scopeJson, pairing,
      previous ? JSON.stringify(previous) : undefined,
      known ? JSON.stringify(known) : undefined,
    )) as [CreatorRegistry, CreatorRegistryPin];
    if (keyring !== this.keyring) throw new UserError(KEY_SETTINGS_CHANGED);
    localStorage.setItem(journal, JSON.stringify(pin));
    const confirmed = await withStepUp(this.api, () => this.api.putCreatorRegistry(registry, authKey));
    if (keyring !== this.keyring
        || !sameCreatorPin(pin, parseCreatorPin(await keyring.verifyCreatorRegistry(accountId, confirmed, pin)))
        || !saveBrowserCreatorPin(pin)) {
      throw new UserError("署名鍵の登録を確認できません。");
    }
    saveBrowserCreatorRegistry(confirmed);
    localStorage.removeItem(journal);
    const capabilities = await this.api.vaultCreationCapabilities();
    if (keyring !== this.keyring) throw new UserError(KEY_SETTINGS_CHANGED);
    const setup = {
      scope: { ...expected, subject: { purpose: "creator_checkpoint" } },
      account_tag: subject.account_tag,
      recipient: { key_id: key.key_id, generation: key.generation, public_key: key.public_key },
      checkpoint: pin,
      signer_id: subject.signer_id,
      receipt_public_key: capabilities.receipt_public_key,
    };
    const reply = subject.purpose === "creator_registration_key_states"
      ? await keyring.sealLocalCreatorRegistrationKeyStates(offer, expected, pairing, setup, confirmed, pin)
      : await keyring.sealLocalCheckpoint(offerJson, scopeJson, pairing, JSON.stringify(setup));
    if (keyring !== this.keyring || !sameCreatorPin(pin, browserCreatorPin(accountId, accountKeyId))) {
      throw new UserError(KEY_SETTINGS_CHANGED);
    }
    await localCheckpointTransport(true).finish(JSON.parse(reply) as unknown);
  }

  async sendCreatorCheckpoint(offer: LocalTransferOffer): Promise<void> {
    const keyring = this.requireKeyring();
    const epoch = this.epoch;
    const subject = offer.request.scope.subject;
    if (subject.purpose !== "creator_checkpoint" && subject.purpose !== "creator_key_states") {
      throw new UserError("署名鍵のチェックポイントの登録要求がありません。");
    }
    const pin = await this.verifiedCreatorCheckpoint();
    const pairing = await this.currentLocalPairing(keyring, pin.account_id, pin.account_key_id);
    if (!pairing) throw new UserError("WebUI を Windows サービスに登録してください。");
    const expected: LocalTransferScope = {
      origin: window.location.origin,
      account_id: pin.account_id,
      account_key_id: pin.account_key_id,
      subject,
    };
    await keyring.verifyLocalOffer(JSON.stringify(offer), JSON.stringify(expected), pairing);
    const transport = localCheckpointTransport();
    let reply: string;
    if (subject.purpose === "creator_key_states") {
      const registry = await this.api.creatorRegistry();
      const verifiedPin = registry
        ? parseCreatorPin(await keyring.verifyCreatorRegistry(pin.account_id, registry, pin))
        : null;
      if (!registry || !verifiedPin || !sameCreatorPin(pin, verifiedPin)) {
        throw new UserError("署名鍵一覧を検証できません。");
      }
      reply = await keyring.sealLocalCreatorKeyStates(offer, expected, pairing, registry, verifiedPin);
    } else {
      reply = await keyring.sealLocalCheckpoint(
        JSON.stringify(offer), JSON.stringify(expected), pairing, JSON.stringify(pin),
      );
    }
    if (epoch !== this.epoch || keyring !== this.keyring || this.master.account?.id !== pin.account_key_id
        || this.master.pending || !sameCreatorPin(pin, browserCreatorPin(pin.account_id, pin.account_key_id))) {
      throw new UserError(KEY_SETTINGS_CHANGED);
    }
    await transport.finish(JSON.parse(reply) as unknown);
  }

  private async verifyCreatorCheckpoint(pin: CreatorRegistryPin): Promise<CreatorRegistryPin> {
    const keyring = this.requireKeyring();
    const epoch = this.epoch;
    if (this.master.pending) throw new UserError(KEY_SETTINGS_CHANGED);
    const registry = await this.api.creatorRegistry();
    const next = registry && parseCreatorPin(await keyring.verifyCreatorRegistry(pin.account_id, registry, pin));
    if (next && await this.losesRevocations(keyring, registry)) throw new UserError(LOST_REVOCATIONS);
    const current = browserCreatorPin(pin.account_id, pin.account_key_id);
    if (epoch !== this.epoch || this.keyring !== keyring || this.master.account?.id !== pin.account_key_id
        || this.master.pending || !next
        || (current && (current.version > next.version || (current.version === next.version && !sameCreatorPin(current, next))))
        || !saveBrowserCreatorPin(next)) {
      throw new UserError("署名鍵のチェックポイントを検証できません。");
    }
    saveBrowserCreatorRegistry(registry!);
    if (!sameCreatorPin(pin, next)) await this.refreshCreatorVaults();
    return next;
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
        .catch((err: unknown) => {
          if (!(err instanceof KeySettingsRolledBackError)) throw err;
          this.lockOnRollback(epoch);
        })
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

  /** 同期・切り替えのあいだに、サーバが捨てた Account Key を出し直した。ロックして理由を出す。 */
  private lockOnRollback(epoch: number): void {
    if (epoch === this.epoch && this.keyring !== null) this.lock(KEY_SETTINGS_ROLLED_BACK);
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
    // 作り直しの途中なら、ほかの端末が取りやめていないかを先に見る（取りやめでは世代が進まないので、差分同期の
    // 世代では気づけない）。取りやめられていたら、手元の保留の鍵を捨てる（ADR 0019 の 5）。
    if (this.lockIfRestoredElsewhere()) return;
    if (this.master.pending) await this.followAccountKeyAbort(epoch);
    let settled = false;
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
            // 取り直しても手元より前の世代のまま。応答の遅れではなく、サーバが前の状態に戻っている。
            if (page.master_key_generation < this.master.generation) throw new KeySettingsRolledBackError();
            throw new UserError("同期に失敗しました。");
          }
          continue;
        }
      }
      // 取っているあいだにロックされた（ロック解除のあとでも、ロック前の応答は当てない）。
      const applied = await this.exclusive(epoch, (keyring) => this.preparePage(keyring, page));
      if (!applied) return;
      if (page.has_more) continue;
      const rolledBack = this.countRolledBack();
      if (settled || sameRolledBack(rolledBack, this.rolledBack) || rolledBack === null) {
        if (!sameRolledBack(rolledBack, this.rolledBack)) {
          this.rolledBack = rolledBack;
          this.emit();
        }
        return;
      }
      // 応答を待つあいだに、ほかのタブが新しい版を確かめただけのことがある。もう一度取ってから決める。
      settled = true;
    }
  }

  /** 控えより古いため開かなかった Vault とアイテム（食い違いが無ければ `null`）。 */
  private countRolledBack(): RolledBack | null {
    let vaults = 0;
    let items = 0;
    for (const { id, server } of this.vaults.values()) {
      const known = this.knownRevisions.getVault(id);
      const creator = this.creatorRolledBack && server.key_wrap_kind === "hpke" && !this.openVaults.has(id);
      if (creator || (known && server.key_epoch < known.revision)) vaults += 1;
    }
    for (const [key, { server }] of this.items) if (isRollback(this.knownRevisions.get(key), server)) items += 1;
    return vaults + items > 0 ? { vaults, items, ...(this.lostRevocations && { lostRevocations: true as const }) } : null;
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
    // Account Key の作り直しの途中：ほかの端末の確定に追従する（Master Key は変わらないので第 1 段は要らない）。
    if (this.master.pending) {
      const followed = await this.followAccountKeyRotation(epoch);
      if (followed !== null) return followed;
    }
    if (this.keyringViaPrf) {
      // PRF で開いた鍵束は Master Key を持たず、Vault Key を Account Key で開く。Account Key が同じなら、
      // 世代（ほかの端末のパスワードの変更・第 2 段の切り替え）だけを追いかけて同期を続ける。
      const state = await this.readMaster();
      if (epoch !== this.epoch) return false;
      if (state.generation <= this.master.generation) return true;
      if (!sameHierarchy(state, this.master)) {
        this.lock(KEY_SETTINGS_CHANGED);
        return false;
      }
      this.master = { generation: state.generation, kdf: state.kdf, account: state.account, pending: this.master.pending ?? null };
      return true;
    }
    const stage = this.stage;
    if (!stage) {
      // 第 1 段を持っていない（ログイン・ロック解除の処理のあと）。パスワードを聞き直すため、
      // ロックする。ロック解除で、サーバの今の第 2 段から導出し直す。
      this.lock(KEY_SETTINGS_CHANGED);
      return false;
    }
    const state = await this.readMaster();
    if (epoch !== this.epoch) return false;
    if (state.generation <= this.master.generation) return true;
    // 同じセッションのあいだに、サーバが第 2 段のコストを下げることは無い（目標は上がるだけ）。
    // 鍵の階層が変わったとき（版 2 への切り替えへの追従）も、その前に照らす。
    const current = this.master.kdf;
    if (current !== null && (state.kdf === null || !atLeast(state.kdf, current))) {
      throw new UserError(COST_LOWERED);
    }
    // 鍵の階層が変わった（版 2 への切り替え・Account Key の作り直し）。Vault Key を包む鍵ごと
    // 変わるので、Master Key だけを入れ替えても開けない。ほかの端末の版 2 への切り替えなら、手元の
    // 第 1 段から Account Key を開いて追従する。それ以外はロックし、ロック解除で開き直す。
    if (!sameHierarchy(state, this.master)) {
      if (this.master.account === null && state.account !== null) {
        return this.followKeyHierarchySwitch(epoch, stage, state);
      }
      this.lock(KEY_SETTINGS_CHANGED);
      return false;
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
        this.accountKeys.advance(state, { account: true, pending: false });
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
    let encryptionRequest: Promise<AccountEncryptionState> | undefined;
    const loadEncryption = () => encryptionRequest ??= this.api.accountEncryptionKey();
    // 取得に失敗したページは、Vault やカーソルを変える前に止めて次の同期で再試行する。
    if (page.vaults.some((v) => v.key_wrap_kind === "hpke"
      && publicVaultRecipient(v, this.accountId, this.accountEncryption) === null)) {
      await loadEncryption();
      if (this.keyring !== keyring) return () => undefined;
    }
    const refreshCreator = [...this.vaults.values()].some((entry) => entry.server.key_wrap_kind === "hpke")
      || page.vaults.some((v) => v.key_wrap_kind === "hpke");
    const candidate = refreshCreator ? await this.api.creatorRegistry() : null;
    if (this.keyring !== keyring) return () => undefined;
    let registry: CreatorRegistry | null = null;
    let creatorRolledBack = false;
    let lostRevocations = false;
    const accountId = this.accountId;
    const accountKeyId = this.master.account?.id;
    if (candidate && accountId && accountKeyId) {
      const known = browserCreatorPin(accountId, accountKeyId);
      const pending = this.master.pending?.id;
      let pin = this.accountKeyStarting ? this.startingCreatorPin : known;
      if (pending) {
        const storageKey = rotationCreatorPinKey(accountId, pending);
        const frozen = localStorage.getItem(storageKey);
        if (frozen !== null) {
          pin = parseCreatorPin(frozen);
        } else if (known) {
          localStorage.setItem(storageKey, JSON.stringify(known));
          pin = known;
        }
      }
      if (pin?.account_key_id === accountKeyId && pin.account_id === accountId) {
        const next = parseCreatorPin(await keyring.verifyCreatorRegistry(accountId, candidate, pin));
        if (this.keyring !== keyring) return () => undefined;
        lostRevocations = next !== null && await this.losesRevocations(keyring, candidate);
        if (this.keyring !== keyring) return () => undefined;
        creatorRolledBack = lostRevocations || (next === null && candidate.version <= pin.version);
        if (next && !lostRevocations && (!(this.master.pending || this.accountKeyStarting) || sameCreatorPin(pin, next))
            && saveBrowserCreatorPin(next)) {
          registry = candidate;
          saveBrowserCreatorRegistry(candidate);
        }
      }
    }
    const changedCreator = JSON.stringify(registry) !== JSON.stringify(this.creatorRegistry);
    this.creatorRegistry = registry;
    this.creatorRolledBack = creatorRolledBack;
    this.lostRevocations = lostRevocations;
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
      this.openedCreator.delete(id);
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
    const vaults = [...page.vaults];
    if (changedCreator) {
      // 一覧の失効・更新だけが届いたときも、既に開いた公開鍵ラップを照合し直す。
      for (const { server } of this.vaults.values()) {
        if (server.key_wrap_kind === "hpke" && !inPageVaults.has(server.id)) {
          vaults.push(server);
          inPageVaults.add(server.id);
        }
      }
    }
    for (const v of vaults) {
      const prev = prevVault(v.id);
      if (prev && prev.server.sync_cursor > v.sync_cursor) continue;
      // 鍵が変わっていなくても照らす（ほかのタブが確かめた世代が上がっているかもしれない）。
      const reused = !!prev && !keyChangedFrom(prev, v) && this.openVaults.has(v.id);
      const opened = await this.gateVault(keyring, v, "open", loadEncryption);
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
  private async gateVault(
    keyring: RemoteKeyring, v: ServerVault, mode: "open" | "use",
    loadEncryption = () => this.api.accountEncryptionKey(),
  ): Promise<boolean> {
    if (this.lockIfRestoredElsewhere()) return false;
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
    const creator = this.openedCreator.get(v.id);
    const creatorCurrent = creator !== undefined && this.creatorRegistry !== null
      && creator.snapshot === JSON.stringify(this.creatorRegistry)
      && sameCreatorPin(creator.pin, browserCreatorPin(creator.pin.account_id, creator.pin.account_key_id));
    if (held && sameVaultKey(held, v) && (isSymmetricVaultWrap(v) || creatorCurrent)) return true;
    if (mode === "use") {
      if (held && (!isSymmetricVaultWrap(held) || !isSymmetricVaultWrap(v))) {
        await keyring.closeVault(v.id);
        this.openedAs.delete(v.id);
        this.openedCreator.delete(v.id);
      }
      return false;
    }
    this.openedAs.delete(v.id);
    this.openedCreator.delete(v.id);

    let state = this.accountEncryption;
    let recipient = publicVaultRecipient(v, this.accountId, state);
    if (!isSymmetricVaultWrap(v) && recipient === null) {
      if (v.key_wrap_kind === "hpke") {
        state = await loadEncryption();
        if (this.accountEncryption !== null && state.last_generation < this.accountEncryption.last_generation) {
          state = null;
        }
        recipient = publicVaultRecipient(v, this.accountId, state);
      }
      if (this.keyring !== keyring) return false;
      if (recipient === null) {
        await keyring.closeVault(v.id);
        return false;
      }
    }
    let opened: boolean;
    if (recipient === null) {
      opened = await keyring.openVault(v.id, v.key_epoch, v.wrapped_key, v.account_key_id ?? null);
    } else {
      const registry = this.creatorRegistry;
      const pin = browserCreatorPin(recipient.accountId, recipient.key.account_key_id);
      if (!registry || !pin) {
        await keyring.closeVault(v.id);
        return false;
      }
      const encoded = await keyring.openPublicVault(v.id, v.key_epoch, v.wrapped_key, recipient, registry, pin);
      if (this.keyring !== keyring) return false;
      const verified = parseCreatorPin(encoded);
      if (!verified || !saveBrowserCreatorPin(verified)) {
        await keyring.closeVault(v.id);
        return false;
      }
      this.openedCreator.set(v.id, { snapshot: JSON.stringify(registry), pin: verified });
      opened = true;
    }
    if (this.keyring !== keyring) return false;
    if (opened) {
      if (recipient !== null) this.accountEncryption = state;
      this.openedAs.set(v.id, { ...v });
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
        throw new ConflictError("Vault がほかのデバイスで作り直されたため、保存できませんでした。");
      }
      if (err.code === "vault_key_changed") {
        throw new ConflictError("Vault の鍵がほかのデバイスでローテーションされたため、保存できませんでした。");
      }
      if (KEY_CHANGED_CODES.has(err.code)) {
        throw new ConflictError(KEY_CHANGED_MESSAGE);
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
      // 送って断られるだけ）。版 2 の ID は、ラップに使った鍵の ID にそろえる。
      const before = wrapBinding(this.master);
      const { wrapped, accountKeyId } = await keyring.createVaultKey(id);
      const binding = this.bindingFor(before, accountKeyId);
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
        const before = wrapBinding(this.master);
        const { wrapped, accountKeyId } = await keyring.beginRotation(handle, vaultId, nextEpoch);
        const binding = this.bindingFor(before, accountKeyId);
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
          throw new ConflictError("ほかのデバイスがこの Vault の鍵のローテーションを始め直しました。もう一度実行してください。");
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
      // 版 1 のアカウントは、先に版 2 に切り替える（切り替えは第 2 段の目標も入れるので 1 回にまとめる。
      // ADR 0017 の 1）。Account Key の作り直しのあいだは、第 2 段を切り替えない（ADR 0019 の 4）。
      const handled = await this.runKeyHierarchySwitch(epoch);
      if (!handled && !this.master.pending) await this.runMasterKdfUpgrade(epoch);
    } catch (err) {
      // 切り替えは次のログイン・ロック解除でやり直す。サーバは、確定しなかった切り替えで何も
      // 変えない（ADR 0012 の 5 節）ので、今の Master Key のまま開ける。
      failure = err;
      if (err instanceof KeySettingsRolledBackError) this.lockOnRollback(epoch);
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
      const state = await this.readMaster();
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

  /**
   * Vault Key のラップを書く要求に付ける欄を、ラップに実際に使った鍵から決める（`before` はラップする前に
   * 読んだ欄）。版 2 では、使った Account Key がこのセッションで確かめた今の鍵（作り直しのあいだは保留の
   * 鍵）でなければ、送らずに `ConflictError` にする。作り直しを始める要求の応答を待つあいだは、鍵束に
   * まだ確かめていない保留の鍵があるので、その鍵で包んだものを送らない。
   */
  private bindingFor(before: WrapBinding, accountKeyId: string | null): WrapBinding {
    if (accountKeyId === null) {
      if ("master_key_generation" in before) return before;
    } else if (accountKeyId === (this.master.pending ?? this.master.account)?.id) {
      return { key_hierarchy: 2, account_key_id: accountKeyId };
    }
    throw new ConflictError(KEY_CHANGED_MESSAGE);
  }

  // ---- 鍵の階層の版 2 への切り替え（ADR 0017 の 1） ----

  /** 鍵の階層の版（版 2 のアカウントでだけ、Account Key の作り直しの入口を出す）。 */
  get keyHierarchy(): 1 | 2 {
    return this.master.account === null ? 1 : 2;
  }

  /** サーバの鍵の状態を読み、捨てた Account Key を出し直していないかを控えと照らす。 */
  private async readMaster(): Promise<CheckedMasterState> {
    const state = await readCheckedMasterState(this.api, this.accountKeys);
    if (this.lockIfRestoredElsewhere()) throw new UserError(RESTORED_IN_OTHER_TAB);
    return state;
  }

  /**
   * 版 1 のアカウントを版 2 に切り替える（ADR 0017 の 1）。ログイン・ロック解除の初回の同期のあとに、
   * 第 2 段の切り替えと同じ時機で行う。版 2 は第 2 段の上にだけ置くので、第 2 段の目標もここで入れる。
   *
   * 1. 空の一時保存で、切り替えられるかをサーバに照らさせる。409 `key_hierarchy_disabled`（版 2 を
   *    有効にしていないサーバ）なら何もせず、案内も出さない
   * 2. 鍵束で保留の Account Key を作り、新しい第 2 段の Master Key で包み、全 Vault の Vault Key を
   *    保留の Account Key でラップし直す（どれも Worker の中で開き直して確かめる）
   * 3. 送る。確定したら鍵束の保留を確定に移し（`commit_account_key`）、断られたら捨てる
   *    （`discard_account_key`）。409 `key_hierarchy_changed` などは同期し直してから比べ直す（ほかの端末が
   *    切り替えていれば、同期で勝った端末の Account Key を開く）。409 `rotation_pending` は見送って案内する
   * 4. 応答が届かなかったら、`GET /account/master-kdf` の `account_key_id` が保留の ID なら確定、違えば捨てる
   *
   * 戻り値は、第 2 段の切り替えをもう行わないか（切り替えた・見送った・ロックされた）。
   */
  private async runKeyHierarchySwitch(epoch: number): Promise<boolean> {
    for (let round = 0; round < MASTER_KDF_ROUNDS; round++) {
      const stage = this.stage;
      if (epoch !== this.epoch || !stage) return true;
      if (this.master.account !== null) return false;
      const state = await this.readMaster();
      if (epoch !== this.epoch) return true;
      if (state.generation !== this.master.generation || state.account !== null) {
        // 手元が古い（ほかの端末が第 2 段か版を切り替えた）。同期で追従してから比べ直す。
        await this.sync();
        if (epoch !== this.epoch) return true;
        continue;
      }
      // 第 2 段はパスワードの変更と同じ表（目標があれば目標、無ければ今のコスト、v1 なら下限）。今のコストより
      // 低ければ切り替えない（第 2 段の切り替えと同じ守り）。今と同じコストなら、今のパラメータを使い回す。
      const fresh = passwordMasterKdf(state);
      if (!costChecks().master(fresh) || (state.kdf !== null && !atLeast(fresh, state.kdf))) return false;
      if ([...this.vaults.keys()].some((id) => !this.openVaults.has(id))) return false;
      const masterKdf = state.kdf !== null && sameCost(state.kdf, fresh) ? state.kdf : fresh;
      try {
        await this.api.stageKeyHierarchyVaults(state.generation, masterKdf, randomKeyId(), []);
      } catch (err) {
        // 版 2 への切り替えの route を知らない古い serk-server（未知の route の `{"error":"not_found"}` の 404）。
        // 版 2 に対応していないものとして、今までの第 2 段の切り替えに進む。
        if (err instanceof ApiError && err.status === 404 && err.code === "not_found") return false;
        if (!(err instanceof ApiError && err.status === 409)) throw err;
        if (err.code === "key_hierarchy_disabled") return false;
        if (err.code === "rotation_pending") return this.deferSwitch(epoch);
        if (!KEY_HIERARCHY_RETRY_CODES.has(err.code)) throw err;
        await this.sync();
        continue;
      }
      const outcome = await this.switchKeyHierarchy(epoch, stage, state, masterKdf);
      if (outcome === "retry") {
        await this.sync();
        continue;
      }
      return outcome !== "skip";
    }
    return true;
  }

  /** 保留中の Vault Key のローテーションがあるので、切り替えを見送って案内する。 */
  private deferSwitch(epoch: number): boolean {
    if (epoch === this.epoch) {
      this.kdfNotice = ROTATION_PENDING_NOTICE;
      this.emit();
    }
    return true;
  }

  /**
   * 版 2 への切り替えの本体（`runKeyHierarchySwitch` の 2〜4）。`skip` は切り替えなかった（第 2 段の切り替えに
   * 任せる）、`stop` は切り替えずにやめる、`retry` は同期し直して比べ直す。
   */
  private async switchKeyHierarchy(
    epoch: number,
    stage: RemoteFirstStage,
    state: CheckedMasterState,
    masterKdf: MasterKdf,
  ): Promise<"switched" | "skip" | "stop" | "retry"> {
    const reuse = state.kdf !== null && sameMasterKdf(state.kdf, masterKdf);
    let candidate: RemoteKeyring | null = null;
    if (!reuse) {
      try {
        candidate = await stage.keyring(masterArgs(masterKdf));
      } catch (err) {
        // この端末では目標のコストを導出できない。切り替えずに今の値のまま使う。
        if (err instanceof KdfUnavailableError) return "stop";
        throw err;
      }
      if (!this.track(epoch, candidate)) return "stop";
    }
    let prepared: { id: string; wrapped: string; rewraps: VaultRewrap[]; keyring: RemoteKeyring } | null = null;
    let committed = false;
    let adopted = false;
    let staged = false;
    try {
      prepared = await this.prepareKeyHierarchySwitch(epoch, candidate);
      if (prepared === null) return "stop";
      const { id, wrapped, rewraps } = prepared;
      let generation: number;
      try {
        generation = await this.sendKeyHierarchySwitch(state.generation, masterKdf, id, wrapped, rewraps, () => {
          staged = true;
        });
      } catch (err) {
        if (!outcomeUnknown(err)) {
          // 確定しなかった。預けた分を片付ける（ほかの端末の試みは残る）。
          if (staged) await this.api.clearKeyHierarchyAttempt(id).catch(() => undefined);
          if (err instanceof ApiError && err.status === 409) {
            if (err.code === "key_hierarchy_disabled") return "skip";
            if (err.code === "rotation_pending") return this.deferSwitch(epoch) ? "stop" : "stop";
            if (KEY_HIERARCHY_RETRY_CODES.has(err.code)) return "retry";
          }
          // パスキーのあるアカウントで、step-up の時間を過ぎていた。頼まれた操作ではないので知らせず、次に
          // パスキーで確かめたあとのログインでやり直す（#193）。
          if (err instanceof ApiError && err.code === "step_up_required") return "stop";
          throw err;
        }
        // 結果が分からない。サーバの今の Account Key が保留の ID なら確定している。違えば確定していない。
        let now: MasterState;
        try {
          now = await this.readMaster();
        } catch {
          // 確かめられない。保留を捨ててロックし、ロック解除でサーバの今の状態から開き直す。
          if (epoch === this.epoch && this.keyring !== null) this.lock(KEY_SETTINGS_CHANGED);
          return "stop";
        }
        if (now.account?.id !== id) {
          if (staged) await this.api.clearKeyHierarchyAttempt(id).catch(() => undefined);
          return now.account === null ? "stop" : "retry";
        }
        generation = now.generation;
      }
      if (!(generation > state.generation)) throw new MalformedResponseError("account/key-hierarchy");
      const next: MasterState = { generation, kdf: masterKdf, account: { id, wrapped }, pending: null };
      await this.exclusive(epoch, async (keyring) => {
        // 待つあいだに同期がもう追従していた（`followKeyHierarchySwitch` が同じ鍵を確定に移した）。
        if (this.master.account?.id === id) {
          committed = true;
          return () => undefined;
        }
        await keyring.commitAccountKey(id);
        committed = true;
        this.accountKeys.advance({ ...next, seen: state.seen }, { account: true, pending: true });
        if (candidate !== null) {
          adopted = true;
          await keyring.adoptMaster(candidate);
        }
        return () => {
          this.accountKeys.retireInSession(this.master, next);
          this.master = next;
        };
      });
      if (!committed) return "stop";
      await this.syncAfterChange();
      return "switched";
    } finally {
      if (candidate !== null) {
        this.candidates.delete(candidate);
        if (!adopted) candidate.free();
      }
      // 確定しなかった保留の Account Key は捨てる（鍵束は版 1 のまま。このあとほかの端末の鍵を開ける）。
      if (prepared !== null && !committed) await prepared.keyring.discardAccountKey().catch(() => undefined);
    }
  }

  /**
   * 状態の列の中で、保留の Account Key を作り、`candidate`（無ければ今の鍵束）の Master Key で包み、全 Vault を
   * 保留の Account Key でラップし直す。開けない Vault がある・ロックされたら `null`（保留は捨てる）。
   */
  private async prepareKeyHierarchySwitch(
    epoch: number,
    candidate: RemoteKeyring | null,
  ): Promise<{ id: string; wrapped: string; rewraps: VaultRewrap[]; keyring: RemoteKeyring } | null> {
    const out: { value: { id: string; wrapped: string; rewraps: VaultRewrap[]; keyring: RemoteKeyring } | null } = {
      value: null,
    };
    await this.exclusive(epoch, async (keyring) => {
      const vaults = [...this.vaults.values()].map((v) => v.server).sort((a, b) => (a.id < b.id ? -1 : 1));
      for (const v of vaults) {
        if (!this.openVaults.has(v.id)) return () => undefined;
        if (!(await this.gateVault(keyring, v, "use"))) return this.revokeStale(keyring, new Set());
      }
      const id = await keyring.createAccountKey();
      try {
        const wrapped = await keyring.wrapPendingAccountKeyFor(candidate);
        const list = await keyring.rewrapVaultsWithPendingAccountKey(
          vaults.map((v) => ({ vaultId: v.id, keyEpoch: v.key_epoch })),
        );
        out.value = {
          id,
          wrapped,
          keyring,
          rewraps: vaults.map((v, n) => ({
            vault_id: v.id,
            generation: v.generation,
            version: v.version,
            key_epoch: v.key_epoch,
            wrapped_key: list[n]!,
          })),
        };
      } catch (err) {
        await keyring.discardAccountKey();
        throw err;
      }
      return () => undefined;
    });
    if (out.value !== null && epoch !== this.epoch) {
      await out.value.keyring.discardAccountKey().catch(() => undefined);
      return null;
    }
    return out.value;
  }

  /**
   * 版 2 への切り替えを送る。Vault が多ければ、`switchChunk` 件ずつ同じ試みに預けてから確定する。
   * 利用者が頼んだ操作ではないので、パスキーの step-up は求めない（サーバが `step_up_required` を返したら
   * 見送り、step-up の時間の内のログインでやり直す。CLI の #193 と同じ）。
   */
  private async sendKeyHierarchySwitch(
    expectedGeneration: number,
    masterKdf: MasterKdf,
    accountKeyId: string,
    wrapped: string,
    rewraps: VaultRewrap[],
    onStaged: () => void,
  ): Promise<number> {
    const chunk = VaultSession.switchChunk;
    if (rewraps.length <= chunk) {
      return this.api.switchKeyHierarchy(expectedGeneration, masterKdf, accountKeyId, wrapped, rewraps);
    }
    onStaged();
    for (let i = 0; i < rewraps.length; i += chunk) {
      await this.api.stageKeyHierarchyVaults(expectedGeneration, masterKdf, accountKeyId, rewraps.slice(i, i + chunk));
    }
    return this.api.switchKeyHierarchy(expectedGeneration, masterKdf, accountKeyId, wrapped, []);
  }

  /**
   * ほかの端末が版 2 に切り替えた（同期で世代が進み、鍵の階層が変わった）。手元の第 1 段から新しい世代の
   * Master Key を導出し、サーバの Account Key を開けたら（今の Master Key で開けるものだけを受け付ける）、
   * 鍵束の Master Key を入れ替えて Account Key を入れる。Vault Key は変わらないので、開いてある鍵は使える。
   * 自分の切り替えの応答より先に同期で気づいたときは、鍵束の保留の Account Key を確定に移す。
   */
  private async followKeyHierarchySwitch(epoch: number, stage: RemoteFirstStage, state: CheckedMasterState): Promise<boolean> {
    const account = state.account!;
    const next: MasterState = { generation: state.generation, kdf: state.kdf, account, pending: state.pending ?? null };
    const candidate = await stage.keyring(masterArgs(state.kdf));
    if (!this.track(epoch, candidate)) return false;
    let adopted = false;
    try {
      try {
        await openAccountKey(candidate, next);
        this.accountKeys.advance(state, { account: true, pending: true });
      } catch (err) {
        if (epoch !== this.epoch) return false;
        throw err;
      }
      return await this.exclusive(epoch, async (keyring) => {
        if (state.generation <= this.master.generation) return () => undefined;
        const mine = await keyring.pendingAccountKeyId();
        if (mine === account.id) await keyring.commitAccountKey(mine);
        else if (mine !== null) await keyring.discardAccountKey();
        adopted = true;
        await keyring.adoptMaster(candidate);
        if (mine !== account.id) await keyring.unlockAccountKey(account.id, account.wrapped);
        if (next.pending) await keyring.unlockNextAccountKey(next.pending.id, next.pending.wrapped);
        return () => {
          this.accountKeys.retireInSession(this.master, next);
          this.master = next;
        };
      });
    } finally {
      this.candidates.delete(candidate);
      if (!adopted) candidate.free();
    }
  }

  // ---- Account Key の作り直し（ADR 0019） ----

  /** 画面の案内に出す、作り直しの残りの Vault の数（作り直しの途中でなければ `null`）。 */
  private accountKeyRotationSnapshot(): { remaining: number } | null {
    const pending = this.master.pending;
    if (this.keyring === null || !pending) return null;
    let remaining = 0;
    for (const v of this.vaults.values()) if (v.server.account_key_id !== pending.id) remaining += 1;
    return { remaining };
  }

  /**
   * 作り直しの今の状態をサーバから取り直す（設定の画面を開いたとき）。ほかの端末が取りやめていれば、鍵束の
   * 保留の鍵を捨てる。作り直しの途中でなければ `null`。
   */
  async accountKeyRotationState(): Promise<AccountKeyRotationState | null> {
    const epoch = this.epoch;
    this.requireKeyring();
    const state = await this.readMaster();
    if (epoch !== this.epoch) throw new UserError("ロックされています。");
    if (!state.pending) {
      if (this.master.pending) {
        // ほかの端末が確定していれば受け付け、取りやめていれば保留の鍵を捨てる。
        if (state.account?.id === this.master.pending.id) await this.finishAccountKeyRotation(epoch, state);
        else await this.dropNextAccountKey(epoch);
      }
      return null;
    }
    await this.ensureNextAccountKey(epoch, state);
    const vaults = [...this.vaults.values()];
    const switched = vaults.filter((v) => v.server.account_key_id === state.pending!.id).length;
    // 作り直しのあいだの保留中のローテーションは、どれも保留の ID で始めたもの（ADR 0019 の 2 の 2）。
    let started = switched > 0;
    for (const v of vaults) {
      if (started) break;
      started = (await this.api.rotation(v.id)) !== null;
    }
    return { pendingId: state.pending.id, switched, total: vaults.length, started };
  }

  /**
   * Account Key の作り直しを始める（ADR 0019 の 2）。画面は、起きること（ほかの端末のログアウト、パスキーでの
   * ロック解除と復旧キーが使えなくなること）を示し、疑わしいパスキーを選ばせてから呼ぶ。
   *
   * マスターパスワードと Secret Key で本人を確かめ、鍵束で保留の Account Key を作って今の Master Key で
   * 包み、始める API に送る（パスキーがあれば step-up）。サーバはこのセッションも失効させるので、応答の
   * トークンに入れ替える。消したあとに残ったパスキーの数を返す。続きは `continueAccountKeyRotation`。
   */
  async beginAccountKeyRotation(
    password: string,
    secretKey: string,
    removePasskeys: number[],
    stepUp: StepUp = noStepUp,
  ): Promise<{ passkeys: number }> {
    if (this.accountKeyStarting) throw new UserError(ACCOUNT_KEY_ROTATION_IN_PROGRESS);
    const current = this.master.account?.id;
    this.startingCreatorPin = this.accountId && current ? browserCreatorPin(this.accountId, current) : null;
    this.accountKeyStarting = true;
    try {
      return await this.startAccountKeyRotation(password, secretKey, removePasskeys, stepUp);
    } finally {
      this.accountKeyStarting = false;
      this.startingCreatorPin = null;
    }
  }

  private async startAccountKeyRotation(
    password: string, secretKey: string, removePasskeys: number[], stepUp: StepUp,
  ): Promise<{ passkeys: number }> {
    this.ensureAccountOperation();
    if (this.master.account === null) throw new UserError(HIERARCHY_UNSUPPORTED);
    if (this.master.pending) throw new UserError(ACCOUNT_KEY_ROTATION_IN_PROGRESS);
    // パスキーの PRF で開いた鍵束は Master Key を持たない。保留の Account Key を包むのに要るので、入力した
    // マスターパスワードと Secret Key から導出して移す（サーバの Account Key のラップを開けるときだけ）。
    const authKey = await this.reauthenticateForWrap(password, secretKey);
    const epoch = this.epoch;
    await this.syncing?.catch(() => undefined);
    await this.sync();
    for (const { server } of this.vaults.values()) {
      if (server.key_wrap_kind === "hpke" && !this.openVaults.has(server.id)) {
        throw new UserError("公開鍵ラップの署名を確認できません。");
      }
    }
    const state = await this.readMaster();
    if (epoch !== this.epoch) throw new UserError("ロックされています。");
    if (state.pending) throw new UserError(ACCOUNT_KEY_ROTATION_IN_PROGRESS);
    if (state.generation !== this.master.generation || !sameHierarchy(state, this.master)) {
      await this.syncAfterChange();
      throw new UserError(ACCOUNT_KEY_CONFLICT);
    }
    const prepared: { value: AccountKeyRef | null; keyring: RemoteKeyring | null } = { value: null, keyring: null };
    await this.exclusive(epoch, async (keyring) => {
      const id = await keyring.createNextAccountKey();
      prepared.keyring = keyring;
      try {
        prepared.value = { id, wrapped: await keyring.wrapNextAccountKey() };
      } catch (err) {
        await keyring.discardNextAccountKey();
        throw err;
      }
      return () => undefined;
    });
    const pending = prepared.value;
    if (pending === null || epoch !== this.epoch) {
      await prepared.keyring?.discardNextAccountKey().catch(() => undefined);
      throw new UserError("ロックされています。");
    }
    if (this.accountId && this.startingCreatorPin) {
      localStorage.setItem(rotationCreatorPinKey(this.accountId, pending.id), JSON.stringify(this.startingCreatorPin));
    }
    let started: { pendingAccountKeyId: string; passkeys: number };
    try {
      started = await stepUp(() =>
        this.api.beginAccountKeyRotation({
          current_auth_key: authKey,
          expected_account_key_id: state.account!.id,
          expected_generation: state.generation,
          remove_passkeys: removePasskeys,
          pending_account_key_id: pending.id,
          pending_wrapped_account_key: pending.wrapped,
          migrate_public_wraps: true,
        }),
      );
    } catch (err) {
      if (outcomeUnknown(err)) {
        // 始まっていれば、サーバはこのセッションを失効させた。鍵を捨ててログインし直してもらう（保留の鍵は
        // サーバに置いてあるので、ログインのあと続きから行える）。
        this.abandon(ACCOUNT_KEY_ROTATION_OUTCOME_UNKNOWN);
        throw new OutcomeUnknownError(ACCOUNT_KEY_ROTATION_OUTCOME_UNKNOWN);
      }
      await prepared.keyring?.discardNextAccountKey().catch(() => undefined);
      throw err;
    }
    if (started.pendingAccountKeyId !== pending.id) throw new MalformedResponseError("account/account-key/rotation");
    // サーバはパスキーの PRF のラップを消した。手元に持つ PRF のラップでのロック解除も、ロックの有無に
    // かかわらずやめる（応答を待つあいだにロックしても、古いパスキーで開かせない。ADR 0019 の 2 の 4）。
    this.passkey = null;
    this.emit();
    const applied = await this.exclusive(epoch, async () => () => {
      this.master = { ...this.master, pending };
    });
    if (!applied) throw new UserError("ロックされています。");
    return { passkeys: started.passkeys };
  }

  /**
   * パスキーの PRF で開いた鍵束（Master Key を持たない）に、入力したマスターパスワードと Secret Key から
   * 導出した Master Key を移し、Auth Key（base64url）を返す（Account Key の作り直しに Master Key が要る。
   * ADR 0019 の 2）。サーバの今の第 2 段のパラメータで導出し、サーバの `wrapped_account_key` をその Master Key
   * で開いて、鍵束の Account Key と同じ鍵のときだけ移す。開けなければ、パスワードか Secret Key が違う。
   */
  private async reauthenticateIntoMaster(password: string, secretKey: string): Promise<string> {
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
    let candidate: RemoteKeyring | null = null;
    try {
      const { encoded, digest } = await takeAuthKey(stage);
      const state = await this.readMaster();
      if (epoch !== this.epoch) throw new UserError("ロックされています。");
      const account = state.account;
      if (account === null || account.id !== this.master.account?.id) throw new UserError(ACCOUNT_KEY_CONFLICT);
      const source = await stage.keyring(masterArgs(state.kdf));
      if (!this.track(epoch, source)) throw new UserError("ロックされています。");
      candidate = source;
      let adopted = false;
      try {
        await this.exclusive(epoch, async (keyring) => {
          await keyring.adoptMasterVerified(source, account.wrapped);
          adopted = true;
          this.accountKeys.advance(state, { account: true, pending: false });
          return () => {
            this.keyringViaPrf = false;
            this.authDigest = digest;
            this.master = { ...this.master, generation: state.generation, kdf: state.kdf, account };
          };
        });
      } catch (err) {
        if (err instanceof WasmLoadError || err instanceof KdfUnavailableError) throw err;
        throw new UserError(WRONG_CREDENTIALS);
      }
      if (!adopted) throw new UserError("ロックされています。");
      return encoded;
    } catch (err) {
      this.lockIfWorkerBroke(epoch);
      throw err;
    } finally {
      if (candidate !== null) this.candidates.delete(candidate);
      stage.free();
    }
  }

  /**
   * 作り直しを続けて終える（ADR 0019 の 3・5）。まだ保留の Account Key でラップしていない Vault（と、保留中の
   * ローテーションがある Vault）をローテーションし（ADR 0013。続きがあれば続きから）、全部を切り替えたら
   * 確定する。途中で止まっても、次に呼べば続きから行う。
   *
   * - 前に確定を送って応答を確かめられなかったら、保留の有無とは別に、サーバの今の Account Key がそのとき
   *   送った ID かを先に見る。同じなら手元の更新だけで終える（ほかの端末が次の作り直しを始めていても、
   *   それは進めない）
   * - サーバの保留の Account Key は、今の Master Key で開けることを確かめてから使う。このセッションで
   *   捨てた・取りやめた ID は受け付けない
   */
  async continueAccountKeyRotation(onProgress?: (progress: AccountKeyRotationProgress) => void): Promise<void> {
    this.ensureAccountOperation();
    if (this.accountKeyRotating) throw new UserError(ACCOUNT_KEY_ROTATION_IN_PROGRESS);
    this.accountKeyRotating = true;
    try {
      await this.runAccountKeyRotation(onProgress);
    } finally {
      this.accountKeyRotating = false;
    }
  }

  private async runAccountKeyRotation(onProgress?: (progress: AccountKeyRotationProgress) => void): Promise<void> {
    const epoch = this.epoch;
    const sent = this.finalizingAccountKey;
    if (sent !== null) {
      const state = await this.readMaster();
      if (state.account?.id === sent) {
        await this.finishAccountKeyRotation(epoch, state);
        return;
      }
      this.finalizingAccountKey = null;
    }
    for (let round = 0; round < ACCOUNT_KEY_ROTATION_ROUNDS; round++) {
      // 続ける保留の ID は、同期の前に控える（同期がほかの端末の確定に追従すると、保留は今の鍵に移る）。
      const expected = this.master.pending?.id ?? null;
      await this.syncing?.catch(() => undefined);
      await this.sync();
      const state = await this.readMaster();
      if (epoch !== this.epoch) throw new UserError("ロックされています。");
      const pending = state.pending;
      if (!pending) {
        // 確定していた（ほかの端末が確定した）か、取りやめられた。
        if (expected !== null && state.account?.id === expected) {
          await this.finishAccountKeyRotation(epoch, state);
          return;
        }
        await this.dropNextAccountKey(epoch);
        throw new UserError(ACCOUNT_KEY_ROTATION_ABORTED);
      }
      await this.ensureNextAccountKey(epoch, state);
      const vaults = [...this.vaults.values()].map((v) => v.server).sort((a, b) => (a.id < b.id ? -1 : 1));
      const todo: string[] = [];
      for (const v of vaults) {
        // ほかの端末が途中まで進めたローテーションは、保留の ID の Vault でも続きから行う（ADR 0019 の 3）。
        if (v.account_key_id === pending.id && (await this.api.rotation(v.id)) === null) continue;
        todo.push(v.id);
      }
      const total = vaults.length;
      let done = total - todo.length;
      onProgress?.({ vaultsDone: done, vaultsTotal: total, items: null });
      for (const id of todo) {
        if (epoch !== this.epoch) throw new UserError("ロックされています。");
        // 一覧を作ったあとに、ほかの端末がこの Vault を切り替えた・作り直しを確定したかもしれない。同期し直して、
        // 今の状態で決める（切り替え済みの Vault をもう一度暗号化し直さない。ADR 0019 の 3・5）。
        await this.sync();
        if (epoch !== this.epoch) throw new UserError("ロックされています。");
        if (this.master.account?.id === pending.id) {
          // 同期が、ほかの端末の確定に追従した。
          await this.finishAccountKeyRotation(epoch, await this.readMaster());
          return;
        }
        if (this.master.pending?.id !== pending.id) throw new UserError(ACCOUNT_KEY_ROTATION_ABORTED);
        const current = this.vaults.get(id)?.server;
        // 同期で消えた Vault は、確定の条件からも外れる。保留の鍵で切り替え済み（ローテーションも残っていない）なら進めない。
        const switched =
          current !== undefined && current.account_key_id === pending.id && (await this.api.rotation(id)) === null;
        if (current !== undefined && !switched) {
          await this.rotateVaultKey(id, (d, t) =>
            onProgress?.({ vaultsDone: done, vaultsTotal: total, items: { done: d, total: t } }),
          );
        }
        done += 1;
        onProgress?.({ vaultsDone: done, vaultsTotal: total, items: null });
      }
      // 最後の Vault のあとの同期を待つあいだにロックされたら、確定を送らない（画面は止まったように見えるため）。
      if (epoch !== this.epoch) throw new UserError("ロックされています。");
      // 確定を送る前に、確定する ID を覚える（応答も状態の取り直しも届かなかったときに、次に見分ける）。
      this.finalizingAccountKey = pending.id;
      try {
        const encryption = await this.prepareRotatedEncryption(pending.id);
        if (epoch !== this.epoch) throw new UserError("ロックされています。");
        await this.api.finalizeAccountKeyRotation(pending.id, state.generation, encryption);
      } catch (err) {
        if (err instanceof ApiError && err.code === "account_key_rotation_incomplete") {
          // 切り替えのあいだに、ほかの端末が Vault を足した・ローテーションを始めた。残りを進める。
          this.finalizingAccountKey = null;
          continue;
        }
        if (!outcomeUnknown(err)) {
          this.finalizingAccountKey = null;
          throw err;
        }
        let now: CheckedMasterState;
        try {
          now = await this.readMaster();
        } catch {
          throw new UserError(ACCOUNT_KEY_FINALIZE_UNKNOWN);
        }
        if (now.account?.id !== pending.id) {
          this.finalizingAccountKey = null;
          throw new UserError(ACCOUNT_KEY_FINALIZE_UNKNOWN);
        }
        await this.finishAccountKeyRotation(epoch, now);
        return;
      }
      await this.finishAccountKeyRotation(epoch, await this.readMaster());
      return;
    }
    throw new UserError(ACCOUNT_KEY_CONFLICT);
  }

  private async prepareRotatedEncryption(nextId: string): Promise<{ key: AccountEncryptionKey; registry: CreatorRegistry } | undefined> {
    const accountId = this.accountId;
    if (!accountId) return undefined;
    const keyring = this.requireKeyring();
    let state: AccountEncryptionState;
    try {
      state = await this.api.accountEncryptionKey();
      if (state.account_id !== accountId) throw new UserError(KEY_SETTINGS_CHANGED);
      if (state.last_generation === 0 && (await this.api.creatorRegistry()) === null) return undefined;
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return undefined;
      throw err;
    }
    const generation = state.last_generation + 1;
    if (!Number.isSafeInteger(generation)) throw new UserError(KEY_SETTINGS_CHANGED);
    const key = await keyring.createAccountEncryptionKey(accountId, nextId, generation, true);
    const [registry, pin] = JSON.parse(await keyring.initializeNextCreatorRegistry(accountId, nextId)) as [
      CreatorRegistry, CreatorRegistryPin,
    ];
    if (!saveBrowserCreatorPin(pin)) throw new UserError("署名鍵のチェックポイントを更新できません。");
    saveBrowserCreatorRegistry(registry);
    return { key, registry };
  }

  /** 作り直しの確定のあと：サーバの今の Account Key を確かめて受け付け、同期し直す。 */
  private async finishAccountKeyRotation(epoch: number, state: CheckedMasterState): Promise<void> {
    if (!(await this.adoptFinalizedAccountKey(epoch, state))) {
      if (epoch !== this.epoch) throw new UserError("ロックされています。");
      throw new UserError(ACCOUNT_KEY_FINALIZE_UNKNOWN);
    }
    this.finalizingAccountKey = null;
    await this.syncAfterChange();
  }

  /**
   * 作り直しの確定を受け付ける（自分の確定・ほかの端末の確定）。サーバの今の Account Key が、鍵束の保留の
   * Account Key と同じ ID で、そのラップを今の Master Key で開けて同じ鍵のときだけ、保留を今に移す。
   * 古い Account Key は、受け付けない ID として控える。受け付けたら `true`。
   */
  private async adoptFinalizedAccountKey(epoch: number, state: CheckedMasterState): Promise<boolean> {
    const account = state.account;
    if (account === null || this.accountKeys.rejects(state)) return false;
    let accepted = false;
    await this.exclusive(epoch, async (keyring) => {
      if (state.generation < this.master.generation) return () => undefined;
      if (this.master.account?.id !== account.id) {
        try {
          await keyring.commitNextAccountKey(account.id, account.wrapped);
        } catch {
          return () => undefined;
        }
        this.accountKeys.advance(state, { account: true, pending: false }, this.master.account?.id ?? null);
      }
      accepted = true;
      const next: MasterState = { generation: state.generation, kdf: state.kdf, account, pending: null };
      return () => {
        this.accountKeys.retireInSession(this.master, next);
        this.master = next;
      };
    });
    return accepted;
  }

  /**
   * 同期で世代が進んだとき、作り直しの途中なら、ほかの端末の確定かを見る（`followMasterKey` から呼ぶ）。
   * 確定なら受け付けて `true`（受け付けられなければロックして `false`）。確定でなければ `null`（今までの追従）。
   */
  private async followAccountKeyRotation(epoch: number): Promise<boolean | null> {
    const pending = this.master.pending!;
    const state = await this.readMaster();
    if (epoch !== this.epoch) return false;
    if (state.generation <= this.master.generation) return true;
    if (state.account?.id !== pending.id || !sameMasterKdf(state.kdf, this.master.kdf)) return null;
    if (await this.adoptFinalizedAccountKey(epoch, state)) return true;
    if (epoch === this.epoch && this.keyring !== null) this.lock(KEY_SETTINGS_CHANGED);
    return false;
  }

  /**
   * サーバの保留の Account Key を、今の Master Key で開いて鍵束に入れる（ADR 0019 の 2 の確かめ）。
   * このセッションで捨てた・取りやめた ID なら断る。鍵束に別の保留の鍵があれば捨てる。
   */
  private async ensureNextAccountKey(epoch: number, state: CheckedMasterState): Promise<void> {
    const pending = state.pending!;
    if (this.accountKeys.rejects(state)) throw new KeySettingsRolledBackError();
    if (!sameHierarchy(state, this.master)) {
      await this.syncAfterChange();
      throw new UserError(ACCOUNT_KEY_CONFLICT);
    }
    let opened = false;
    await this.exclusive(epoch, async (keyring) => {
      const held = await keyring.nextAccountKeyId();
      if (held !== null && held !== pending.id) await keyring.discardNextAccountKey();
      try {
        await keyring.unlockNextAccountKey(pending.id, pending.wrapped);
      } catch {
        return () => undefined;
      }
      opened = true;
      this.accountKeys.advance(state, { account: false, pending: true });
      const next: MasterState = { ...this.master, pending };
      return () => {
        this.accountKeys.retireInSession(this.master, next);
        this.master = next;
      };
    });
    if (epoch !== this.epoch) throw new UserError("ロックされています。");
    if (!opened) throw new UserError(ACCOUNT_KEY_UNOPENED);
  }

  /**
   * サーバに作り直しの保留が無くなっていたら（ほかの端末が取りやめた）、手元の保留の鍵を捨てる。確定（今の
   * Account Key が保留の ID になる）は、世代が進むので差分同期の追従（`followMasterKey`）に任せる。
   */
  private async followAccountKeyAbort(epoch: number): Promise<void> {
    const pending = this.master.pending;
    if (!pending) return;
    const state = await this.readMaster();
    if (epoch !== this.epoch || state.pending || state.account?.id === pending.id) return;
    if (this.master.pending?.id !== pending.id) return;
    await this.dropNextAccountKey(epoch);
  }

  /** 取りやめられた作り直しの保留の鍵を捨て、その ID を受け付けない ID として覚える。 */
  private async dropNextAccountKey(epoch: number): Promise<void> {
    await this.exclusive(epoch, async (keyring) => {
      await keyring.discardNextAccountKey();
      const next: MasterState = { ...this.master, pending: null };
      return () => {
        this.accountKeys.retireInSession(this.master, next);
        this.master = next;
      };
    });
  }

  /**
   * 作り直しを取りやめる（ADR 0019 の 5）。1 つでも Vault を切り替えたあとは、サーバが断る
   * （`ACCOUNT_KEY_ROTATION_STARTED`）。始めるときに消したパスキーと、パスキー・復旧キーのラップは戻らない。
   */
  async abortAccountKeyRotation(): Promise<void> {
    this.ensureAccountOperation();
    const pending = this.master.pending;
    if (!pending) return;
    const epoch = this.epoch;
    try {
      await this.api.abortAccountKeyRotation(pending.id);
    } catch (err) {
      if (err instanceof ApiError && err.code === "account_key_rotation_started") {
        throw new UserError(ACCOUNT_KEY_ROTATION_STARTED);
      }
      // ほかの端末が先に取りやめていた・確定していた。今の状態を取り直して当てる。
      if (!(err instanceof ApiError && err.code === "account_key_changed")) throw err;
      await this.accountKeyRotationState();
      return;
    }
    this.accountKeys.retire(pending.id);
    await this.dropNextAccountKey(epoch);
  }
}
