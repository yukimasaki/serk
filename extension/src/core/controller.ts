/**
 * 拡張の service worker の中心（ADR 0014 の 2・5）。WXT にも `chrome` にも依らず、保存場所とタイマーは
 * `Platform` で受け取る。
 *
 * - ログイン：マスターパスワードと Secret Key で普通のセッションにログインし、選ぶ画面のあいだだけ
 *   全 Vault の鍵を開いて名前を出す。選んだら、選んだ Vault を範囲にした拡張用のセッションを発行し、
 *   普通のセッションはログアウトする。選ばなかった Vault の鍵と名前を捨て、Master Key も捨てる
 * - 鍵：選んだ Vault の Vault Key だけを WASM の鍵束に持ち、`chrome.storage.session` に写しておく
 *   （service worker が止められても、ロックの期限まで解錠したままにするため）
 * - 同期：範囲の Vault に絞った差分同期（`vault_ids`）。鍵の世代（`key_epoch`）が持っている鍵と違えば、
 *   その Vault の鍵と平文を捨てて、解錠し直してもらう。確認済みの基準より古い鍵の世代・アイテムの
 *   版番号は使わない（巻き戻しの検知）
 * - ロック：操作しないまま決めた時間が経ったとき・端末のロック・手動。鍵束をゼロ化し、
 *   `chrome.storage.session` の鍵を消し、平文を捨てる。ブラウザを閉じると `chrome.storage.session` が消える
 *
 * 秘密の値（マスターパスワード、Secret Key、鍵、アイテムの値、トークン）は、ログ・エラーの文・
 * 応答に出さない。
 */
import {
  ApiClient,
  ApiError,
  RefreshUnavailableError,
  isAccountEncryptionState,
  type AccountEncryptionState,
  type CreatorRegistry,
  type CreatorRegistryPin,
  type ExtensionApprovalIssued,
  type ExtensionApprovalScopeChangeResponse,
  type ExtensionApprovalPollResult,
  type ExtensionApprovalStarted,
  type AccountInfo,
  type KdfParams,
  type LoginResult,
  type PendingLogin,
  type ServerVault,
  type SessionRevocation,
  type SessionTokens,
  type SyncPage,
} from "@web/api/client";
import { fromBase64Url, readJsonAndWipe, toBase64Url, utf8 } from "@web/lib/encoding";
import { totpCode } from "@web/lib/totp";
import { linkableUrl } from "@web/lib/url";
import { atLeast, costChecks } from "@web/vault/kdfPolicy";
import {
  ACCOUNT_CHANGED,
  SERVER_OUTDATED,
  checkAccount,
  forgetChangedPair,
  pairedAccountId,
  recordAccount,
} from "@web/vault/accountRecords";
import {
  COST_LOWERED,
  COST_OUT_OF_RANGE,
  KEY_SETTINGS_ROLLED_BACK,
  UserError,
  readMasterState,
  type MasterState,
} from "@web/vault/kdfState";
import {
  accountKeyFields,
  accountKeyIdsOf,
  accountKeysRecord,
  mergeAccountKeys,
  parseAccountKeyIds,
  trackAccountKeys,
  type AccountKeyFields,
  type AccountKeyIds,
} from "./accountKeys";
import { KnownRevisions, serializeRevisions, type Known } from "@web/vault/knownRevisions";
import {
  ACCOUNT_KEY_SCOPE,
  RESTORE_CONFLICT,
  RESTORE_WRONG_PASSWORD,
  RestoreScopeError,
  ensureScopeShown,
  isOlderCreatorPin,
  openItems,
  readAll,
  readServer,
  rebuildRecords,
  rolledBackScope,
  type LocalRecords,
  type RestoreScope,
  type VerifiedServer,
} from "@web/vault/serverRestore";
import { isSensitiveVault, type Field, type ItemPayload, type VaultMetadata } from "@web/vault/types";
import { KdfFirstStage, Keyring, parse_secret_key } from "@web/wasm";
import { isSymmetricVaultWrap, openPublicVault, publicVaultRecipient, publicVaultWrapMarker } from "@web/wasm/publicVaultWrap";
import {
  LOST_REVOCATIONS, creatorPinPrefix, creatorRegistryKey, lostCreatorRevocations, parseCreatorPin, parseCreatorRegistry, sameCreatorPin, stillValid,
} from "@web/wasm/creatorPin";
import { TransferKeypair, match_item } from "@web/wasm/pkg/serk_wasm.js";
import {
  AgentError,
  AgentLink,
  DEFAULT_UNLOCK_TIMEOUT_SECS,
  supportsScopedTransfer,
  supportsTransferV2,
  type AgentPeer,
  type AccountAgentStatus,
  type AgentStatus,
  statusFor,
  type AgentUnlockResult,
  type AgentV2Meta,
  type AgentVaultRef,
  type NativePort,
} from "./agentLink";
import { Autofill, type FillableItem, type ItemSource, type Pages } from "./autofill/autofill";
import { ClipboardClearer, type ClipboardPlatform } from "./clipboard";
import { loginFields, loginValues } from "./autofill/match";
import { ChromeKnownStorage, WriteQueue } from "./knownStore";
import {
  ACCOUNT_MISMATCH, AGENT_UPDATE_REQUIRED, CREATOR_PIN_REREGISTER, CREATOR_REGISTRY_OLDER, ROLLBACK, VAULT_KEY_REWRAP,
  type AgentPasskeyPending, type CandidateView, type ConfirmRestoreRequest, type CreatorIssue, type CreatorIssueKind,
  type ItemView, type LoginRequest, type Request, type Response, type Status, type VaultView, type View,
} from "./messages";
export { ACCOUNT_MISMATCH, AGENT_UPDATE_REQUIRED, CREATOR_PIN_REREGISTER, CREATOR_REGISTRY_OLDER, VAULT_KEY_REWRAP };
import { openSymmetricVault, restoreKeyring } from "./restoreKeyring";
import { agentScopeOf, hasDropped, sameIds, scopeChangeNeeded, scopeMissing } from "./scopeChange";
import { isApprovalPage, normalizeServerUrl } from "./serverUrl";
import {
  AUTO_LOCK_CHOICES,
  autoLockChoices,
  effectiveAutoLock,
  LOCAL_ACCOUNT,
  LOCAL_ITEM_OPTIONS,
  LOCAL_REVOCATIONS,
  LOCAL_REVOKED,
  LOCAL_SETTINGS,
  SESSION_ACCESS_TOKEN,
  SESSION_AGENT_APPROVAL,
  SESSION_LAST_ACTIVE,
  SESSION_RESTORE_CONFIRMED,
  SESSION_UNLOCK,
  accountKeyIdsKey,
  accountKnownKey,
  accountMarkersKey,
  asAgentAccount,
  forRevocation,
  heldAccounts,
  knownKey,
  knownKeyOf,
  limitHeld,
  recoveryNoticeKey,
  parseAccount,
  parseAgentApproval,
  parseItemOptions,
  parseRecoveryNotice,
  parseRevocations,
  parseRevoked,
  parseSettings,
  parseUnlock,
  restrictAccess,
  withoutHeld,
  withoutScopeChange,
  withoutScopeShrink,
  type ItemOptions,
  type RestrictableArea,
  type StoredAccount,
  type StoredAgentApproval,
  type StoredRecoveryNotice,
  type StoredSettings,
  type StoredUnlock,
  type PendingRevocation,
} from "./storage";

export type Platform = {
  local: RestrictableArea;
  session: RestrictableArea;
  now(): number;
  /** `loadWasm` に渡す `.wasm` の読み込み。 */
  loadWasm(): Promise<void>;
  /** ロックの確認を `at`（ミリ秒）に予約する（`chrome.alarms`）。 */
  scheduleLock(at: number): void;
  clearLockSchedule(): void;
  /** サーバの origin へのアクセスが許可されているか（`chrome.permissions`）。 */
  hasHostPermission(origin: string): Promise<boolean>;
  deviceName: string;
  /** この拡張の ID（承認の要求で申告する）。 */
  extensionId: string;
  /** タブのフレームと content script（候補の表示と入力。ADR 0014 の 4）。 */
  pages?: Pages;
  /** 候補の ID を作る（テストでは差し替える）。 */
  newId?: () => string;
  /** 常駐エージェントのホストにつなぐ（`chrome.runtime.connectNative`。ADR 0014 の 6）。無ければつながない。 */
  connectNative?: () => NativePort;
  /** コピーした値を消す（#430）。無ければ消さない。 */
  clipboard?: ClipboardPlatform;
  /** 新しいタブで開く（`chrome.tabs.create`。2 段階認証の承認の画面、ADR 0015 の 3-2）。 */
  openTab?: (url: string) => Promise<void>;
};

const NO_PAGES: Pages = {
  getAllFrames: async () => null,
  send: async () => {
    throw new Error("no pages");
  },
};

const DEFAULT_ITEM_OPTIONS: ItemOptions = { fillOnly: false, hostOnly: false };

/** 選ぶ画面を開いたままにできる時間。過ぎたら、開いた鍵と普通のセッションを捨てる。 */
export const SELECTING_TIMEOUT_MS = 5 * 60 * 1000;
/** 解錠しているあいだ、この間隔で同期する（ポップアップを開いたときと、定期の確認のとき）。 */
export const SYNC_INTERVAL_MS = 5 * 60 * 1000;
/** 410（取り直し）を続けて受けたときに、全件を取り直す回数の上限。 */
const MAX_FULL_RESYNCS = 3;
/** 失効の要求を送り直すのをやめるまでの時間（サーバのリフレッシュトークンの既定の期限と同じ 30 日）。 */
export const REVOCATION_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
/** 失効の要求 1 本の時間の上限。 */
const REVOCATION_TIMEOUT_MS = 15 * 1000;
/** 範囲を縮める要求の時間の上限（裏で送るので、利用者の操作を長く待たせない）。 */
const SHRINK_TIMEOUT_MS = 15 * 1000;
/** 変更を終わらせるときに、縮めているあいだのポリシーの変化に合わせて縮め直す回数の上限（最初の 1 回を含む）。 */
const MAX_SHRINK_ROUNDS = 3;
/** 拡張用のセッションの範囲に入れられる Vault の数の上限（サーバと同じ）。 */
const MAX_SCOPE_VAULTS = 100;

export const LOCKED_IDLE = "一定時間操作がなかったため、ロックしました。";
export const LOCKED_DEVICE = "デバイスがロックされたため、ロックしました。";
/** 承認を待つあいだに、拒否された・期限が切れた（ADR 0015 の 3-2）。 */
export const APPROVAL_EXPIRED = "ログインが拒否されたか、有効期限が切れました。もう一度ログインしてください。";
/** 承認を待つあいだに service worker が止まり、ログインを取りやめた。 */
export const APPROVAL_INTERRUPTED = "拡張機能が再起動したため、ログインを中止しました。もう一度ログインしてください。";
/** 承認を待つ時間の上限（手元の経過時間。期限そのものはサーバが 410 で知らせる）。 */
export const APPROVAL_WAIT_MS = 15 * 60 * 1000;
/**
 * 承認の問い合わせの間隔の上限（秒）。問い合わせのたびに拡張の API を呼んで service worker を起こしておくので、
 * MV3 が止める 30 秒より短くする。
 */
const MAX_APPROVAL_INTERVAL_SECS = 25;
/** ロック中にポップアップを開いたとき、セッションの確かめを繰り返さない間隔（ポップアップの読み直しのため）。 */
const SESSION_CHECK_INTERVAL_MS = 10_000;
/** ポップアップを開いたとき、つなげなかった常駐エージェントにつなぎ直さない間隔（ポップアップの読み直しのため）。 */
const AGENT_CHECK_INTERVAL_MS = 10_000;
/** パスワードの入力欄を出す前に、セッションの確かめを待つ時間。 */
const SESSION_CHECK_WAIT_MS = 3_000;
/** サーバの間隔が読めないときの間隔（秒。RFC 8628 の既定）。 */
const DEFAULT_APPROVAL_INTERVAL_SECS = 5;
/**
 * 承認を待っていることの印（`chrome.storage.session`）。問い合わせのたびに書き、拡張の API を呼ぶことで
 * ポップアップを閉じても service worker を止めさせない。秘密の値は入れない。
 */
const SESSION_APPROVAL = "approvalSince";
export const SESSION_EXPIRED = "セッションの期限が切れました。ログインし直してください。";

/** サーバがセッションを失効させた理由の案内（401 `session_revoked`。WebUI と同じ文言）。 */
export function revokedNotice(revocation: SessionRevocation): string {
  const at = new Date(revocation.at).toLocaleString("ja-JP");
  return revocation.reason === "recovery"
    ? `${at} に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。`
    : `${at} に、マスターパスワードが変更されました。ログインし直してください。`;
}

/** ログインのあとの、復旧キーで再設定されたことの知らせ（WebUI と同じ文言）。 */
export function recoveryNotice(event: RecoveryEvent): string {
  const device = event.device ? ` ${event.device} から` : "";
  return `${new Date(event.at).toLocaleString("ja-JP")} に${device}、復旧キーでマスターパスワードが再設定されました。`;
}

type RecoveryEvent = Pick<StoredRecoveryNotice, "at" | "device">;
type AccountRecoveryNotice = { key: string; event: StoredRecoveryNotice; pendingSave?: true };

function recoveryId(notice: AccountRecoveryNotice): string {
  return JSON.stringify([notice.key, notice.event.at]);
}

/** `GET /account` や承認の応答の `recovery_used_at`・`recovery_used_device`（WebUI と同じ確かめ）。 */
function recoveryEventOf(info: { recovery_used_at?: unknown; recovery_used_device?: unknown } | null): RecoveryEvent | undefined {
  const at = info?.recovery_used_at;
  if (typeof at !== "number" || !Number.isSafeInteger(at) || at < 0 || at > 8_640_000_000_000_000) return undefined;
  return { at, device: typeof info?.recovery_used_device === "string" ? info.recovery_used_device : null };
}
export const WRONG_PASSWORD = "マスターパスワードか Secret Key が正しくありません。";
/** ログインは通ったが、Account Key を開けなかった（サーバの値が壊れているか、ほかの端末の変更と行き違った）。 */
export const ACCOUNT_KEY_UNOPENED = "鍵を開けませんでした。もう一度お試しください。";
export const KEY_ROTATED = "別のデバイスで Vault の鍵が変更されました。";
export { ROLLBACK };
/** 確認の画面を開いているあいだに拡張が起き直し、何と比べて止まったのかが残っていない。 */
export const RESTORE_DISCARDED = "サーバの復元の確認が無効になりました。もう一度お試しください。";
/** パスキーの承認で発行したセッションでは、鍵の設定を読めない（ADR 0014 の 9-4）ので、復元を確認できない。 */
export const RESTORE_NEEDS_PASSWORD_LOGIN =
  "パスキーの承認でログインしているため、復元を確認できません。ログアウトして、マスターパスワードでログインし直してください。";
/** 鍵の階層の版 1 のころに戻った。Account Key のラップが無いので、つなぐ形では確かめられない。WebUI で確認すると版 2 に切り替わる。 */
export const RESTORE_AGENT_V1 =
  "鍵の形式が古いデータに戻っています。先に WebUI にログインして、サーバの復元を確認してください。";
/** 作り直した控えを保存できなかった（WebUI と同じ文）。 */
export const RESTORE_NOT_SAVED = "このブラウザに保存できませんでした。もう一度お試しください。";
export const VAULT_MISSING = "選んだ Vault が見つかりません。";
export const UNDECRYPTABLE = "復号できないアイテムがあります。";
export const NO_VAULT = "開ける Vault がありません。";
export const ITEM_NOT_FOUND = "アイテムが見つかりません。";
/** `getTotp` の対象のアイテムに、ワンタイムパスワードのフィールドが無い。 */
export const TOTP_NOT_FOUND = "ワンタイムパスワードが登録されていません。";
/** `getLoginField` の対象のアイテムに、そのフィールドの値が無い。 */
export const LOGIN_FIELD_NOT_FOUND = "コピーする値がありません。";
export const LOCKED_AGENT = "Windows サービスがロックされたため、ロックしました。";
export const AGENT_DISCONNECTED = "Windows サービスとの接続が切れたため、ロックしました。";
export const AGENT_POLICY_CHANGED = "拡張機能で使う Vault が変更されました。";
export const AGENT_UNAVAILABLE = "Windows サービスに接続できません。Windows の［サービス］で「serk agent」が実行中か確認してください。";
/** 切り替えの前に試した結果が、つなぎが切れたか、解錠したか、拡張が起き直したので残っていない。 */
export const AGENT_SWITCH_DISCARDED = "切り替えの確認が無効になりました。もう一度お試しください。";
const CANCELLED_BY_LOCK = "ロックされたため、取り消しました。";
export const AGENT_LOCKED_DURING_APPROVAL = "承認中に Windows サービスがロックされました。";
/** 預けていない・世代が古い・CLI と違う URL のサーバの鍵として預けてある（#368）、のどれか。 */
export const AGENT_KEY_STALE = "Windows サービスに保存した鍵が古いか、CLI とサーバの URL が一致しません。WSL で serk unlock を実行し、URL を確認してください。";
export const AGENT_HELLO_ONLY = "Windows Hello でロックを解除してください。";
/** 鍵導出のパラメータを持たないアカウント（承認でのログイン）は、マスターパスワードで解錠できない（ADR 0014 の 9-4）。 */
export const PASSWORD_UNLOCK_UNAVAILABLE = "マスターパスワードではロックを解除できません。ログインし直してください。";
/** 承認の待ちが無い（取り消したあと、または別の要求を始めたあと）。 */
export const AGENT_APPROVAL_NOT_STARTED = "承認待ちのリクエストはありません。";
/** 範囲の変更の API が無いか、パスキーの設定が無いサーバ。 */
export const APPROVAL_UNSUPPORTED = "サーバがパスキーの承認に対応していません。";
/** 承認は済んだが、発行されたセッションを受け取れなかった・使えなかった。 */
export const APPROVAL_LOST = "承認の結果を受け取れませんでした。もう一度お試しください。";
/** 範囲の変更が 410 になったか、期限が過ぎた（外れた Vault が無いので、前の範囲のまま使える）。 */
export const SCOPE_CHANGE_EXPIRED = "拡張機能で使う Vault の変更が拒否されたか、有効期限が切れました。";
/** 範囲の変更が済まず、ポリシーから外れた Vault があるので、前のセッションを失効させた。 */
export const SCOPE_CHANGE_SIGNED_OUT = "拡張機能で使う Vault の変更が完了しなかったため、ログアウトしました。";
/** ［再試行］で送り直した、範囲を縮める要求が、まだサーバに届かない。 */
export const SHRINK_RETRY_FAILED = "再試行に失敗しました。";
export const AGENT_SLOW = "Windows サービスの応答がタイムアウトしました。もう一度ログインしてください。";
/** ログインするサーバとアカウントに許可した Vault が無い（更新の直後は、許可し直すまで必ずこうなる。#368）。 */
export const AGENT_NO_VAULT = "拡張機能で使う Vault がありません。serk agent extension-vaults --add <Vault> で追加してください。";
/** この版より前にログインし、サーバが `account_id` を返す版になった（ADR 0016 の 3-3）。 */
export const RELOGIN_FOR_ACCOUNT_ID = "ログインし直してください。";

/** ［この端末から削除］で、記録を消し切れなかった（WebUI の `FORGET_FAILED` と同じ文）。 */
export const FORGET_CHANGED_FAILED = "このデバイスから削除できませんでした。";

/**
 * このメールアドレスで前にログインしたアカウントと違う `account_id` が返った（ADR 0016 の 3-3 の `changed`）。
 * 同期を始めずにログインを止め、ポップアップに文と［この端末から削除］を出す（`View.accountChanged`）。
 */
class AccountChanged extends UserError {
  constructor() {
    super(ACCOUNT_CHANGED);
    this.name = "AccountChanged";
  }
}

/**
 * 前のアカウントと同じか（ADR 0016 の 3-3）。どちらかが `account_id` を持てば `account_id` で、どちらも持たない
 * （`GET /account` の無い古いサーバ）ならサーバの URL とメールアドレスで決める。
 */
function sameAccount(
  prev: StoredAccount | null,
  next: Pick<StoredAccount, "serverUrl" | "email" | "accountId">,
): StoredAccount | null {
  if (!prev || prev.serverUrl !== next.serverUrl) return null;
  if (typeof prev.accountId === "string" || typeof next.accountId === "string") {
    return prev.accountId === next.accountId ? prev : null;
  }
  return prev.email.toLowerCase() === next.email.toLowerCase() ? prev : null;
}

/** サーバの URL とメールアドレスが同じか（`account_id` を確かめる前の見分け）。 */
function sameLoginName(a: Pick<StoredAccount, "serverUrl" | "email">, b: Pick<StoredAccount, "serverUrl" | "email">): boolean {
  return a.serverUrl === b.serverUrl && a.email.toLowerCase() === b.email.toLowerCase();
}

/** 同じアカウントか。`account_id` を控えていない古い記録は、サーバの URL とメールアドレスで決める（比べるだけで、書き換えない）。 */
function matchesIdentity(opened: Identity, identity: Identity): boolean {
  if (typeof opened.accountId !== "string") return sameLoginName(opened, identity);
  return opened.serverUrl === identity.serverUrl && opened.accountId === identity.accountId;
}

function parseIdentity(value: unknown): Identity | null {
  if (typeof value !== "object" || value === null) return null;
  const { serverUrl, email, accountId } = value as Record<string, unknown>;
  if (typeof serverUrl !== "string" || typeof email !== "string") return null;
  return { serverUrl, email, accountId: typeof accountId === "string" ? accountId : null };
}

/**
 * 承認でのログインが確定しなかったとき、前の記録に戻してよいか。同じアカウントのほか、`account_id` を控えていない
 * 古い記録（拡張だけで解錠する形）は、サーバの URL とメールアドレスで決める。戻すのは前の記録そのもので、Secret Key を
 * 新しいアカウントの記録に写すことも、送ることもしない。
 */
function canRestore(prev: StoredAccount, next: Pick<StoredAccount, "serverUrl" | "email" | "accountId">): boolean {
  if (sameAccount(prev, next)) return true;
  return (
    !prev.agent &&
    typeof prev.accountId !== "string" &&
    prev.serverUrl === next.serverUrl &&
    prev.email.toLowerCase() === next.email.toLowerCase()
  );
}

/** 確定していないセッションの控えにある、戻せる記録のうち、拡張だけで解錠する形のもの。 */
function standaloneHeld(account: StoredAccount): StoredAccount | null {
  return heldAccounts(account).find((held) => !held.agent && canRestore(held, account)) ?? null;
}

type Selecting = {
  api: ApiClient;
  /** 普通のセッションの今のトークン（捨てるときに失効させる）。 */
  fullTokens: { current: SessionTokens | null };
  keyring: Keyring;
  account: StoredAccount;
  creatorPin: CreatorRegistryPin | null;
  candidates: { id: string; label: VaultLabel | null; server: ServerVault; opened: boolean }[];
  preselected: Set<string>;
  /** ログインしたアカウントの確認済みの基準（確定するまで、今のアカウントの基準とは別に持つ）。 */
  known: OpenedKnown;
  /** 控えより古くて開けない Vault があるときの、復元の確認の画面に出す範囲。無ければ `null`。 */
  older: RestoreScope | null;
  timer: ReturnType<typeof setTimeout>;
};

/** Auth Key でログインしたあと、ログインを終えるのに要るもの（2 段階認証を待つあいだも持つ）。 */
type SignIn = {
  api: ApiClient;
  fullTokens: Selecting["fullTokens"];
  /** 鍵導出の第 1 段。終えるか取りやめたら消す。 */
  stage: KdfFirstStage;
  /** Secret Key のバイト列。終えるか取りやめたら 0 で埋める。 */
  secretKey: Uint8Array;
  serverUrl: string;
  email: string;
  kdf: KdfParams;
  same: boolean;
  prev: StoredAccount | null;
  storeSecretKey: boolean;
  reselect: boolean;
  epoch: number;
  /** 利用者がサーバの復元を確認したログイン（ADR 0019 の 7-1）。`shown` は確認の画面に出した範囲。 */
  restore: { shown: RestoreScope } | null;
};

/** 控えより古い状態で止まったログインかロックの解除。復元の確認の画面を開くのに使う。 */
type RestoreOffer = Pick<StoredAccount, "serverUrl" | "email"> & {
  scope: RestoreScope;
  storeSecretKey: boolean;
  /** 解錠中の食い違いから始めた確認。同期で食い違いが無くなれば消す（ログインと解除で止まったものは消さない）。 */
  live: boolean;
};

type Identity = Pick<StoredAccount, "serverUrl" | "email" | "accountId">;

/**
 * 復元を確認したアカウントと、確認した一覧で有効に戻った、失効した署名鍵の ID。`accountKeyId` はその一覧の
 * Account Key（作り直したら、もう使われない）。
 */
type RestoreConfirmed = Identity & { returned?: { accountKeyId: string; signers: string[] } };

function parseRestoreConfirmed(value: unknown): RestoreConfirmed | null {
  const identity = parseIdentity(value);
  const { accountKeyId, signers } = ((value ?? {}) as { returned?: { accountKeyId?: unknown; signers?: unknown } }).returned ?? {};
  return identity && typeof accountKeyId === "string" && Array.isArray(signers) && signers.every((id) => typeof id === "string")
    ? { ...identity, returned: { accountKeyId, signers } } : identity;
}

/** 復元の確認で比べる、前に開いて確かめた鍵の状態。Secret Key・鍵・トークンは入れない。 */
type OpenedKeys = Identity & Pick<StoredAccount, "masterKdf"> & AccountKeyIds;

/** 2 段階認証の承認を待っているログイン（ADR 0015 の 3-2）。service worker のメモリにだけ持つ。 */
type Approving = {
  signIn: SignIn;
  pending: PendingLogin;
  startedAt: number;
  /** 問い合わせの間隔（秒）。 */
  interval: number;
  timer: ReturnType<typeof setTimeout> | null;
  /** 復旧コードを送っているあいだ。問い合わせの結果で取りやめない（送った復旧コードで保留中のログインが消える）。 */
  recovering: boolean;
  /**
   * 承認されて、ログインの続き（`afterSignIn`）を行っているあいだ。終わるまで状態は `approving` のままにし、
   * ポップアップに読み直しを続けさせる。取りやめても、鍵は続きの処理が終わってから消す。
   */
  completing: boolean;
  /** 復旧コードを送っているあいだに、問い合わせで承認を受け取った（トークンは `api` に入っている）。 */
  approvedByPoll: boolean;
};

type Revocation = { entry: PendingRevocation; accessToken: string; persist: boolean };

type OpenedKnown = { key: string; store: ChromeKnownStorage; known: KnownRevisions };

type ItemEntry = { vaultId: string; id: string; payload: ItemPayload; trashed: boolean };

/**
 * 形 2（`:c:` の公開鍵でラップした Vault Key）で受け取った Vault の控え（ADR 0014 の 9-2）。
 * 渡したあとも種別と値を決め直さず、同期で届いた行が 1 つでも違えば鍵と平文を捨てる。
 */
type AgentV2Entry = {
  meta: AgentV2Meta;
  /** 受け取ったときの `publicVaultWrapMarker`。 */
  marker: string | null;
  generation: number;
  keyEpoch: number;
};

/** 常駐エージェントに求める Vault と、照合に使う値（`readAgentVaults`・`readAgentCheckpoint`）。 */
type AgentKeyRequest = {
  states: Map<string, VaultView["state"]>;
  servers: Map<string, ServerVault>;
  refs: AgentVaultRef[];
  /** 形 2 で求める Vault。 */
  v2VaultIds: string[];
  /** サーバが 404 を返した Vault。 */
  notFound: string[];
  /** 求められない・照合に外れたときの利用者への案内（ADR 0014 の 9-2）。同じ案内は 1 回だけ積む。 */
  guidance: string[];
  /** 停止理由の対象になった Vault ID。 */
  issueVaults: string[];
  /** 鍵を使う相手（ログイン中のアカウントの値）。応答の値は使わない。 */
  peer: AgentPeer;
  checkpoint: CreatorRegistryPin | null;
};

/** 受け取って開けた鍵（`receiveAgentKeys`）。`keyring` は、使い終わったら必ず消す。 */
type ReceivedAgentKeys = {
  keyring: Keyring;
  result: AgentUnlockResult;
  opened: ServerVault[];
  epochs: Map<string, number>;
  names: Map<string, VaultLabel | null>;
  v2Vaults: Map<string, AgentV2Entry>;
  /** 常駐エージェントが鍵を返さなかった Vault がある（預けていないか、世代が古い）。 */
  stale: boolean;
};

/**
 * 切り替えの前に、鍵を受け取れるかを試した結果。鍵は入れない。ロック・解錠・ログインのたびと、ポリシーの版が
 * 変わったか、つなぎが切れたときに捨てる。
 */
type AgentSwitchTrial = {
  policyVersion: number;
  /** 1 つでも開けた（続けるかを利用者が選べる）。 */
  opened: boolean;
  /** 開けなかった Vault の ID。 */
  unopened: string[];
  notices: string[];
};

/** 処理の途中でロックやログアウトがあった。結果は使わない。 */
class Cancelled extends Error {
  constructor() {
    super("取り消しました。");
    this.name = "Cancelled";
  }
}

function itemKey(vaultId: string, itemId: string): string {
  return `${vaultId}/${itemId}`;
}

/** アイテムのワンタイムパスワードのフィールド（WebUI の詳細と同じく、型が `totp` の最初のフィールド）。 */
function totpField(payload: ItemPayload): Field | null {
  for (const section of payload.sections) {
    for (const field of section.fields) {
      if (field.type === "totp") return field;
    }
  }
  return null;
}

/** 利用者に出す文にする。秘密の値やサーバ・WASM の内部の文は出さない。 */
export function describeError(err: unknown, context: "login" | "other" = "other"): string {
  if (err instanceof UserError) return err.message;
  if (err instanceof Cancelled) return CANCELLED_BY_LOCK;
  if (err instanceof ApiError) {
    switch (err.status) {
      case 401:
        return context === "login"
          ? "メールアドレス、マスターパスワード、Secret Key のいずれかが正しくありません。"
          : SESSION_EXPIRED;
      case 403:
        return "この操作は拡張機能のセッションでは使えません。";
      case 404:
        return VAULT_MISSING;
      case 429:
        return "試行回数が上限に達しました。しばらくしてからやり直してください。";
      case 503:
        return "サーバが混み合っています。しばらくしてからやり直してください。";
      default:
        return `サーバでエラーが発生しました（${err.code}）。`;
    }
  }
  if (err instanceof TypeError) return "サーバに接続できません。";
  return "エラーが発生しました。";
}

export class Controller {
  private readonly platform: Platform;
  private ready: Promise<void> | null = null;

  private account: StoredAccount | null = null;
  private settings: StoredSettings = parseSettings(undefined);
  /** 拡張用のセッションのクライアント。 */
  private api: ApiClient | null = null;
  private known: KnownRevisions | null = null;
  /**
   * 前にログインしたアカウントと違うので止めたログイン（ADR 0016 の 3-3 の `changed`）。サーバとメールアドレスと、
   * 止めたときにこのメールアドレスと組だった前の `account_id`。［この端末から削除］（`forgetChangedAccount`）で、
   * この ID の記録を消す。消し終えるまで持ち、途中で失敗したらやり直せるようにする。
   */
  private accountChanged: {
    serverUrl: string;
    email: string;
    previousId: string;
    /** 対象のアカウントを置いていた。セッションの領域のアクセストークンも消し切るまで、やり直しで消す。 */
    clearSession?: boolean;
  } | null = null;
  /** ログインで確かめた、まだ印に残していないアカウント（初回の同期が済んだら残す。ADR 0016 の 3-3）。 */
  private pendingRecord: { serverUrl: string; email: string; accountId: string; recovery?: RecoveryEvent } | null = null;
  private knownStore: ChromeKnownStorage | null = null;
  private knownKeyName: string | null = null;

  /** 選んだ Vault の Vault Key だけを持つ鍵束（Master Key は持たない）。ロック中は `null`。 */
  private keyring: Keyring | null = null;
  /** 鍵束に入っている Vault Key の世代。 */
  private keyEpochs = new Map<string, number>();
  private publicWraps = new Map<string, string>();
  /** 形 2 で受け取った Vault の控え（ADR 0014 の 9-2。メモリの中だけ）。 */
  private agentV2Vaults = new Map<string, AgentV2Entry>();
  private unlockedCreatorPin: CreatorRegistryPin | null = null;
  private vaultStates = new Map<string, VaultView["state"]>();
  /** 復号した Vault の名前と高機密の印。復号できなければ `null`。 */
  private vaultNames = new Map<string, VaultLabel | null>();
  /** 復号したアイテム。service worker のメモリにだけ置く。 */
  private items = new Map<string, ItemEntry>();
  private cursor = 0;
  private lastSyncAt = 0;
  /** ロック中にセッションを最後に確かめた時刻（`checkSession`）。 */
  private lastSessionCheck = Number.NEGATIVE_INFINITY;
  /** 裏で走らせた同期のうち、終わっていない数。 */
  private pendingSyncs = 0;

  private selecting: Selecting | null = null;
  private approving: Approving | null = null;
  /** 範囲の Vault が 404 で、範囲の変更が要ると分かったときのポリシーの版（ポリシーの一覧だけでは分からない）。 */
  private scopeNotFound: number | null = null;
  /**
   * 範囲を縮める要求を送らない相手。API の無いサーバの origin と、断られたセッションとポリシーの版の組
   * （`shrinkKey`）。1 分ごとに送り続けないよう、service worker が動いているあいだだけ覚える。
   */
  private shrinkRefused = new Set<string>();
  /** 401 の扱いを自分で決める要求を送っているクライアント（`onExpired` に任せない）。 */
  private probing: ApiClient | null = null;
  /** 今のクライアントが最後に期限切れを知らせたときの、サーバが返した失効の理由。 */
  private lastRevocation: SessionRevocation | undefined;
  /** 最後に受け取った承認の要求の ID（定期の確認やほかのポップアップが先に受け取ったことを、問い合わせに返す）。 */
  private receivedApproval: string | null = null;
  /** 承認でのログインと範囲の変更（ADR 0014 の 9-4）で、まだ済んでいない要求（session にも置く）。 */
  private agentApproval: StoredAgentApproval | null = null;
  private notices: string[] = [];
  /** 署名鍵の状態で止まった理由。画面の主操作と対象 Vault を決める（`View.creatorIssue`）。 */
  private creatorIssue: CreatorIssue | null = null;
  /** チェックポイント登録で未確認だった `:c:` 記録の件数。再解錠後の案内に残す。 */
  private remainingUnverified = 0;
  /** 止まったログインかロックの解除。通るまで（か、ほかのログインを始めるまで）持つ。 */
  private restoreOffer: RestoreOffer | null = null;
  /**
   * 復元の確認で比べる相手（`rememberOpened`）。選ぶ画面で開いた鍵の状態は保存していないので、確認が失敗しても、
   * 次の確認が通るまでここに持つ。ログアウト・別のアカウントへの切り替え・［この端末から削除］で捨てる。
   */
  private openedKeys: OpenedKeys[] = [];
  /** 復元を確認したあとの、マスターパスワードの案内をまだ閉じていないアカウント（session にも置く）。 */
  private restoreConfirmed: RestoreConfirmed | null = null;
  /** 解錠しているあいだに、控えより古くて捨てたアイテム（`itemKey`）。 */
  private olderItems = new Set<string>();
  /** 解錠しているあいだに、サーバの署名鍵の一覧が確認値より古いと分かった。 */
  private olderCreators = false;
  private recovery: AccountRecoveryNotice | null = null;
  private recoveryRetry: Promise<void> | null = null;
  /** ロック・ログアウト・選び直しのたびに進める。途中の処理は、進んでいたら結果を捨てる。 */
  private epoch = 0;
  /**
   * ログアウトのたびに進める。ログアウトはキューを通らないので、セッションを発行してから保存するまでのあいだに
   * 割り込める。進んでいたら、発行されたセッションを置かない（ロックでは置いてロックの状態にする）。
   */
  private signOuts = 0;
  private queue: Promise<unknown> = Promise.resolve();
  /** アカウントの記録の書き込みの列（`persist`）。中から `writes` に並べることはあるが、逆はしない。 */
  private persisting: Promise<unknown> = Promise.resolve();
  /** 確認済みの基準の書き写しの列。 */
  private readonly writes = new WriteQueue();
  /** 失効させるセッションの一覧の読み書きを順にする。 */
  private revoking: Promise<unknown> = Promise.resolve();
  /** 失効させる普通のセッション（メモリの中だけ）。 */
  private memoryRevocations: PendingRevocation[] = [];
  /** 失効を送っている最中のリフレッシュトークン。 */
  private sending = new Set<string>();
  /** アイテムごとの入力の設定（`chrome.storage.local`）。 */
  private itemOptions = new Map<string, ItemOptions>();
  /** 常駐エージェントとのつなぎ（つなぐ形のアカウントと、ログインのときだけ開く）。 */
  private link: AgentLink | null = null;
  /** 最後に、アカウントの分に絞った状態（`scopedStatus`）。 */
  private scoped: { from: AgentStatus; serverUrl: string; accountId: string | null | undefined; status: AccountAgentStatus } | null = null;
  /** 拡張だけで解錠する形で、つなぐ形に切り替えられるかを確かめている最中か（`checkAgent`）。 */
  private agentChecking = false;
  /** 切り替えの前に鍵を試しているか、要求を送っている最中か（二重に始めない。一覧が空になっても、つなぎを閉じずに `startAgentSwitch` に確かめさせる）。 */
  private agentSwitching = false;
  /** 切り替えの前に試した結果（鍵は入れない）。 */
  private agentSwitchTrial: AgentSwitchTrial | null = null;
  /** 試した結果を捨てた理由（続けようとしたときに出す）。 */
  private agentSwitchDiscarded: string | null = null;
  /** `checkAgent` で最後につないだ時刻。 */
  private lastAgentCheck = Number.NEGATIVE_INFINITY;
  /** 常駐エージェントに鍵を求めているあいだの、受取先の指紋（表示だけ）。 */
  private agentFingerprint: string | null = null;
  /** 常駐エージェントから鍵を受け取ったときの、常駐エージェントの状態。変わったら `lockOnAgentChange` で確かめる。 */
  private agentSession: AgentSession | null = null;
  private readonly autofill: Autofill;
  private readonly clipboard: ClipboardClearer | null;
  private readonly itemSource: ItemSource = {
    fillable: () => this.fillable(),
    epoch: () => this.epoch,
  };

  constructor(platform: Platform) {
    this.platform = platform;
    this.clipboard = platform.clipboard ? new ClipboardClearer(platform.session, () => platform.now(), platform.clipboard) : null;
    this.autofill = new Autofill(
      platform.pages ?? NO_PAGES,
      (urls, hostOnly, frames) => match_item(urls, hostOnly, frames),
      platform.newId ?? (() => crypto.randomUUID()),
      () => platform.now(),
    );
  }

  // ---- 起動 ----

  /** service worker が起きたときに一度だけ呼ぶ。保存場所を絞ってから、解錠の状態を戻す。 */
  start(): Promise<void> {
    this.ready ??= this.restore().then(() => {
      // 前に届かなかった失効の要求を送り直す（待たない）。
      void this.retryRevocations();
      // 承認で受け取ったセッションの最初の要求が済む前に止まっていたら、続きから進める（待たない）。
      if (this.account?.unconfirmed) void this.enqueue(() => this.confirmSession()).catch(() => undefined);
      // 範囲の変更の途中でブラウザを閉じ、期限が過ぎていたら終わらせる（待たない）。
      void this.expireScopeChange().catch(() => undefined);
      // 起動のあいだに常駐エージェントの状態が届いていたか、前に届かなかった控えがあれば、範囲を縮める（待たない）。
      this.requestShrink();
    }, (err: unknown) => {
      // 一時的な失敗（WASM の読み込みなど）なら、次の要求で起動し直す。
      this.ready = null;
      throw err;
    });
    return this.ready;
  }

  private async restore(): Promise<void> {
    const { local, session } = this.platform;
    await restrictAccess(local, session);
    await this.platform.loadWasm();
    const got = await local.get([LOCAL_ACCOUNT, LOCAL_SETTINGS, LOCAL_ITEM_OPTIONS, LOCAL_REVOKED]);
    this.settings = parseSettings(got[LOCAL_SETTINGS]);
    this.itemOptions = parseItemOptions(got[LOCAL_ITEM_OPTIONS]);
    this.account = parseAccount(got[LOCAL_ACCOUNT]);
    // 失効の理由を受け取ってから、まだログインし直していない。
    const revoked = parseRevoked(got[LOCAL_REVOKED]);
    if (revoked && this.account?.refreshToken === null && revoked.serverUrl === this.account.serverUrl) {
      this.addNotice(revokedNotice(revoked));
    }
    // つなぐ形なら、ホストを起こしておく（Port を開いておくと、service worker が止められない。状態は後で届く）
    if (this.account?.agent) void this.agentLink()?.open();
    if (this.account) {
      // Account Key の ID の控えを、2 か所でそろえる（記録にだけ控えていた前の版から移すときも）。書けなくても起動は続ける。
      this.account = await this.withSeenAccountKeys(this.account);
      await local.set(accountKeysEntry(this.account)).catch(() => undefined);
      this.recovery = await this.loadRecoveryNotice(this.account);
      await this.openKnown(this.account);
      this.api = this.makeApi(this.account);
    }
    const s = await session.get([SESSION_UNLOCK, SESSION_ACCESS_TOKEN, SESSION_LAST_ACTIVE, SESSION_APPROVAL, SESSION_AGENT_APPROVAL, SESSION_RESTORE_CONFIRMED]);
    this.restoreConfirmed = parseRestoreConfirmed(s[SESSION_RESTORE_CONFIRMED]);
    // 承認を待っているあいだに service worker が止まった。導出した鍵は持ち越せないので、取りやめたと知らせる。
    if (s[SESSION_APPROVAL] !== undefined) {
      await session.remove([SESSION_APPROVAL]);
      this.addNotice(APPROVAL_INTERRUPTED);
    }
    // パスキー承認ログインの待ちを戻す（ポップアップを閉じても、開き直したら続けられる）。期限切れは捨てる。
    this.agentApproval = parseAgentApproval(s[SESSION_AGENT_APPROVAL]);
    if (s[SESSION_AGENT_APPROVAL] !== undefined && this.agentApproval === null) await session.remove([SESSION_AGENT_APPROVAL]);
    const unlock = parseUnlock(s[SESSION_UNLOCK]);
    const lastActiveAt = typeof s[SESSION_LAST_ACTIVE] === "number" ? s[SESSION_LAST_ACTIVE] : 0;
    const account = this.account;
    // つなぐ形では、起きたときに鍵を戻さない（保存場所に鍵を置かない。置いてあっても使わずに消す。ADR 0014 の 5）
    if (!unlock || !account || account.agent || account.refreshToken === null || !this.api) {
      if (s[SESSION_UNLOCK] !== undefined) await session.remove([SESSION_UNLOCK]);
      wipeUnlock(unlock);
      return;
    }
    // 起きるたびに、まずロックの期限を確かめる。
    if (this.isDue(lastActiveAt)) {
      wipeUnlock(unlock);
      await this.lock(LOCKED_IDLE);
      return;
    }
    const trust = account.creatorRegistry
      ? await this.creatorTrust(account.creatorRegistry, account.accountId, account.accountEncryption?.key?.account_key_id)
      : null;
    this.unlockedCreatorPin = sameCreatorPin(unlock.creatorPin ?? null, trust?.pin ?? null)
      ? trust!.pin
      : null;
    const keyring = Keyring.vault_only();
    for (const [id, entry] of Object.entries(unlock.vaultKeys)) {
      if (!account.vaultIds.includes(id) || (entry.publicWrap !== undefined && !this.unlockedCreatorPin)) continue;
      const key = Uint8Array.from(entry.key);
      try {
        keyring.import_vault_key(id, key);
        this.keyEpochs.set(id, entry.keyEpoch);
        if (entry.publicWrap !== undefined) this.publicWraps.set(id, entry.publicWrap);
        this.vaultStates.set(id, "ok");
      } finally {
        key.fill(0);
      }
    }
    wipeUnlock(unlock);
    for (const id of account.vaultIds) if (!this.vaultStates.has(id)) this.vaultStates.set(id, "needsUnlock");
    this.keyring = keyring;
    const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
    this.api.restoreTokens({ accessToken: access, refreshToken: account.refreshToken });
    this.platform.scheduleLock(lastActiveAt + this.lockAfterMs());
    this.requestSync();
  }

  /**
   * ロック中に、パスワードを聞く前に拡張用のセッションが生きているかを確かめる（鍵は開かない）。失効していれば、
   * `onExpired` が理由を出してログインし直しにする（ADR 0018 の 6）。`SESSION_CHECK_WAIT_MS` を過ぎたら待たずに
   * 返し（確かめは続け、終わるまで `view().syncing` を `true` にする）、ポップアップの読み直しで結果を出す。
   */
  private async checkSession(): Promise<void> {
    const now = this.platform.now();
    if (now - this.lastSessionCheck < SESSION_CHECK_INTERVAL_MS) return;
    this.lastSessionCheck = now;
    this.pendingSyncs += 1;
    const run = this.enqueue(async () => {
      const account = this.account;
      const api = this.api;
      if (!account || !api || account.refreshToken === null || this.keyring) return;
      if (account.unconfirmed) {
        await this.confirmSession();
        return;
      }
      if (!api.signedIn) {
        const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
        const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
        api.restoreTokens({ accessToken: access, refreshToken: account.refreshToken });
      }
      // つなぐ形は第 2 段のパラメータを使わず、承認で発行したセッションでは GET /account/master-kdf が 403 になる
      // （ADR 0014 の 9-4）。範囲に関係なく通る確認値の取得で、セッションが生きているかを確かめる。
      if (account.agent === true) await api.creatorCheckpoint();
      else await api.masterKdf();
    })
      .catch(() => undefined)
      .finally(() => {
        this.pendingSyncs -= 1;
      });
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([run, new Promise((r) => (timer = setTimeout(r, SESSION_CHECK_WAIT_MS)))]);
    clearTimeout(timer);
  }

  /** 裏で同期する。終わるまで `view().syncing` を `true` にする（ポップアップが読み直すため）。 */
  private requestSync(): void {
    this.pendingSyncs += 1;
    void this.enqueue(() => this.syncNow(this.epoch))
      .catch(() => undefined)
      .finally(() => {
        this.pendingSyncs -= 1;
      });
  }

  // ---- ポップアップからの要求 ----

  async handle(req: Request): Promise<Response> {
    try {
      await this.start();
    } catch {
      return { ok: false, error: "拡張機能を起動できませんでした。", view: this.view() };
    }
    if (this.keyring && (await this.lockIfDue())) {
      // 期限を過ぎていた。ロックしたうえで要求を続ける（ロックの解除などはロック中でもできる）。
    } else if (this.keyring && req.type !== "lock" && req.type !== "logout" && req.type !== "agentPasskeyPoll") {
      // 承認の問い合わせはポップアップが自動で送るので、操作に数えない（切り替えの承認は解錠中にも待つ）。
      await this.touch();
    }
    try {
      // 期限の過ぎた範囲の変更を先に終わらせる。問い合わせは、サーバの 410 で終わりを知る。
      if (req.type !== "logout" && req.type !== "agentPasskeyPoll" && req.type !== "agentPasskeyCancel") {
        await this.expireScopeChange();
      }
      switch (req.type) {
        case "getState":
          this.retryRecoveryNotice();
          if (this.platform.now() - this.lastAgentCheck >= AGENT_CHECK_INTERVAL_MS) this.checkAgent();
          if (this.keyring && this.pendingSyncs === 0 && this.platform.now() - this.lastSyncAt >= SYNC_INTERVAL_MS) {
            this.requestSync();
          } else if (this.status() === "locked" && this.pendingSyncs === 0) {
            // パスワードの入力欄を出す前に、決まった時間まで確かめを待つ。
            await this.checkSession();
          }
          break;
        case "acknowledgeRecoveryNotice": {
          const acknowledgedRecoveryNotice = await this.enqueue(() => this.acknowledgeRecoveryNotice(req.id));
          return { ok: true, view: this.view(), acknowledgedRecoveryNotice };
        }
        case "login":
          await this.enqueue(() => this.login(req));
          break;
        case "confirmRestore":
          await this.enqueue(() =>
            this.confirmsWithAgent(req) ? this.confirmAgentState(req) : this.login({ ...req, type: "login", reselect: false }, req),
          );
          break;
        case "dismissRestoreNotice":
          await this.setRestoreConfirmed(null);
          break;
        case "select":
          await this.enqueue(() => this.commitSelection(req.vaultIds));
          break;
        case "openApproval":
          await this.openApproval();
          break;
        case "recoveryLogin":
          await this.enqueue(() => this.recoveryLogin(req.code));
          break;
        case "cancelApproval":
          this.endApproval(null);
          break;
        case "cancelSelect":
          await this.cancelSelecting();
          break;
        case "forgetChangedAccount":
          await this.enqueue(() => this.forgetChangedAccount(req.previousId));
          break;
        case "unlock":
          this.checkAgent();
          await this.enqueue(() => this.unlock(req.password, req.secretKey));
          break;
        case "unlockAgent":
          await this.enqueue(() => this.unlockAgent());
          break;
        case "scopeChangeStart":
          await this.enqueue(() => this.requestScopeChange());
          break;
        case "agentSwitchStart":
          await this.startAgentSwitch(false);
          break;
        case "agentSwitchContinue":
          await this.startAgentSwitch(true);
          break;
        case "scopeChangeCancel":
          await this.enqueue(() => this.cancelScopeChange());
          break;
        case "scopeShrinkRetry":
          await this.enqueue(() => this.retryShrink());
          break;
        case "checkpointBegin":
          await this.enqueue(() => this.checkpointBegin());
          break;
        case "lock":
          await this.lock(null);
          // つなぐ形では、利用者のロックを常駐エージェントにも送る（ADR 0014 の 5・6）
          if (this.account?.agent) await this.link?.lock();
          break;
        case "sync":
          if (!this.keyring) throw new UserError("ロックされています。");
          await this.enqueue(() => this.syncUnlocked());
          break;
        case "logout":
          this.accountChanged = null;
          await this.logout();
          break;
        case "trustCreatorCheckpoint":
          await this.enqueue(() => this.importCreatorCheckpoint(req.contents));
          break;
        case "setAutoLock":
          await this.setAutoLock(req.minutes);
          break;
        case "candidates":
          // ロック中は対象のアイテムが無い（`fillable` が `null`）ので、候補は空になる。
          await this.autofill.candidates(req.tabId, this.itemSource);
          break;
        case "fill": {
          if (!this.keyring) throw new UserError("ロックされています。");
          const outcome = await this.autofill.fill(req.candidateId, this.itemSource);
          return { ok: true, view: this.view(), done: outcome.done, ...(outcome.message ? { message: outcome.message } : {}) };
        }
        case "setItemOptions":
          await this.setItemOptions(req.vaultId, req.itemId, { fillOnly: req.fillOnly, hostOnly: req.hostOnly });
          break;
        case "getTotp": {
          if (!this.keyring) throw new UserError("ロックされています。");
          const item = this.items.get(itemKey(req.vaultId, req.itemId));
          if (!item || item.trashed || !this.keyring.has_vault(item.vaultId)) throw new UserError(ITEM_NOT_FOUND);
          const field = totpField(item.payload);
          if (!field) throw new UserError(TOTP_NOT_FOUND);
          const totp = totpCode(field.value, this.platform.now());
          // 読めなかった理由の文は serk-core の固定の文だけで、セットアップキーを含まない。
          if (!totp.ok) throw new UserError(totp.reason);
          return { ok: true, view: this.view(), totp: { code: totp.code, remaining: totp.remaining, period: totp.period } };
        }
        case "getLoginField": {
          if (!this.keyring) throw new UserError("ロックされています。");
          const item = this.items.get(itemKey(req.vaultId, req.itemId));
          if (!item || item.trashed || !this.keyring.has_vault(item.vaultId)) throw new UserError(ITEM_NOT_FOUND);
          const value = loginFields(item.payload)?.[req.field];
          if (!value) throw new UserError(LOGIN_FIELD_NOT_FOUND);
          return { ok: true, view: this.view(), value };
        }
        case "clipboard":
          if (req.step === "begin") {
            if (!this.keyring) throw new UserError("ロックされています。");
            await this.clipboard?.begin(req.digest);
          } else {
            await this.clipboard?.end(req.step === "done", this.keyring === null);
          }
          break;
        case "agentPasskeyStart": {
          const started = await this.enqueue(() => this.startAgentPasskeyLogin(req.serverUrl, req.email, req.extensionId));
          return {
            ok: true,
            view: this.view(),
            agentPasskeyStarted: {
              pendingLoginId: started.pending_login_id,
              pollSecret: started.poll_secret,
              userCode: started.user_code,
              verificationUri: started.verification_uri,
              verificationUriComplete: started.verification_uri_complete,
              expiresAt: started.expires_at,
              interval: started.interval,
            },
          };
        }
        case "agentPasskeyPoll": {
          let status: "pending" | "issued";
          try {
            status = await this.enqueue(() => this.pollAgentPasskeyLogin(req.pendingId, req.pollSecret));
          } catch (err) {
            // 期限切れ・拒否・取り消し（410）なら、待つのをやめたことを返す。
            if (err instanceof ApiError && err.status === 410) {
              return { ok: true, view: this.view(), agentPasskeyPollStatus: "expired" };
            }
            // 待ちは終わった。ポップアップに問い合わせをやめさせ、`view().accountChanged` を出させる。
            if (err instanceof AccountChanged) {
              return { ok: true, view: this.view(), agentPasskeyPollStatus: "issued" };
            }
            throw err;
          }
          return { ok: true, view: this.view(), agentPasskeyPollStatus: status };
        }
        case "agentPasskeyCancel":
          await this.enqueue(() => this.cancelAgentPasskeyLogin(req.pendingId, req.pollSecret));
          return { ok: true, view: this.view() };
      }
      return { ok: true, view: this.view() };
    } catch (err) {
      // 止めた理由と次の操作は、ポップアップが `view().accountChanged` で出す。
      if (err instanceof AccountChanged) return { ok: true, view: this.view() };
      const context = req.type === "login" || (req.type === "confirmRestore" && !this.confirmsWithAgent(req)) || req.type === "recoveryLogin" ? "login" : "other";
      return { ok: false, error: describeError(err, context), view: this.view() };
    }
  }

  /** 定期の確認（`chrome.alarms`）。期限が来ていればロックし、解錠中なら同期する。 */
  async onAlarm(): Promise<void> {
    await this.start();
    // 承認の画面を開くとポップアップは閉じるので、承認の結果をここでも受け取る。期限の確かめより先に行う
    // （承認されているのに、期限切れとして捨てない）。
    await this.pollInBackground();
    await this.expireScopeChange().catch(() => undefined);
    if (this.shrinkDue()) await this.enqueue(() => this.shrinkScope()).catch(() => undefined);
    if (!this.keyring) return;
    if (await this.lockIfDue()) return;
    if (this.platform.now() - this.lastSyncAt >= SYNC_INTERVAL_MS) {
      await this.enqueue(() => this.syncNow(this.epoch)).catch(() => undefined);
    }
  }

  /** コピーした値を消す期限の確認（`chrome.alarms`）。起動（WASM の読み込みなど）に失敗していても消す。 */
  async onClipboardAlarm(): Promise<void> {
    await this.start().catch(() => undefined);
    await this.clipboard?.check();
  }

  /** 端末のロックが解除された（`chrome.idle` の `active`）。消す予定をすぐ確かめる。 */
  async onDeviceActive(): Promise<void> {
    await this.clipboard?.onDeviceActive();
  }

  /** 端末がロックされた（`chrome.idle` の `locked`）。 */
  async onDeviceLocked(): Promise<void> {
    // 消す予定も session にあるので、下で session を消す前に読み始める。
    void this.clipboard?.expire().catch(() => undefined);
    // 起動（WASM の読み込みなど）に失敗していても鍵を消すため、`start` に依らずに先に session を消す。
    // session に置くのは鍵・アクセストークン・最後に操作した時刻だけで、どれも消してよい。
    await this.platform.session.clear().catch(() => undefined);
    try {
      await this.start();
    } catch {
      return;
    }
    // 解錠やログインの途中（鍵導出・応答の待ち）でも、その結果を使わせない。
    await this.lock(this.keyring || this.selecting ? LOCKED_DEVICE : null);
    if (this.account?.agent) await this.link?.lock();
  }

  // ---- 常駐エージェント（ADR 0014 の 6） ----

  /** 止めた画面から、署名鍵のチェックポイントの登録を始める（ADR 0020 の `checkpoint_begin`）。 */
  private async checkpointBegin(): Promise<void> {
    const account = this.account;
    const accountId: string | null = account?.accountId ?? null;
    if (!account?.agent || accountId === null || !this.api) {
      throw new UserError("WebUI が登録されていません。`serk agent pair-web` を実行してください。");
    }
    const link = this.agentLink();
    const status = await link?.open();
    if (!link || !status) {
      throw new UserError("Windows サービスに接続できません。`serk agent pair-web` を実行してください。");
    }
    const origin = serverOrigin(account.serverUrl);
    if (!origin) throw new UserError("サーバの URL を確認できません。");
    const pin = await this.api.creatorCheckpoint();
    if (!pin || pin.account_id !== accountId) {
      throw new UserError("署名鍵のチェックポイントを取得できません。");
    }
    const { page } = await link.checkpointBegin(origin, accountId, pin.account_key_id);
    if (this.platform.openTab) await this.platform.openTab(page).catch(() => undefined);
  }

  /**
   * WebUI でのチェックポイント登録の完了を受け取る（`background.ts` の中継から呼ぶ）。
   * 成功したら案内を消し、常駐サービスが解錠の世代を進めたあとのロック画面へ導く。
   * 再解錠は利用者の操作として出し、ここで `unlockAgent` は呼ばない（ADR 0020）。
   */
  async checkpointCompleted(stored: boolean, remainingUnverified = 0): Promise<void> {
    if (!stored) {
      this.addNotice("署名鍵のチェックポイントを登録できませんでした。");
      return;
    }
    this.remainingUnverified =
      Number.isSafeInteger(remainingUnverified) && remainingUnverified >= 0 ? remainingUnverified : 0;
    this.creatorIssue = null;
    // ロックして鍵束と案内を捨て、［Windows Hello でロックを解除］へ導く。
    await this.lock(null);
  }

  private agentLink(): AgentLink | null {
    const connect = this.platform.connectNative;
    if (!connect) return null;
    this.link ??= new AgentLink(connect, {
      onStatus: (status) => void this.onAgentStatus(status),
      onDisconnect: () => void this.onAgentDisconnect(),
    });
    return this.link;
  }

  /** 今のアカウントから見た、常駐エージェントの状態。つながっていなければ `null`。 */
  private agentStatus(): AccountAgentStatus | null {
    const status = this.link?.status ?? null;
    return status && this.scopedStatus(status);
  }

  /** 許可の一覧を、今のアカウントの分に絞る。同じ状態とアカウントには、同じ値を返す（変わったかを `===` で見る所があるため）。 */
  private scopedStatus(status: AgentStatus): AccountAgentStatus {
    const { serverUrl, accountId } = this.account ?? { serverUrl: "", accountId: null };
    const last = this.scoped;
    if (last?.from === status && last.serverUrl === serverUrl && last.accountId === accountId) return last.status;
    const scoped = statusFor(status, serverOrigin(serverUrl), accountId ?? null);
    this.scoped = { from: status, serverUrl, accountId, status: scoped };
    return scoped;
  }

  /** 常駐エージェントにつなげなかった理由。 */
  private agentUnavailable(): UserError {
    return new UserError(this.link?.outdated ? AGENT_UPDATE_REQUIRED : AGENT_UNAVAILABLE);
  }

  /**
   * 常駐エージェントの状態が変わった。鍵を持っていれば、ロックするか、続けてよい Vault だけを残すかを決める
   * （`lockOnAgentChange`）。ポリシーから Vault が外れていれば、ロック中でも、サーバにあるセッションの範囲から外す。
   */
  private async onAgentStatus(received: AgentStatus): Promise<void> {
    const status = this.scopedStatus(received);
    if (this.agentSwitchTrial?.policyVersion !== status.policyVersion) this.discardSwitchTrial(AGENT_POLICY_CHANGED);
    const dropped = await this.lockOnAgentChange(status);
    this.requestShrink();
    // 取り消した同期をやり直す（範囲を縮めたあとに、残りの Vault で）
    if (dropped) this.requestSync();
    this.reviewAgentSwitch();
  }

  /**
   * 鍵を受け取ったときの解錠が続いていて、変わったのがポリシーだけなら、許可が残る Vault の鍵を持ち続ける
   * （ADR 0014 の 6、#420）。確かめられなければロックする。鍵を一部だけ捨てたら `true`。
   */
  private async lockOnAgentChange(status: AccountAgentStatus): Promise<boolean> {
    const s = this.agentSession;
    if (!this.account?.agent || !this.keyring || !s) return false;
    if (!continuesSession(s, status) || typeof this.account.accountId !== "string") {
      const policyOnly = status.lockEpoch === s.lockEpoch && status.policyVersion !== s.policyVersion && !status.locked;
      await this.lock(policyOnly && !sameIds(status.extensionVaults, agentScopeOf(this.account)) ? AGENT_POLICY_CHANGED : LOCKED_AGENT);
      return false;
    }
    this.agentSession = { ...s, unlockGeneration: status.unlockGeneration!, policyVersion: status.policyVersion };
    return this.dropDisallowed(status.extensionVaults);
  }

  /**
   * 許可の一覧に無い Vault の鍵・平文・入力の候補を捨てる。1 つも残らなければロックする。一部だけ捨てたら `true`。
   * 最初の待ちより前に捨て終える。
   */
  private async dropDisallowed(allowed: string[]): Promise<boolean> {
    const held = [...this.keyEpochs.keys()];
    const dropped = held.filter((id) => !allowed.includes(id));
    if (dropped.length === 0) return false;
    if (dropped.length === held.length) {
      await this.lock(AGENT_POLICY_CHANGED);
      return false;
    }
    // 進行中の同期と入力を取り消す（同期の途中の結果に、捨てた Vault の平文が残らないように）
    this.epoch += 1;
    this.autofill.clear();
    for (const id of dropped) this.dropVault(id, "needsUnlock", this.items);
    this.addNotice(AGENT_POLICY_CHANGED);
    return true;
  }

  /** つなぎが切れた。つなぐ形で解錠していたらロックする。つなぎ直しただけでは解錠しない。 */
  private async onAgentDisconnect(): Promise<void> {
    this.discardSwitchTrial(AGENT_SWITCH_DISCARDED);
    if (this.account?.agent && this.keyring) await this.lock(AGENT_DISCONNECTED);
  }

  /**
   * ログインのときに、つなぐ形にするか。常駐エージェントがあり、ログインするサーバとアカウントの Vault を拡張に出すと
   * ポリシーで決めていれば、状態を返す。アカウントがまだ分からなければ、`accountId` を `null` にする。
   */
  private async agentForLogin(serverUrl: string, accountId: string | null): Promise<AccountAgentStatus | null> {
    const status = await this.openAgentForLogin(serverUrl, accountId);
    return status && status.extensionVaults.length > 0 ? status : null;
  }

  /** `agentForLogin` の、許可した Vault が 1 つも無いときも状態を返すもの。つなぎは、使わないなら閉じる。 */
  private async openAgentForLogin(serverUrl: string, accountId: string | null): Promise<AccountAgentStatus | null> {
    const link = this.agentLink();
    if (!link) return null;
    const opened = await link.open();
    const status = opened && statusFor(opened, serverOrigin(serverUrl), accountId);
    if (status && status.extensionVaults.length > 0) return status;
    // ホストはあるが応答が遅い：黙って拡張だけの形に落とさず、やり直してもらう
    if (!status && link.timedOut) throw new UserError(AGENT_SLOW);
    if (link.outdated) throw this.agentUnavailable();
    // 常駐エージェントが無いか、拡張に出す Vault を決めていない：拡張だけで解錠する形にする。
    // つなぐ形の鍵を持っていたら、ロックの知らせが届かなくなる前にロックする
    if (this.account?.agent && this.keyring) await this.lock(AGENT_DISCONNECTED);
    link.close();
    return status;
  }

  /**
   * つなぐ形のログインの続き（普通のセッションでログインしたあと）。選ぶ画面は出さず、常駐エージェントの
   * ポリシーで拡張に出す Vault（このアカウントにあるもの）で拡張用のセッションを発行し、普通のセッションを
   * ログアウトする。Vault の鍵は開かない（Master Key で開かず、常駐エージェントから受け取る）。Secret Key は置かない。
   */
  private async loginWithAgent(args: {
    api: ApiClient;
    fullTokens: Selecting["fullTokens"];
    base: Pick<StoredAccount, "serverUrl" | "email" | "kdf" | "masterKdf" | "accountId">;
    status: AccountAgentStatus;
    epoch: number;
  }): Promise<void> {
    const { api, fullTokens, base, status, epoch } = args;
    const prev = this.account;
    const prevApi = this.api;
    const signOuts = this.signOuts;
    const same = sameAccount(prev, base);
    // 常駐エージェントの連携では Account Key を持たないため、公開鍵ラップの署名は拡張では検証できない。
    // 常駐サービスが形 2 に対応していれば、署名の確認は常駐サービスが行い、拡張は応答の値を照合する
    // （ADR 0014 の 9-2）ので、公開鍵ラップの Vault も範囲に入れる。対応していなければ入れない
    // （古いホストは形 2 の指定を知らない要求を断る。9-5 #10）。
    const v2Supported = supportsTransferV2(status);
    const vaults = await listVaults(api);
    const usable = new Set(vaults.filter((v) => v2Supported || isSymmetricVaultWrap(v)).map((v) => v.id));
    const onServer = new Set(vaults.map((v) => v.id));
    this.check(epoch);
    const ids = status.extensionVaults.filter((id) => usable.has(id)).slice(0, MAX_SCOPE_VAULTS);
    if (ids.length === 0) throw new UserError(AGENT_NO_VAULT);
    const recovery = await this.loadRecoveryNotice(base, this.recoveryForLogin(base));
    this.check(epoch);
    const issued = await api.issueExtensionSession(ids, this.platform.deviceName, same ? same.sessionId : null);
    void this.discardSession(base.serverUrl, api, fullTokens.current, false);
    const account: StoredAccount = {
      ...base,
      ...(await this.confirmedAccountKeys(base, same)),
      secretKey: null,
      refreshToken: issued.refresh_token,
      sessionId: issued.session_id,
      vaultIds: ids,
      agent: true,
      agentScope: [...status.extensionVaults],
      scopeMissing: { policyVersion: status.policyVersion, ids: status.extensionVaults.filter((id) => !onServer.has(id)) },
      scopeUnsupported: status.extensionVaults.filter((id) => onServer.has(id) && !usable.has(id)),
    };
    const known = await this.knownOf(account);
    this.epoch += 1;
    this.resetUnlocked();
    this.platform.clearLockSchedule();
    await this.platform.session.remove([SESSION_UNLOCK, SESSION_LAST_ACTIVE]);
    this.notices = [];
    this.creatorIssue = null;
    // 控えのセッションの失効を、新しい記録の保存より先に記録する（あいだで止まっても控えを残さない）。
    await this.discardHeld(prev);
    const tokens = { accessToken: issued.access_token, refreshToken: issued.refresh_token };
    if (signOuts !== this.signOuts) await this.dropIssued(base.serverUrl, tokens);
    this.adoptAccount(account, known, tokens, recovery);
    if (!same && prev !== null) {
      await this.discardSession(prev.serverUrl, prevApi, prev.refreshToken ? { accessToken: "", refreshToken: prev.refreshToken } : null, true, false);
    }
    await this.saveAccount();
  }

  /**
   * 常駐エージェントから範囲の Vault の鍵を受け取って解錠する（Windows Hello の承認が出る）。
   *
   * 使い捨ての X25519 の鍵の組を WASM の中で作り、公開鍵・要求のノンス・Vault の ID と世代を送る。包んだ鍵は
   * 鍵束の中で開き、保存場所には置かない。受け取った鍵は、確認済みの基準と照らし、Vault の名前を復号できた
   * （その Vault の鍵だと確かめられた）ものだけを使う。
   *
   * サーバの行が公開鍵ラップの Vault は、常駐サービスが形 2 に対応していれば形 2 で求める（ADR 0014 の 9-2）。
   * 形 2 の応答は、サーバの行・ログイン中のアカウント・署名の鍵の一覧の確認値と 9 項目をすべて照合してから開く。
   */
  private async unlockAgent(): Promise<void> {
    // 最初の要求が済んでいなければ、先に送って、使うセッションを決める（ADR 0014 の 9-4）
    await this.confirmSession();
    // つなぐのを待つあいだのロックも見落とさない
    let epoch = this.epoch;
    const { api, link, status } = await this.connectAgent();
    this.check(epoch);
    // 同じ一覧で承認を待っているなら、始め直さない（出してある確認コードを使えなくしない）
    if (this.scopeApproval()?.policyVersion === status.policyVersion) return;
    await this.shrinkScope();
    this.check(epoch);
    if (this.needsScopeChange(status)) {
      // 範囲を変える（ADR 0014 の 9-4）。承認が要れば、確認コードを出して待つ。要らなければ、そのまま解錠する
      const next = await this.changeScope(api, status);
      if (next === null) return;
      epoch = next;
      this.check(epoch);
    } else if (this.account!.scopeChange) {
      // 待っているあいだに、ポリシーの一覧が前の範囲に戻った
      this.cancelScopeRequest();
      await this.endScopeApproval();
      this.check(epoch);
      this.account = withoutScopeChange(this.account!);
      await this.saveAccount();
      this.check(epoch);
    }
    const account = this.account!;
    const known = await this.openKnown(account);
    const req = await this.readAgentVaults(api, account, known, status, account.vaultIds, epoch);
    // 同じ ID で作り直された Vault は、作成世代が違うので 404 になる。サーバに今の Vault で範囲を組み直してもらう
    if (req.notFound.length > 0 && this.needsScopeChange(status, req.notFound)) {
      this.scopeNotFound = status.policyVersion;
      const next = await this.changeScope(api, status);
      if (next === null) return;
      epoch = next;
      this.check(epoch);
    }
    const older = [...req.states.values()].filter((s) => s === "rollback").length;
    if (older === 0 && this.restoreOffer && sameLoginName(this.restoreOffer, account)) this.restoreOffer = null;
    const offerRestore = () => {
      if (older > 0) this.offerRestore(account, agentScope(older, 0), true);
    };
    await this.readAgentCheckpoint(api, req, epoch);
    if (req.refs.length === 0) {
      this.notices = agentKeyNotices(req, false);
      this.setCreatorIssueFrom(req);
      offerRestore();
      throw new UserError(NO_VAULT);
    }
    const received = await this.receiveAgentKeys(link, req, epoch);
    const { epochs, stale } = received;
    let temp: Keyring | null = received.keyring;
    try {
      for (const v of received.opened) known.noteVault(v.id, v.key_epoch, v.version);
      if (epochs.size === 0) {
        // 1 つも開けなくても、何をすればよいかの案内は返す
        this.notices = agentKeyNotices(req, stale);
        this.setCreatorIssueFrom(req);
        offerRestore();
        throw new UserError(stale ? AGENT_KEY_STALE : NO_VAULT);
      }

      this.check(epoch);
      this.adoptAgentKeys(req, received);
      temp = null;
      this.restoreOffer = null;
      await this.settleAgentUnlock(status, link, req, received);
    } finally {
      temp?.clear();
      temp?.free();
    }
    await this.syncUnlocked();
  }

  /** 受け取った鍵束に替え、解錠した状態にする（待ちを挟まない）。前の鍵と平文は捨てる。 */
  private adoptAgentKeys(req: AgentKeyRequest, received: ReceivedAgentKeys): void {
    const { lockEpoch, unlockGeneration, unlockSession, policyVersion } = received.result;
    this.resetUnlocked();
    this.epoch += 1;
    this.keyring = received.keyring;
    this.keyEpochs = received.epochs;
    this.vaultStates = req.states;
    this.vaultNames = received.names;
    this.agentV2Vaults = received.v2Vaults;
    this.agentSession = { lockEpoch, unlockGeneration, unlockSession, policyVersion };
  }

  /** `adoptAgentKeys` の続き。待っていたあいだに常駐エージェントの状態が変わっていたら、受け取った鍵を残さない。 */
  private async settleAgentUnlock(before: AccountAgentStatus, link: AgentLink, req: AgentKeyRequest, received: ReceivedAgentKeys): Promise<void> {
    const reason = agentChangeReason(before, received.result, link.status);
    if (reason !== null) {
      await this.lock(reason);
      throw new UserError(reason);
    }
    this.notices = agentKeyNotices(req, received.stale);
    this.setCreatorIssueFrom(req);
    await this.touch();
  }

  /**
   * 常駐エージェントに鍵を求める Vault の、サーバの行を読む。求められない Vault は、理由を `states` と `guidance` に
   * 入れて外す。解錠（`unlockAgent`）、切り替えの前の試し（`tryAgentKeys`）、復元の確認（`confirmAgentState`）で使う。
   * 常駐サービスが形 3 に対応していないか、アカウントの ID を控えていなければ、行を読む前に投げる（#368）。
   * `known` が `null` なら、鍵の世代が控えより古くても外さない（復元の確認でだけ使う）。
   */
  private async readAgentVaults(
    api: ApiClient,
    account: StoredAccount,
    known: KnownRevisions | null,
    status: AccountAgentStatus,
    ids: string[],
    epoch: number,
  ): Promise<AgentKeyRequest> {
    if (!supportsScopedTransfer(status)) throw new UserError(AGENT_UPDATE_REQUIRED);
    const origin = serverOrigin(account.serverUrl);
    if (origin === null) throw new UserError(ACCOUNT_MISMATCH);
    // `GET /account` のあるサーバなら、ここより前の `ensureMigrated` がログインし直してもらう。ID が無いまま届くのは
    // 古いサーバのときだけで、ログインし直しても直らない
    if (typeof account.accountId !== "string") throw new UserError(SERVER_OUTDATED);
    const peer: AgentPeer = { origin, accountId: account.accountId };
    const states = new Map<string, VaultView["state"]>();
    const servers = new Map<string, ServerVault>();
    const guidance: string[] = [];
    const issueVaults: string[] = [];
    const refs: AgentVaultRef[] = [];
    const v2VaultIds: string[] = [];
    const notFound: string[] = [];
    for (const id of ids) {
      let v: ServerVault;
      try {
        v = await api.vault(id);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) {
          states.set(id, "missing");
          notFound.push(id);
          continue;
        }
        throw err;
      }
      this.check(epoch);
      // 公開鍵ラップの Vault は形 2 でだけ求める。対応していない常駐サービスには指定を送らない（9-5 #10）
      const publicWrap = !isSymmetricVaultWrap(v);
      if (publicWrap && !supportsTransferV2(status)) {
        states.set(id, "needsUnlock");
        addOnce(guidance, AGENT_UPDATE_REQUIRED);
        issueVaults.push(id);
        continue;
      }
      if (known !== null && isKeyRollback(known, v)) {
        states.set(id, "rollback");
        continue;
      }
      if (publicWrap) v2VaultIds.push(id);
      servers.set(id, v);
      refs.push({ vaultId: id, generation: v.generation, keyEpoch: v.key_epoch });
    }
    return { states, servers, refs, v2VaultIds, notFound, guidance, issueVaults, peer, checkpoint: null };
  }

  /**
   * 形 2 の照合に使う、署名の鍵の一覧の版とダイジェストを読む。取得できない・アカウントに合わないなら、
   * 形 2 の Vault は求めない（照合できない鍵を開かない）。
   */
  private async readAgentCheckpoint(api: ApiClient, req: AgentKeyRequest, epoch: number): Promise<void> {
    if (req.v2VaultIds.length === 0) return;
    let checkpoint: CreatorRegistryPin | null = null;
    try {
      checkpoint = parseCreatorPin(JSON.stringify(await api.creatorCheckpoint()));
    } catch (err) {
      // 401 の扱いを呼び出し側が決めるとき（`requestKeepingSession`）は、そのまま投げる
      if (api === this.probing && err instanceof ApiError && err.status === 401) throw err;
      // トークンを取り替えられなかっただけなら、確認値の問題として案内しない
      if (err instanceof RefreshUnavailableError) throw err;
    }
    this.check(epoch);
    if (checkpoint && checkpoint.account_id !== req.peer.accountId) checkpoint = null;
    if (checkpoint === null) {
      // 確認値が取れない・別のアカウントのもの：登録し直してもらう（ADR 0014 の 9-2）
      addOnce(req.guidance, CREATOR_PIN_REREGISTER);
      const skipped = new Set(req.v2VaultIds);
      for (const id of skipped) {
        req.states.set(id, "needsUnlock");
        req.servers.delete(id);
        req.issueVaults.push(id);
      }
      req.v2VaultIds.length = 0;
      req.refs = req.refs.filter((r) => !skipped.has(r.vaultId));
    }
    req.checkpoint = checkpoint;
  }

  /**
   * 常駐エージェントに鍵を求め（Windows Hello の承認が出る）、照合して開けたものだけを、使い捨ての鍵束に入れて返す。
   * 鍵束は呼び出し側が消す。失敗したら、ここで消してから投げる。拡張の状態と保存したものは変えない。
   */
  private async receiveAgentKeys(link: AgentLink, req: AgentKeyRequest, epoch: number): Promise<ReceivedAgentKeys> {
    const pair = new TransferKeypair();
    const { states, servers, v2VaultIds, peer, checkpoint } = req;
    const { origin, accountId } = peer;
    const temp = Keyring.vault_only();
    let done = false;
    try {
      // 承認の画面の「受取先の指紋」と見比べられるよう、求めているあいだポップアップに出す
      this.agentFingerprint = pair.fingerprint();
      const nonce = randomHex(16);
      const recipient = pair.public_key();
      let result;
      try {
        result = await link.unlock(recipient, nonce, peer, req.refs, v2VaultIds.length > 0 ? v2VaultIds : undefined);
      } catch (err) {
        throw err instanceof AgentError ? new UserError(describeAgentError(err)) : err;
      } finally {
        recipient.fill(0);
      }
      this.check(epoch);
      const opened: ServerVault[] = [];
      const epochs = new Map<string, number>();
      const names = new Map<string, VaultLabel | null>();
      const v2Vaults = new Map<string, AgentV2Entry>();
      let stale = false;
      for (const r of result.vaults) {
        const v = servers.get(r.vaultId)!;
        if (r.wrapped === null) {
          stale = true;
          states.set(r.vaultId, "needsUnlock");
          // 形 2 の実績がある Vault で、サーバの署名鍵一覧の版・ダイジェストが受け取り時と違うなら、
          // 別 PC の署名鍵の状態が未確認・失効になった可能性が高い。チェックポイントの再登録を案内する。
          // 一覧が変わっていないのに記録が無いなら、Vault の鍵の再保存を案内する（ADR 0014 の 9-2）。
          const meta = this.agentV2Vaults.get(r.vaultId)?.meta;
          if (
            checkpoint === null ||
            (meta !== undefined &&
              (meta.registryVersion !== checkpoint.version || meta.registryDigest !== checkpoint.digest))
          ) {
            addOnce(req.guidance, CREATOR_PIN_REREGISTER);
          } else if (v2VaultIds.includes(r.vaultId)) {
            addOnce(req.guidance, VAULT_KEY_REWRAP);
          }
          req.issueVaults.push(r.vaultId);
          continue;
        }
        let name: VaultLabel | null = null;
        if (r.transferFormat === 2) {
          // 形 2 で求めた Vault だけを、9-2 の照合がすべて合うときだけ開く（形 3 では開かない。9-5 #18）。
          if (!r.v2 || !v2VaultIds.includes(r.vaultId) || checkpoint === null) {
            states.set(r.vaultId, "needsUnlock");
            req.issueVaults.push(r.vaultId);
            continue;
          }
          const match = await v2Matches(v, r.v2, checkpoint, origin, accountId);
          if (match !== "ok") {
            // どの項目が違ったかで、利用者にすることが変わる（ADR 0014 の 9-2）
            addOnce(req.guidance, v2MatchNotice(match));
            states.set(r.vaultId, "needsUnlock");
            req.issueVaults.push(r.vaultId);
            continue;
          }
          // AAD には常駐側の応答値（r.v2）ではなく、拡張が独立に得た値（サーバの行・ラップ・確認値）を渡す。
          // 応答の値は v2Matches で照合するだけにし、照合に抜けがあっても AAD で開けないようにする。
          const signingKeyId = signingKeyIdOf(v.wrapped_key);
          if (signingKeyId === null) {
            states.set(r.vaultId, "needsUnlock");
            continue;
          }
          let meta: AgentV2Meta | null = null;
          try {
            const wrappedKeySha256 = await wrappedKeySha256Bytes(v.wrapped_key);
            temp.import_transferred_v2(
              pair,
              r.vaultId,
              BigInt(r.generation),
              BigInt(r.keyEpoch),
              nonce,
              origin,
              accountId,
              v.account_key_id!,
              v.recipient_key_id!,
              BigInt(v.recipient_key_generation!),
              signingKeyId,
              wrappedKeySha256,
              BigInt(checkpoint.version),
              fromBase64Url(checkpoint.digest),
              r.wrapped,
            );
            name = decryptLabel(temp, v);
            if (name !== null) {
              meta = {
                origin,
                accountId,
                accountKeyId: v.account_key_id!,
                recipientKeyId: v.recipient_key_id!,
                recipientKeyEpoch: v.recipient_key_generation!,
                signingKeyId,
                wrappedKeySha256: toBase64Url(wrappedKeySha256),
                registryVersion: checkpoint.version,
                registryDigest: checkpoint.digest,
              };
            }
          } catch {
            name = null;
          }
          // 開けたら、照合した値を控える（同期で行が変わっていないか見る）
          if (meta !== null) {
            v2Vaults.set(r.vaultId, { meta, marker: publicVaultWrapMarker(v), generation: r.generation, keyEpoch: r.keyEpoch });
          }
        } else {
          try {
            // 形 3：origin とアカウント ID には、応答の値ではなく、ログイン中のアカウントの値を渡す（#368）
            temp.import_transferred_v3(pair, r.vaultId, BigInt(r.generation), BigInt(r.keyEpoch), nonce, origin, accountId, r.wrapped);
            name = decryptLabel(temp, v);
          } catch {
            name = null;
          }
        }
        if (name === null) {
          // 開けない・その Vault の鍵ではない（名前を復号できない）
          temp.forget_vault(r.vaultId);
          states.set(r.vaultId, "needsUnlock");
          continue;
        }
        opened.push(v);
        states.set(r.vaultId, "ok");
        epochs.set(r.vaultId, r.keyEpoch);
        names.set(r.vaultId, name);
      }
      done = true;
      return { keyring: temp, result, opened, epochs, names, v2Vaults, stale };
    } finally {
      this.agentFingerprint = null;
      pair.clear();
      pair.free();
      if (!done) {
        temp.clear();
        temp.free();
      }
    }
  }

  /** つなぐ形のアカウントで、常駐エージェントの状態を読み、拡張用のセッションでサーバを呼べるようにする。 */
  private async connectAgent(): Promise<{ api: ApiClient; link: AgentLink; status: AccountAgentStatus }> {
    const account = this.account;
    const api = this.api;
    if (!account || !api || account.refreshToken === null) throw new UserError("ログインし直してください。");
    if (!account.agent) throw new UserError("Windows サービスに接続していません。");
    const epoch = this.epoch;
    const link = this.agentLink();
    await link?.open();
    const status = this.agentStatus();
    if (!link || !status) throw this.agentUnavailable();
    this.check(epoch);
    if (!api.signedIn) {
      const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
      const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
      api.restoreTokens({ accessToken: access, refreshToken: account.refreshToken });
    }
    await this.ensureMigrated(account, api);
    this.check(epoch);
    return { api, link, status };
  }

  // ---- 範囲の変更（ADR 0014 の 9-4） ----

  /** 範囲を変える必要があるか。このポリシーの版で取りやめていれば、前の範囲のまま使う。 */
  private needsScopeChange(status: AccountAgentStatus, notFound: string[] = []): boolean {
    const account = this.account;
    return !!account && !this.scopeDeclined(account, status) && scopeChangeNeeded(account, status, notFound);
  }

  /**
   * このポリシーの版で、範囲の変更を取りやめたか。外れた Vault があるあいだは、取りやめた印を使わない（常駐サービスの
   * 入れ直しなどで版の番号が前と重なると、外れたことに気づけないため）。
   */
  private scopeDeclined(account: StoredAccount, status: AccountAgentStatus): boolean {
    return account.scopeDeclined === status.policyVersion && !hasDropped(account, status);
  }

  /**
   * このポリシーの版の変更を、外れた Vault を範囲から外す要求がサーバに届かないまま、取りやめたか期限が切れたか。
   * 控えが使えない（断られた・残す Vault が無い）ときは偽。
   */
  private shrinkUnsent(account: StoredAccount, status: AccountAgentStatus): boolean {
    const memo = account.scopeShrink;
    if (!memo?.declined || memo.policyVersion !== status.policyVersion) return false;
    return hasDropped(account, status) && !this.endingSignsOut(account, status);
  }

  /** 範囲を縮める要求の、セッションとポリシーの版の組（`shrinkRefused`）。 */
  private shrinkKey(account: StoredAccount, policyVersion: number): string {
    return `${account.sessionId}|${policyVersion}`;
  }

  /** `shrinkScope` ですることがありそうか（キューに入れる前の、通信をしない確かめ）。 */
  private shrinkDue(): boolean {
    const account = this.account;
    if (!account?.agent || account.refreshToken === null) return false;
    if (account.scopeShrink) return true;
    const status = this.agentStatus();
    if (!status) return false;
    if (account.scopeChange?.dropped) return true;
    const pending = this.scopeApproval();
    return hasDropped(account, status) || (pending !== null && pending.policyVersion !== status.policyVersion);
  }

  /** 裏で範囲を縮める。終わるまで `view().syncing` を `true` にする（ポップアップが読み直すため）。 */
  private requestShrink(): void {
    if (!this.shrinkDue()) return;
    this.pendingSyncs += 1;
    void this.enqueue(async () => {
      // 起動の途中なら、承認の待ちを戻し終わってから判定する
      await this.start();
      await this.shrinkScope();
    })
      .catch(() => undefined)
      .finally(() => {
        this.pendingSyncs -= 1;
      });
  }

  /**
   * ポリシーから外れた Vault を、承認を求めずに、今のセッションの範囲から外す（ADR 0014 の 9-4）。縮めたら `true`。
   * キューの中で呼ぶ。
   *
   * - 残す Vault が 1 つも無ければ、何もしない。ポリシーのファイルが無いときも一覧が空で届き、利用者がすべて
   *   外したのと見分けられないため
   * - 今のポリシーの版の承認を待っているあいだは、何もしない。縮めるとサーバが要求を消し、利用者が入力している
   *   確認コードが使えなくなる。版が変わっていれば、要求を取り消してから縮める
   * - 届かなければ、残す ID を控えて `false` を返す（定期の確認で送り直す）
   *
   * ログアウトの割り込みと、セッションが使えない（401）ときは投げる。
   */
  private async shrinkScope(): Promise<boolean> {
    const signOuts = this.signOuts;
    const current = (): StoredAccount => {
      if (signOuts !== this.signOuts || !this.account) throw new Cancelled();
      return this.account;
    };
    const save = async (account: StoredAccount): Promise<void> => {
      this.account = account;
      await this.saveAccount();
      current();
    };
    if (!this.account?.agent || this.account.refreshToken === null) return false;
    // 控えと「外れた Vault がある」の印は、今のポリシーを読み直してから使う（つながっていなければ、つないでみる）。
    const reread = this.account.scopeShrink !== undefined || this.account.scopeChange?.dropped === true;
    if (reread) await this.agentLink()?.open();
    const status = this.agentStatus();
    const memo = current().scopeShrink;
    const policy = status ? { version: status.policyVersion, ids: status.extensionVaults } : memo && { version: memo.policyVersion, ids: memo.keep };
    if (!policy || policy.ids.length === 0) return false;
    const refused = (account: StoredAccount) =>
      this.shrinkRefused.has(account.serverUrl) || this.shrinkRefused.has(this.shrinkKey(account, policy.version));
    /** 残す ID を決めて控える。縮めるものが無い・1 つも残らない・サーバが受け付けないなら `null`。 */
    const plan = async (): Promise<string[] | null> => {
      const account = current();
      if (account.refreshToken === null) return null;
      const keep = account.vaultIds.filter((id) => policy.ids.includes(id));
      if (keep.length === account.vaultIds.length) {
        // 一覧が戻っていた。変更の途中の印も今の一覧に合わせる（期限が切れたときに、失効させないため）。
        const mark = account.scopeChange;
        if (account.scopeShrink || mark?.dropped) {
          await save({ ...withoutScopeShrink(account), ...(mark && { scopeChange: { ...mark, dropped: false } }) });
        }
        return null;
      }
      if (keep.length === 0 || refused(account)) return null;
      if (account.scopeShrink?.policyVersion !== policy.version || !sameIds(account.scopeShrink.keep, keep)) {
        await save({ ...account, scopeShrink: { policyVersion: policy.version, keep } });
      }
      return keep;
    };

    const pending = this.scopeApproval();
    if (pending) {
      if (!status || pending.policyVersion === status.policyVersion) return false;
      const account = current();
      const kept = account.vaultIds.filter((id) => policy.ids.includes(id));
      const shrinks = kept.length > 0 && kept.length < account.vaultIds.length && !refused(account);
      // 範囲にまだ無い Vault が外れたときは、サーバの範囲は減らず、要求が残る。承認されないように取り消す。
      if (shrinks || pending.scope.some((id) => !policy.ids.includes(id))) {
        this.cancelScopeRequest();
        await this.endScopeApproval();
        await save(withoutScopeChange(current()));
      }
    }
    if ((await plan()) === null) return false;
    if (this.keyring) {
      if (await this.dropDisallowed(policy.ids)) this.requestSync();
      current();
    }
    try {
      await this.confirmSession();
    } catch (err) {
      if (err instanceof Cancelled) throw err;
      // どちらのセッションが有効か分からないあいだは縮めない。401 で前のセッションに戻ったら、そちらを縮める。
      if (current().unconfirmed) return false;
      if (current().refreshToken === null) throw err;
    }
    const keep = await plan();
    if (keep === null) return false;
    let ids: string[];
    try {
      ids = await this.sendShrink(keep);
    } catch (err) {
      if (err instanceof Cancelled) throw err;
      const account = current();
      if (!(err instanceof ApiError)) return false;
      if (err.status === 401) throw err;
      const kind = shrinkRefusal(err);
      if (kind !== null) {
        this.shrinkRefused.add(kind === "request" ? this.shrinkKey(account, policy.version) : account.serverUrl);
        await save(withoutScopeShrink(account));
      }
      return false;
    }
    const before = current();
    const removed = before.vaultIds.filter((id) => !ids.includes(id));
    let account = withoutScopeShrink({
      ...before,
      vaultIds: before.vaultIds.filter((id) => ids.includes(id)),
      agentScope: agentScopeOf(before).filter((id) => (status ? policy.ids.includes(id) : !removed.includes(id))),
    });
    if (status && !this.scopeStillNeeded(account, status)) account = withoutScopeChange(account);
    else if (account.scopeChange) account.scopeChange = { ...account.scopeChange, dropped: status !== null && hasDropped(account, status) };
    await save(account);
    return true;
  }

  /** 縮めたあとも、承認の要る変更が残っているか（取りやめた印は見ない）。 */
  private scopeStillNeeded(account: StoredAccount, status: AccountAgentStatus): boolean {
    return this.scopeNotFound === status.policyVersion || scopeChangeNeeded(account, status);
  }

  /** 範囲の変更を利用者が取りやめた。始める前でも、承認を待っているあいだでも同じ扱いにする。 */
  private async cancelScopeChange(): Promise<void> {
    if (this.account && !this.account.agent) {
      // つなぐ形への切り替え：アカウントの記録は変えていないので、試した結果と待ちを消すだけで元の形に戻る。
      this.clearSwitchTrial();
      this.cancelScopeRequest();
      await this.endScopeApproval();
      return;
    }
    // 変更が済んだあとに届いた取りやめでは、何もしない。
    const status = this.agentStatus();
    if (!this.scopeApproval() && !this.account?.scopeChange && !(status && this.scopeChangeOffered(status))) return;
    this.cancelScopeRequest();
    await this.endScopeChange(null);
  }

  /**
   * 利用者が［再試行］を押した。届いていない縮める要求を、今すぐ送り直す。変更を終わらせる処理（`endScopeChange`）は
   * 通さないので、断られても、それだけではログアウトにならない（取りやめるとログアウトすることを、画面に出す）。
   */
  private async retryShrink(): Promise<void> {
    if (!this.account?.scopeShrink) return;
    await this.shrinkScope();
    const status = this.agentStatus();
    if (this.account && status && this.shrinkUnsent(this.account, status)) throw new UserError(SHRINK_RETRY_FAILED);
  }

  /** 待っている範囲の変更の要求を、サーバから消す（待たない。届かなくても、要求は期限で消える）。 */
  private cancelScopeRequest(): void {
    const pending = this.scopeApproval();
    if (pending?.pendingId === undefined || pending.pollSecret === undefined) return;
    cancelApproval(pending.serverUrl, pending.pendingId, pending.pollSecret);
  }

  /**
   * 範囲の変更を、済まないまま終わらせる（取りやめ・拒否・期限切れ。ADR 0014 の 9-4）。ポリシーから外れた
   * Vault があれば、先に今のセッションの範囲から外し、残りの Vault で使い続けられるようにする。サーバに届いて
   * いないだけなら、控えを残して終わらせ、あとで送り直す（縮むまでは解錠できない）。サーバに断られたか、残す
   * Vault が無ければ、前のセッションを失効させる。外れた Vault が無ければ、同じポリシーの版のあいだ、前の範囲の
   * まま使えるようにする。
   */
  private async endScopeChange(notice: string | null): Promise<void> {
    const pending = this.scopeApproval();
    await this.endScopeApproval();
    let shrunk = false;
    // 縮めているあいだにポリシーがまた変わり、今の一覧では、断られたのでも残す Vault が無いのでもない
    let outdated = false;
    try {
      for (let round = 0; round === 0 || (outdated && round < MAX_SHRINK_ROUNDS); round += 1) {
        const seen = this.agentStatus();
        shrunk = (await this.shrinkScope()) || shrunk;
        const now = this.agentStatus();
        outdated = now !== seen && now !== null && !!this.account && keepsSome(this.account, now) && this.endingSignsOut(this.account, now);
      }
    } catch (err) {
      // ログアウトの割り込みか、セッションが使えなくなった。どちらも、下の確かめで何もせずに終わる。
      if (!(err instanceof Cancelled || (err instanceof ApiError && err.status === 401))) throw err;
    }
    const account = this.account;
    if (!account?.agent || account.refreshToken === null) return;
    const mark = account.scopeChange;
    const status = this.agentStatus();
    // 減らすだけの変更だったので、縮めたことで済んだ。
    if (shrunk && status && !this.scopeStillNeeded(account, status)) return;
    // 上限まで縮め直しても追いつかなければ、ログインを残す（状態が届いたときに、裏で縮める要求を予約してある）。
    if (!outdated && this.endingSignsOut(account, status)) {
      await this.expireForRelogin(SCOPE_CHANGE_SIGNED_OUT);
      return;
    }
    // 待っているあいだにポリシーがまた変わっていたら、取りやめたのは待っていた版だけにする
    const version = pending?.policyVersion ?? status?.policyVersion ?? mark?.policyVersion;
    const memo = account.scopeShrink;
    this.account = {
      ...withoutScopeChange(account),
      ...(version !== undefined && { scopeDeclined: version }),
      ...(memo && memo.policyVersion === version && { scopeShrink: { ...memo, declined: true as const } }),
    };
    await this.saveAccount();
    if (notice) this.addNotice(notice);
  }

  /**
   * 範囲の変更を済まないまま終わらせると、ログアウトになるか。外れた Vault があり、縮める要求の控えが使えない
   * （サーバに断られて控えが無い・残す Vault が 1 つも無い）ときだけ真。
   */
  private endingSignsOut(account: StoredAccount, status: AccountAgentStatus | null): boolean {
    if (!(status ? hasDropped(account, status) : account.scopeChange?.dropped)) return false;
    return !(account.scopeShrink && (!status || keepsSome(account, status)));
  }

  /**
   * 今のセッションで要求を送る。リフレッシュも 401 で断られたら、ログインし直してもらう処理が済むのを待ってから
   * 401 を投げる（`onExpired` に任せると、呼び出し側が処理の途中で先へ進む）。
   *
   * トークンを取り替えて送り直しても 401 だったときは、リフレッシュトークンは断られていないので、ログアウトに
   * せず 401 を投げる。セッションが使えるかは、次の要求のリフレッシュで決まる。キューの中で呼ぶ。
   */
  private async requestKeepingSession<T>(api: ApiClient, send: () => Promise<T>): Promise<T> {
    this.probing = api;
    this.lastRevocation = undefined;
    try {
      return await send();
    } catch (err) {
      if (api !== this.api) throw new Cancelled();
      const refreshToken = this.account?.refreshToken;
      if (!(err instanceof ApiError && err.status === 401) || !refreshToken) throw err;
      if (err.afterRefresh && !this.lastRevocation) {
        // `ApiClient` が捨てたトークンを戻す
        if (!api.signedIn) api.restoreTokens({ accessToken: "", refreshToken });
      } else {
        await this.expireSession(this.lastRevocation);
      }
      throw err;
    } finally {
      this.probing = null;
    }
  }

  /** 今のセッションの範囲を `keep` に縮める要求を送り、縮めたあとの範囲を返す。 */
  private async sendShrink(keep: string[]): Promise<string[]> {
    const api = this.api;
    const account = this.account;
    if (!api || !account || account.refreshToken === null) throw new Cancelled();
    await this.resumeTokens(api, account.refreshToken);
    return this.requestKeepingSession(api, async () => {
      const res = await api.request<{ vault_ids?: unknown }>("POST", "/auth/extension-session/shrink", {
        body: { keep_vault_ids: keep },
        signal: AbortSignal.timeout(SHRINK_TIMEOUT_MS),
      });
      const ids = res.vault_ids;
      if (!Array.isArray(ids) || ids.length === 0 || !ids.every((id) => keep.includes(id as string))) {
        throw new Error("unexpected scope");
      }
      return ids as string[];
    });
  }

  /** 変更が要ると、ポップアップに出すか（404 で気づいたものを含む）。 */
  private scopeChangeOffered(status: AccountAgentStatus): boolean {
    return this.scopeNotFound === status.policyVersion || this.needsScopeChange(status);
  }

  /**
   * 待ちの控えが消えた（ブラウザを閉じた）範囲の変更を、期限が過ぎていれば終わらせる。控えがあるあいだは、
   * 端末の時計ではなく、問い合わせに返るサーバの 410 で終わりを決める（時計が進んだ端末で、始めた直後に終わらせない）。
   */
  private async expireScopeChange(): Promise<void> {
    const due = () => {
      const account = this.account;
      if (this.scopeApproval()) return false;
      return !!account?.scopeChange && account.refreshToken !== null && this.platform.now() >= account.scopeChange.expiresAt;
    };
    if (!due()) return;
    await this.enqueue(async () => {
      if (due()) await this.endScopeChange(SCOPE_CHANGE_EXPIRED);
    });
  }

  /** 外れた Vault を範囲から除いても、承認の要る変更が残るか。取りやめた版では偽。 */
  private addsVaults(account: StoredAccount, status: AccountAgentStatus): boolean {
    const allowed = (ids: string[]) => ids.filter((id) => status.extensionVaults.includes(id));
    const kept = { ...account, vaultIds: allowed(account.vaultIds), agentScope: allowed(agentScopeOf(account)) };
    return account.scopeDeclined !== status.policyVersion && this.scopeStillNeeded(kept, status);
  }

  /** ポップアップに出す、範囲の変更の状態。解錠中は、増やす変更の案内（`needed`）だけを出す。 */
  private scopeChangeView(): View["scopeChange"] {
    const account = this.account;
    if (!account?.agent || account.refreshToken === null) return undefined;
    const status = this.agentStatus();
    if (this.keyring && !(status && this.addsVaults(account, status))) return undefined;
    const signsOut = this.endingSignsOut(account, status) && !standaloneHeld(account)?.refreshToken;
    if (this.agentPasskeyPending()?.scopeChange) return { state: "pending", signsOut };
    if (!status) return undefined;
    if (this.scopeDeclined(account, status)) return { state: "declined", signsOut };
    if (this.shrinkUnsent(account, status)) return { state: "unsent", signsOut };
    if (!this.scopeChangeOffered(status)) return undefined;
    return { state: "needed", signsOut, ...(status.extensionVaults.length === 0 && { empty: true as const }) };
  }

  /** ポップアップから、拡張に出す Vault の変更を始める。 */
  private async requestScopeChange(): Promise<void> {
    await this.confirmSession();
    const { api, status } = await this.connectAgent();
    if (this.scopeApproval()?.policyVersion === status.policyVersion) return;
    // 減らすだけの変更なら、承認は要らない
    if ((await this.shrinkScope()) && this.account && !this.scopeStillNeeded(this.account, status)) return;
    await this.changeScope(api, status);
  }

  /**
   * 範囲を、ポリシーの一覧に合わせて変える。先にロックし、すべての鍵・平文・同期で得たものを捨てる（ポリシーから
   * 外れた Vault の中身を、承認を待たずに消す）。セッションは失効させず、今のセッションで認証して要求を作る。
   *
   * 承認が要るなら、待ちを控えて `null` を返す。サーバが「範囲は変わらない」と返したら、無い ID を控えて、
   * 続きに使う `epoch` を返す。
   */
  private async changeScope(api: ApiClient, status: AccountAgentStatus): Promise<number | null> {
    const requested = [...status.extensionVaults];
    if (this.keyring) {
      const same = sameIds(requested, agentScopeOf(this.account!));
      const locking = this.lock(same ? null : AGENT_POLICY_CHANGED);
      const locked = this.epoch;
      await locking;
      this.check(locked);
    }
    const epoch = this.epoch;
    const signOuts = this.signOuts;
    // 出す Vault が 1 つも無ければ、新しい範囲は作れない
    if (requested.length === 0) return this.rejectEmptyScope(status);
    let res: ExtensionApprovalScopeChangeResponse;
    try {
      res = await api.extensionApprovalScopeChange({ extension_id: this.platform.extensionId, vault_ids: requested });
    } catch (err) {
      if (err instanceof ApiError && err.status === 400 && err.code === "empty_scope") return this.rejectEmptyScope(status);
      if (err instanceof ApiError && (err.status === 404 || err.code === "passkey_not_configured")) {
        throw new UserError(APPROVAL_UNSUPPORTED);
      }
      throw err;
    }
    if (signOuts !== this.signOuts || api !== this.api || !this.account) throw new Cancelled();
    if (!res.vault_ids.every((id) => requested.includes(id))) throw new Error("scope exceeds the request");
    this.scopeNotFound = null;
    // 前の要求の待ちは使わない（サーバも、同じセッションの古い要求を消す）
    await this.endScopeApproval();
    if (signOuts !== this.signOuts || !this.account) throw new Cancelled();
    const missing = scopeMissing(status.policyVersion, requested, res.missing_vault_ids);
    if (res.status === "unchanged") {
      this.account = {
        ...withoutScopeShrink(withoutScopeChange(this.account)),
        vaultIds: [...res.vault_ids],
        agentScope: requested,
        scopeMissing: missing,
      };
      await this.saveAccount();
      this.check(epoch);
      return epoch;
    }
    const approval = approvalOf(this.account.serverUrl, res);
    // 変更の途中であることを先に local に控える（あいだで止まっても、期限切れに気づける）
    this.account = {
      ...withoutScopeChange(this.account),
      scopeMissing: missing,
      scopeChange: {
        policyVersion: status.policyVersion,
        expiresAt: approval.expiresAt,
        dropped: hasDropped(this.account, status),
      },
    };
    const { serverUrl, email, sessionId } = this.account;
    await this.saveAccount();
    if (signOuts !== this.signOuts) throw new Cancelled();
    await this.saveAgentApproval({
      kind: "scopeChange",
      sessionId,
      serverUrl,
      email,
      scope: requested,
      policyVersion: status.policyVersion,
      ...approval,
    });
    return null;
  }

  /**
   * ポリシーの一覧に、このアカウントの Vault が 1 つも無い。外れた Vault があれば前のセッションを失効させ、
   * 無ければ（一覧の Vault がどれもサーバに無いだけなら）「無い」と控えて、セッションを残す。
   */
  private async rejectEmptyScope(status: AccountAgentStatus): Promise<never> {
    if (this.account && hasDropped(this.account, status)) {
      await this.expireForRelogin(AGENT_NO_VAULT);
    } else if (this.account) {
      const ids = [...status.extensionVaults];
      this.scopeNotFound = null;
      this.account = { ...withoutScopeChange(this.account), agentScope: ids, scopeMissing: { policyVersion: status.policyVersion, ids } };
      await this.saveAccount();
    }
    throw new UserError(AGENT_NO_VAULT);
  }

  // ---- 拡張だけで解錠する形からの切り替え（ADR 0014 の 9-4） ----

  /**
   * 拡張だけで解錠する形のとき、常駐エージェントにつないでポリシーの一覧を読む（待たない。結果は
   * `view().agentSwitch` に出る）。つなげなければ、今の形のまま何も変えない。
   */
  private checkAgent(): void {
    const status = this.status();
    if ((status !== "locked" && status !== "unlocked") || this.account?.agent) return;
    if (this.agentChecking || this.link?.connected) return;
    const link = this.agentLink();
    if (!link) return;
    this.agentChecking = true;
    this.lastAgentCheck = this.platform.now();
    void link.open().finally(() => {
      this.agentChecking = false;
    });
  }

  /**
   * 拡張だけで解錠する形で、常駐エージェントの状態が届いた。一覧が空なら、つなぎを閉じる。承認を待っている
   * 切り替えの Vault が一覧から外れていれば、その要求を取り消す。鍵・範囲・セッションには触れない。
   */
  private reviewAgentSwitch(): void {
    if (!this.account || this.account.agent || this.agentSwitching) return;
    /** 今の一覧（届いたときのものではない）から、待っている Vault が外れているか。 */
    const outdated = () => {
      const ids = this.agentStatus()?.extensionVaults;
      return !!this.account && !this.account.agent && !!ids && !!this.scopeApproval()?.scope.some((id) => !ids.includes(id));
    };
    if (!outdated()) {
      if (this.agentStatus()?.extensionVaults.length === 0) this.link?.close();
      return;
    }
    void this.enqueue(async () => {
      if (!outdated()) return;
      this.cancelScopeRequest();
      await this.endScopeApproval();
      this.addNotice(AGENT_POLICY_CHANGED);
      this.reviewAgentSwitch();
    }).catch(() => undefined);
  }

  /** ポップアップに出す、つなぐ形への切り替えの状態。 */
  private agentSwitchView(): View["agentSwitch"] {
    const state = this.status();
    const account = this.account;
    if ((state !== "locked" && state !== "unlocked") || !account || account.agent) return undefined;
    if (this.scopeApproval()) return "pending";
    if (this.agentSwitching) return "trying";
    const status = this.agentStatus();
    if (!status) return undefined;
    if (this.agentSwitchTrial?.opened) return "confirm";
    // 一覧がどれも別のアカウントの Vault だと分かっていれば、同じポリシーの版のあいだは案内しない。
    const missing = account.scopeMissing?.policyVersion === status.policyVersion ? account.scopeMissing.ids : [];
    return status.extensionVaults.some((id) => !missing.includes(id)) ? "available" : undefined;
  }

  /**
   * 利用者が、つなぐ形への切り替えを選んだ。先に Windows Hello で鍵を受け取れるかを試し（`tryAgentKeys`）、今の
   * セッションで範囲の変更の要求を作る。承認を待つあいだは、鍵もアカウントの記録も変えない（やめたときに、何も
   * 戻さずに今の形で使い続けられるようにするため）。`accepted` は、一部の Vault を開けないと分かったうえで続ける。
   *
   * - 1 つも開けない：何も変えずに理由を出す。一部だけ開けない：続けるかを利用者が選ぶまで待つ
   * - 承認が要る：待ちを控える。受け取りは範囲の変更と同じ（`finishAgentApproval`）
   * - サーバが「範囲は変わらない」と返した：承認は要らず、今のセッションのまま切り替える
   * - セッションが失効していた：承認での新しいログインを始める
   * - 試しているか送っているあいだに、ポリシーの版が変わったか、つなぎが切れた：始めずに知らせる
   */
  private async startAgentSwitch(accepted: boolean): Promise<void> {
    if (this.agentSwitching) return;
    this.agentSwitching = true;
    try {
      await this.enqueue(() => this.requestAgentSwitch(accepted));
    } finally {
      this.agentSwitching = false;
      this.reviewAgentSwitch();
    }
  }

  /**
   * 切り替える前に、今の範囲とポリシーの一覧の両方にある Vault の鍵を、Windows Hello で受け取れるかを試す。照合は
   * 解錠と同じ。受け取った鍵は、開けるかを見たらここで消す。拡張の状態と保存したものは変えない。サーバに無い（404）
   * Vault は、今の形でも開けないので試さない。試す Vault が無ければ `null` を返す。
   */
  private async tryAgentKeys(api: ApiClient, link: AgentLink, status: AccountAgentStatus, epoch: number): Promise<AgentSwitchTrial | null> {
    const account = this.account!;
    const shared = account.vaultIds.filter((id) => status.extensionVaults.includes(id));
    if (shared.length === 0) return null;
    const { known } = await this.knownOf(account);
    this.check(epoch);
    const req = await this.requestKeepingSession(api, async () => {
      const read = await this.readAgentVaults(api, account, known, status, shared, epoch);
      await this.readAgentCheckpoint(api, read, epoch);
      return read;
    });
    this.check(epoch);
    for (const id of req.notFound) req.states.delete(id);
    const ids = shared.filter((id) => !req.notFound.includes(id));
    if (ids.length === 0) return null;
    let stale = false;
    if (req.refs.length > 0) {
      let received: ReceivedAgentKeys;
      try {
        received = await this.receiveAgentKeys(link, req, epoch);
      } catch (err) {
        // ログアウトはつなぎも閉じるので、つなぎのエラーより先に見る
        this.check(epoch);
        throw err;
      }
      received.keyring.clear();
      received.keyring.free();
      this.check(epoch);
      stale = received.stale;
      this.checkSwitchPolicy(status);
      const changed = agentChange(status, received.result, link.status);
      if (changed === "locked") throw new UserError(AGENT_LOCKED_DURING_APPROVAL);
      if (changed === "policy" || received.result.policyVersion !== status.policyVersion) throw new UserError(AGENT_POLICY_CHANGED);
    }
    this.checkSwitchPolicy(status);
    const unopened = ids.filter((id) => req.states.get(id) !== "ok");
    return {
      policyVersion: status.policyVersion,
      opened: unopened.length < ids.length,
      unopened,
      notices: agentKeyNotices(req, stale),
    };
  }

  /** 試した結果を捨て、続けようとしたときに出す理由を残す。結果が無ければ何もしない。 */
  private discardSwitchTrial(reason: string): void {
    if (!this.agentSwitchTrial) return;
    this.agentSwitchTrial = null;
    this.agentSwitchDiscarded = reason;
  }

  /** 試した結果を、理由も残さずに消す（始め直す・取りやめた・要求を作れた）。 */
  private clearSwitchTrial(): void {
    this.agentSwitchTrial = null;
    this.agentSwitchDiscarded = null;
  }

  /** 切り替えを始めたときのポリシーのままか。変わったか、つなぎが切れて分からなければ投げる。 */
  private checkSwitchPolicy(status: AccountAgentStatus): void {
    const current = this.agentStatus();
    if (!current) throw this.agentUnavailable();
    if (current.policyVersion !== status.policyVersion || !sameIds(current.extensionVaults, status.extensionVaults)) {
      throw new UserError(AGENT_POLICY_CHANGED);
    }
  }

  private async requestAgentSwitch(accepted: boolean): Promise<void> {
    const account = this.account;
    if (!account || account.agent || account.refreshToken === null || this.scopeApproval()) return;
    // 続けるかを聞いているあいだに、ロックやポリシーの変化で結果を捨てていた。始めからやり直してもらう
    if (accepted && !this.agentSwitchTrial?.opened) throw new UserError(this.agentSwitchDiscarded ?? AGENT_SWITCH_DISCARDED);
    if (!accepted) this.clearSwitchTrial();
    const signOuts = this.signOuts;
    const epoch = this.epoch;
    const link = this.agentLink();
    await link?.open();
    const status = this.agentStatus();
    if (!link || !status) throw this.agentUnavailable();
    const api = this.api;
    if (signOuts !== this.signOuts || !api || !this.account?.refreshToken) throw new Cancelled();
    if (status.extensionVaults.length === 0) throw new UserError(AGENT_NO_VAULT);
    // 常駐サービスが形 3 に対応していなければ、切り替えると、どの Vault も開けなくなる
    if (!supportsScopedTransfer(status)) throw new UserError(AGENT_UPDATE_REQUIRED);
    await this.resumeTokens(api, this.account.refreshToken);
    await this.ensureMigrated(this.account, api);
    const requested = [...status.extensionVaults];
    let res: ExtensionApprovalScopeChangeResponse;
    try {
      this.check(epoch);
      if (!accepted) {
        const trial = await this.tryAgentKeys(api, link, status, epoch);
        if (trial && trial.unopened.length > 0) {
          this.agentSwitchTrial = trial;
          if (trial.opened) return;
          throw new UserError(trial.notices.includes(AGENT_KEY_STALE) ? AGENT_KEY_STALE : NO_VAULT);
        }
      } else if (this.agentSwitchTrial?.policyVersion !== status.policyVersion) {
        throw new UserError(this.agentSwitchDiscarded ?? AGENT_SWITCH_DISCARDED);
      }
      res = await this.requestKeepingSession(api, () =>
        api.extensionApprovalScopeChange({ extension_id: this.platform.extensionId, vault_ids: requested }),
      );
    } catch (err) {
      if (signOuts !== this.signOuts || !this.account) throw new Cancelled();
      if (!(err instanceof ApiError)) throw err;
      if (err.status === 401 && this.account.refreshToken === null) {
        await this.startAgentPasskeyLogin(account.serverUrl, account.email, this.platform.extensionId);
        return;
      }
      if (err.status === 400 && err.code === "empty_scope") {
        // 一覧の Vault は、どれもこのアカウントに無い。控えて、同じポリシーの版では案内しない。
        this.account = { ...this.account, scopeMissing: { policyVersion: status.policyVersion, ids: requested } };
        await this.saveAccount();
        throw new UserError(AGENT_NO_VAULT);
      }
      if (err.status === 404 || err.code === "passkey_not_configured") throw new UserError(APPROVAL_UNSUPPORTED);
      throw err;
    }
    if (signOuts !== this.signOuts || api !== this.api || !this.account) throw new Cancelled();
    if (!res.vault_ids.every((id) => requested.includes(id))) throw new Error("scope exceeds the request");
    // ここから記録を変えるまで、待たずに進む。このあとの変化は、`reviewAgentSwitch` か、つなぐ形の処理が見る。
    try {
      this.checkSwitchPolicy(status);
    } catch (err) {
      if (res.status !== "unchanged") cancelApproval(this.account.serverUrl, res.pending_login_id, res.poll_secret);
      throw err;
    }
    if (res.status !== "unchanged") {
      const { serverUrl, email, sessionId } = this.account;
      await this.saveAgentApproval({
        kind: "scopeChange",
        sessionId,
        serverUrl,
        email,
        scope: requested,
        policyVersion: status.policyVersion,
        ...approvalOf(serverUrl, res),
      });
      this.clearSwitchTrial();
      return;
    }
    // 今のセッションで要求が通ったので、最初の要求を待つセッションは無い。鍵を消してから記録を替える
    // （あいだで止まっても、Secret Key の残った今の形でロックしているだけになる）。
    await this.lock(null);
    if (signOuts !== this.signOuts || api !== this.api || !this.account) throw new Cancelled();
    this.checkSwitchPolicy(status);
    this.account = {
      ...asAgentAccount(this.account),
      vaultIds: [...res.vault_ids],
      agentScope: requested,
      scopeMissing: scopeMissing(status.policyVersion, requested, res.missing_vault_ids),
    };
    await this.saveAccount();
    this.requestShrink();
  }

  /** 待っている範囲の変更の要求。始めたセッションが今のセッションでなければ `null`（使わない）。 */
  private scopeApproval(): StoredAgentApproval | null {
    const pending = this.agentApproval;
    if (pending?.kind !== "scopeChange") return null;
    return this.account?.refreshToken != null && this.account.sessionId === pending.sessionId ? pending : null;
  }

  /** 範囲の変更の待ちを消す（ログインの待ちには触れない）。 */
  private async endScopeApproval(): Promise<void> {
    if (this.agentApproval?.kind === "scopeChange") await this.endAgentApproval();
  }

  // ---- 承認でのログイン（ADR 0014 の 9-4） ----

  /**
   * 常駐エージェントのポリシーの範囲で、WebUI のパスキーの承認によるログインを始める（ADR 0014 の 9-4）。
   * 返す確認コードを利用者に見せ、解錠済みの WebUI の承認の画面で入れてもらう。承認されたかは
   * `pollAgentPasskeyLogin` で問い合わせる。
   */
  async startAgentPasskeyLogin(serverUrl: string, email: string, extensionId: string): Promise<ExtensionApprovalStarted> {
    const url = normalizeServerUrl(serverUrl);
    if (!url) throw new UserError("サーバの URL は https で入力してください（http は localhost だけです）。");
    if (!(await this.platform.hasHostPermission(url))) throw new UserError("サーバへのアクセスが許可されていません。");
    const address = email.trim();
    if (address === "") throw new UserError("メールアドレスを入力してください。");
    this.accountChanged = null;
    const signOuts = this.signOuts;
    // つなぐ形のログインなので、常駐エージェントのポリシーの一覧を範囲の候補にする
    const status = await this.openAgentForLogin(url, null);
    if (!status) throw new UserError(AGENT_UNAVAILABLE);
    if (status.extensionVaults.length === 0) throw new UserError(AGENT_NO_VAULT);
    const api = new ApiClient({ baseUrl: url, credentials: "omit" });
    const started = await api.extensionApprovalStart({
      email: address,
      device_name: this.platform.deviceName,
      extension_id: extensionId,
      vault_ids: [...status.extensionVaults],
    });
    if (signOuts !== this.signOuts) {
      // 始めているあいだにログアウトした。待ちを残さない。
      cancelApproval(url, started.pending_login_id, started.poll_secret);
      if (!this.account) this.link?.close();
      throw new Cancelled();
    }
    const approval = approvalOf(url, started);
    await this.saveAgentApproval({
      kind: "login",
      serverUrl: url,
      email: address,
      scope: [...status.extensionVaults],
      policyVersion: status.policyVersion,
      ...approval,
    });
    return { ...started, verification_uri: approval.verificationUri, interval: approval.interval };
  }

  /**
   * 承認されたかを 1 回問い合わせる（間隔より早いとサーバが 429 を返す）。承認されていたら、拡張用の
   * セッションと範囲を保存してロックの状態にする（解錠には Windows Hello の承認が別に要る）。
   */
  async pollAgentPasskeyLogin(pendingId: string, pollSecret: string): Promise<"pending" | "issued"> {
    const pending = await this.agentApprovalContext();
    if (!pending && pendingId === this.receivedApproval) return "issued";
    // 前の要求を出したままのポップアップから届いても、今の要求の待ちを終わらせない。
    if (!pending || pending.pendingId !== pendingId) throw new UserError(AGENT_APPROVAL_NOT_STARTED);
    const api = new ApiClient({ baseUrl: pending.serverUrl, credentials: "omit" });
    let result: ExtensionApprovalPollResult;
    try {
      result = await api.extensionApprovalPoll(pendingId, pollSecret);
    } catch (err) {
      // 期限切れ・拒否・取り消し（410）なら、待つのをやめる
      if (err instanceof ApiError && err.status === 410) {
        if (pending.kind === "scopeChange" && this.account?.agent) {
          await this.endScopeChange(SCOPE_CHANGE_EXPIRED);
        } else {
          await this.endAgentApproval();
          // つなぐ形への切り替え：今の形のまま使い続ける。
          if (pending.kind === "scopeChange") this.addNotice(SCOPE_CHANGE_EXPIRED);
        }
      }
      // 発行済み（409）：前の応答が失われた。トークンは 1 回しか渡されないので、始めからやり直してもらう
      // （前のセッションは有効なまま。ADR 0014 の 9-5 #32）
      if (err instanceof ApiError && err.status === 409) {
        await this.endAgentApproval();
        throw new UserError(APPROVAL_LOST);
      }
      // 間隔より早い問い合わせ（ポップアップを開き直した直後など）は、次の間隔で問い合わせ直す
      if (err instanceof ApiError && err.code === "slow_down") return "pending";
      throw err;
    }
    if (!("access_token" in result)) return "pending";
    try {
      await this.finishAgentApproval(pending, result);
      this.receivedApproval = pendingId;
      // 待っているあいだに、受け取った範囲の Vault がポリシーから外れていたら縮める（待たない）。
      this.requestShrink();
    } catch (err) {
      // 前のセッションに戻った（ログインし直さなくても、範囲の変更をやり直せる）
      if (pending.kind === "scopeChange" && this.account?.refreshToken != null && !(err instanceof UserError)) {
        throw new UserError(APPROVAL_LOST);
      }
      throw err;
    } finally {
      // 承認は済んだ（発行されたセッションは取り直せない）。続きで失敗しても、待ちの控えは残さない。
      await this.endAgentApproval();
    }
    return "issued";
  }

  /**
   * 待っている承認（ログインと範囲の変更）を、ポップアップが閉じていても 1 回問い合わせる。ポップアップの
   * 問い合わせと重なったときの `slow_down` は、待ちを続けるだけなので害は無い。通信の失敗なども、次の回で送り直す。
   */
  private async pollInBackground(): Promise<void> {
    if (!this.agentApproval) return;
    await this.enqueue(async () => {
      const pending = await this.agentApprovalContext();
      if (pending?.pendingId === undefined || pending.pollSecret === undefined) return;
      try {
        await this.pollAgentPasskeyLogin(pending.pendingId, pending.pollSecret);
      } catch (err) {
        // 範囲の変更の 410 は、`endScopeChange` が知らせる。`AccountChanged` は、ポップアップが文と操作を出す。
        if (err instanceof ApiError && err.status === 410) {
          if (pending.kind === "login") this.addNotice(APPROVAL_EXPIRED);
        } else if (err instanceof UserError && !(err instanceof AccountChanged)) {
          this.addNotice(err.message);
        }
      }
    });
  }

  /** 待っている承認を取り消す（サーバの要求を消す）。送れなくても、手元の待ちはやめる。 */
  async cancelAgentPasskeyLogin(pendingId: string, pollSecret: string): Promise<void> {
    const pending = await this.agentApprovalContext();
    if (pending?.kind === "scopeChange") {
      if (pending.pendingId === pendingId) await this.cancelScopeChange();
      return;
    }
    try {
      if (pending) {
        const api = new ApiClient({ baseUrl: pending.serverUrl, credentials: "omit" });
        await api.extensionApprovalCancel(pendingId, pollSecret);
      }
    } finally {
      await this.endAgentApproval();
    }
  }

  /** 承認の待ちを session に置く（service worker が止まっても続けられるように）。 */
  private async saveAgentApproval(pending: StoredAgentApproval): Promise<void> {
    this.agentApproval = pending;
    await this.platform.session.set({ [SESSION_AGENT_APPROVAL]: pending });
  }

  private async agentApprovalContext(): Promise<StoredAgentApproval | null> {
    if (!this.agentApproval) {
      const got = await this.platform.session.get([SESSION_AGENT_APPROVAL]);
      this.agentApproval = parseAgentApproval(got[SESSION_AGENT_APPROVAL]);
    }
    return this.agentApproval?.kind === "scopeChange" ? this.scopeApproval() : this.agentApproval;
  }

  private async endAgentApproval(): Promise<void> {
    this.agentApproval = null;
    await this.platform.session.remove([SESSION_AGENT_APPROVAL]).catch(() => undefined);
  }

  /**
   * 承認されて発行されたセッションを保存し、最初の要求を送る。アカウントは承認で決まったもの（メールアドレスは
   * 応答の今の値）にし、鍵導出のパラメータと Secret Key は持たない（ADR 0014 の 9-4）。同じアカウントの
   * 第 2 段の控えがあれば、コストの下限の確かめのために残す。
   *
   * 前のセッションは控えに置き、最初の要求が成功してから失効させる（`confirmSession`）。
   *
   * 範囲の変更では、今のアカウントの記録のうちセッションと範囲だけを替える。確認に外れても、発行されたセッションに
   * 失効（`/auth/logout`）を送らない。サーバがそれを最初の要求とみなし、前のセッションを失効させるため。
   *
   * 拡張だけで解錠する形から替わるときも同じ。前の記録は Secret Key ごと控えに置くので、最初の要求が 401 なら
   * マスターパスワードで解錠できる形に戻り、成功すれば控えと一緒に Secret Key が消える。
   */
  private async finishAgentApproval(pending: StoredAgentApproval, issued: ExtensionApprovalIssued): Promise<void> {
    const { serverUrl } = pending;
    const tokens = { accessToken: issued.access_token, refreshToken: issued.refresh_token };
    const signOuts = this.signOuts;
    const change = pending.kind === "scopeChange";
    try {
      // 範囲の変更は、要求したセッションのアカウントのままのはず
      if (change && this.account?.accountId !== issued.account_id) throw new Error("account changed");
      if (!issued.vault_ids.every((id) => pending.scope.includes(id))) throw new Error("scope exceeds the request");
      // 入力したメールアドレスでも照らす（承認のあとにメールアドレスが変わると、応答の値と違う）。
      await this.verifyAccount(serverUrl, pending.email, issued, this.account);
      if (issued.email !== pending.email) await this.verifyAccount(serverUrl, issued.email, issued, this.account);
    } catch (err) {
      if (!change) await this.discardSession(serverUrl, null, tokens, true, false);
      throw err;
    }
    const identity = { serverUrl, email: issued.email, accountId: issued.account_id };
    const recovery = await this.loadRecoveryNotice(identity, recoveryEventOf(issued));
    // ログインの要求は、アカウントが分かる前にサーバだけで絞った一覧で作った。同じ版のうちに、このアカウントの分に絞る
    const status = this.link?.status;
    const own = status && status.policyVersion === pending.policyVersion ? statusFor(status, serverOrigin(serverUrl), issued.account_id) : null;
    const scope = own ? pending.scope.filter((id) => own.extensionVaults.includes(id)) : [...pending.scope];
    const account: StoredAccount = {
      kdf: null,
      masterKdf: null,
      ...(change && this.account ? asAgentAccount(withoutScopeShrink(withoutScopeChange(withoutHeld(this.account)))) : null),
      ...identity,
      ...(await this.confirmedAccountKeys(identity, sameAccount(this.account, identity))),
      secretKey: null,
      refreshToken: tokens.refreshToken,
      sessionId: issued.session_id,
      vaultIds: [...issued.vault_ids],
      agent: true,
      agentScope: scope,
      ...(pending.policyVersion !== undefined && {
        scopeMissing: scopeMissing(pending.policyVersion, scope, issued.missing_vault_ids ?? []),
      }),
    };
    const known = await this.knownOf(account);
    this.epoch += 1;
    this.resetUnlocked();
    this.platform.clearLockSchedule();
    await this.platform.session.remove([SESSION_UNLOCK, SESSION_LAST_ACTIVE]);
    this.notices = [];
    this.creatorIssue = null;
    // 確定しない承認が続いて控えが深くなりすぎたら、外す段の失効を、新しい記録の保存より先に記録する。
    for (const old of this.account ? limitHeld(this.account).dropped : []) {
      if (old.refreshToken !== null && !old.unconfirmed?.scopeChange) {
        await this.discardSession(old.serverUrl, null, { accessToken: "", refreshToken: old.refreshToken }, true, false);
      }
    }
    if (signOuts !== this.signOuts) {
      // 範囲の変更なら、ログアウトで前のセッションが失効したので、発行されたセッションも使えない
      if (change) throw new Cancelled();
      await this.dropIssued(serverUrl, tokens);
    }
    // 控えに置くのは入れ替える直前の記録（ここまでの await のあいだに、トークンが取り替わりうる）。
    // 変更の途中の印は残さない（要求は済んだ。戻ったときは、始めからやり直せる）。
    const prev = this.account && withoutScopeChange(limitHeld(this.account).kept);
    account.masterKdf = sameAccount(prev, identity)?.masterKdf ?? null;
    const same = prev !== null && canRestore(prev, identity);
    // セッションの無い記録は控えない。ただし、拡張だけで解錠する形なら、確定する前に Secret Key を失わないように控える。
    const hold = prev !== null && (prev.refreshToken !== null || (same && !prev.agent));
    account.unconfirmed = {
      previous: !hold ? null : same ? prev : forRevocation(prev),
      ...(change && { scopeChange: true as const }),
    };
    this.api?.clearTokens();
    this.adoptAccount(account, known, tokens, recovery);
    await this.saveAccount();
    await this.endAgentApproval();
    try {
      await this.confirmSession();
    } catch (err) {
      // 401 なら、発行されたセッションは使えない。通信の失敗などなら、次の機会に送り直す。
      if (err instanceof ApiError && err.status === 401) throw err;
    }
  }

  /**
   * 承認で受け取ったセッションの最初の要求を送り、確定させる（ADR 0014 の 9-4）。確定済みなら何もしない。
   *
   * - 成功：控えのセッションを失効させて消す
   * - 401：同じアカウントの控えがあれば、その記録に戻す。無ければログインし直してもらう。どちらも 401 を投げる
   * - 通信の失敗・5xx など：新しいセッションと控えの両方を残して投げる（次の機会に送り直す）
   *
   * リフレッシュは通ったのに送り直しが 401 なら、サーバはもう確定させていて、控えのセッションは使えないことが
   * ある。控えには戻さず、通信の失敗と同じに扱う。
   */
  private async confirmSession(): Promise<void> {
    const api = this.api;
    const account = this.account;
    if (!api || !account?.unconfirmed || account.refreshToken === null) return;
    await this.resumeTokens(api, account.refreshToken);
    this.lastRevocation = undefined;
    try {
      await api.creatorCheckpoint();
    } catch (err) {
      if (api !== this.api) throw new Cancelled();
      const refreshToken = this.account?.refreshToken;
      if (!(err instanceof ApiError && err.status === 401) || !refreshToken) throw err;
      if (err.afterRefresh && !this.lastRevocation) {
        if (!api.signedIn) api.restoreTokens({ accessToken: "", refreshToken });
        throw new TypeError("session not confirmed", { cause: err });
      }
      await this.rejectSession(api, this.lastRevocation);
      throw err;
    }
    if (api !== this.api) throw new Cancelled();
    // 失効の要求を記録してから控えを消す（あいだで止まってもトークンを失わない）。
    await this.discardHeld(this.account);
    if (api !== this.api || !this.account) throw new Cancelled();
    this.account = withoutHeld(this.account);
    await this.saveAccount();
  }

  /** 起き直したあとなどでクライアントがトークンを持っていなければ、置いてあるトークンを使い始める。 */
  private async resumeTokens(api: ApiClient, refreshToken: string): Promise<void> {
    if (api.signedIn) return;
    const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
    const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
    if (api !== this.api) throw new Cancelled();
    api.restoreTokens({ accessToken: access, refreshToken });
  }

  /** 最初の要求が 401 だった。同じアカウントの控えに戻す。戻せなければ、控えも失効させてログインし直してもらう。 */
  private async rejectSession(api: ApiClient, revocation?: SessionRevocation): Promise<void> {
    const account = this.account;
    const previous = account?.unconfirmed?.previous ?? null;
    if (!account || !previous || !canRestore(previous, account) || (previous.refreshToken === null && previous.agent)) {
      await this.expireSession(revocation);
      return;
    }
    await this.restoreHeld(api, previous, revocation ? revokedNotice(revocation) : SESSION_EXPIRED);
  }

  /** 控えの記録に戻す。そのセッションが無ければ、`expired` を出してログインし直してもらう。 */
  private async restoreHeld(api: ApiClient | null, held: StoredAccount, expired: string): Promise<void> {
    const previous = await this.withSeenAccountKeys(held);
    const recovery = await this.loadRecoveryNotice(previous);
    const known = await this.knownOf(previous);
    if (api !== this.api) throw new Cancelled();
    this.epoch += 1;
    this.resetUnlocked();
    const { refreshToken } = previous;
    this.adoptAccount(previous, known, refreshToken === null ? null : { accessToken: "", refreshToken }, recovery);
    if (refreshToken === null) this.addNotice(expired);
    if (!previous.agent) {
      this.link?.close();
      // 次にポップアップを開いたときに、切り替えをもう一度案内できるようにする。
      this.lastAgentCheck = Number.NEGATIVE_INFINITY;
    }
    // 戻したセッションも、次にポップアップを開いたときに確かめる。
    this.lastSessionCheck = Number.NEGATIVE_INFINITY;
    await this.saveAccount();
  }

  /**
   * 認証のあと（普通のセッションで）`GET /account` を呼び、確認済みの基準をどのアカウントの記録で引くかを決める
   * （ADR 0016 の 3-3）。前にログインしたアカウントと違えば `AccountChanged`。
   */
  private async resolveAccount(
    api: ApiClient,
    serverUrl: string,
    email: string,
    prev: StoredAccount | null,
  ): Promise<{ accountId: string | null; email: string }> {
    return this.verifyAccount(serverUrl, email, await api.account(), prev);
  }

  /**
   * サーバが返したアカウント（`GET /account` か、承認の応答）を、この拡張の印と照らす（ADR 0016 の 3-3）。
   * パスワードでのログインと承認でのログインで同じ判定を使う。`info` が `null` なら `GET /account` の無い古いサーバ。
   */
  private async verifyAccount(
    serverUrl: string,
    email: string,
    info: Pick<AccountInfo, "account_id" | "email" | "recovery_used_at" | "recovery_used_device"> | null,
    prev: StoredAccount | null,
  ): Promise<{ accountId: string | null; email: string }> {
    // 前の確認の印を持ち越さない（2 つ目のメールアドレスの確認で止まったとき、後の同期が記録しない）。
    this.pendingRecord = null;
    const markersKey = accountMarkersKey(serverUrl);
    const store = await ChromeKnownStorage.open(this.platform.local, markersKey, this.writes);
    const legacyKey = knownKey(serverUrl, email);
    const got = await this.platform.local.get([legacyKey]);
    // メールアドレスの鍵の古い記録。ほかのメールアドレスのものは、前のアカウントのものだけを見る。
    const legacy =
      got[legacyKey] !== undefined
        ? "this"
        : prev && prev.serverUrl === serverUrl && typeof prev.accountId !== "string"
          ? "other"
          : "none";
    const check = checkAccount(store, markersKey, email, info, legacy);
    switch (check.kind) {
      case "legacy":
        return { accountId: null, email };
      case "outdated":
        throw new UserError(SERVER_OUTDATED);
      case "changed":
        this.accountChanged = { serverUrl, email, previousId: pairedAccountId(store, markersKey, email)! };
        throw new AccountChanged();
      // 前の版の記録から作り直す・この拡張で初めてのアカウントは、確かめずに空の基準で始める（ADR 0016 の
      // 3-3。最初の同期で 1 回だけ巻き戻しを見逃しうる）。
      case "rebuild":
      case "newAccount":
      case "known":
      case "first":
        break;
    }
    // 印は、このアカウントの初回の同期が済んでから残す（`syncNow` の終わり）。初回の同期の前にログインが
    // 失敗したら残さない。
    this.pendingRecord = { serverUrl, email: info!.email, accountId: check.accountId, recovery: recoveryEventOf(info) };
    return { accountId: check.accountId, email: info!.email };
  }

  /**
   * この版より前にログインし、まだ `account_id` の記録に移していない（拡張用のセッションしか持たない）。サーバが
   * `GET /account` を持つ版になっていれば、拡張用のセッションでは呼べない（範囲の外で 403）ので、一度ログインし
   * 直してもらう。古いサーバ（404）なら今のまま使う（ADR 0016 の 3-3）。
   */
  private async ensureMigrated(account: StoredAccount, api: ApiClient): Promise<void> {
    if (typeof account.accountId === "string") return;
    let legacy = false;
    try {
      legacy = (await api.account()) === null;
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 403)) throw err;
    }
    if (legacy) return;
    await this.expireForRelogin(RELOGIN_FOR_ACCOUNT_ID);
    throw new UserError(RELOGIN_FOR_ACCOUNT_ID);
  }

  /**
   * 拡張用のセッションを失効させ、ログインし直してもらう（アカウントの設定は残す）。つなぐ形への切り替えが確定する
   * 前なら、失効させずに、拡張だけで解錠する形の記録へ戻す。
   */
  private async expireForRelogin(reason: string): Promise<void> {
    const account = this.account;
    if (!account) return;
    const standalone = standaloneHeld(account);
    if (standalone) {
      await this.returnToStandalone(account, standalone, reason);
      return;
    }
    const signOuts = this.signOuts;
    const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
    const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
    const pending = account.refreshToken
      ? await this.addRevocation(account.serverUrl, { accessToken: access, refreshToken: account.refreshToken }, true)
      : null;
    await this.discardHeld(account);
    await this.endScopeApproval();
    // 待つあいだにログアウトしていたら、消したアカウントを戻さない（セッションはログアウトの側も失効させる）。
    if (signOuts !== this.signOuts) throw new Cancelled();
    this.api?.clearTokens();
    this.account = { ...withoutScopeChange(withoutHeld(account)), refreshToken: null };
    await this.saveAccount();
    if (signOuts !== this.signOuts) throw new Cancelled();
    await this.lock(reason);
    if (pending) void this.sendOne(pending);
  }

  /**
   * 確定していない切り替えをやめ、控えにある拡張だけで解錠する形の記録へ戻す。範囲の変更で発行されたセッションには
   * 失効を送らない（送ると、サーバがそれを最初の要求とみなして前のセッションを失効させる。確定しなければ期限で消える）。
   */
  private async returnToStandalone(account: StoredAccount, standalone: StoredAccount, reason: string): Promise<void> {
    const api = this.api;
    await this.endScopeApproval();
    await this.lock(null);
    if (api !== this.api) throw new Cancelled();
    for (const old of [account, ...heldAccounts(account)]) {
      if (old === standalone) break;
      if (old.refreshToken === null || old.unconfirmed?.scopeChange) continue;
      await this.discardSession(old.serverUrl, null, { accessToken: "", refreshToken: old.refreshToken }, true, false);
    }
    await this.restoreHeld(api, standalone, reason);
    if (standalone.refreshToken !== null) this.addNotice(AGENT_POLICY_CHANGED);
  }

  /** 鍵束がその Vault の Vault Key を持っているか（テストで、選ばなかった Vault の鍵を捨てたことを確かめる）。 */
  holdsVaultKey(vaultId: string): boolean {
    return this.keyring?.has_vault(vaultId) ?? false;
  }

  /**
   * 鍵束が Master Key か Account Key を持っているか（テストで、選んだ Vault を開いたあとに両方を捨てた
   * ことを確かめる。ADR 0014 の 2、ADR 0017 の 1）。
   */
  holdsAccountOrMasterKey(): boolean {
    const keyring = this.keyring ?? this.selecting?.keyring;
    return !!keyring && (keyring.has_master_key() || keyring.account_key_id() !== undefined);
  }

  // ---- 表示 ----

  status(): Status {
    if (this.selecting) return "selecting";
    if (this.approving) return "approving";
    if (!this.account) return "signedOut";
    if (this.account.refreshToken === null) return "needsLogin";
    return this.keyring ? "unlocked" : "locked";
  }

  view(): View {
    const account = this.account;
    const candidates: CandidateView[] = this.selecting
      ? this.selecting.candidates
          .filter((c) => c.opened)
          .map((c) => ({
            id: c.id,
            name: c.label?.name ?? null,
            sensitive: c.label?.sensitive ?? false,
            selected: this.selecting!.preselected.has(c.id),
          }))
      : [];
    const counts = new Map<string, number>();
    const items: ItemView[] = [];
    for (const item of this.items.values()) {
      if (item.trashed) continue;
      counts.set(item.vaultId, (counts.get(item.vaultId) ?? 0) + 1);
      const options = this.optionsOf(item.vaultId, item.id);
      const login = loginFields(item.payload);
      items.push({
        vaultId: item.vaultId,
        id: item.id,
        title: item.payload.title,
        kind: item.payload.kind,
        ...options,
        ...(login?.username && { username: login.username }),
        ...(login?.password && { hasPassword: true as const }),
        ...(totpField(item.payload) ? { hasTotp: true } : {}),
      });
    }
    items.sort((a, b) => a.title.localeCompare(b.title, "ja"));
    // ポリシーから外れ、サーバの範囲からはまだ外れていない Vault は出さない
    const agentStatus = account?.agent ? this.agentStatus() : null;
    const hidden = agentStatus ? account!.vaultIds.filter((id) => !agentStatus.extensionVaults.includes(id)) : [];
    const vaults: VaultView[] =
      this.keyring && account
        ? account.vaultIds.filter((id) => !hidden.includes(id)).map((id) => ({
            id,
            name: this.vaultNames.get(id)?.name ?? null,
            sensitive: this.vaultNames.get(id)?.sensitive ?? false,
            itemCount: counts.get(id) ?? 0,
            state: this.vaultStates.get(id) ?? "needsUnlock",
          }))
        : [];
    const approving = this.approving;
    const recovery = this.currentRecoveryNotice();
    const agentSwitch = this.agentSwitchView();
    const page = this.keyring ? this.autofill.page() : null;
    return {
      status: this.status(),
      approval: approving
        ? {
            userCode: approving.pending.user_code,
            canOpen:
              approving.pending.verification_uri_complete !== null &&
              isApprovalPage(approving.signIn.serverUrl, approving.pending.verification_uri_complete),
            pageUrl: linkableUrl(approving.pending.verification_uri),
          }
        : null,
      serverUrl: account?.serverUrl ?? null,
      email: account?.email ?? null,
      secretKeyStored: account?.secretKey != null,
      autoLockMinutes: this.autoLockMinutes(),
      autoLockChoices: autoLockChoices(this.unlockTimeoutSecs()),
      candidates,
      vaults,
      items,
      notices: [...new Set([...this.notices, ...(this.agentSwitchTrial?.notices ?? [])])],
      creatorIssue: this.creatorIssue,
      recoveryNotice: recovery ? { id: recoveryId(recovery), text: recoveryNotice(recovery.event) } : null,
      syncing: this.pendingSyncs > 0,
      matches: this.keyring ? this.autofill.matches() : [],
      ...(page && { page }),
      agent: account?.agent ? (this.link?.connected ? "connected" : "disconnected") : null,
      agentFingerprint: this.agentFingerprint,
      accountChanged: this.accountChanged
        ? { email: this.accountChanged.email, previousId: this.accountChanged.previousId }
        : null,
      agentPasskeyPending: this.agentPasskeyPending(),
      scopeChange: this.scopeChangeView(),
      agentSwitch,
      ...(agentSwitch === "confirm" && {
        agentSwitchUnopened: this.agentSwitchTrial!.unopened.map((id) => ({ id, name: this.vaultNames.get(id)?.name ?? null })),
      }),
      ...(this.agentChecking && { agentChecking: true as const }),
      restore: this.restoreView(),
      restored: this.restoredView(),
    };
  }

  /** ポップアップを開き直したときに、パスキー承認ログインの待ちを再開するための状態（期限内のものだけ）。 */
  private agentPasskeyPending(): AgentPasskeyPending | undefined {
    const p = this.agentApproval?.kind === "scopeChange" ? this.scopeApproval() : this.agentApproval;
    if (!p || p.pendingId === undefined || p.pollSecret === undefined || p.userCode === undefined) return undefined;
    if (p.expiresAt === undefined || p.interval === undefined) return undefined;
    // 範囲の変更は、端末の時計では終わらせない（`expireScopeChange`）。
    if (p.kind === "login" && this.platform.now() >= p.expiresAt) return undefined;
    return {
      pendingLoginId: p.pendingId,
      pollSecret: p.pollSecret,
      userCode: p.userCode,
      verificationUri: p.verificationUri ?? "",
      expiresAt: p.expiresAt,
      interval: p.interval,
      ...(p.kind === "scopeChange" && { scopeChange: true as const }),
    };
  }

  // ---- 候補と入力 ----

  private optionsOf(vaultId: string, itemId: string): ItemOptions {
    return this.itemOptions.get(itemKey(vaultId, itemId)) ?? DEFAULT_ITEM_OPTIONS;
  }

  /** 入力の対象にできるアイテム：解錠中の、ゴミ箱に無いログインのアイテム（開けない Vault のアイテムは捨ててある）。 */
  private fillable(): FillableItem[] | null {
    if (!this.keyring) return null;
    const out: FillableItem[] = [];
    for (const item of this.items.values()) {
      if (item.trashed) continue;
      const login = loginValues(item.payload);
      if (!login) continue;
      out.push({ vaultId: item.vaultId, id: item.id, title: item.payload.title, login, ...this.optionsOf(item.vaultId, item.id) });
    }
    return out;
  }

  private async setItemOptions(vaultId: string, itemId: string, options: ItemOptions): Promise<void> {
    if (!this.keyring) throw new UserError("ロックされています。");
    const key = itemKey(vaultId, itemId);
    if (!this.items.has(key)) throw new UserError(ITEM_NOT_FOUND);
    if (options.fillOnly === DEFAULT_ITEM_OPTIONS.fillOnly && options.hostOnly === DEFAULT_ITEM_OPTIONS.hostOnly) {
      this.itemOptions.delete(key);
    } else {
      this.itemOptions.set(key, { ...options });
    }
    // 候補を出したあとに設定が変わったら、候補を出し直してもらう（入れる直前にも、今の設定で照合し直す）。
    this.autofill.clear();
    await this.platform.local.set({ [LOCAL_ITEM_OPTIONS]: Object.fromEntries(this.itemOptions) });
  }

  // ---- ログインと選ぶ画面 ----

  /** `confirm` は、利用者がサーバの復元を確認したとき（ADR 0019 の 7-1）の要求。 */
  private async login(req: LoginRequest, confirm: ConfirmRestoreRequest | null = null): Promise<void> {
    const serverUrl = normalizeServerUrl(req.serverUrl);
    if (!serverUrl) throw new UserError("サーバの URL は https で入力してください（http は localhost だけです）。");
    if (!(await this.platform.hasHostPermission(serverUrl))) {
      throw new UserError("サーバへのアクセスが許可されていません。");
    }
    const email = req.email.trim();
    if (email === "") throw new UserError("メールアドレスを入力してください。");
    if (req.password === "") throw new UserError("マスターパスワードを入力してください。");
    const prev = this.account;
    // 認証の前は、置いてある Secret Key を使ってよいかだけをサーバの URL とメールアドレスで決める（違えば認証で断られる）。
    // 前のアカウントと同じか（第 2 段の下限、Vault の選択、セッション）は、認証のあとに `account_id` で決める。
    const sameLogin = !!prev && prev.serverUrl === serverUrl && prev.email.toLowerCase() === email.toLowerCase();
    // 選ぶ画面から確認するときは、まだ保存していないそのログインの記録と比べ、その Secret Key を使う。
    const chosen = this.selecting?.account;
    const opened = chosen && sameLoginName(chosen, { serverUrl, email }) ? chosen : sameLogin ? prev : null;
    const secretKey = this.secretKeyFrom(req.secretKey, confirm ? opened : sameLogin ? prev : null);
    if (confirm) {
      const offered = this.restoreView();
      // 確認の画面を開いているあいだに service worker が止まると、入口も比べる相手も残らない。出した範囲がいちばん重い段
      // なら、比べる相手が無くても見落とすものが無いので受け付ける。軽い段なら、ログインかロックの解除からやり直してもらう。
      if (!confirm.shown.accountKey && !(offered && sameLoginName(offered, { serverUrl, email }))) {
        secretKey.fill(0);
        throw new UserError(RESTORE_DISCARDED);
      }
      // 選ぶ画面で開いたものは、画面を閉じるとき（`cancelSelecting`）に足す。
      if (opened && opened !== chosen && !this.openedKeys.some((o) => matchesIdentity(o, opened))) this.rememberOpened(opened);
      const live = this.restoreOffer ? this.restoreOffer.live : !this.selecting && this.liveRestoreScope() !== null;
      this.restoreOffer = { serverUrl, email, scope: confirm.shown, storeSecretKey: req.storeSecretKey, live };
    } else {
      this.restoreOffer = null;
    }
    await this.cancelSelecting();
    this.accountChanged = null;
    const epoch = this.epoch;

    const fullTokens: Selecting["fullTokens"] = { current: null };
    const api = new ApiClient({
      baseUrl: serverUrl,
      credentials: "omit",
      onTokens: (t) => {
        if (t) fullTokens.current = t;
      },
    });
    let stage: KdfFirstStage | null = null;
    let handedOver = false;
    try {
      const kdf = await api.kdfParams(email);
      if (!costChecks().base(kdf)) throw new UserError(COST_OUT_OF_RANGE);
      stage = deriveFirstStage(req.password, secretKey, kdf);
      const auth = stage.take_auth_key();
      let result: LoginResult;
      try {
        result = await api.login(email, toBase64Url(auth), this.platform.deviceName);
      } catch (err) {
        if (confirm && err instanceof ApiError && err.status === 401) throw new UserError(RESTORE_WRONG_PASSWORD);
        throw err;
      } finally {
        auth.fill(0);
      }
      const signIn: SignIn = {
        api,
        fullTokens,
        stage,
        secretKey,
        serverUrl,
        email,
        kdf,
        same: sameLogin,
        prev,
        storeSecretKey: req.storeSecretKey,
        reselect: req.reselect,
        epoch,
        restore: confirm && { shown: confirm.shown },
      };
      if (result.kind === "secondFactor") {
        // パスキーを登録したアカウント：承認の画面をタブで開き、承認されるまで裏で問い合わせる。
        this.check(epoch);
        handedOver = true;
        await this.startApproval(signIn, result.pending);
        return;
      }
      await this.afterSignIn(signIn);
    } finally {
      if (!handedOver) {
        stage?.clear();
        stage?.free();
        secretKey.fill(0);
      }
    }
  }

  /**
   * Auth Key でログインしたあと（2 段階認証を通ったあと）の続き。第 2 段のパラメータを読み、常駐エージェント
   * につなぐか、鍵束を作って Vault を選ぶ画面にする。失敗したら、受け取った普通のセッションを失効させる。
   */
  private async afterSignIn(signIn: SignIn): Promise<void> {
    const { api, fullTokens, stage, secretKey, serverUrl, email, kdf, same: sameLogin } = signIn;
    let { prev, epoch } = signIn;
    let confirmedKdf: StoredAccount["masterKdf"] | undefined;
    let keyring: Keyring | null = null;
    try {
      const resolved = await this.resolveAccount(api, serverUrl, email, prev);
      this.check(epoch);
      const identity = { serverUrl, email: resolved.email, accountId: resolved.accountId };
      if (signIn.restore) {
        // 控えを作り直したら、続きは普通のログインと同じ確かめを通す（そのあいだに別の状態に変われば、また止まる）。
        const confirmed = await this.confirmServerState(signIn, signIn.restore, identity);
        epoch = confirmed.epoch;
        confirmedKdf = confirmed.masterKdf;
        prev = this.account;
      }
      const same = sameAccount(prev, identity);
      const master = await readMasterState(api);
      // 第 2 段の下限は、同じアカウントのほか、まだ account_id を控えていない前の記録でサーバの URL とメールアドレスが
      // 同じときにも当てる（新しい版に上げて最初のログインで、下限の確かめが外れる窓を作らない）。Vault の選択と
      // セッションは、ID で確かめられないので引き継がない。
      const floor = same ?? (sameLogin && prev && typeof prev.accountId !== "string" ? prev : null);
      // 復元を確認したら、開いて確かめたばかりのコストを下限にする（`account_id` の無い前の記録は書き換えていないため）。
      const floorKdf = confirmedKdf !== undefined ? confirmedKdf : (floor?.masterKdf ?? null);
      if (floorKdf !== null && (master.kdf === null || !atLeast(master.kdf, floorKdf))) {
        this.offerRestore({ ...identity, secretKey: signIn.storeSecretKey }, ACCOUNT_KEY_SCOPE);
        throw new UserError(COST_LOWERED);
      }
      // Windows の常駐エージェントがあり、拡張に出す Vault をポリシーで決めていれば、つなぐ形にする（ADR 0014 の 2・6）
      // 復元の確認のあとは、今の形（拡張だけで解錠する形）のまま続ける。
      const agentStatus = signIn.restore ? null : await this.agentForLogin(identity.serverUrl, identity.accountId ?? null);
      this.check(epoch);
      if (agentStatus) {
        await this.loginWithAgent({
          api,
          fullTokens,
          base: { ...identity, kdf, masterKdf: master.kdf },
          status: agentStatus,
          epoch,
        });
        return;
      }
      // 前に見て使われなくなった Account Key（作り直しで捨てた・取りやめた ID）は受け付けない（ADR 0019）。
      const accountKeys = trackAccountKeys(await this.seenAccountKeys(identity, same), master);
      this.check(epoch);
      if (accountKeys === null) {
        this.offerRestore({ ...identity, secretKey: signIn.storeSecretKey }, ACCOUNT_KEY_SCOPE);
        throw new UserError(KEY_SETTINGS_ROLLED_BACK);
      }
      keyring = buildKeyring(stage, master.kdf);
      // 鍵の階層の版 2 では、Vault Key を開く前に Account Key を開く（ADR 0017 の 1）。Account Key は、
      // 選んだ Vault を開いたあと Master Key と一緒に捨てる（`drop_master`）。
      if (!openAccountKey(keyring, master)) throw new UserError(ACCOUNT_KEY_UNOPENED);
      const account: StoredAccount = {
        ...identity,
        ...accountKeys,
        kdf,
        masterKdf: master.kdf,
        secretKey: signIn.storeSecretKey ? Array.from(secretKey) : null,
        refreshToken: same ? same.refreshToken : null,
        sessionId: same ? same.sessionId : null,
        vaultIds: same ? [...same.vaultIds] : [],
      };
      const knownState = await this.knownOf(account);
      const known = knownState.known;
      const candidates: Selecting["candidates"] = [];
      const vaults = await listVaults(api);
      const encryption = vaults.some((v) => !isSymmetricVaultWrap(v))
        ? await api.accountEncryptionKey()
        : null;
      this.check(epoch);
      const recipientState = encryption !== null && encryption.last_generation >= (same?.accountEncryption?.last_generation ?? 0)
        ? encryption
        : null;
      const creatorRegistry = recipientState?.key ? await api.creatorRegistry() : null;
      let creatorTrust = creatorRegistry
        ? await this.creatorTrust(creatorRegistry, account.accountId, recipientState?.key?.account_key_id)
        : null;
      this.check(epoch);
      let olderCreators = creatorTrust !== null && isOlderRegistry(creatorTrust.registry, creatorTrust.pin);
      if (creatorTrust) {
        const verified = await this.verifyCreatorTrust(keyring, creatorTrust);
        this.notices = this.notices.filter((text) => text !== LOST_REVOCATIONS);
        if (verified === "lost") {
          olderCreators = true;
          this.addNotice(LOST_REVOCATIONS);
        }
        if (verified !== "ok") creatorTrust = null;
      }
      const olderPublic = (encryption !== null && recipientState === null) || (olderCreators && creatorTrust === null);
      const olderVaults = vaults.filter((v) => isKeyRollback(known, v) || (olderPublic && !isSymmetricVaultWrap(v))).length;
      for (const v of vaults) {
        const opened = openVault(keyring, known, v, account.accountId, recipientState, creatorTrust);
        if (opened && !isSymmetricVaultWrap(v) && recipientState) account.accountEncryption = recipientState;
        candidates.push({ id: v.id, label: opened ? decryptLabel(keyring, v) : null, server: v, opened });
      }
      if (creatorTrust && account.accountEncryption) {
        await this.saveCreatorPin(creatorTrust.pin);
        account.creatorRegistry = creatorTrust.registry;
      }
      this.check(epoch);
      const opened = new Set(candidates.filter((c) => c.opened).map((c) => c.id));
      const selecting: Selecting = {
        api,
        fullTokens,
        keyring,
        account,
        candidates,
        creatorPin: creatorTrust?.pin ?? null,
        preselected: new Set(account.vaultIds.filter((id) => opened.has(id))),
        known: knownState,
        older: olderVaults > 0 ? { accountKey: false, vaults: olderVaults, creators: olderCreators && creatorTrust === null, items: 0 } : null,
        timer: setTimeout(() => void this.cancelSelecting(), SELECTING_TIMEOUT_MS),
      };
      keyring = null;
      this.selecting = selecting;
      this.restoreOffer = null;
      // 選び直しでなく、選んである Vault がすべて開けたら、選ぶ画面を出さずに発行し直す
      // （リフレッシュトークンが失効したあとのログイン）。
      if (!signIn.reselect && account.vaultIds.length > 0 && account.vaultIds.every((id) => opened.has(id))) {
        await this.commitSelection(account.vaultIds);
      }
    } catch (err) {
      keyring?.clear();
      keyring?.free();
      if (err instanceof RestoreScopeError && this.restoreOffer) this.restoreOffer = { ...this.restoreOffer, scope: err.scope };
      if (err instanceof AccountChanged) this.restoreOffer = null;
      if (this.selecting?.api !== api) {
        await this.discardSession(serverUrl, api, fullTokens.current, false);
      }
      throw err;
    }
  }

  // ---- サーバの復元の確認（ADR 0019 の 7-1、#339） ----

  /**
   * 控えより古い状態で止まった。つなぐ形のアカウントで出すのは、Windows Hello での解錠で止まったとき（`withAgent`）
   * だけ。つなぐ形の確認には拡張用のセッションが要るので、ログインで止まったときは出さない。
   */
  private offerRestore(
    who: Pick<StoredAccount, "serverUrl" | "email" | "accountId"> & { secretKey: unknown },
    scope: RestoreScope,
    withAgent = false,
  ): void {
    const account = this.account;
    if (!withAgent && account?.agent && (sameAccount(account, who) || sameLoginName(account, who))) return;
    this.restoreOffer = { serverUrl: who.serverUrl, email: who.email, scope, storeSecretKey: Boolean(who.secretKey), live: false };
  }

  /** 開いて確かめた鍵の状態を、復元の確認で比べる相手に足す。前のものは残す（弱いほうに替えない）。 */
  private rememberOpened(account: StoredAccount): void {
    const { serverUrl, email, accountId, masterKdf } = account;
    // つなぐ形で承認でログインした記録は、第 2 段のパラメータを知らない。知らないことは比べない。
    if (account.agent && masterKdf === null) return;
    const opened: OpenedKeys = { serverUrl, email, accountId, masterKdf, ...accountKeyFields(accountKeysRecord(account)) };
    const same = JSON.stringify(opened);
    if (!this.openedKeys.some((o) => JSON.stringify(o) === same)) this.openedKeys.push(opened);
  }

  /** 普通のログインかロックの解除で、同じアカウントの鍵の状態が進んだ。確認が済んでいなければ、それも比べる。 */
  private advanceOpened(account: StoredAccount): void {
    if (this.openedKeys.some((o) => matchesIdentity(o, account))) {
      this.rememberOpened(account);
      return;
    }
    this.openedKeys = [];
    // 比べる相手を捨てたので、別のアカウントの入口も残さない（残すと、次の確認が比べる相手の無いまま通る）。
    if (this.restoreOffer && !sameLoginName(this.restoreOffer, account)) this.restoreOffer = null;
  }

  /** 解錠しているあいだに見つけた、控えより古いもの。 */
  private liveRestoreScope(): RestoreScope | null {
    if (!this.keyring) return null;
    const vaults = [...this.vaultStates.values()].filter((s) => s === "rollback").length;
    if (vaults === 0 && !this.olderCreators && this.olderItems.size === 0) return null;
    if (this.account?.agent) return agentScope(vaults, this.olderItems.size);
    return { accountKey: false, vaults, creators: this.olderCreators, items: this.olderItems.size };
  }

  private restoreView(): View["restore"] {
    if (this.approving) return undefined;
    const account = this.selecting?.account ?? this.account;
    const live = this.selecting ? this.selecting.older : this.liveRestoreScope();
    const offer = this.restoreOffer ?? (live && account && { ...account, scope: live, storeSecretKey: account.secretKey !== null });
    if (!offer) return undefined;
    // つなぐ形の確認には、拡張用のセッションが要る。マスターパスワードで入り直した選ぶ画面でも出さない。
    const stored = this.account;
    if (stored?.agent && sameLoginName(stored, offer) && (this.selecting !== null || stored.refreshToken === null)) return undefined;
    const { serverUrl, email, scope, storeSecretKey } = offer;
    const secretKeyStored = !!account && sameLoginName(account, offer) && account.secretKey !== null;
    return { serverUrl, email, scope, storeSecretKey, secretKeyStored };
  }

  private restoredView(): View["restored"] {
    const account = this.account;
    if (!this.keyring || !account) return undefined;
    const { account: accountKeyId, vaults } = accountKeysRecord(account).reverted;
    const older = account.vaultIds.filter((id) => (this.known?.getVault(id)?.revision ?? Infinity) <= (vaults[id] ?? 0)).length;
    // つなぐ形は、アカウントの鍵が作り直されても ID を控えない。作り直すと全 Vault の鍵が替わるので、戻った Vault の
    // 鍵の世代がすべて進むまでを、作り直していないとみなす。
    const accountKey = accountKeyId !== null && (account.agent ? older > 0 : accountKeyId === account.accountKeyId);
    const confirmed = sameAccount(account, this.restoreConfirmed ?? { serverUrl: "", email: "" }) !== null;
    if (!confirmed && !accountKey && older === 0) return undefined;
    const returned = confirmed ? this.restoreConfirmed?.returned : undefined;
    const signers = returned?.accountKeyId === account.accountKeyId ? returned?.signers.length ?? 0 : 0;
    return { confirmed, accountKey, vaults: older, ...(signers > 0 && { signers }) };
  }

  /** service worker が止まっても案内が残るように、session にも置く（置けなければメモリだけ）。 */
  private async setRestoreConfirmed(confirmed: RestoreConfirmed | null): Promise<void> {
    this.restoreConfirmed = confirmed;
    const { session } = this.platform;
    await (confirmed ? session.set({ [SESSION_RESTORE_CONFIRMED]: confirmed }) : session.remove([SESSION_RESTORE_CONFIRMED])).catch(() => undefined);
  }

  /**
   * 利用者がサーバの復元を確認した。マスターパスワード（`signIn.stage`）でサーバの今の鍵を開け、開けて確かめたものだけから、
   * このアカウントの控えを作り直す。決まりは WebUI と同じ（`@web/vault/serverRestore`）。普通のセッションで全 Vault を
   * 読む（拡張用のセッションでは、範囲の外の Vault と署名鍵の一覧を読めない）。開いた鍵は、終わったら捨てる。
   *
   * キューの中で呼ぶので、同期・解錠・ログイン・確認値の取り込みとは重ならない。キューを通らない書き込み（トークンの
   * 取り替え、期限切れ）と基準の書き写しは、`persist` と `writes` の列に並ぶ。その両方の列の中で、控えを読み直し、
   * 比べ、`chrome.storage.local.set` の 1 回で書く。メモリの控えは、保存が済んでから、待ちを挟まずに替える。
   *
   * 控えを書くまでに失敗したら、控えもメモリも変えない。続きで使う `epoch`（解錠していたら鍵を捨てて進める）と、
   * 確かめた第 2 段のコストを返す。
   */
  private async confirmServerState(
    { api, stage, epoch }: SignIn,
    { shown }: NonNullable<SignIn["restore"]>,
    identity: Identity,
  ): Promise<{ epoch: number; masterKdf: StoredAccount["masterKdf"] }> {
    const { local, session } = this.platform;
    const { accountId } = identity;
    const record = () => sameAccount(this.account, identity);
    if (record()?.agent) {
      this.restoreOffer = null;
      throw new UserError(AGENT_HELLO_ONLY);
    }
    // ロックの前か選ぶ画面で開いた Account Key の ID も控えに足して比べる（世代はサーバの申告なので頼らない）。
    const priors = this.openedKeys.filter((o) => matchesIdentity(o, identity));
    const signOuts = this.signOuts;
    const seenKeys = () => this.comparedAccountKeys(identity, priors);
    const opened = await this.knownOf(identity);
    const { known } = opened;
    const before = { accountKeys: await seenKeys(), revisions: known.snapshot() };
    const master = await readMasterState(api);
    this.check(epoch);
    const accountKeyId = master.account?.id ?? null;
    const readPin = async () => (typeof accountId === "string" && accountKeyId !== null ? this.creatorPin(accountId, accountKeyId) : null);
    const knownPin = await readPin();
    const copy = typeof accountId === "string" && accountKeyId !== null ? await this.creatorCopy(accountId, accountKeyId) : null;
    const keyring = buildKeyring(stage, master.kdf);
    let read: Awaited<ReturnType<typeof readServer>>;
    try {
      if (!openAccountKey(keyring, master)) throw new UserError(RESTORE_WRONG_PASSWORD);
      read = await readServer(api, restoreKeyring(keyring, before.revisions), master, accountId ?? null, knownPin !== null, copy);
    } finally {
      keyring.clear();
      keyring.free();
    }
    const { server, pin, registry, lost } = read;
    // 前の確認で写しを替えたので、そのとき有効に戻ったものは、もう `lost` に出ない。同じ鍵の一覧なら、足して残す。
    const earlier = this.restoreConfirmed?.accountId === accountId ? this.restoreConfirmed?.returned : undefined;
    const signers = [...new Set([...(earlier?.accountKeyId === accountKeyId ? stillValid(earlier?.signers ?? [], registry) : []), ...lost])];
    // 控えた公開鍵の世代も、ログインで下限として比べる（`afterSignIn`）。古ければ、公開鍵ラップの Vault の巻き戻しに数える。
    const recipientFloor = record()?.accountEncryption?.last_generation ?? 0;
    const recipient = recipientFloor > 0 ? await api.accountEncryptionKey() : null;
    const olderRecipient = recipientFloor > 0 && (recipient?.last_generation ?? 0) < recipientFloor;
    this.check(epoch);
    // マスターパスワードを変えると、第 2 段のソルトが必ず変わる（ADR 0016 の 2-2）。前に開いたときと違えば、変える前の
    // マスターパスワードに戻されたのかもしれない。ソルトが違うとラップを開けないので、サーバはここを偽れない。
    const { masterChanged, replaced } = compareOpenedKeys(priors, record(), master);

    let next = epoch;
    await this.persist(() => this.writes.run(async () => {
      const now = { accountKeys: await seenKeys(), revisions: known.snapshot() };
      const nowPin = await readPin();
      // 写しだけが残っていることもあるので、確認値とは別に見る。
      const pendingKeys = typeof accountId === "string" && master.pending
        ? [creatorPinPrefix(accountId, master.pending.id), creatorRegistryKey(accountId, master.pending.id)] : [];
      const pendingValues = await local.get(pendingKeys);
      // ここから `set` を呼ぶまで待たない（ロックとログアウトを挟まない）。
      this.check(epoch);
      const rebuilt = rebuildRecords(before, now, server);
      if (pin !== null && !sameCreatorPin(knownPin, nowPin)) throw new UserError(RESTORE_CONFLICT);
      const found = rolledBackScope(now, server, isOlderCreatorPin(pin, knownPin) || lost.length > 0);
      ensureScopeShown(shown, {
        ...found,
        accountKey: found.accountKey || masterChanged || replaced,
        vaults: Math.max(found.vaults, olderRecipient ? 1 : 0),
      });
      if (replaced && accountKeyId !== null) rebuilt.accountKeys.reverted = { ...rebuilt.accountKeys.reverted, account: accountKeyId };
      const change = (account: StoredAccount): StoredAccount => {
        const out: StoredAccount = { ...account, masterKdf: master.kdf };
        // 前の署名鍵の一覧を残すと、次の解錠が確認値を進めてしまう。続きのログインで取り直す。
        delete out.creatorRegistry;
        // 下限は消さずに、確認で読んだ世代まで下げる。続きが止まっても、それより古いものは受け付けない。
        if (olderRecipient && out.accountEncryption) {
          if (isAccountEncryptionState(recipient) && recipient.account_id === accountId) out.accountEncryption = recipient;
          else delete out.accountEncryption;
        }
        return out;
      };
      const pins = {
        ...(pin !== null && { [creatorPinPrefix(pin.account_id, pin.account_key_id)]: JSON.stringify(pin) }),
        // 前の写しを残すと、確認したあとも、失効が消えたとして止まり続ける。
        ...(registry !== null && {
          [creatorRegistryKey(registry.account_id, registry.account_key_id)]: JSON.stringify(registry),
        }),
        // 作り直しの途中に戻った。保留の Account Key の一覧は確定のときに作り直すので、前の確定の確認値と写しは使わない。
        ...Object.fromEntries(pendingKeys.filter((key) => pendingValues[key] != null).map((key) => [key, null])),
      };
      await this.saveRebuilt({ identity, opened, signOuts }, rebuilt, change, pins, () => {
        if (epoch !== this.epoch || this.keyring === null || record() === null) return;
        // 前の控えで開いた鍵と平文を捨てる。
        this.epoch += 1;
        next = this.epoch;
        this.resetUnlocked();
        this.platform.clearLockSchedule();
      });
    }));
    if (next !== epoch) await session.remove([SESSION_UNLOCK, SESSION_LAST_ACTIVE]);
    await this.setRestoreConfirmed(this.restoreConfirmed && {
      ...this.restoreConfirmed, ...(accountKeyId !== null && { returned: { accountKeyId, signers } }),
    });
    this.check(next);
    return { epoch: next, masterKdf: master.kdf };
  }

  /**
   * 復元の確認で作り直した控えを、`chrome.storage.local.set` の 1 回で書く。`persist` と `writes` の両方の列の中で、
   * 比べたあと待ちを挟まずに呼ぶ（`set` まで待たない）。`change` は、同じアカウントの記録のほかの欄の替え方。
   * メモリの控えは保存できてから替え、続けて待ちを挟まずに `saved` を呼ぶ。
   */
  private async saveRebuilt(
    { identity, opened, signOuts }: { identity: Identity; opened: OpenedKnown; signOuts: number },
    rebuilt: LocalRecords,
    change: (account: StoredAccount) => StoredAccount,
    extra: Record<string, unknown>,
    saved: () => void,
  ): Promise<void> {
    const { serverUrl, email, accountId } = identity;
    const fields = accountKeyFields(rebuilt.accountKeys);
    const revisions = serializeRevisions(rebuilt.revisions);
    const rebuild = (account: StoredAccount) => mapSameAccount(account, identity, (a) => change({ ...a, ...fields }));
    try {
      await this.platform.local.set({
        [opened.key]: revisions,
        ...(typeof accountId === "string" && { [accountKeyIdsKey(serverUrl, accountId)]: fields }),
        ...extra,
        ...(this.account && { [LOCAL_ACCOUNT]: rebuild(this.account) }),
      });
    } catch {
      throw new UserError(RESTORE_NOT_SAVED);
    }
    // 保存できた。書いているあいだにロックやログアウトがあっても、メモリの控えは保存したものにそろえる。
    opened.store.adopt(opened.key, revisions);
    opened.known.refresh();
    if (this.account) this.account = rebuild(this.account);
    this.restoreOffer = null;
    this.openedKeys = [];
    // 待つあいだにログアウトしていたら、案内は出さない（ログアウトで閉じたのと同じ）。
    if (signOuts === this.signOuts) this.restoreConfirmed = { serverUrl, email, accountId };
    saved();
  }

  /** つなぐ形のまま確認する要求か（つなぐ形のアカウントの、解錠中かロック中の画面から）。 */
  private confirmsWithAgent(req: ConfirmRestoreRequest): boolean {
    const serverUrl = normalizeServerUrl(req.serverUrl);
    const account = this.account;
    return !!account?.agent && !this.selecting && serverUrl !== null && sameLoginName(account, { serverUrl, email: req.email.trim() });
  }

  /**
   * つなぐ形のアカウントで、利用者がサーバの復元を確認した（ADR 0019 の 7-1 の「つなぐ形」）。
   *
   * 1. マスターパスワードと Secret Key で Account Key のラップを開け、ID を AAD で確かめる。Vault の鍵は開かず、
   *    作った鍵はすべて捨てる。ここを通るまで、Windows Hello を求めない
   * 2. Windows Hello で範囲の Vault の鍵を受け取り、全件を取り直して、その鍵で開けたものだけを確かめたものとする
   * 3. 1 で読んだ鍵の設定と 2 で求めた Vault の行が変わっていなければ、控えを作り直し、受け取った鍵で解錠する
   *
   * つなぐ形のまま終わる（Secret Key は保存しない）。控えを書くまでに失敗したら、控えも、記録も、解錠の状態も
   * 変えない。控えの書き方と排他は `confirmServerState` と同じ。
   */
  private async confirmAgentState(req: ConfirmRestoreRequest): Promise<void> {
    const { shown, password } = req;
    if (password === "") throw new UserError("マスターパスワードを入力してください。");
    const secretKey = this.secretKeyFrom(req.secretKey, null);
    let received: ReceivedAgentKeys | null = null;
    try {
      // 起き直して入口が消えたときの扱いは、`login` の確認と同じ。
      const stopped = this.account!;
      const offered = this.restoreView();
      if (!shown.accountKey && !(offered && sameLoginName(offered, stopped))) throw new UserError(RESTORE_DISCARDED);
      if (!this.openedKeys.some((o) => matchesIdentity(o, stopped))) this.rememberOpened(stopped);
      const live = this.restoreOffer ? this.restoreOffer.live : this.liveRestoreScope() !== null;
      this.restoreOffer = { serverUrl: stopped.serverUrl, email: stopped.email, scope: shown, storeSecretKey: false, live };

      await this.confirmSession();
      const epoch = this.epoch;
      const signOuts = this.signOuts;
      const { api, link, status } = await this.connectAgent();
      // 範囲の変更は、ふだんの解錠で済ませてもらう（確認では、範囲もセッションも変えない）。
      if (this.scopeApproval() || this.needsScopeChange(status)) throw new UserError(AGENT_POLICY_CHANGED);
      const account = this.account!;
      const identity: Identity = { serverUrl: account.serverUrl, email: account.email, accountId: account.accountId };
      const priors = this.openedKeys.filter((o) => matchesIdentity(o, identity));
      await this.openKnown(account);
      const opened = await this.knownOf(account);
      const { known } = opened;
      const before = { accountKeys: await this.comparedAccountKeys(identity, priors), revisions: known.snapshot() };

      const master = await readAgentMaster(api);
      if (master.account === null) throw new UserError(RESTORE_AGENT_V1);
      // 第 1 段のソルトとコストは変わらない（ADR 0016 の 2-1）。別の端末でメールアドレスを変えたあとは、サーバに聞くと
      // ダミーが返るので、記録の値を使う。承認でログインした記録だけは持っていない。
      const kdf = account.kdf ?? (await api.kdfParams(account.email));
      this.check(epoch);
      checkMasterPassword(password, secretKey, kdf, master);

      const { masterChanged, replaced } = compareOpenedKeys(priors, account, master);
      const rows = await this.readAgentVaults(api, account, null, status, account.vaultIds, epoch);
      // Vault の行はまだ開けて確かめていないので、範囲を重くするほうにだけ使う（Windows Hello を 2 回求めないため）。
      const verified: VerifiedServer = {
        account: master.account.id, pending: master.pending?.id ?? null,
        cursor: 0, returnedVaults: 0, vaults: new Map(), items: new Map(),
      };
      const claimed = [...rows.servers.values()].filter((v) => isKeyRollback(known, v)).length;
      ensureScopeShown(shown, {
        ...agentScope(claimed, 0),
        accountKey: claimed > 0 || masterChanged || replaced || rolledBackScope(before, verified, false).accountKey,
      });
      await this.readAgentCheckpoint(api, rows, epoch);
      if (rows.refs.length === 0) {
        for (const notice of agentKeyNotices(rows, false)) this.addNotice(notice);
        throw new UserError(NO_VAULT);
      }

      received = await this.receiveAgentKeys(link, rows, epoch);
      const { keyring, result, stale } = received;
      if (received.opened.length === 0) {
        for (const notice of agentKeyNotices(rows, stale)) this.addNotice(notice);
        throw new UserError(stale ? AGENT_KEY_STALE : NO_VAULT);
      }
      const { vaults, items, cursor } = await readAll(api, master.generation, account.vaultIds);
      const accountKeyIds = [master.account.id, master.pending?.id];
      const openedVaults: Map<string, Known> = new Map();
      for (const v of received.opened) {
        const row = vaults.get(v.id);
        if (!row || !sameVaultKey(v, row)) throw new UserError(RESTORE_CONFLICT);
        if (v.account_key_id != null && !accountKeyIds.includes(v.account_key_id)) throw new UserError(RESTORE_CONFLICT);
        openedVaults.set(v.id, { revision: v.key_epoch, seq: row.version });
      }
      const server: VerifiedServer = {
        ...verified,
        cursor,
        returnedVaults: vaults.size,
        vaults: openedVaults,
        items: await openItems(restoreKeyring(keyring, before.revisions), items, openedVaults),
      };
      if (!sameMasterState(master, await readAgentMaster(api))) throw new UserError(RESTORE_CONFLICT);

      let adopted = false;
      await this.persist(() => this.writes.run(async () => {
        const now = { accountKeys: await this.comparedAccountKeys(identity, priors), revisions: known.snapshot() };
        // ここから `set` を呼ぶまで待たない（ロックとログアウトを挟まない）。
        this.check(epoch);
        const reason = agentChangeReason(status, result, link.status);
        if (reason !== null) throw new UserError(reason);
        const rebuilt = rebuildRecords(before, now, server);
        const found = rolledBackScope(now, server, false);
        // Vault の鍵が古ければ、アカウントの鍵も戻ったとみなす。つなぐ形は、アカウントの鍵の作り直しを控えないので、
        // Vault の鍵だけのローテーションと見分けられない（ID の控えがあっても、それより後の作り直しは分からない）。
        const accountKey = found.accountKey || replaced || found.vaults > 0;
        ensureScopeShown(shown, { ...found, accountKey: accountKey || masterChanged });
        if (accountKey) {
          const vaultEpochs = Object.fromEntries([...openedVaults].map(([id, { revision }]) => [id, revision]));
          rebuilt.accountKeys.reverted = { account: server.account, vaults: { ...rebuilt.accountKeys.reverted.vaults, ...vaultEpochs } };
        }
        // 第 2 段を控えていない記録には書かない（前のものと比べていないため）。
        const change = (a: StoredAccount): StoredAccount => (a.masterKdf === null ? a : { ...a, masterKdf: master.kdf });
        await this.saveRebuilt({ identity, opened, signOuts }, rebuilt, change, {}, () => {
          if (epoch !== this.epoch) return;
          this.adoptAgentKeys(rows, received!);
          adopted = true;
        });
      }));
      const unlocked = received;
      if (adopted) received = null;
      await this.setRestoreConfirmed(this.restoreConfirmed);
      if (!adopted) throw new Cancelled();
      await this.settleAgentUnlock(status, link, rows, unlocked);
    } catch (err) {
      if (err instanceof RestoreScopeError && this.restoreOffer) this.restoreOffer = { ...this.restoreOffer, scope: err.scope };
      throw err;
    } finally {
      secretKey.fill(0);
      received?.keyring.clear();
      received?.keyring.free();
    }
    await this.syncUnlocked();
  }

  /**
   * ［この端末から削除］：`changed` で止めたアカウントの、この拡張の記録を消す。このメールアドレスと止めたときの
   * 前の `account_id` の組を外し、その ID をほかのメールアドレスで使っていなければ、ID の印と確認済みの基準も消す
   * （`forgetChangedPair`）。置いているアカウント（保存領域の `account`）がその ID なら、ログアウトして消す
   * （Secret Key・Vault の選択・セッション）。消したあとのログインは、印の無いアカウントとして始まる。
   *
   * 保存領域を読み直して、対象が残っていないことを確かめてから成功にする。途中で失敗したら `accountChanged` を
   * 残す（もう一度押すと、同じ ID で続きから消す）。どの手順も前の ID だけを対象にするので、やり直しても新しい
   * アカウントの記録には触れない。
   */
  private async forgetChangedAccount(target: string): Promise<void> {
    const changed = this.accountChanged;
    // 押したポップアップが出していた対象と、今の対象が違えば消さない（ほかのポップアップで別のログインが止まった）。
    if (!changed || changed.previousId !== target) return;
    const { serverUrl, email, previousId } = changed;
    const markersKey = accountMarkersKey(serverUrl);
    const knownKeyName = accountKnownKey(serverUrl, previousId);
    const accountKeysName = accountKeyIdsKey(serverUrl, previousId);
    const isTarget = (a: StoredAccount | null) => !!a && a.serverUrl === serverUrl && a.accountId === previousId;
    let pending: Revocation | null = null;
    try {
      const got = await this.platform.local.get([markersKey, LOCAL_ACCOUNT]);
      // 印の計算は手元の写しで行い、書き込みは待って失敗を確かめる（`ChromeKnownStorage` は失敗を返さない）。
      const values = new Map<string, string>();
      const removed = new Set<string>();
      if (typeof got[markersKey] === "string") values.set(markersKey, got[markersKey]);
      forgetChangedPair(
        {
          getItem: (k) => values.get(k) ?? null,
          setItem: (k, v) => void values.set(k, v),
          removeItem: (k) => void removed.add(k),
        },
        markersKey,
        email,
        previousId,
        knownKeyName,
        accountKeysName,
      );
      const markers = values.get(markersKey);
      if (markers !== undefined) await this.platform.local.set({ [markersKey]: markers });
      // 基準と Account Key の ID の控えは、ほかのメールアドレスがこの ID を指していないときだけ消す
      // （`forgetChangedPair` が消すと決めた）。
      if (removed.size > 0) await this.platform.local.remove([...removed]);

      // 置いているアカウントがその ID なら、ログアウトと同じ形で消す。メモリに無くても（前の試みの途中で失敗した）、
      // 保存領域に残っていれば消す。失効の要求を記録してから、アカウントを消す（あいだで止まってもトークンを失わない）。
      const inMemory = isTarget(this.account);
      const stored = parseAccount(got[LOCAL_ACCOUNT]);
      const account = inMemory ? this.account : isTarget(stored) ? stored : null;
      if (account) {
        changed.clearSession = true;
        if (inMemory) {
          const api = this.api;
          await this.lock(null);
          this.api = null;
          this.account = null;
          api?.clearTokens();
          await this.persisting.catch(() => undefined);
          this.itemOptions = new Map();
          this.link?.close();
        }
        const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
        const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
        if (account.refreshToken) {
          const token = account.refreshToken;
          pending = await this.addRevocation(account.serverUrl, { accessToken: access, refreshToken: token }, true);
          // `updateRevocations` は書き込みの失敗を返さないので、読み直して記録できたかを確かめてから消す。
          const recorded = parseRevocations((await this.platform.local.get([LOCAL_REVOCATIONS]))[LOCAL_REVOCATIONS]);
          if (!recorded.some((r) => r.refreshToken === token)) throw new Error("revocation not recorded");
        }
        await this.discardHeld(account);
        await this.platform.local.remove([LOCAL_ACCOUNT, LOCAL_ITEM_OPTIONS, LOCAL_REVOKED]);
      }
      if (changed.clearSession) await this.platform.session.remove([SESSION_ACCESS_TOKEN]);

      // 読み直して、対象が残っていないことを確かめる。
      const after = await this.platform.local.get([LOCAL_ACCOUNT, markersKey]);
      if (isTarget(parseAccount(after[LOCAL_ACCOUNT]))) throw new Error("account remains");
      const afterStore = { getItem: (k: string) => (typeof after[k] === "string" ? (after[k] as string) : null), setItem: () => undefined };
      if (pairedAccountId(afterStore, markersKey, email) === previousId) throw new Error("pair remains");
      if (changed.clearSession && (await this.platform.session.get([SESSION_ACCESS_TOKEN]))[SESSION_ACCESS_TOKEN] !== undefined) {
        throw new Error("session remains");
      }
    } catch {
      throw new UserError(FORGET_CHANGED_FAILED);
    }
    if (this.accountChanged === changed) this.accountChanged = null;
    this.restoreOffer = null;
    this.openedKeys = [];
    if (pending) await this.sendOne(pending).catch(() => undefined);
  }

  // ---- 2 段階認証の承認（ADR 0015 の 3-2） ----

  /**
   * 承認を待ち始める。承認の画面を新しいタブで開き、サーバの間隔で問い合わせる。待つあいだは、導出した
   * 鍵を service worker のメモリに置く。ポップアップを閉じても待ちは続き、service worker が止まったら
   * 取りやめになる（鍵を持ち越せないため。保留中のログインはサーバで期限切れになる）。
   */
  private async startApproval(signIn: SignIn, pending: PendingLogin): Promise<void> {
    this.endApproval(null);
    const approving: Approving = {
      signIn,
      pending,
      startedAt: this.platform.now(),
      interval: Number.isFinite(pending.interval)
        ? Math.min(Math.max(pending.interval, 1), MAX_APPROVAL_INTERVAL_SECS)
        : DEFAULT_APPROVAL_INTERVAL_SECS,
      timer: null,
      recovering: false,
      completing: false,
      approvedByPoll: false,
    };
    this.approving = approving;
    // 待っていることの印（service worker が止まって起き直したときに、取りやめたと知らせるため）。
    await this.platform.session.set({ [SESSION_APPROVAL]: this.platform.now() }).catch(() => undefined);
    await this.openApproval();
    this.scheduleApproval(approving);
  }

  /** 承認の画面をタブで開く。ログイン先のサーバの承認の画面のときだけ開く（`isApprovalPage`）。 */
  private async openApproval(): Promise<void> {
    const approving = this.approving;
    if (!approving) throw new UserError("ログインし直してください。");
    const url = approving.pending.verification_uri_complete;
    if (url === null || !isApprovalPage(approving.signIn.serverUrl, url) || !this.platform.openTab) return;
    await this.platform.openTab(url).catch(() => undefined);
  }

  private scheduleApproval(approving: Approving): void {
    approving.timer = setTimeout(() => void this.pollApproval(approving), approving.interval * 1000);
  }

  /** 承認を 1 回問い合わせる。通信の失敗とサーバの 5xx は、次の間隔で問い合わせ直す。 */
  private async pollApproval(approving: Approving): Promise<void> {
    approving.timer = null;
    if (this.approving !== approving || approving.recovering || approving.completing) return;
    if (this.platform.now() - approving.startedAt >= APPROVAL_WAIT_MS) {
      this.endApproval(APPROVAL_EXPIRED);
      return;
    }
    let outcome: "pending" | "slowDown" | "approved";
    try {
      outcome = await approving.signIn.api.pollLogin(approving.pending);
    } catch (err) {
      if (this.approving !== approving || approving.recovering) return;
      if (err instanceof ApiError && err.status < 500) {
        this.endApproval(err.status === 410 ? APPROVAL_EXPIRED : describeError(err, "login"));
        return;
      }
      outcome = "pending";
    }
    if (outcome === "approved") {
      if (approving.recovering) {
        // 復旧コードの処理が、410 を受けたあとにこの承認で続きを行う。
        approving.approvedByPoll = true;
        return;
      }
      await this.enqueue(() => this.completeApproval(approving)).catch((err: unknown) => {
        // 利用者が取りやめた・ロックした（`Cancelled`）なら、知らせは出さない。
        // `changed` は、ポップアップが文と［この端末から削除］を出す（`view().accountChanged`）。
        if (!(err instanceof Cancelled) && !(err instanceof AccountChanged)) this.addNotice(describeError(err, "login"));
      });
      return;
    }
    if (this.approving !== approving || approving.recovering) return;
    if (outcome === "slowDown") approving.interval = Math.min(approving.interval + 5, MAX_APPROVAL_INTERVAL_SECS);
    // 拡張の API を呼び、ポップアップを閉じていても service worker を止めさせない。
    await this.platform.session.set({ [SESSION_APPROVAL]: this.platform.now() }).catch(() => undefined);
    if (this.approving === approving && approving.timer === null) this.scheduleApproval(approving);
  }

  /** 承認された（または復旧コードで通った）。ログインの続きを行う。 */
  private async completeApproval(approving: Approving): Promise<void> {
    const { signIn } = approving;
    if (this.approving !== approving) {
      // 取りやめたあとに承認が届いた。受け取ったセッションは使わずに失効させる。
      await this.discardSession(signIn.serverUrl, signIn.api, signIn.fullTokens.current, false);
      return;
    }
    if (approving.timer) clearTimeout(approving.timer);
    approving.timer = null;
    approving.completing = true;
    try {
      await this.afterSignIn({ ...signIn, epoch: this.epoch });
    } finally {
      if (this.approving === approving) this.approving = null;
      signIn.stage.clear();
      signIn.stage.free();
      signIn.secretKey.fill(0);
      await this.platform.session.remove([SESSION_APPROVAL]).catch(() => undefined);
    }
  }

  /** 復旧コードでログインを終える（コードはポップアップで聞く。ADR 0015 の 5）。 */
  private async recoveryLogin(code: string): Promise<void> {
    const approving = this.approving;
    if (!approving || approving.completing) throw new UserError("ログインし直してください。");
    const trimmed = code.trim();
    if (trimmed === "") throw new UserError("復旧コードを入力してください。");
    if (approving.timer) clearTimeout(approving.timer);
    approving.timer = null;
    approving.recovering = true;
    try {
      await approving.signIn.api.recoveryLogin(approving.pending, trimmed);
    } catch (err) {
      approving.recovering = false;
      // 送っているあいだに、問い合わせで承認を受け取っていた（保留中のログインはもう無い）。
      if (approving.approvedByPoll && this.approving === approving) {
        await this.completeApproval(approving);
        return;
      }
      if (err instanceof ApiError && (err.status === 410 || err.status === 429)) {
        this.endApproval(null);
        throw new UserError(err.status === 410 ? APPROVAL_EXPIRED : describeError(err, "login"));
      }
      if (this.approving === approving) this.scheduleApproval(approving);
      if (err instanceof ApiError && err.status === 403) throw new UserError("復旧コードが正しくありません。");
      throw err;
    }
    await this.completeApproval(approving);
  }

  /** 承認を待つのをやめ、導出した鍵を消す。`notice` があればポップアップに出す。 */
  private endApproval(notice: string | null): void {
    const approving = this.approving;
    if (!approving) return;
    this.approving = null;
    if (approving.timer) clearTimeout(approving.timer);
    // 続きの処理の途中なら、世代を進めて結果を使わせない（受け取った普通のセッションは続きの処理が失効させる）。
    // 鍵は、その処理が終わってから消す。
    if (approving.completing) {
      this.epoch += 1;
      return;
    }
    approving.signIn.stage.clear();
    approving.signIn.stage.free();
    approving.signIn.secretKey.fill(0);
    void this.platform.session.remove([SESSION_APPROVAL]).catch(() => undefined);
    if (notice) this.addNotice(notice);
  }

  /** 選んだ Vault で拡張用のセッションを発行し、解錠した状態にする。 */
  private async commitSelection(vaultIds: string[]): Promise<void> {
    const sel = this.selecting;
    if (!sel) throw new UserError("ログインし直してください。");
    const ids = [...new Set(vaultIds)];
    if (ids.length === 0) throw new UserError("Vault を 1 つ以上選んでください。");
    if (ids.length > MAX_SCOPE_VAULTS) throw new UserError(`選べる Vault は ${MAX_SCOPE_VAULTS} 個までです。`);
    const byId = new Map(sel.candidates.map((c) => [c.id, c]));
    if (!ids.every((id) => byId.get(id)?.opened)) throw new UserError("開けない Vault は選べません。");

    const epoch = this.epoch;
    const signOuts = this.signOuts;
    const prev = this.account;
    const prevApi = this.api;
    const same = sameAccount(prev, sel.account);
    // 同じアカウントの古い拡張用のセッションは、発行と同じトランザクションでサーバが失効させる。
    // 201 が返るまで、新しい範囲の鍵を使い始めない。
    const recovery = await this.loadRecoveryNotice(sel.account, this.recoveryForLogin(sel.account));
    if (this.selecting !== sel || epoch !== this.epoch) return;
    const issued = await sel.api.issueExtensionSession(ids, this.platform.deviceName, same ? same.sessionId : null);
    // 普通のセッションは、すぐにログアウトして捨てる。
    void this.discardSession(sel.account.serverUrl, sel.api, sel.fullTokens.current, false);
    const account: StoredAccount = {
      ...sel.account,
      refreshToken: issued.refresh_token,
      sessionId: issued.session_id,
      vaultIds: ids,
    };
    if (!ids.some((id) => !isSymmetricVaultWrap(byId.get(id)!.server))) {
      delete account.accountEncryption;
      delete account.creatorRegistry;
    }
    const tokens = { accessToken: issued.access_token, refreshToken: issued.refresh_token };
    const switched = !same && prev !== null;
    // 控えのセッションの失効を、新しい記録の保存より先に記録する（あいだで止まっても控えを残さない）。
    // 待つあいだのロックとログアウトも、次の確かめで見つける。
    await this.discardHeld(prev);
    if (signOuts !== this.signOuts) await this.dropIssued(sel.account.serverUrl, tokens);

    if (this.selecting !== sel || epoch !== this.epoch) {
      // 発行を待つあいだに、ロックされたか選ぶ画面が閉じられた（選ぶ画面の鍵はもう捨てた）。
      // 発行したセッションは有効で、古いセッションは失効しているので、トークンだけを置き、鍵は
      // 戻さずにロックの状態にする。解錠中に選び直していたら、古い範囲の鍵・平文・同期の位置も
      // ここで捨てる（範囲やアカウントが替わったので、そのまま使い続けない）。
      if (this.keyring) {
        this.epoch += 1;
        this.resetUnlocked();
        this.platform.clearLockSchedule();
        await this.platform.session.remove([SESSION_UNLOCK, SESSION_LAST_ACTIVE]);
      }
      if (signOuts !== this.signOuts) await this.dropIssued(sel.account.serverUrl, tokens);
      this.adoptAccount(account, sel.known, tokens, recovery);
      await this.saveAccount();
      if (switched) await this.discardSession(prev.serverUrl, prevApi, prev.refreshToken ? { accessToken: "", refreshToken: prev.refreshToken } : null, true, false);
      return;
    }

    // ここから await を挟まずに切り替える（途中でロックが割り込んで、鍵を戻してしまわないため）。
    // 選ばなかった Vault の鍵と名前を捨て、Master Key も捨てる。
    for (const c of sel.candidates) if (!ids.includes(c.id)) sel.keyring.forget_vault(c.id);
    sel.keyring.drop_master();
    clearTimeout(sel.timer);
    this.selecting = null;
    this.resetUnlocked();
    this.epoch += 1;
    const mine = this.epoch;
    this.keyring = sel.keyring;
    this.unlockedCreatorPin = account.creatorRegistry ? sel.creatorPin : null;
    for (const id of ids) {
      const c = byId.get(id)!;
      this.keyEpochs.set(id, c.server.key_epoch);
      const marker = publicVaultWrapMarker(c.server);
      if (marker !== null) this.publicWraps.set(id, marker);
      this.vaultNames.set(id, c.label);
      this.vaultStates.set(id, "ok");
    }
    this.notices = [];
    this.creatorIssue = null;
    this.adoptAccount(account, sel.known, tokens, recovery);
    // 別のアカウントに切り替えた。古いアカウントの拡張用のセッションは、そのアカウントで失効させる。
    if (switched) await this.discardSession(prev.serverUrl, prevApi, prev.refreshToken ? { accessToken: "", refreshToken: prev.refreshToken } : null, true, false);

    await this.saveAccount();
    await this.persistKeys(mine);
    this.check(mine);
    await this.touch();
    await this.syncNow(mine);
  }

  /** 発行を待つあいだにログアウトしていた。発行されたセッションを失効させ、ログインした状態に戻さずに取り消す。 */
  private async dropIssued(serverUrl: string, tokens: SessionTokens): Promise<never> {
    await this.discardSession(serverUrl, null, tokens, true, false);
    throw new Cancelled();
  }

  /**
   * アカウント・その基準・拡張用のセッションのクライアントを入れ替える（await を挟まない）。`tokens` は、使える
   * セッションの無い記録に戻すときだけ `null`。
   */
  private adoptAccount(account: StoredAccount, known: OpenedKnown, tokens: SessionTokens | null, recovery: AccountRecoveryNotice | null): void {
    this.account = account;
    this.advanceOpened(account);
    this.scopeNotFound = null;
    this.recovery = recovery;
    void this.platform.local.remove([LOCAL_REVOKED]);
    if (known.key !== this.knownKeyName) {
      this.known = known.known;
      this.knownStore = known.store;
      this.knownKeyName = known.key;
    }
    this.api = this.makeApi(account);
    // トークンを置く（`persistTokens` がアクセストークンを session に、アカウントを local に書く）。
    if (tokens) this.api.restoreTokens(tokens);
  }

  /** 選ぶ画面を閉じ、開いた鍵を捨てる。返す Promise は、普通のセッションのログアウトを待つ。 */
  private cancelSelecting(): Promise<void> {
    const sel = this.selecting;
    if (!sel) return Promise.resolve();
    this.selecting = null;
    clearTimeout(sel.timer);
    // 復元の確認の入口を出していた。ポップアップが確認の画面を開いたままかもしれないので、比べる相手を残す。
    if (sel.older) this.rememberOpened(sel.account);
    sel.keyring.clear();
    sel.keyring.free();
    return this.discardSession(sel.account.serverUrl, sel.api, sel.fullTokens.current, false);
  }

  // ---- 解錠 ----

  /**
   * マスターパスワード（と、置いていなければ Secret Key）で、選んである Vault の鍵を開き直す。
   * 拡張用のセッションで `master-kdf` と範囲の Vault を読み、Master Key は開き終えたら捨てる。
   * 解錠しているあいだに鍵が替わった Vault があるときも、これで開き直す。
   */
  private async unlock(password: string, secretKeyText: string | null): Promise<void> {
    const account = this.account;
    const api = this.api;
    if (!account || !api || account.refreshToken === null) throw new UserError("ログインし直してください。");
    // つなぐ形のロックの解除は Windows Hello だけで行う（鍵を保存場所に置かない形を崩さない。ADR 0014 の 2・5）
    if (account.agent) throw new UserError(AGENT_HELLO_ONLY);
    // 承認でのログインは鍵導出のパラメータを持たない（パスワードで解錠できない。ADR 0014 の 9-4）
    if (account.kdf === null) throw new UserError(PASSWORD_UNLOCK_UNAVAILABLE);
    const kdf = account.kdf;
    if (password === "") throw new UserError("マスターパスワードを入力してください。");
    const secretKey = this.secretKeyFrom(secretKeyText, account);
    const epoch = this.epoch;
    let stage: KdfFirstStage | null = null;
    let temp: Keyring | null = null;
    try {
      if (!costChecks().base(kdf)) throw new UserError(COST_OUT_OF_RANGE);
      stage = deriveFirstStage(password, secretKey, kdf);
      // ロックの解除では Auth Key を使わない（サーバに送らない）。
      stage.take_auth_key().fill(0);
      if (!api.signedIn) {
        const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
        const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
        api.restoreTokens({ accessToken: access, refreshToken: account.refreshToken });
      }
      await this.ensureMigrated(account, api);
      this.check(epoch);
      const master = await readMasterState(api);
      this.check(epoch);
      // 確かめたコストより低い第 2 段は受け付けない（サーバが下げて弱い鍵を作らせない）。
      if (account.masterKdf !== null && (master.kdf === null || !atLeast(master.kdf, account.masterKdf))) {
        this.offerRestore(account, ACCOUNT_KEY_SCOPE);
        throw new UserError(COST_LOWERED);
      }
      const accountKeys = trackAccountKeys(await this.seenAccountKeys(account, account), master);
      this.check(epoch);
      if (accountKeys === null) {
        this.offerRestore(account, ACCOUNT_KEY_SCOPE);
        throw new UserError(KEY_SETTINGS_ROLLED_BACK);
      }
      temp = buildKeyring(stage, master.kdf);
      // 版 2：今の世代の Master Key で包んだ Account Key を開く。ロックの解除ではサーバに Auth Key を
      // 送らないので、開けなければパスワードか Secret Key が違う。
      if (!openAccountKey(temp, master)) throw new UserError(WRONG_PASSWORD);
      const creatorTrust = account.creatorRegistry
        ? await this.creatorTrust(account.creatorRegistry, account.accountId, account.accountEncryption?.key?.account_key_id)
        : null;
      if (creatorTrust) {
        const checkpoint = await api.creatorCheckpoint();
        this.check(epoch);
        if (!sameCreatorPin(creatorTrust.pin, checkpoint) || await this.verifyCreatorTrust(temp, creatorTrust) !== "ok") {
          if (isOlderCreatorPin(checkpoint, creatorTrust.pin)) this.offerRestore(account, { ...NO_SCOPE, creators: true });
          throw new UserError("ログインし直してください。");
        }
      }
      this.check(epoch);
      const known = await this.openKnown(account);
      const states = new Map<string, VaultView["state"]>();
      const names = new Map<string, VaultLabel | null>();
      const epochs = new Map<string, number>();
      const publicWraps = new Map<string, string>();
      let failed = 0;
      let failedPublicWrap = false;
      for (const id of account.vaultIds) {
        let v: ServerVault;
        try {
          v = await api.vault(id);
        } catch (err) {
          if (err instanceof ApiError && err.status === 404) {
            states.set(id, "missing");
            continue;
          }
          throw err;
        }
        this.check(epoch);
        if (isKeyRollback(known, v)) {
          states.set(id, "rollback");
          continue;
        }
        if (!openVault(temp, known, v, account.accountId, account.accountEncryption, creatorTrust)) {
          failed += 1;
          if (!isSymmetricVaultWrap(v)) failedPublicWrap = true;
          states.set(id, "needsUnlock");
          continue;
        }
        states.set(id, "ok");
        epochs.set(id, v.key_epoch);
        const marker = publicVaultWrapMarker(v);
        if (marker !== null) publicWraps.set(id, marker);
        names.set(id, decryptLabel(temp, v));
      }
      const olderVaults = [...states.values()].filter((s) => s === "rollback").length;
      if (epochs.size === 0 && olderVaults > 0) this.offerRestore(account, { ...NO_SCOPE, vaults: olderVaults });
      // すべての Vault の鍵が開けなかった（どれも同じ Master Key、版 2 では同じ Account Key で包んである）。
      if (epochs.size === 0 && failedPublicWrap) throw new UserError("ログインし直してください。");
      if (epochs.size === 0 && failed > 0) throw new UserError(WRONG_PASSWORD);
      // パスワードを確かめられる Vault が 1 つも無い（どれも削除されたか、巻き戻されている）。
      if (epochs.size === 0) throw new UserError(NO_VAULT);
      if (creatorTrust) await this.saveCreatorPin(creatorTrust.pin);
      temp.drop_master();
      this.check(epoch);

      this.resetUnlocked();
      this.epoch += 1;
      this.keyring = temp;
      temp = null;
      this.keyEpochs = epochs;
      this.publicWraps = publicWraps;
      this.unlockedCreatorPin = publicWraps.size > 0 ? creatorTrust?.pin ?? null : null;
      this.vaultStates = states;
      this.vaultNames = names;
      this.restoreOffer = null;
      this.notices = noticesFor(states);
      // 待つあいだにリフレッシュでトークンが取り替わりうるので、始めに読んだ記録ではなく、今の記録を元にする。
      this.account = { ...this.account!, masterKdf: master.kdf, ...accountKeys };
      this.advanceOpened(this.account);
      await this.saveAccount();
      await this.persistKeys(this.epoch);
      await this.touch();
    } finally {
      temp?.clear();
      temp?.free();
      stage?.clear();
      stage?.free();
      secretKey.fill(0);
    }
    await this.syncNow(this.epoch);
  }

  private async importCreatorCheckpoint(contents: string): Promise<void> {
    const pin = contents.length <= 4096 ? parseCreatorPin(contents) : null;
    if (!pin) throw new UserError("署名鍵のチェックポイントの形式が不正です。");
    const key = creatorPinPrefix(pin.account_id, pin.account_key_id);
    const stored = (await this.platform.local.get([key]))[key];
    const previous = typeof stored === "string" ? parseCreatorPin(stored) : null;
    if (previous && (previous.version > pin.version || (previous.version === pin.version && !sameCreatorPin(previous, pin)))) {
      throw new UserError("署名鍵のチェックポイントを更新できません。");
    }
    await this.platform.local.set({ [key]: JSON.stringify(pin) });
    const unlocked = this.unlockedCreatorPin;
    if (unlocked && unlocked.account_id === pin.account_id && unlocked.account_key_id === pin.account_key_id
      && !sameCreatorPin(unlocked, pin)) {
      for (const id of [...this.publicWraps.keys()]) this.dropVault(id, "needsUnlock", this.items);
      this.unlockedCreatorPin = null;
      await this.persistKeys(this.epoch);
      this.addNotice("ログインし直してください。");
    }
    const selecting = this.selecting?.creatorPin;
    if (selecting && selecting.account_id === pin.account_id && selecting.account_key_id === pin.account_key_id
      && !sameCreatorPin(selecting, pin)) await this.cancelSelecting();
  }

  private async creatorTrust(
    registry: CreatorRegistry,
    accountId: string | null | undefined,
    accountKeyId: string | null | undefined,
  ): Promise<CreatorTrust | null> {
    if (!accountId || !accountKeyId || registry.account_id !== accountId || registry.account_key_id !== accountKeyId) {
      return null;
    }
    const pin = await this.creatorPin(accountId, accountKeyId);
    return pin && { registry, pin };
  }

  /** この拡張に置いてある、署名鍵の一覧の確認値。 */
  private async creatorPin(accountId: string, accountKeyId: string): Promise<CreatorRegistryPin | null> {
    const key = creatorPinPrefix(accountId, accountKeyId);
    const stored = (await this.platform.local.get([key]))[key];
    const pin = typeof stored === "string" ? parseCreatorPin(stored) : null;
    return pin?.account_id === accountId && pin.account_key_id === accountKeyId ? pin : null;
  }

  /** この拡張で最後に確かめた一覧の写し（#401）。アカウントの記録の一覧は、受け入れなかったログインなどで消えるので別に置く。 */
  private async creatorCopy(accountId: string, accountKeyId: string): Promise<CreatorRegistry | null> {
    const key = creatorRegistryKey(accountId, accountKeyId);
    return parseCreatorRegistry((await this.platform.local.get([key]))[key], accountId, accountKeyId);
  }

  /**
   * 一覧を確かめ、確認値と写しを進める。`lost` は、版と MAC は合うが、前に確かめた失効が消えている。
   */
  private async verifyCreatorTrust(keyring: Keyring, trust: CreatorTrust): Promise<"ok" | "invalid" | "lost"> {
    let pin: CreatorRegistryPin | null;
    try {
      pin = parseCreatorPin(keyring.verify_creator_registry(
        trust.pin.account_id, JSON.stringify(trust.registry), JSON.stringify(trust.pin),
      ));
    } catch {
      return "invalid";
    }
    if (!pin) return "invalid";
    const { registry } = trust;
    const copy = await this.creatorCopy(pin.account_id, pin.account_key_id);
    if (copy && lostCreatorRevocations(keyring, pin.account_id, copy, registry).length > 0) return "lost";
    await this.saveCreatorPin(pin);
    trust.pin = pin;
    // 確認値を進められたので、いちばん新しい一覧。前の写しの版とは比べない（書き換えられていることがある）。
    // 写しが無くても、版とダイジェストは確認値で比べるので、残せなくても続ける。
    await this.platform.local.set({ [creatorRegistryKey(pin.account_id, pin.account_key_id)]: JSON.stringify(registry) })
      .catch(() => undefined);
    await this.forgetRevokedSigners(registry);
    return "ok";
  }

  /** 復元の確認のあとに失効し直した（CLI で一覧を戻した）署名鍵を、案内から外す。 */
  private async forgetRevokedSigners(registry: CreatorRegistry): Promise<void> {
    const confirmed = this.restoreConfirmed;
    const returned = confirmed?.returned;
    if (!returned || confirmed.accountId !== registry.account_id || returned.accountKeyId !== registry.account_key_id) return;
    const signers = stillValid(returned.signers, registry);
    if (signers.length < returned.signers.length) await this.setRestoreConfirmed({ ...confirmed, returned: { ...returned, signers } });
  }

  /** 読んでから書くまでを排他にしていない。必ず `enqueue` の中から呼ぶ（復元の確認も同じキューの中で書く）。 */
  private async saveCreatorPin(pin: CreatorRegistryPin): Promise<void> {
    const key = creatorPinPrefix(pin.account_id, pin.account_key_id);
    const stored = (await this.platform.local.get([key]))[key];
    const previous = typeof stored === "string" ? parseCreatorPin(stored) : null;
    if (!previous || previous.account_id !== pin.account_id || previous.account_key_id !== pin.account_key_id
      || previous.version > pin.version || (previous.version === pin.version && !sameCreatorPin(previous, pin))) {
      throw new UserError("ログインし直してください。");
    }
    await this.platform.local.set({ [key]: JSON.stringify(pin) });
  }

  // ---- 同期 ----

  /**
   * 今の状態で同期する。途中で一部の Vault がポリシーから外れて取り消されたら（`dropDisallowed`）、残りの Vault で
   * やり直す。ロックで取り消されたときは投げる。
   */
  private async syncUnlocked(): Promise<void> {
    for (;;) {
      const epoch = this.epoch;
      try {
        await this.syncNow(epoch);
        return;
      } catch (err) {
        if (!(err instanceof Cancelled) || !this.keyring || this.epoch === epoch) throw err;
      }
    }
  }

  /**
   * 範囲の Vault に絞った差分同期。カーソルが 0 なら全件を取り、手元のアイテムを置き換える。
   * 410 なら全件を取り直す。各ページは `deleted` → `vaults` → `items` の順に当てる。
   */
  private async syncNow(epoch: number): Promise<void> {
    const account = this.account;
    const api = this.api;
    if (!account || !api || !this.keyring || epoch !== this.epoch) return;
    if (this.publicWraps.size > 0 && !account.agent) {
      const trust = account.creatorRegistry
        ? await this.creatorTrust(account.creatorRegistry, account.accountId, account.accountEncryption?.key?.account_key_id)
        : null;
      const current = trust ? await api.creatorCheckpoint() : null;
      this.check(epoch);
      if (!trust || !sameCreatorPin(trust.pin, current) || !sameCreatorPin(this.unlockedCreatorPin, trust.pin)) {
        if (isOlderCreatorPin(current, trust?.pin ?? null)) this.olderCreators = true;
        for (const id of [...this.publicWraps.keys()]) this.dropVault(id, "needsUnlock", this.items);
        await this.persistKeys(epoch);
        this.addNotice("ログインし直してください。");
      }
    }
    // つなぐ形の形 2 の Vault は、同期のたびに署名の鍵の一覧の版とダイジェストを照合する。受け取ったときの
    // 確認値から変わった・取れなくなったら、鍵と平文を捨てて登録し直してもらう（ADR 0014 の 9-2・9-5 #19）。
    if (account.agent === true && this.agentV2Vaults.size > 0) {
      let pin: CreatorRegistryPin | null;
      try {
        pin = parseCreatorPin(JSON.stringify(await api.creatorCheckpoint()));
      } catch {
        pin = null;
      }
      this.check(epoch);
      const dropped: string[] = [];
      let kind: CreatorIssueKind | null = null;
      for (const [id, entry] of [...this.agentV2Vaults]) {
        if (pin !== null && entry.meta.registryVersion === pin.version && entry.meta.registryDigest === pin.digest) continue;
        this.dropVault(id, "needsUnlock", this.items);
        const older = pin !== null && registryIsOlder(pin, entry.meta);
        this.addNotice(older ? CREATOR_REGISTRY_OLDER : CREATOR_PIN_REREGISTER);
        dropped.push(id);
        if (kind === null || !older) kind = older ? "registryOlder" : "checkpointReregister";
      }
      if (kind !== null) this.setCreatorIssue(kind, dropped);
    }
    // 前に届かなかった失効の要求を、同期の前に送り直す（待たない。届かない宛先で同期を止めない）。
    void this.retryRevocations();
    let since = this.cursor;
    let continuation: string | null = null;
    let fresh: Map<string, ItemEntry> | null = since === 0 ? new Map() : null;
    if (fresh) this.olderItems.clear();
    let resyncs = 0;
    for (;;) {
      let page: SyncPage;
      try {
        page = await api.sync(since, continuation, account.vaultIds);
      } catch (err) {
        if (err instanceof ApiError && err.status === 410 && resyncs < MAX_FULL_RESYNCS) {
          resyncs += 1;
          since = 0;
          continuation = null;
          fresh = new Map();
          this.olderItems.clear();
          continue;
        }
        throw err;
      }
      this.check(epoch);
      await this.applyPage(page, fresh ?? this.items, account);
      this.check(epoch);
      since = page.cursor;
      continuation = page.continuation ?? null;
      if (!page.has_more) break;
    }
    if (fresh) this.items = fresh;
    this.cursor = since;
    this.lastSyncAt = this.platform.now();
    // 食い違いが無くなっていれば（途中で広げた範囲も）、復元の確認はもう出さない。ログインで止まった入口は残す。
    if (this.restoreOffer?.live && this.liveRestoreScope() === null) this.restoreOffer = null;
    await this.knownStore?.flush();
    const pending = this.pendingRecord;
    if (pending && pending.serverUrl === account.serverUrl && pending.accountId === account.accountId) {
      this.pendingRecord = null;
      const markersKey = accountMarkersKey(pending.serverUrl);
      const store = await ChromeKnownStorage.open(this.platform.local, markersKey, this.writes);
      recordAccount(store, markersKey, pending.email, pending.accountId);
      await store.flush();
    }
  }

  private async applyPage(page: SyncPage, items: Map<string, ItemEntry>, account: StoredAccount): Promise<void> {
    const keyring = this.keyring!;
    const known = this.known!;
    const inScope = new Set(account.vaultIds);
    const deletedItemSeq = new Map<string, number>();
    const deletedVaultSeq = new Map<string, number>();
    for (const d of page.deleted) {
      if (!inScope.has(d.vault_id)) continue;
      const [map, key] = d.item_id === null ? [deletedVaultSeq, d.vault_id] : [deletedItemSeq, itemKey(d.vault_id, d.item_id)];
      map.set(key, Math.max(map.get(key) ?? -1, d.change_seq));
    }
    let keysChanged = false;
    // Vault の削除の記録のうち、鍵の世代を確かめたあとのものだけで鍵を捨てる（ADR 0014 の 2。
    // 消して同じ ID で作り直した Vault の、古い削除の記録では捨てない）。
    const droppedVaults = [...deletedVaultSeq].filter(([id, seq]) => {
      const base = known.getVault(id);
      return base === undefined || base.seq < seq;
    });
    // 削除の記録は、鍵の世代を照らす前に当てる（作り直された Vault を、削除より前の世代と比べない）。
    known.batch(() => {
      for (const [key, seq] of deletedItemSeq) known.forget(key, seq);
      for (const [id, seq] of deletedVaultSeq) known.forgetVault(id, seq);
    });
    for (const key of deletedItemSeq.keys()) {
      items.delete(key);
      this.olderItems.delete(key);
    }
    for (const [id] of droppedVaults) {
      keysChanged = this.dropVault(id, "missing", items) || keysChanged;
    }

    for (const v of page.vaults) {
      if (!inScope.has(v.id)) continue;
      if (account.agent) {
        // 形 2 で受け取った Vault は、受け取ったときの値のままなら捨てない。1 つでも違えば（行が対称に
        // 変わったときも）鍵と平文を捨てる（ADR 0014 の 9-2・9-5 #19）。
        const v2 = this.agentV2Vaults.get(v.id);
        if (v2 ? await this.agentV2Changed(v, v2) : !isSymmetricVaultWrap(v)) {
          keysChanged = this.dropVault(v.id, "needsUnlock", items) || keysChanged;
          continue;
        }
      }
      if (isKeyRollback(known, v)) {
        keysChanged = this.dropVault(v.id, "rollback", items) || keysChanged;
        this.addNotice(ROLLBACK);
        continue;
      }
      const held = this.keyEpochs.get(v.id);
      if (held === undefined) {
        // 前に古い世代で止まった Vault が、今の世代で届いた（つなぐ形では、解錠し直すまで表示を変えない）。
        const state = this.vaultStates.get(v.id);
        if (state === "missing" || (state === "rollback" && !account.agent)) this.vaultStates.set(v.id, "needsUnlock");
        continue;
      }
      if (held !== v.key_epoch || (!account.agent && (this.publicWraps.get(v.id) ?? null) !== publicVaultWrapMarker(v))) {
        // 鍵が替わった（ADR 0013）。古い鍵と、その Vault から復号した平文をすぐに捨てる。拡張は
        // Master Key を持たないので、新しいラップ済み鍵は解錠し直して開く。
        keysChanged = this.dropVault(v.id, "needsUnlock", items) || keysChanged;
        this.addNotice(KEY_ROTATED);
        continue;
      }
      this.vaultNames.set(v.id, decryptLabel(keyring, v));
    }

    for (const i of page.items) {
      if (!inScope.has(i.vault_id)) continue;
      const key = itemKey(i.vault_id, i.id);
      this.olderItems.delete(key);
      if (!keyring.has_vault(i.vault_id)) {
        items.delete(key);
        continue;
      }
      const base = known.after(key, deletedItemSeq.get(key), deletedVaultSeq.get(i.vault_id));
      if (base && i.revision < base.revision) {
        items.delete(key);
        this.olderItems.add(key);
        this.addNotice(ROLLBACK);
        continue;
      }
      let payload: ItemPayload;
      try {
        payload = readJsonAndWipe<ItemPayload>(keyring.decrypt_item(i.vault_id, i.id, BigInt(i.revision), i.encrypted_payload));
      } catch {
        items.delete(key);
        this.addNotice(UNDECRYPTABLE);
        continue;
      }
      known.note(key, i.revision, i.version);
      items.set(key, { vaultId: i.vault_id, id: i.id, payload, trashed: i.deleted_at !== null });
    }
    if (keysChanged) await this.persistKeys(this.epoch);
  }

  /** Vault の鍵と、その Vault から復号した平文を捨てる。鍵を持っていたら `true`。 */
  private dropVault(id: string, state: VaultView["state"], items: Map<string, ItemEntry>): boolean {
    const held = this.keyEpochs.has(id);
    this.keyring?.forget_vault(id);
    this.keyEpochs.delete(id);
    this.publicWraps.delete(id);
    this.agentV2Vaults.delete(id);
    this.vaultStates.set(id, state);
    this.vaultNames.set(id, null);
    for (const [key, item] of items) if (item.vaultId === id) items.delete(key);
    for (const [key, item] of this.items) if (item.vaultId === id) this.items.delete(key);
    for (const key of this.olderItems) if (key.startsWith(itemKey(id, ""))) this.olderItems.delete(key);
    return held;
  }

  /**
   * 形 2 で受け取った Vault の行が、受け取ったときの値から変わったか（ADR 0014 の 9-2・9-5 #19）。
   * 行が対称に変わったときも `true`（形 2 の鍵を対称の Vault として使い続けない）。
   */
  private async agentV2Changed(v: ServerVault, entry: AgentV2Entry): Promise<boolean> {
    if (isSymmetricVaultWrap(v)) return true;
    if (v.generation !== entry.generation || v.key_epoch !== entry.keyEpoch) return true;
    if (v.account_key_id !== entry.meta.accountKeyId) return true;
    if (v.recipient_key_id !== entry.meta.recipientKeyId) return true;
    if (v.recipient_key_generation !== entry.meta.recipientKeyEpoch) return true;
    if (signingKeyIdOf(v.wrapped_key) !== entry.meta.signingKeyId) return true;
    if ((await wrappedKeySha256(v.wrapped_key)) !== entry.meta.wrappedKeySha256) return true;
    return publicVaultWrapMarker(v) !== entry.marker;
  }

  // ---- ロックとログアウト ----

  /** 鍵束をゼロ化し、`chrome.storage.session` の鍵を消し、平文を捨てる。 */
  async lock(reason: string | null): Promise<void> {
    this.epoch += 1;
    this.discardSwitchTrial(CANCELLED_BY_LOCK);
    this.resetUnlocked();
    // 選ぶ画面の鍵はすぐ捨てる。普通のセッションのログアウトは、鍵を消すのを待たせない。
    void this.cancelSelecting();
    // 承認を待っているログインも取りやめ、導出した鍵を消す。
    this.endApproval(null);
    this.notices = reason ? [reason] : [];
    this.platform.clearLockSchedule();
    await this.platform.session.remove([SESSION_UNLOCK, SESSION_LAST_ACTIVE]);
  }

  private resetUnlocked(): void {
    this.creatorIssue = null;
    this.autofill.clear();
    void this.clipboard?.expire().catch(() => undefined);
    if (this.keyring) {
      this.keyring.clear();
      this.keyring.free();
      this.keyring = null;
    }
    this.agentSession = null;
    this.discardSwitchTrial(AGENT_SWITCH_DISCARDED);
    this.keyEpochs = new Map();
    this.publicWraps = new Map();
    this.agentV2Vaults = new Map();
    this.unlockedCreatorPin = null;
    this.vaultStates = new Map();
    this.vaultNames = new Map();
    this.items = new Map();
    this.olderItems = new Set();
    this.olderCreators = false;
    this.cursor = 0;
    this.lastSyncAt = 0;
  }

  /** 拡張用のセッションをサーバで失効させ、この端末からアカウントを消す（確認済みの基準は残す）。 */
  private async logout(): Promise<void> {
    const api = this.api;
    const account = this.account;
    this.signOuts += 1;
    this.restoreOffer = null;
    void this.setRestoreConfirmed(null);
    const locking = this.lock(null);
    // ロックが選ぶ画面を閉じて足したものも捨てる。
    this.openedKeys = [];
    await locking;
    // 先に手元から外す（このあとのトークンの書き込み・期限切れの処理が、アカウントを書き戻さないように）。
    this.api = null;
    this.account = null;
    this.recovery = null;
    api?.clearTokens();
    await this.endAgentApproval();
    await this.persisting.catch(() => undefined);
    const s = await this.platform.session.get([SESSION_ACCESS_TOKEN]);
    const access = typeof s[SESSION_ACCESS_TOKEN] === "string" ? s[SESSION_ACCESS_TOKEN] : "";
    // アカウントを消す前に「失効させるセッション」に置く（あいだで止められてもトークンを失わない）。
    const pending = account?.refreshToken
      ? await this.addRevocation(account.serverUrl, { accessToken: access, refreshToken: account.refreshToken }, true)
      : null;
    await this.discardHeld(account);
    this.itemOptions = new Map();
    this.link?.close();
    await this.platform.local.remove([LOCAL_ACCOUNT, LOCAL_ITEM_OPTIONS, LOCAL_REVOKED]);
    await this.platform.session.remove([SESSION_ACCESS_TOKEN]);
    if (pending) await this.sendOne(pending);
  }

  private async setAutoLock(minutes: number): Promise<void> {
    // 常駐エージェントの時間を選んだときは、それになる最も短い選択肢を保存する
    const saved = AUTO_LOCK_CHOICES.find((m) => effectiveAutoLock(m, this.unlockTimeoutSecs()) === minutes);
    if (saved === undefined) throw new UserError("選べない値です。");
    this.settings = { autoLockMinutes: saved };
    await this.platform.local.set({ [LOCAL_SETTINGS]: this.settings });
    if (this.keyring) await this.touch();
  }

  // ---- 補助 ----

  /** 常駐エージェントが解錠からロックするまでの時間（秒）。拡張だけで解錠する形では `null`。 */
  private unlockTimeoutSecs(): number | null {
    if (!this.account?.agent) return null;
    return this.link?.status?.unlockTimeoutSecs ?? DEFAULT_UNLOCK_TIMEOUT_SECS;
  }

  private autoLockMinutes(): number {
    return effectiveAutoLock(this.settings.autoLockMinutes, this.unlockTimeoutSecs());
  }

  private lockAfterMs(): number {
    return Math.round(this.autoLockMinutes() * 60 * 1000);
  }

  private isDue(lastActiveAt: number): boolean {
    return this.platform.now() >= lastActiveAt + this.lockAfterMs();
  }

  /** 解錠中で、ロックの期限を過ぎていればロックする。ロックしたら `true`。 */
  private async lockIfDue(): Promise<boolean> {
    const s = await this.platform.session.get([SESSION_LAST_ACTIVE]);
    const last = typeof s[SESSION_LAST_ACTIVE] === "number" ? s[SESSION_LAST_ACTIVE] : 0;
    if (!this.isDue(last)) return false;
    await this.lock(LOCKED_IDLE);
    return true;
  }

  /** 操作があった。ロックの期限を延ばす。 */
  private async touch(): Promise<void> {
    const now = this.platform.now();
    await this.platform.session.set({ [SESSION_LAST_ACTIVE]: now });
    this.platform.scheduleLock(now + this.lockAfterMs());
  }

  private check(epoch: number): void {
    if (epoch !== this.epoch) throw new Cancelled();
  }

  private enqueue<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private secretKeyFrom(text: string | null, account: StoredAccount | null): Uint8Array {
    if (text !== null && text.trim() !== "") {
      const parsed = parse_secret_key(text) ?? null;
      if (!parsed) throw new UserError("Secret Key の形式が正しくありません。");
      return parsed;
    }
    if (account?.secretKey) return Uint8Array.from(account.secretKey);
    throw new UserError("Secret Key を入力してください。");
  }

  private makeApi(account: StoredAccount): ApiClient {
    const api: ApiClient = new ApiClient({
      baseUrl: account.serverUrl,
      credentials: "omit",
      onTokens: (tokens) => this.persistTokens(api, tokens),
    });
    api.setExpiredHandler((revocation) => void this.onExpired(api, revocation));
    return api;
  }

  /**
   * トークンを置く（アクセストークンは session、リフレッシュトークンは local）。`ApiClient` は、リフレッシュで
   * 取り替えたトークンを、返した Promise が済んでから使う（ADR 0007 の 2-1）。
   *
   * リフレッシュトークンを先に置く。逆の順だと、あいだで service worker が止まったあとに、起き直した拡張が新しい
   * アクセストークンだけを使い、手元のリフレッシュトークンが使用済みになる。
   */
  private persistTokens(api: ApiClient, tokens: SessionTokens | null): Promise<void> {
    if (!tokens || api !== this.api || !this.account) return Promise.resolve();
    const before = this.account.refreshToken;
    // 待っているあいだのログアウトと保存が、新しいトークンを使えるように、記録は先に替える。
    this.account = { ...this.account, refreshToken: tokens.refreshToken };
    const account = this.account;
    return this.persist(async () => {
      // 待っているあいだにサーバの復元が確認されたら、作り直した控えのほうを書く（前の控えを書き戻さない）。
      const latest = api === this.api ? this.account : null;
      try {
        await this.platform.local.set({ [LOCAL_ACCOUNT]: latest ? { ...latest, refreshToken: tokens.refreshToken } : account });
      } catch (err) {
        // `ApiClient` は前のトークンを使い続けるので、記録も戻す。
        if (api === this.api && this.account?.refreshToken === tokens.refreshToken) {
          this.account = { ...this.account, refreshToken: before };
        }
        throw err;
      }
      // 置けなくても、起き直したあとにリフレッシュトークンで取り直せる。
      await this.platform.session.set({ [SESSION_ACCESS_TOKEN]: tokens.accessToken }).catch(() => undefined);
    });
  }

  /** アカウントの記録の書き込みを、頼まれた順に 1 つずつ行う。ログアウトは、記録を消す前にこの列を待つ。 */
  private persist<T>(write: () => Promise<T>): Promise<T> {
    const run = this.persisting.catch(() => undefined).then(write);
    this.persisting = run.catch(() => undefined);
    return run;
  }

  /**
   * 拡張用のセッションが失効した（リフレッシュも 401 で断られた）。ロックして、ログインし直してもらう。サーバが失効の
   * 理由を返したら、パスワードを聞く前に案内する（ADR 0018 の 6）。
   */
  private async onExpired(api: ApiClient, revocation?: SessionRevocation): Promise<void> {
    if (api !== this.api) return;
    this.lastRevocation = revocation;
    // 最初の要求が済んでいないセッションの 401 は、`confirmSession` が控えに戻すかを決める。
    if (api === this.probing || !this.account || this.account.unconfirmed) return;
    await this.expireSession(revocation);
  }

  private async expireSession(revocation?: SessionRevocation): Promise<void> {
    const account = this.account;
    if (!account) return;
    this.account = { ...withoutScopeChange(withoutHeld(account)), refreshToken: null };
    await this.endScopeApproval();
    if (account.unconfirmed) await this.discardHeld(account);
    await this.saveAccount();
    // service worker が止まっても、次にポップアップを開いたときに出せるように残す（ログインし直すまで）。
    if (revocation) await this.platform.local.set({ [LOCAL_REVOKED]: { serverUrl: account.serverUrl, ...revocation } });
    await this.lock(revocation ? revokedNotice(revocation) : SESSION_EXPIRED);
  }

  private async saveAccount(): Promise<void> {
    await this.persist(async () => {
      if (this.account) await this.platform.local.set({ [LOCAL_ACCOUNT]: this.account, ...accountKeysEntry(this.account) });
    });
  }

  /** 前に見た Account Key の ID。ログアウトのあとも残る控えと、`record`（アカウントの記録）を合わせる。 */
  private async seenAccountKeys(
    { serverUrl, accountId }: Pick<StoredAccount, "serverUrl" | "accountId">,
    record: StoredAccount | null,
  ): Promise<AccountKeyFields | null> {
    if (typeof accountId !== "string") return mergeAccountKeys(null, record);
    const key = accountKeyIdsKey(serverUrl, accountId);
    return mergeAccountKeys(parseAccountKeyIds((await this.platform.local.get([key]))[key]), record);
  }

  /** 復元の確認で比べる、Account Key の ID の控え。前に開いて確かめたもの（`priors`）も足す。 */
  private async comparedAccountKeys(identity: Identity, priors: OpenedKeys[]) {
    return accountKeysRecord(priors.reduce(mergeAccountKeys, await this.seenAccountKeys(identity, sameAccount(this.account, identity))));
  }

  /** つなぐ形の新しい記録に引き継ぐ控え。復元を確認したことがあるときだけ引き継ぐ（作り直すまで案内を出すため）。 */
  private async confirmedAccountKeys(
    account: Pick<StoredAccount, "serverUrl" | "accountId">,
    record: StoredAccount | null,
  ): Promise<AccountKeyFields | null> {
    const keys = await this.seenAccountKeys(account, record);
    return keys?.resets === undefined ? null : keys;
  }

  /**
   * 記録の Account Key の ID を、別に置いた控えと合わせる。古い記録を使い始めるときに通し、次の保存で新しい控えを
   * 上書きしないようにする。記録が ID を持たなければ（つなぐ形で、復元を確認したことが無い）変えない。
   */
  private async withSeenAccountKeys(account: StoredAccount): Promise<StoredAccount> {
    return accountKeyIdsOf(account) === null ? account : { ...account, ...(await this.seenAccountKeys(account, account)) };
  }

  /** 鍵束の Vault Key を `chrome.storage.session` に写す。写したあとにロックされていたら消す。 */
  private async persistKeys(epoch: number): Promise<void> {
    const keyring = this.keyring;
    if (!keyring || epoch !== this.epoch) return;
    // つなぐ形では、受け取った鍵を保存場所に置かない（同期で鍵の世代が替わったときも。ADR 0014 の 5）
    if (this.account?.agent) return;
    const record: StoredUnlock = {
      mode: "standalone", vaultKeys: {},
      ...(this.unlockedCreatorPin && { creatorPin: this.unlockedCreatorPin }),
    };
    for (const [id, keyEpoch] of this.keyEpochs) {
      const key = keyring.export_vault_key(id);
      const publicWrap = this.publicWraps.get(id);
      record.vaultKeys[id] = { key: Array.from(key), keyEpoch, ...(publicWrap !== undefined && { publicWrap }) };
      key.fill(0);
    }
    try {
      await this.platform.session.set({ [SESSION_UNLOCK]: record });
    } finally {
      wipeUnlock(record);
    }
    if (epoch !== this.epoch) await this.platform.session.remove([SESSION_UNLOCK]);
  }

  /** 今のアカウントの基準を開く（入れ替える）。 */
  private async openKnown(account: Pick<StoredAccount, "serverUrl" | "email" | "accountId">): Promise<KnownRevisions> {
    const opened = await this.knownOf(account);
    if (opened.key !== this.knownKeyName) {
      await this.knownStore?.flush();
      this.known = opened.known;
      this.knownStore = opened.store;
      this.knownKeyName = opened.key;
    }
    return opened.known;
  }

  /** アカウントの基準。今のアカウントなら今のものを、別のアカウントなら新しく読んで返す（入れ替えない）。 */
  private async knownOf(account: Pick<StoredAccount, "serverUrl" | "email" | "accountId">): Promise<OpenedKnown> {
    const key = knownKeyOf(account);
    if (this.known && this.knownStore && this.knownKeyName === key) {
      return { key, store: this.knownStore, known: this.known };
    }
    const store = await ChromeKnownStorage.open(this.platform.local, key, this.writes);
    return { key, store, known: new KnownRevisions(key, store) };
  }

  // ---- セッションの失効 ----

  /**
   * 使わなくなったセッションを、サーバで失効させる。
   *
   * - 拡張用のセッション（`persist`）：先に「失効させるセッション」として `chrome.storage.local` に置いてから
   *   送り、届いたら消す。届かなければ、次に起きたときと次の同期の前に送り直す
   * - 普通のセッション：トークンはディスクに置かない（ADR 0014 の 2）。送り直しはメモリの中だけで行い、
   *   service worker が止められたら、セッションはサーバの期限で切れるのを待つ
   *
   * `wait` が `false` なら、置くところまでを待ち、送信は待たない。
   */
  private async discardSession(
    serverUrl: string,
    api: ApiClient | null,
    tokens: SessionTokens | null,
    persist: boolean,
    wait = true,
  ): Promise<void> {
    api?.clearTokens();
    if (!tokens) return;
    const pending = await this.addRevocation(serverUrl, tokens, persist);
    const sending = this.sendOne(pending);
    if (wait) await sending;
  }

  /** 控えにある前のセッションを、すべて失効させる（置くところまでを待つ）。 */
  private async discardHeld(account: StoredAccount | null): Promise<void> {
    for (const { serverUrl, refreshToken } of heldAccounts(account)) {
      if (refreshToken !== null) await this.discardSession(serverUrl, null, { accessToken: "", refreshToken }, true, false);
    }
  }

  private async addRevocation(serverUrl: string, tokens: SessionTokens, persist: boolean): Promise<Revocation> {
    const entry: PendingRevocation = { serverUrl, refreshToken: tokens.refreshToken, addedAt: this.platform.now() };
    if (persist) {
      await this.updateRevocations((list) => [...list.filter((r) => r.refreshToken !== entry.refreshToken), entry]);
    } else {
      this.memoryRevocations.push(entry);
    }
    return { entry, accessToken: tokens.accessToken, persist };
  }

  /** 1 件を送る。同じトークンを送っている最中なら送らない（2 か所から同時に送らない）。 */
  private async sendOne(r: Revocation): Promise<void> {
    const token = r.entry.refreshToken;
    if (this.sending.has(token)) return;
    this.sending.add(token);
    try {
      if (!(await sendRevocation(r.entry, r.accessToken))) return;
      if (r.persist) await this.updateRevocations((list) => list.filter((e) => e.refreshToken !== token));
      else this.memoryRevocations = this.memoryRevocations.filter((e) => e.refreshToken !== token);
    } finally {
      this.sending.delete(token);
    }
  }

  /**
   * 失効させるセッションを送り直す。届いたもの（失効済みも含む）は一覧から消す。置いてから
   * `REVOCATION_MAX_AGE_MS` を過ぎたものと、サーバへの権限が無いものは、送らずに消す。
   */
  private async retryRevocations(): Promise<void> {
    const now = this.platform.now();
    let pending: PendingRevocation[] = [];
    await this.updateRevocations((list) => {
      pending = list;
      return list;
    });
    const stale: string[] = [];
    for (const entry of pending) {
      if (now - entry.addedAt > REVOCATION_MAX_AGE_MS || !(await this.platform.hasHostPermission(entry.serverUrl))) {
        stale.push(entry.refreshToken);
      }
    }
    if (stale.length > 0) await this.updateRevocations((list) => list.filter((e) => !stale.includes(e.refreshToken)));
    this.memoryRevocations = this.memoryRevocations.filter((e) => now - e.addedAt <= REVOCATION_MAX_AGE_MS);
    const sends = [
      ...pending.filter((e) => !stale.includes(e.refreshToken)).map((entry) => this.sendOne({ entry, accessToken: "", persist: true })),
      ...this.memoryRevocations.map((entry) => this.sendOne({ entry, accessToken: "", persist: false })),
    ];
    await Promise.all(sends);
  }

  private updateRevocations(fn: (list: PendingRevocation[]) => PendingRevocation[]): Promise<void> {
    const run = this.revoking
      .catch(() => undefined)
      .then(async () => {
        const got = await this.platform.local.get([LOCAL_REVOCATIONS]);
        const list = parseRevocations(got[LOCAL_REVOCATIONS]);
        const next = fn(list);
        if (next === list) return;
        if (next.length === 0) await this.platform.local.remove([LOCAL_REVOCATIONS]);
        else await this.platform.local.set({ [LOCAL_REVOCATIONS]: next });
      });
    this.revoking = run;
    return run.catch(() => undefined);
  }

  private recoveryForLogin(account: Pick<StoredAccount, "serverUrl" | "accountId">): RecoveryEvent | undefined {
    const pending = this.pendingRecord;
    if (pending?.serverUrl === account.serverUrl && pending.accountId === account.accountId) return pending.recovery;
  }

  /** 新しいセッションを保存する前に通知を保存し、途中で worker が止まっても持ち越す。 */
  private async loadRecoveryNotice(account: Pick<StoredAccount, "serverUrl" | "accountId">, event?: RecoveryEvent): Promise<AccountRecoveryNotice | null> {
    if (!account.accountId) return null;
    const key = recoveryNoticeKey(account.serverUrl, account.accountId);
    const pending = this.currentRecoveryNotice();
    const candidate = pending?.pendingSave && pending.key === key && (!event || event.at < pending.event.at)
      ? pending.event
      : event;
    const got = await this.platform.local.get([key]).catch(() => null);
    const saved = got?.[key];
    const previous = parseRecoveryNotice(saved);
    if (candidate && (!previous || previous.at < candidate.at || (typeof saved === "number" && saved === candidate.at))) {
      const unread = { ...candidate, acknowledged: false };
      // 通知だけを保存できなくてもログインは続け、未読のまま保持する。
      const persisted = got !== null && (await this.platform.local.set({ [key]: unread }).then(() => true, () => false));
      return persisted ? { key, event: unread } : { key, event: unread, pendingSave: true };
    }
    return previous && !previous.acknowledged ? { key, event: previous } : null;
  }

  private retryRecoveryNotice(): void {
    if (!this.currentRecoveryNotice()?.pendingSave || this.recoveryRetry) return;
    this.recoveryRetry = this.enqueue(async () => {
      const account = this.account;
      const pending = this.currentRecoveryNotice();
      if (!account || !pending?.pendingSave) return;
      const saved = await this.loadRecoveryNotice(account, pending.event);
      if (this.currentRecoveryNotice() === pending) this.recovery = saved;
    }).catch(() => undefined).finally(() => { this.recoveryRetry = null; });
  }

  private currentRecoveryNotice(): AccountRecoveryNotice | null {
    const { account, recovery } = this;
    return account?.accountId && recovery?.key === recoveryNoticeKey(account.serverUrl, account.accountId)
      ? recovery : null;
  }

  private async acknowledgeRecoveryNotice(id: string): Promise<boolean> {
    const notice = this.currentRecoveryNotice();
    // 古いポップアップから届いても、別のアカウントや次の通知を既読にしない。
    if (!notice || recoveryId(notice) !== id) return false;
    // ログイン途中で止まった場合、メモリの通知より保存済みの通知が新しいことがある。
    const got = await this.platform.local.get([notice.key]);
    const saved = parseRecoveryNotice(got[notice.key]);
    if (this.currentRecoveryNotice() !== notice) return false;
    if (saved && (saved.at > notice.event.at || (saved.at === notice.event.at && saved.acknowledged))) {
      this.recovery = saved.acknowledged ? null : { key: notice.key, event: saved };
      return saved.at === notice.event.at;
    }
    if (!notice.pendingSave && saved?.at !== notice.event.at) return false;
    await this.platform.local.set({
      [notice.key]: { at: notice.event.at, device: null, acknowledged: true } satisfies StoredRecoveryNotice,
    });
    if (this.recovery === notice) this.recovery = null;
    return true;
  }

  private addNotice(text: string): void {
    if (!this.notices.includes(text)) this.notices.push(text);
  }

  private setCreatorIssue(kind: CreatorIssueKind, vaultIds: string[] = []): void {
    if (kind === "none") {
      this.creatorIssue = null;
      return;
    }
    this.creatorIssue = { kind, vaultIds: [...new Set(vaultIds)], remainingUnverified: this.remainingUnverified };
  }

  private setCreatorIssueFrom(req: AgentKeyRequest): void {
    const kind = issueKindFor(req.guidance);
    const ids =
      kind === "checkpointReregister" || kind === "registryOlder"
        ? [...req.issueVaults, ...[...req.states].filter(([, s]) => s === "needsUnlock").map(([id]) => id)]
        : req.issueVaults;
    this.setCreatorIssue(kind, ids);
    if (kind === "none") this.remainingUnverified = 0;
  }
}

/**
 * 失効の要求を送る。`ApiClient` を作らずに、リフレッシュと `/auth/logout` を順に送り、ステータスで分ける。
 *
 * - アクセストークンがあれば、まずそれで `/auth/logout` を送る（リフレッシュトークンを取り替えない）
 * - リフレッシュが 401 なら、もう使えない（失効済み・期限切れ・使用済み）として `true`。使用済みの
 *   リフレッシュトークンを出すと、サーバはそのセッションごと失効させる
 * - リフレッシュが通ったら、すぐに新しいアクセストークンで `/auth/logout` を送る。取り替えたトークンは
 *   控えない。応答や `/auth/logout` が失われても、新しい組は使われていないので、送り直しでは同じ
 *   リフレッシュトークンでもう一度発行される（ADR 0007 の 2-1）
 * - 取り替えた直後の `/auth/logout` が 401 なら `false`。同じリフレッシュトークンの要求がほかにも届いて、
 *   サーバがもう一度発行していると、セッションは失効していない。送り直しで決める
 * - 5xx・429・通信の失敗・時間切れは `false`（送り直す）
 */
async function sendRevocation(entry: PendingRevocation, accessToken: string): Promise<boolean> {
  const post = (path: string, init: { headers: Record<string, string>; body?: string }) =>
    fetch(`${entry.serverUrl}/api/v1${path}`, {
      method: "POST",
      credentials: "omit",
      cache: "no-store",
      signal: AbortSignal.timeout(REVOCATION_TIMEOUT_MS),
      ...init,
    });
  try {
    if (accessToken !== "") {
      const res = await post("/auth/logout", { headers: { Authorization: `Bearer ${accessToken}` } });
      if (res.ok) return true;
      if (res.status !== 401) return false;
    }
    const refreshed = await post("/auth/refresh", {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: entry.refreshToken }),
    });
    if (refreshed.status === 401) return true;
    if (!refreshed.ok) return false;
    const tokens = (await refreshed.json()) as { access_token?: unknown };
    if (typeof tokens.access_token !== "string") return false;
    const res = await post("/auth/logout", { headers: { Authorization: `Bearer ${tokens.access_token}` } });
    return res.ok;
  } catch {
    return false;
  }
}

/** アカウントの記録にある Account Key の ID を、控えの置き場所に書く形にする。ID が無ければ空（控えを消さない）。 */
function accountKeysEntry(account: StoredAccount): Record<string, unknown> {
  const ids = accountKeyIdsOf(account);
  return ids !== null && typeof account.accountId === "string"
    ? { [accountKeyIdsKey(account.serverUrl, account.accountId)]: ids }
    : {};
}

/** 置いてある鍵の配列をゼロで埋める（`chrome.storage` から読んだ・写したもの）。 */
function wipeUnlock(unlock: StoredUnlock | null): void {
  if (!unlock) return;
  for (const entry of Object.values(unlock.vaultKeys)) entry.key.fill(0);
}

function deriveFirstStage(password: string, secretKey: Uint8Array, kdf: KdfParams): KdfFirstStage {
  const passwordBytes = utf8(password);
  try {
    return KdfFirstStage.derive(passwordBytes, secretKey, kdf.memory_kib, kdf.iterations, kdf.parallelism, fromBase64Url(kdf.salt));
  } catch {
    throw new UserError("このデバイスではメモリが足りず、このアカウントを開けません。");
  } finally {
    passwordBytes.fill(0);
  }
}

function buildKeyring(stage: KdfFirstStage, masterKdf: StoredAccount["masterKdf"]): Keyring {
  try {
    if (masterKdf === null) return stage.keyring_v1();
    return stage.keyring_v2(masterKdf.memory_kib, masterKdf.iterations, masterKdf.parallelism, fromBase64Url(masterKdf.salt));
  } catch {
    throw new UserError("このデバイスではメモリが足りず、このアカウントを開けません。");
  }
}

/** 全 Vault を取る（選ぶ画面に名前を出すため。普通のセッションでだけ使う）。 */
async function listVaults(api: ApiClient): Promise<ServerVault[]> {
  const byId = new Map<string, ServerVault>();
  let after = 0;
  for (;;) {
    const page = await api.vaultsPage(after);
    for (const v of page.vaults) {
      const prev = byId.get(v.id);
      if (!prev || prev.sync_cursor <= v.sync_cursor) byId.set(v.id, v);
    }
    if (!page.has_more || page.cursor <= after) break;
    after = page.cursor;
  }
  return [...byId.values()];
}

function sameMasterKdf(a: StoredAccount["masterKdf"], b: StoredAccount["masterKdf"]): boolean {
  if (a === null || b === null) return a === b;
  return a.salt === b.salt && a.memory_kib === b.memory_kib && a.iterations === b.iterations && a.parallelism === b.parallelism;
}

const NO_SCOPE: RestoreScope = { accountKey: false, vaults: 0, creators: false, items: 0 };

/**
 * つなぐ形で、復元の確認の画面に出す範囲。アカウントの鍵の作り直しを控えていないので、Vault の鍵が古ければ、
 * アカウントの鍵も戻ったとみなす（作り直すと全 Vault の鍵が替わる）。
 */
function agentScope(vaults: number, items: number): RestoreScope {
  return { ...NO_SCOPE, accountKey: vaults > 0, vaults, items };
}

/**
 * サーバの今の鍵の設定（`master`）が、前に開いて確かめたもの（`priors`。無ければ、アカウントの記録）と違うか。
 *
 * - `masterChanged`：第 2 段のパラメータが違う。マスターパスワードを変えるとソルトが必ず変わる
 * - `replaced`：Account Key の ID が違う（前に見た保留の ID への切り替えは除く）
 */
function compareOpenedKeys(priors: OpenedKeys[], record: StoredAccount | null, master: MasterState) {
  const id = master.account?.id ?? null;
  const known = record?.agent && record.masterKdf === null ? null : record;
  const compared = priors.length > 0 ? priors : [known].filter((a) => a !== null);
  return {
    masterChanged: compared.some((o) => !sameMasterKdf(o.masterKdf, master.kdf)),
    replaced: priors.some((o) => o.accountKeyId && o.accountKeyId !== id && (id === null || o.pendingAccountKeyId !== id)),
  };
}

/** 拡張用のセッションで、鍵の設定を読む。承認で発行したセッションでは、サーバが断る（ADR 0014 の 9-4）。 */
async function readAgentMaster(api: ApiClient): Promise<MasterState> {
  try {
    return await readMasterState(api);
  } catch (err) {
    if (err instanceof ApiError && err.status === 403 && err.code === "out_of_scope") throw new UserError(RESTORE_NEEDS_PASSWORD_LOGIN);
    throw err;
  }
}

/**
 * マスターパスワードと Secret Key で、Account Key のラップを開けることを確かめる。Vault の鍵は開かず、作った鍵は、
 * 開けても開けなくてもすべて捨てる（Auth Key は取り出さずに、第 1 段と一緒に消す）。
 */
function checkMasterPassword(password: string, secretKey: Uint8Array, kdf: KdfParams, master: MasterState): void {
  if (!costChecks().base(kdf)) throw new UserError(COST_OUT_OF_RANGE);
  let stage: KdfFirstStage | null = null;
  let keyring: Keyring | null = null;
  try {
    stage = deriveFirstStage(password, secretKey, kdf);
    keyring = buildKeyring(stage, master.kdf);
    if (!openAccountKey(keyring, master)) throw new UserError(RESTORE_WRONG_PASSWORD);
  } finally {
    keyring?.clear();
    keyring?.free();
    stage?.clear();
    stage?.free();
    secretKey.fill(0);
  }
}

function sameMasterState(a: MasterState, b: MasterState): boolean {
  const sameKey = (x: MasterState["pending"], y: MasterState["pending"]) => x?.id === y?.id && x?.wrapped === y?.wrapped;
  return a.generation === b.generation && sameMasterKdf(a.kdf, b.kdf) && sameKey(a.account, b.account) && sameKey(a.pending, b.pending);
}

/** Vault の行の、鍵に関わる値が同じか。 */
function sameVaultKey(a: ServerVault, b: ServerVault): boolean {
  return (
    a.generation === b.generation &&
    a.key_epoch === b.key_epoch &&
    a.wrapped_key === b.wrapped_key &&
    (a.account_key_id ?? null) === (b.account_key_id ?? null) &&
    publicVaultWrapMarker(a) === publicVaultWrapMarker(b)
  );
}

/** サーバが返した署名鍵の一覧の版が、確認値より古いか（同じ版で中身が違うものは、MAC を確かめないと分からない）。 */
function isOlderRegistry(registry: CreatorRegistry, pin: CreatorRegistryPin): boolean {
  return registry.version <= pin.version;
}

/** `account` と、その控えにある前のセッションの記録のうち、`identity` のアカウントのものだけを `fn` で替える。 */
function mapSameAccount(
  account: StoredAccount,
  identity: Pick<StoredAccount, "serverUrl" | "email" | "accountId">,
  fn: (account: StoredAccount) => StoredAccount,
): StoredAccount {
  const previous = account.unconfirmed?.previous;
  const mapped = previous
    ? { ...account, unconfirmed: { ...account.unconfirmed, previous: mapSameAccount(previous, identity, fn) } }
    : account;
  return sameAccount(account, identity) ? fn(mapped) : mapped;
}

/** 確認済みの鍵の世代より古いラップ済み鍵か（ADR 0013 の巻き戻し）。 */
function isKeyRollback(known: KnownRevisions, v: ServerVault): boolean {
  const base = known.getVault(v.id);
  return base !== undefined && v.key_epoch < base.revision;
}

/** 保存したサーバの URL を origin に正規化する（末尾のスラッシュを落とす）。読めなければ `null`。 */
function serverOrigin(serverUrl: string): string | null {
  try {
    return new URL(serverUrl).origin;
  } catch {
    return null;
  }
}

/** 作成者の署名つきのラップ（`v1:creator-signed:ed25519:<署名鍵の ID>:<署名>:<HPKE>`）から署名鍵の ID を取る。 */
function signingKeyIdOf(wrappedKey: string): string | null {
  const prefix = "v1:creator-signed:ed25519:";
  if (!wrappedKey.startsWith(prefix)) return null;
  return wrappedKey.slice(prefix.length).split(":", 1)[0] ?? null;
}

/** ラップの全文（署名を含む）の SHA-256（AAD に入れるバイト列）。 */
async function wrappedKeySha256Bytes(wrappedKey: string): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", utf8(wrappedKey) as Uint8Array<ArrayBuffer>));
}

/** ラップの全文（署名を含む）の SHA-256 を、base64url（パディング無し）で返す。 */
async function wrappedKeySha256(wrappedKey: string): Promise<string> {
  return toBase64Url(await wrappedKeySha256Bytes(wrappedKey));
}

/**
 * 形 2 の照合の結果（ADR 0014 の 9-2）。`ok` 以外は、どの項目が違ったかの分類で、利用者への案内を分けるのに使う。
 * `accountMismatch` は origin かアカウント ID、`vaultMismatch` は Vault の鍵情報、`checkpointMismatch` は
 * 署名の鍵の一覧の確認値、`checkpointOlder` はそのうちサーバの一覧のほうが古いとき。
 */
type V2Match = "ok" | "accountMismatch" | "vaultMismatch" | "checkpointMismatch" | "checkpointOlder";

/**
 * 形 2 の応答のメタデータが、サーバの行・ログイン中のアカウント・署名の鍵の一覧の確認値とすべて合うか
 * （ADR 0014 の 9-2）。1 つでも違えば鍵を開けない。
 */
async function v2Matches(
  v: ServerVault,
  meta: AgentV2Meta,
  checkpoint: CreatorRegistryPin,
  origin: string,
  accountId: string,
): Promise<V2Match> {
  if (meta.origin !== origin || meta.accountId !== accountId) return "accountMismatch";
  if (meta.accountKeyId !== v.account_key_id) return "vaultMismatch";
  if (meta.recipientKeyId !== v.recipient_key_id || meta.recipientKeyEpoch !== v.recipient_key_generation) return "vaultMismatch";
  if (meta.signingKeyId !== signingKeyIdOf(v.wrapped_key)) return "vaultMismatch";
  if (meta.wrappedKeySha256 !== (await wrappedKeySha256(v.wrapped_key))) return "vaultMismatch";
  if (meta.registryVersion !== checkpoint.version || meta.registryDigest !== checkpoint.digest) {
    return registryIsOlder(checkpoint, meta) ? "checkpointOlder" : "checkpointMismatch";
  }
  return "ok";
}

/** サーバの一覧が、常駐サービスの控えより古いか（同じ版で中身が違うときも）。案内を選ぶのにだけ使う。 */
function registryIsOlder(checkpoint: CreatorRegistryPin, meta: AgentV2Meta): boolean {
  return isOlderCreatorPin(checkpoint, { ...checkpoint, version: meta.registryVersion, digest: meta.registryDigest });
}

/** 照合に外れた分類を、利用者への案内にする（ADR 0014 の 9-2）。 */
function v2MatchNotice(match: Exclude<V2Match, "ok">): string {
  if (match === "accountMismatch") return ACCOUNT_MISMATCH;
  if (match === "vaultMismatch") return VAULT_KEY_REWRAP;
  if (match === "checkpointOlder") return CREATOR_REGISTRY_OLDER;
  return CREATOR_PIN_REREGISTER;
}

/** 案内から、止まった理由の種類を決める。 */
function issueKindFor(guidance: string[]): CreatorIssueKind {
  if (guidance.includes(CREATOR_PIN_REREGISTER)) return "checkpointReregister";
  if (guidance.includes(CREATOR_REGISTRY_OLDER)) return "registryOlder";
  if (guidance.includes(VAULT_KEY_REWRAP)) return "vaultKeyRewrap";
  if (guidance.includes(ACCOUNT_MISMATCH)) return "accountMismatch";
  if (guidance.includes(AGENT_UPDATE_REQUIRED)) return "agentUpdateRequired";
  return "none";
}

/**
 * 鍵の階層の版 2 なら、Master Key で包んだ Account Key を開いて鍵束に入れる（ADR 0017 の 1）。Account Key の
 * 作り直しの途中なら、保留の Account Key も開く（ADR 0019 の 8）。版 1 では何もしない。開けなければ `false`。
 */
function openAccountKey(keyring: Keyring, master: MasterState): boolean {
  const account = master.account;
  if (account === null) return true;
  try {
    keyring.unlock_account_key_with_master(account.id, account.wrapped);
    if (master.pending) keyring.unlock_next_account_key_with_master(master.pending.id, master.pending.wrapped);
    return true;
  } catch {
    return false;
  }
}

/**
 * Master Key を持つ鍵束で、Vault Key を開く（`openSymmetricVault`・`openPublicVault`）。確認済みの鍵の世代より古ければ開かない。開けたら（AAD の検証を通ったら）、その世代を
 * 確認済みの基準に足す。
 */
type CreatorTrust = { registry: CreatorRegistry; pin: CreatorRegistryPin };

function openVault(
  keyring: Keyring, known: KnownRevisions, v: ServerVault, accountId: string | null | undefined,
  state: AccountEncryptionState | null | undefined,
  creator: CreatorTrust | null,
): boolean {
  if (isKeyRollback(known, v)) return false;
  try {
    if (!isSymmetricVaultWrap(v)) {
      const recipient = publicVaultRecipient(v, accountId, state);
      if (recipient === null || creator === null) return false;
      const encoded = openPublicVault(keyring, v.id, v.key_epoch, v.wrapped_key, recipient, creator.registry, creator.pin);
      const verified = parseCreatorPin(encoded);
      if (!verified) return false;
      creator.pin = verified;
    } else {
      if (!openSymmetricVault(keyring, v)) return false;
    }
  } catch {
    return false;
  }
  known.noteVault(v.id, v.key_epoch, v.version);
  return true;
}

/** 画面に出す Vault の名前と高機密の印（#125）。 */
type VaultLabel = { name: string; sensitive: boolean };

function decryptLabel(keyring: Keyring, v: ServerVault): VaultLabel | null {
  try {
    const meta = readJsonAndWipe<VaultMetadata>(keyring.decrypt_vault_metadata(v.id, v.encrypted_metadata));
    return { name: meta.name, sensitive: isSensitiveVault(meta) };
  } catch {
    return null;
  }
}

function addOnce(list: string[], text: string): void {
  if (!list.includes(text)) list.push(text);
}

/** 常駐エージェントに求めた鍵のうち、開けなかったものの案内。 */
function agentKeyNotices(req: AgentKeyRequest, stale: boolean): string[] {
  return [...noticesFor(req.states), ...req.guidance, ...(stale ? [AGENT_KEY_STALE] : [])];
}

type AgentSession = Pick<AgentUnlockResult, "lockEpoch" | "unlockGeneration" | "unlockSession" | "policyVersion">;

/** 解錠セッションの番号が、両方にあって違うか。 */
function sessionReplaced(a: string | null, b: string | null): boolean {
  return a !== null && b !== null && a !== b;
}

/**
 * 鍵を受け取ったときの解錠が続いているか（ADR 0014 の 6、#420）。
 *
 * ポリシーが変わったときは、解錠の世代も変わる。解錠セッションの番号が同じで、版がちょうど 1 つ進んだときだけ、
 * 変わったのはポリシーだけだとみなす。2 つ以上進んでいれば、途中の版で許可が外れていても分からないので、偽にする。
 * 番号を伝えない常駐サービスかホストでは、ポリシーが変わったら偽になる。
 */
function continuesSession(s: AgentSession, status: AgentStatus): boolean {
  if (status.locked || status.lockEpoch !== s.lockEpoch || sessionReplaced(s.unlockSession, status.unlockSession)) return false;
  if (status.policyVersion === s.policyVersion) return status.unlockGeneration === s.unlockGeneration;
  return s.unlockSession !== null && status.unlockSession === s.unlockSession && status.policyVersion === s.policyVersion + 1;
}

/**
 * 鍵を求める前（`before`）から今（`current`）までに、常駐エージェントがロックされたか、ポリシーが変わったか。
 * 常駐ホストは「解錠の結果」のあとに「解錠後の状態」を送るため、`agentUnlocked` で要求前の状態のまま（未着）の
 * ときは、変わったとみなさない。
 */
function agentChange(before: AccountAgentStatus, result: AgentUnlockResult, current: AgentStatus | null): "locked" | "policy" | null {
  if (!current) return "locked";
  const notYetUpdated = result.agentUnlocked
    && current.locked === before.locked
    && current.lockEpoch === before.lockEpoch
    && current.unlockGeneration === before.unlockGeneration
    && current.policyVersion === before.policyVersion;
  if (notYetUpdated) return null;
  if (current.locked || current.lockEpoch !== result.lockEpoch || current.unlockGeneration !== result.unlockGeneration) return "locked";
  if (sessionReplaced(result.unlockSession, current.unlockSession)) return "locked";
  return current.policyVersion !== result.policyVersion ? "policy" : null;
}

/** `agentChange` を、利用者に出す文にする。変わっていなければ `null`。 */
function agentChangeReason(before: AccountAgentStatus, result: AgentUnlockResult, current: AgentStatus | null): string | null {
  const changed = agentChange(before, result, current);
  if (changed === null) return null;
  return changed === "locked" ? LOCKED_AGENT : AGENT_POLICY_CHANGED;
}

function noticesFor(states: Map<string, VaultView["state"]>): string[] {
  const out: string[] = [];
  const values = [...states.values()];
  if (values.includes("missing")) out.push(VAULT_MISSING);
  if (values.includes("rollback")) out.push(ROLLBACK);
  if (values.includes("needsUnlock")) out.push("ロックされている Vault があります。");
  return out;
}

/**
 * 始めた承認の要求を、控えに置く形にする。サーバが返した URL のうち、承認の画面（`isApprovalPage`）だけを
 * ポップアップに渡し、問い合わせの間隔を決めた幅に丸める。
 */
function approvalOf(serverUrl: string, started: ExtensionApprovalStarted) {
  return {
    pendingId: started.pending_login_id,
    pollSecret: started.poll_secret,
    userCode: started.user_code,
    verificationUri: isApprovalPage(serverUrl, started.verification_uri) ? started.verification_uri : "",
    expiresAt: started.expires_at,
    interval: Number.isFinite(started.interval)
      ? Math.min(MAX_APPROVAL_INTERVAL_SECS, Math.max(1, started.interval))
      : DEFAULT_APPROVAL_INTERVAL_SECS,
  };
}

/** 承認の要求を、サーバから消す（待たない。届かなくても、要求は期限で消える）。 */
function cancelApproval(serverUrl: string, pendingId: string, pollSecret: string): void {
  const api = new ApiClient({ baseUrl: serverUrl, credentials: "omit" });
  void api.extensionApprovalCancel(pendingId, pollSecret).catch(() => undefined);
}

/** ポリシーの一覧に、今の範囲の Vault が 1 つでも残っているか。 */
function keepsSome(account: StoredAccount, status: AccountAgentStatus): boolean {
  return account.vaultIds.some((id) => status.extensionVaults.includes(id));
}

/**
 * 範囲を縮める要求を、serk-server が断ったか。`server` は API を使えない（route が無い `not_found` か、拡張用の
 * セッションに許していない `out_of_scope`）、`request` は残す ID を受け付けない。プロキシなどが返した
 * 400・403・404 は本文のエラーの名前が違うので `null`（通信の失敗と同じに扱い、送り直す）。
 */
function shrinkRefusal(err: ApiError): "server" | "request" | null {
  if (err.status === 404 && err.code === "not_found") return "server";
  if (err.status === 403 && err.code === "out_of_scope") return "server";
  if (err.status === 400 && (err.code === "empty_scope" || err.code === "invalid_vault_ids")) return "request";
  return null;
}

function randomHex(bytes: number): string {
  const b = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

/** 常駐エージェントが断った理由を、利用者に見せる文にする。 */
function describeAgentError(err: AgentError): string {
  switch (err.code) {
    case "denied":
      if (err.reason === "rejected" || err.reason === "hello_canceled") return "承認されませんでした。";
      if (err.reason === "timeout") return "承認がタイムアウトしました。";
      return "承認されませんでした。";
    case "locked":
      return AGENT_LOCKED_DURING_APPROVAL;
    case "not_enrolled":
      return "この Windows ユーザーは Windows サービスに登録されていません。";
    case "hello_unavailable":
      return "Windows Hello を使えません。";
    case "disconnected":
    case "timeout":
      return AGENT_UNAVAILABLE;
    default:
      return "Windows サービスでロックを解除できませんでした。";
  }
}
