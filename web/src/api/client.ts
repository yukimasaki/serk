/**
 * `serk-server` の `/api/v1` を呼ぶクライアント。
 *
 * - アクセストークンとリフレッシュトークンはメモリにだけ持つ（Web Storage に置かない）
 * - 401 が返ったら、リフレッシュトークンで一度だけ取り替えて（毎回ローテーション）やり直す。
 *   同時に複数のリクエストが 401 になっても、取り替えは 1 回にまとめる
 * - ログインし直してもらうのは、サーバが 401 で断ったときだけ。取り替えの結果が分からないとき（通信の失敗、
 *   5xx など）は `RefreshUnavailableError` を投げ、トークンを残す（ADR 0007 の 2-1）
 * - エラーは `{"error": "<コード>"}` のコードを `ApiError.code` に入れる
 *
 * ブラウザ拡張（`extension/`）も同じクライアントを使う。拡張はサーバの URL（`baseUrl`）を渡し、
 * トークンが変わるたびに `onTokens` で受け取って `chrome.storage` に置く（ADR 0014 の 5）。
 */

import type { CredentialBody, ServerCreationOptions, ServerRequestOptions } from "../lib/webauthn";

export type KdfParams = {
  memory_kib: number;
  iterations: number;
  parallelism: number;
  /** base64url */
  salt: string;
};

/** Argon2id のコスト（ソルトなし）。 */
export type KdfCost = {
  memory_kib: number;
  iterations: number;
  parallelism: number;
};

/** 鍵導出の第 2 段のパラメータ（ADR 0012）。ソルトは base64url の 16 バイト。 */
export type MasterKdf = KdfCost & {
  /** base64url */
  salt: string;
};

/** `GET /account/master-kdf` の応答。 */
export type MasterKdfState = {
  /** Master Key の世代。0 は v1（第 2 段なし）。 */
  master_key_generation: number;
  /** 今の第 2 段のパラメータ。v1 なら `null`。 */
  master_kdf: MasterKdf | null;
  /** サーバの目標。設定が無ければ `null`。 */
  master_kdf_target: KdfCost | null;
  /** 鍵の階層の版（1 か 2。ADR 0017 の 1）。版を返さない古いサーバでは無い（1 として読む）。 */
  key_hierarchy?: number;
  /** Account Key の ID。版 1 なら `null`。 */
  account_key_id?: string | null;
  /** 今の世代の Master Key で包んだ Account Key。版 1 なら `null`。 */
  wrapped_account_key?: string | null;
  /** Account Key の作り直し（ADR 0019）の保留の Account Key の ID。作り直しの途中でなければ `null`。 */
  pending_account_key_id?: string | null;
  /** 今の世代の Master Key で包んだ、保留の Account Key。作り直しの途中でなければ `null`。 */
  pending_wrapped_account_key?: string | null;
};

/**
 * Vault Key のラップを書く要求の本文に足す、包んだ鍵の欄（ADR 0012 の 5-1、ADR 0017 の 1）。
 * 版 1 は Master Key の世代、版 2 は鍵の階層の版と Account Key の ID。
 */
export type WrapBinding =
  | { master_key_generation: number }
  | { key_hierarchy: 2; account_key_id: string };

/** 版 2 のアカウントで、第 2 段の切り替えに Vault のラップの代わりに送るもの（ADR 0017 の 1）。 */
export type AccountKeyRewrap = {
  key_hierarchy: 2;
  account_key_id: string;
  /** 新しい Master Key で包んだ Account Key。 */
  wrapped_account_key: string;
};

/** 第 2 段の切り替えで送る、1 つの Vault の新しいラップ。 */
export type VaultRewrap = {
  vault_id: string;
  generation: number;
  version: number;
  key_epoch: number;
  wrapped_key: string;
};

export type TokenResponse = {
  session_id: string;
  token_type: string;
  access_token: string;
  access_expires_at: number;
  refresh_token: string;
  refresh_expires_at: number;
};

export type ServerVault = {
  id: string;
  encrypted_metadata: string;
  wrapped_key: string;
  generation: number;
  /** 鍵の世代（ラップ済み鍵の AAD に入っている値。ADR 0013）。 */
  key_epoch: number;
  version: number;
  sync_cursor: number;
  created_at: number;
  updated_at: number;
  /**
   * その Vault の Vault Key をラップした Account Key の ID（版 2。ADR 0019 の 1）。版 1 の Vault と、
   * 列を返さない古いサーバでは無い。
   */
  account_key_id?: string | null;
  key_wrap_kind?: "symmetric" | "hpke";
  recipient_key_id?: string;
  recipient_key_generation?: number;
};

export type ServerItem = {
  id: string;
  vault_id: string;
  encrypted_payload: string;
  version: number;
  /** 中身の版番号（AAD に入っている番号）。作成で 1、中身の更新のたびに 1 増える。 */
  revision: number;
  created_at: number;
  updated_at: number;
  deleted_at: number | null;
};

export type Deleted = {
  vault_id: string;
  item_id: string | null;
  change_seq: number;
  deleted_at: number;
};

export type SyncPage = {
  cursor: number;
  has_more: boolean;
  /** 全件の取り直しの続きのトークン。`null` でなければ、続きのページで `cursor` とともに送る。 */
  continuation?: string | null;
  vaults: ServerVault[];
  items: ServerItem[];
  deleted: Deleted[];
  /** 応答を作ったときの Master Key の世代（ADR 0012）。ほかの端末が第 2 段を切り替えたら進む。 */
  master_key_generation?: number;
};

/** 保留中の Vault Key のローテーション（ADR 0013）。 */
export type ServerRotation = {
  /** このローテーションの ID（一時保存と切り替えのリクエストに入れる）。 */
  rotation_id: string;
  /** 切り替えたあとの鍵の世代。 */
  key_epoch: number;
  wrapped_key: string;
  encrypted_metadata: string;
  /** 始めたときの Vault の `version`。 */
  base_version: number;
  /** 新しい鍵で暗号化し直した暗号文が、まだそろっていないアイテムの ID。 */
  missing: string[];
};

/** 新しい鍵で暗号化し直したかけら（現行のアイテムか、履歴の 1 つ）。 */
export type RotationPiece = {
  id: string;
  /** 暗号化し直したときのアイテムの `version`。 */
  version: number;
  revision_number?: number;
  encrypted_payload: string;
};

export type ServerRevision = {
  revision_number: number;
  encrypted_payload: string;
  created_at: number;
};

/** `GET /vaults` の 1 ページ。 */
export type VaultPage = {
  vaults: ServerVault[];
  cursor: number;
  has_more: boolean;
};

/** パスキーを登録したアカウントの `POST /auth/login` の 202（保留中のログイン、ADR 0015 の 2）。 */
export type PendingLogin = {
  status: "second_factor_required";
  pending_login_id: string;
  poll_secret: string;
  user_code: string;
  verification_uri: string | null;
  verification_uri_complete: string | null;
  expires_at: number;
  interval: number;
};

/** ログインの結果。パスキーを登録したアカウントは、2 つ目の要素を求められる。 */
/** パスキーだけで始めたセッションで Auth Key を付ける本文（ADR 0017 の 4）。付けないなら本文なし。 */
function reauthBody(authKey: string | null): RequestOptions {
  return authKey === null ? {} : { body: { current_auth_key: authKey } };
}

export type LoginResult = { kind: "signedIn" } | { kind: "secondFactor"; pending: PendingLogin };

/**
 * この版が作る、PRF と復旧キーのラップの形式の番号（ADR 0017 の 1）。サーバは、ほかの番号と
 * 番号の無い登録を断る。前の版が保存した番号の無いラップ（`null`）には、設定し直しを案内する。
 */
export const WRAP_FORMAT = 2;

/** 登録したパスキー（`GET /account/passkeys`）。 */
export type PasskeyInfo = {
  id: number;
  name: string;
  created_at: number;
  last_used_at: number | null;
  /** このパスキーでロック解除できるか（PRF の解錠。ADR 0017 の 2）。古いサーバは返さない。 */
  prf_enabled?: boolean;
  /** PRF のラップの形式の番号。`prf_enabled` で `null` なら設定し直しが要る。古いサーバは返さない。 */
  prf_wrap_format?: number | null;
};

/** `POST /auth/passkey-unlock` の応答（ADR 0017 の 4）。トークンのほかに、Account Key を開くのに要るもの。 */
export type PasskeyUnlockResult = {
  account_id: string;
  email: string;
  /** 確かめたパスキー（`PasskeyInfo.id`）。 */
  passkey_id: number;
  /** PRF Wrap Key で包んだ Account Key と、その ID。 */
  prf_wrapped_account_key: string;
  prf_account_key_id: string;
  /** 第 1 段のパラメータ（マスターパスワードでのロック解除に使う）。 */
  kdf: KdfParams;
};

/** `POST /account/passkeys` の応答。最初のパスキーのときだけ復旧コードが入る。 */
export type RegisterPasskeyResult = {
  passkey: PasskeyInfo;
  recovery_codes?: string[];
  revoked_sessions: number;
};

/** 承認の画面の照会（`POST /auth/login/approvals/lookup`）の応答。 */
export type ApprovalLookup = {
  approval_token: string;
  device_name: string;
  created_at: number;
  expires_at: number;
  options: ServerRequestOptions;
};

/** このアカウントで有効なログインセッション。 */
export type SessionInfo = {
  id: string;
  device_name: string;
  kind: string;
  login_method: string;
  last_used_at: number;
  current: boolean;
};

export type CliApprovalConfirmation = {
  user_code: string;
  confirmed_device_name: string;
};

/** 新しい拡張のログインを始める要求（`POST /auth/extension-approvals/start`。ADR 0014 の 9-4）。 */
export type ExtensionApprovalStartRequest = {
  email: string;
  device_name: string;
  extension_id: string;
  vault_ids: string[];
};

/** 始めた承認の要求。範囲の変更の応答にも同じ欄が入る。 */
export type ExtensionApprovalStarted = {
  pending_login_id: string;
  /** ポーリングと取り消しで送る秘密の値。 */
  poll_secret: string;
  user_code: string;
  device_name: string;
  verification_uri: string;
  verification_uri_complete: string;
  expires_at: number;
  /** ポーリングの間隔（秒）。 */
  interval: number;
};

/** 範囲の変更を始める要求（拡張用のセッションで呼ぶ）。 */
export type ExtensionApprovalScopeChangeRequest = {
  extension_id: string;
  vault_ids: string[];
};

/** 範囲の変更を始めた（承認を求める）。 */
export type ExtensionApprovalScopeChangeStarted = ExtensionApprovalStarted & {
  status: "pending";
  /** 承認の対象になる実際の範囲（アカウントにあり、作成世代を固定した Vault）。 */
  vault_ids: string[];
  /** 要求のうちアカウントに無かった ID。 */
  missing_vault_ids: string[];
};

/** 範囲が変わらない（承認を求めない）。 */
export type ExtensionApprovalScopeUnchanged = {
  status: "unchanged";
  vault_ids: string[];
  missing_vault_ids: string[];
};

/** `POST /auth/extension-approvals/scope-change` の応答（`status` で分かれる）。 */
export type ExtensionApprovalScopeChangeResponse =
  | ExtensionApprovalScopeChangeStarted
  | ExtensionApprovalScopeUnchanged;

/** 承認の画面の照会（`POST /auth/extension-approvals/lookup`）の応答。 */
export type ExtensionApprovalLookup = {
  /** 承認と拒否に使う操作用のトークン。 */
  approval_token: string;
  /** `login`（新しい拡張のログイン）か `scope_change`（範囲の変更）。 */
  kind: "login" | "scope_change";
  device_name: string;
  extension_id: string;
  created_at: number;
  expires_at: number;
  /** 要求にあった Vault の ID。 */
  vault_ids: string[];
  /** アカウントに無かった ID（範囲の変更では要求のときに分かる）。 */
  missing_vault_ids?: string[];
  /** いまの範囲（範囲の変更のとき）。 */
  current_vault_ids?: string[];
  /** 要求元のセッションを作った時刻（範囲の変更のとき）。 */
  session_created_at?: number;
  options: ServerRequestOptions;
};

/** 承認されて発行された拡張用のセッション（`POST /auth/extension-approvals/poll` の 200）。 */
export type ExtensionApprovalIssued = TokenResponse & {
  account_id: string;
  email: string;
  /** 発行したセッションの範囲。 */
  vault_ids: string[];
  missing_vault_ids: string[];
  recovery_used_at: number | null;
  recovery_used_device: string | null;
};

/**
 * ポーリングの結果。承認前は 202 の `{"status":"pending"}`、承認後は発行したセッション
 * （`access_token` の有無で分ける）。間隔より早いと 429 `slow_down`、発行済みは 409
 * `already_issued`、切れ・拒否・取り消しは 410 `login_expired` の `ApiError`。
 */
export type ExtensionApprovalPollResult = { status: "pending" } | ExtensionApprovalIssued;

/** 今のトークン（`onTokens` に渡す）。 */
/** `GET /account` の応答（ADR 0016 の 3-3）。 */
export type CreatorRegistryPin = {
  account_id: string;
  account_key_id: string;
  version: number;
  digest: string;
};

export type CreatorRegistry = {
  account_id: string;
  account_key_id: string;
  version: number;
  signers: { signer_id: string; service_id: string; public_key: string; revoked: boolean }[];
  mac: string;
};

export type AccountEncryptionKey = {
  account_key_id: string;
  key_id: string;
  generation: number;
  public_key: string;
  wrapped_private_key: string;
  public_key_mac: string;
};

export type AccountEncryptionState = {
  account_id: string;
  last_generation: number;
  key: AccountEncryptionKey | null;
};

export function isAccountEncryptionState(value: unknown): value is AccountEncryptionState {
  if (typeof value !== "object" || value === null) return false;
  const state = value as AccountEncryptionState;
  if (typeof state.account_id !== "string" || state.account_id === ""
      || !Number.isSafeInteger(state.last_generation) || state.last_generation < 0) return false;
  const key = state.key;
  if (key === null) return true;
  return typeof key === "object" && key !== null
    && typeof key.account_key_id === "string" && typeof key.key_id === "string"
    && key.generation === state.last_generation && key.generation > 0
    && typeof key.public_key === "string" && typeof key.wrapped_private_key === "string"
    && typeof key.public_key_mac === "string";
}

export type AccountInfo = {
  /** アカウントを外に示す ID（16 バイトの base64url）。登録で作り、変えない。 */
  account_id: string;
  email: string;
  master_key_generation: number;
  /** 登録したパスキーの数。 */
  passkeys: number;
  recovery_used_at?: number | null;
  recovery_used_device?: string | null;
};

/** パスワードの変更で送る値（ADR 0016 の 2-4）。Auth Key は秘密の値。 */
export type PasswordChange = {
  current_auth_key: string;
  new_auth_key: string;
  expected_generation: number;
  master_kdf: MasterKdf;
  /** 版 2 のアカウントでは空にし、下の Account Key の欄を送る（ADR 0017 の 1）。 */
  vaults: VaultRewrap[];
} & Partial<AccountKeyRewrap>;

export type SessionTokens = {
  accessToken: string;
  refreshToken: string;
};

export type ApiClientOptions = {
  /** サーバの origin（`https://serk.example.com`）。省くと同じ origin（WebUI）。 */
  baseUrl?: string;
  /** `fetch` の `credentials`。既定は `same-origin`（WebUI）。拡張は Cookie を使わないので `omit`。 */
  credentials?: RequestCredentials;
  /**
   * トークンが変わるたびに呼ぶ（ログイン、リフレッシュでのローテーション、ログアウトで `null`）。
   * WebUI はトークンをメモリにだけ持つので使わない。
   *
   * 取り替えでは、返した Promise が済むまで新しいトークンを使わない。失敗したら、受け取ったトークンを捨てて
   * 前のトークンを残す（新しい組がまだ使われていないので、サーバは前のリフレッシュトークンでもう一度発行する）。
   */
  onTokens?: (tokens: SessionTokens | null) => unknown;
};

/** 応答を待つあいだに、ログインセッションが替わった（ログアウトした）。届いたトークンは使っていない。 */
export class SessionChangedError extends Error {
  constructor() {
    super("ログインセッションが替わりました");
    this.name = "SessionChangedError";
  }
}

/** サーバの応答の形が、期待したものと違う（プロキシのエラーの画面など）。 */
export class MalformedResponseError extends Error {
  constructor(what: string) {
    super(`サーバの応答（${what}）の形が違います`);
    this.name = "MalformedResponseError";
  }
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly body: Record<string, unknown>;
  /** トークンを取り替えて送り直しても 401 だった（リフレッシュトークンは断られていない）。 */
  readonly afterRefresh: boolean;

  constructor(status: number, body: Record<string, unknown>, afterRefresh = false) {
    const code = typeof body.error === "string" ? body.error : `http_${status}`;
    super(`API エラー（HTTP ${status}、${code}）`);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.body = body;
    this.afterRefresh = afterRefresh;
  }
}

/**
 * トークンを取り替えられたか分からない（通信の失敗・時間切れ・5xx・429、`serk-server` のものではない応答）。
 * トークンは残っていて、次の要求で取り替え直す。元の要求は 401 で断られたので、サーバでは実行されていない。
 * 通信の失敗（`fetch` の `TypeError`）と同じに扱えるよう、`TypeError` にする。
 */
export class RefreshUnavailableError extends TypeError {
  constructor(cause: unknown) {
    super("トークンを取り替えられませんでした", { cause });
    this.name = "RefreshUnavailableError";
  }
}

export type SessionRevocation = { reason: "recovery" | "password_changed"; at: number };

async function readRevocation(response: Response): Promise<SessionRevocation | undefined> {
  if (response.status !== 401) return;
  const raw: unknown = await response.clone().json().catch(() => null);
  if (typeof raw !== "object" || raw === null || !("error" in raw) || raw.error !== "session_revoked") return;
  if (!("reason" in raw) || (raw.reason !== "recovery" && raw.reason !== "password_changed")) return;
  if (!("at" in raw) || typeof raw.at !== "number" || !Number.isSafeInteger(raw.at) ||
      raw.at < 0 || raw.at > 8_640_000_000_000_000) return;
  return { reason: raw.reason, at: raw.at };
}

/** リフレッシュの結果。`rejected` だけを、セッションが使えないとみなす。 */
type RefreshResult =
  | { kind: "refreshed" }
  | { kind: "rejected"; revocation?: SessionRevocation }
  | { kind: "unknown"; error: unknown };

/** リフレッシュの応答を待つ時間。過ぎたら結果が分からないとみなす（ほかの要求も止めないため）。 */
const REFRESH_TIMEOUT_MS = 15_000;

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value !== "";
}

type RequestOptions = {
  body?: unknown;
  ifMatch?: number;
  /** 全件の取り直しの続きのトークン（`CONTINUATION_HEADER` で送る）。 */
  continuation?: string;
  /** 認証が要らない API（登録・ログインなど）。 */
  anonymous?: boolean;
  /** 通信を中止するためのシグナル。 */
  signal?: AbortSignal;
};

const API = "/api/v1";

/** 保留中のログインを指す値（`poll_secret` は秘密の値）。 */
function pendingRef(pending: PendingLogin): { pending_login_id: string; poll_secret: string } {
  return { pending_login_id: pending.pending_login_id, poll_secret: pending.poll_secret };
}

/** 全件の取り直しの続きのトークンを送るヘッダー。URL に入れるとプロキシのアクセスログに残るため。 */
export const CONTINUATION_HEADER = "X-Serk-Sync-Continuation";

/**
 * `registration-params` の応答から第 2 段の目標を読む。200 でも、目標（明示の `null` か、コストの形）が
 * 入っていなければ、登録できると確かめられたとはみなさない（プロキシが HTML を返したときなど。本文は空の
 * オブジェクトとして読まれる）。
 */
function readRegistrationTarget(res: unknown): KdfCost | null {
  const target =
    typeof res === "object" && res !== null && "master_kdf_target" in res
      ? (res as { master_kdf_target: unknown }).master_kdf_target
      : undefined;
  if (target === null) return null;
  if (
    typeof target === "object" &&
    target !== null &&
    ["memory_kib", "iterations", "parallelism"].every((k) => Number.isInteger((target as Record<string, unknown>)[k]))
  ) {
    return target as KdfCost;
  }
  throw new MalformedResponseError("registration-params");
}

export class ApiClient {
  private readonly baseUrl: string;
  private readonly credentials: RequestCredentials;
  private readonly onTokens: ((tokens: SessionTokens | null) => unknown) | null;
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private refreshing: Promise<RefreshResult> | null = null;
  /** ログインセッションの世代。ログインとログアウトのたびに進める（トークンの更新では進めない）。 */
  private generation = 0;
  private expiredHandler: ((revocation?: SessionRevocation) => void) | null = null;

  constructor(options: ApiClientOptions = {}) {
    this.baseUrl = options.baseUrl ?? "";
    this.credentials = options.credentials ?? "same-origin";
    this.onTokens = options.onTokens ?? null;
  }

  private notifyTokens(): void {
    const saving = this.onTokens?.(
      this.accessToken !== null && this.refreshToken !== null
        ? { accessToken: this.accessToken, refreshToken: this.refreshToken }
        : null,
    );
    // ここでは待たない。書けなかったときの扱いは、受け取った側が決める。
    void Promise.resolve(saving).catch(() => undefined);
  }

  /** リフレッシュも 401 で断られて、ログインし直す必要があるときに呼ぶ関数を登録する。解除する関数を返す。 */
  setExpiredHandler(handler: (revocation?: SessionRevocation) => void): () => void {
    this.expiredHandler = handler;
    return () => {
      if (this.expiredHandler === handler) this.expiredHandler = null;
    };
  }

  get signedIn(): boolean {
    return this.accessToken !== null;
  }

  /**
   * ログインで受け取ったトークンを使い始める。ログインセッションの世代を進めるので、
   * それより前に送ったリクエストの 401 では、送り直し・トークンの更新・期限切れの通知をしない。
   */
  setTokens(tokens: TokenResponse): void {
    this.restoreTokens({ accessToken: tokens.access_token, refreshToken: tokens.refresh_token });
  }

  /**
   * 保存しておいたトークンを使い始める（拡張の service worker が起きたとき）。`setTokens` と同じく
   * ログインセッションの世代を進める。
   */
  restoreTokens(tokens: SessionTokens): void {
    this.generation += 1;
    this.refreshing = null;
    this.accessToken = tokens.accessToken;
    this.refreshToken = tokens.refreshToken;
    this.notifyTokens();
  }

  /** トークンを捨てる（ログアウト）。ログインセッションの世代を進める。 */
  clearTokens(): void {
    this.generation += 1;
    this.refreshing = null;
    this.accessToken = null;
    this.refreshToken = null;
    this.notifyTokens();
  }

  private async send(method: string, path: string, opts: RequestOptions): Promise<Response> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (opts.body !== undefined) headers["Content-Type"] = "application/json";
    if (opts.ifMatch !== undefined) headers["If-Match"] = `"${opts.ifMatch}"`;
    if (opts.continuation !== undefined) headers[CONTINUATION_HEADER] = opts.continuation;
    if (!opts.anonymous && this.accessToken) {
      headers.Authorization = `Bearer ${this.accessToken}`;
    }
    return fetch(`${this.baseUrl}${API}${path}`, {
      method,
      headers,
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
      cache: "no-store",
      credentials: this.credentials,
      signal: opts.signal,
    });
  }

  /**
   * リフレッシュトークンでトークンを取り替える。取り替えのあいだにログアウトや別のログインがあったら、
   * 受け取ったトークンは使わない。
   */
  private refresh(): Promise<RefreshResult> {
    if (!this.refreshing) {
      const run = this.runRefresh().finally(() => {
        if (this.refreshing === run) this.refreshing = null;
      });
      this.refreshing = run;
    }
    return this.refreshing;
  }

  private async runRefresh(): Promise<RefreshResult> {
    const generation = this.generation;
    const token = this.refreshToken;
    if (!token) return { kind: "rejected" };
    let next: SessionTokens;
    try {
      const res = await this.send("POST", "/auth/refresh", {
        body: { refresh_token: token },
        anonymous: true,
        signal: AbortSignal.timeout(REFRESH_TIMEOUT_MS),
      });
      if (res.status === 401) return { kind: "rejected", revocation: await readRevocation(res) };
      if (!res.ok) throw new ApiError(res.status, {});
      const body = (await res.json().catch((err: unknown) => {
        if (err instanceof SyntaxError) return null;
        throw err;
      })) as Partial<TokenResponse> | null;
      if (!isNonEmptyString(body?.access_token) || !isNonEmptyString(body.refresh_token)) {
        throw new MalformedResponseError("auth/refresh");
      }
      next = { accessToken: body.access_token, refreshToken: body.refresh_token };
    } catch (err) {
      return { kind: "unknown", error: new RefreshUnavailableError(err) };
    }
    if (generation !== this.generation) return { kind: "rejected" };
    // 保存が済むまで、ほかの要求にも新しいトークンを使わせない。使ったあとで保存できていないと、手元に
    // 残るのは使用済みのリフレッシュトークンになり、次に出したときにセッションが失効する。
    try {
      await this.onTokens?.(next);
    } catch (error) {
      return { kind: "unknown", error };
    }
    if (generation !== this.generation) return { kind: "rejected" };
    this.accessToken = next.accessToken;
    this.refreshToken = next.refreshToken;
    return { kind: "refreshed" };
  }

  async request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const sentWith = this.accessToken;
    const generation = this.generation;
    let res = await this.send(method, path, opts);
    let afterRefresh = false;
    // 401 の扱い（送り直し・トークンの更新・期限切れの通知）は、送ったときのログインセッションの
    // ままのときだけ行う。ログアウトや別のアカウントでのログインのあとに届いた 401 では何もしない。
    if (res.status === 401 && !opts.anonymous && generation === this.generation) {
      // 送ったあとにほかのリクエストがトークンを取り替えていたら、もう一度取り替えずに送り直す
      // （取り替えるたびに、ひとつ前のアクセストークンは使えなくなる）。
      let revocation = await readRevocation(res);
      if (generation === this.generation && !revocation) {
        const rotated = this.accessToken !== null && this.accessToken !== sentWith;
        const refreshed: RefreshResult = rotated ? { kind: "refreshed" } : await this.refresh();
        if (generation === this.generation) {
          // 結果が分からないときは、同じ要求の中では送り直さない。次の要求で取り替え直す。
          if (refreshed.kind === "unknown") throw refreshed.error;
          if (refreshed.kind === "refreshed") {
            afterRefresh = true;
            res = await this.send(method, path, opts);
            revocation = await readRevocation(res);
          } else {
            revocation = refreshed.revocation;
          }
        }
      }
      if (res.status === 401 && generation === this.generation) {
        this.clearTokens();
        this.expiredHandler?.(revocation);
      }
    }
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    let body: unknown = {};
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = {};
      }
    }
    if (!res.ok) {
      throw new ApiError(
        res.status,
        (typeof body === "object" && body !== null ? body : {}) as Record<string, unknown>,
        afterRefresh && res.status === 401,
      );
    }
    return body as T;
  }

  // ---- 認証 ----

  kdfParams(email: string): Promise<KdfParams> {
    return this.request("POST", "/auth/kdf-params", { body: { email }, anonymous: true });
  }

  /** 新しく登録するときの第 2 段の目標（設定が無ければ `null`）。 */
  /**
   * 新しく登録するときの第 2 段の目標。`registration-params` を知らない古いサーバ（404）では、CLI と
   * 同じく第 2 段なし（`null`）として扱う（事前の確かめと登録で、古いサーバの扱いをそろえる）。
   */
  async registrationParams(signal?: AbortSignal): Promise<KdfCost | null> {
    try {
      const res = await this.request<unknown>("GET", "/auth/registration-params", {
        anonymous: true,
        signal,
      });
      return readRegistrationTarget(res);
    } catch (err) {
      // 第 2 段を知らない serk-server は、知らない route に `{"error":"not_found"}` の 404 を返す。
      // プロキシの 404（HTML など）は、登録できると確かめたことにしない。
      if (err instanceof ApiError && err.status === 404 && err.code === "not_found") return null;
      throw err;
    }
  }

  /**
   * 招待制のサーバ（`GET` が 403 `invite_required`）で、招待コードを確かめて第 2 段の目標を取る
   * （ADR 0016 の 1-2）。コードは URL に入れず、本文で送る。無効なら 403 `invite_invalid`。
   */
  async registrationParamsWithInvite(inviteCode: string, email: string, signal?: AbortSignal): Promise<KdfCost | null> {
    const res = await this.request<unknown>("POST", "/auth/registration-params", {
      body: { invite_code: inviteCode, email },
      anonymous: true,
      signal,
    });
    return readRegistrationTarget(res);
  }

  /**
   * `masterKdf` はサーバに目標があるときだけ付ける（無ければ v1 で作る）。`inviteCode` は招待制のサーバで
   * 付ける（ADR 0016 の 1-2）。
   */
  register(
    email: string,
    kdf: KdfParams,
    authKey: string,
    masterKdf: MasterKdf | null = null,
    inviteCode: string | null = null,
  ): Promise<unknown> {
    return this.request("POST", "/auth/register", {
      body: {
        email,
        kdf,
        ...(masterKdf === null ? {} : { master_kdf: masterKdf }),
        auth_key: authKey,
        ...(inviteCode === null ? {} : { invite_code: inviteCode }),
      },
      anonymous: true,
    });
  }

  /**
   * Auth Key でログインする。パスキーを登録したアカウントは、トークンの代わりに保留中のログイン
   * （202）を返すので、`passkeyLogin` か `recoveryLogin` で終える（ADR 0015 の 3-1）。
   */
  async login(email: string, authKey: string, deviceName: string): Promise<LoginResult> {
    const body = { email, auth_key: authKey, device_name: deviceName };
    let res: TokenResponse | PendingLogin;
    try {
      res = await this.request<TokenResponse | PendingLogin>("POST", "/auth/login", { body, anonymous: true });
    } catch (err) {
      // 最初のパスキーの登録と並んで、2 つ目の要素の無いセッションをサーバが断った。やり直すと 202 になる。
      if (!(err instanceof ApiError && err.status === 409 && err.code === "second_factor_required")) throw err;
      res = await this.request<TokenResponse | PendingLogin>("POST", "/auth/login", { body, anonymous: true });
    }
    if ("status" in res && res.status === "second_factor_required") return { kind: "secondFactor", pending: res };
    if (!("access_token" in res)) throw new MalformedResponseError("login");
    this.setTokens(res);
    return { kind: "signedIn" };
  }

  /** 保留中のログインのパスキーの要求のオプション。 */
  async passkeyLoginOptions(pending: PendingLogin): Promise<ServerRequestOptions> {
    const res = await this.request<{ options: ServerRequestOptions }>("POST", "/auth/login/passkey/options", {
      body: pendingRef(pending),
      anonymous: true,
    });
    return res.options;
  }

  /** パスキーで保留中のログインを終え、トークンを使い始める。 */
  async passkeyLogin(pending: PendingLogin, credential: CredentialBody): Promise<void> {
    const tokens = await this.request<TokenResponse>("POST", "/auth/login/passkey", {
      body: { ...pendingRef(pending), credential },
      anonymous: true,
    });
    this.setTokens(tokens);
  }

  /**
   * 保留中のログインの承認を 1 回問い合わせる（`POST /auth/login/poll`、拡張のログイン。ADR 0015 の 3-2）。
   * 承認されていればトークンを使い始めて `approved`。間隔より早ければ `slowDown`。拒否・期限切れは 410 の
   * `ApiError`。
   */
  async pollLogin(pending: PendingLogin): Promise<"pending" | "slowDown" | "approved"> {
    let res: TokenResponse | { status: string };
    try {
      res = await this.request<TokenResponse | { status: string }>("POST", "/auth/login/poll", {
        body: pendingRef(pending),
        anonymous: true,
      });
    } catch (err) {
      if (err instanceof ApiError && err.status === 429 && err.code === "slow_down") return "slowDown";
      throw err;
    }
    if ("access_token" in res) {
      this.setTokens(res);
      return "approved";
    }
    return "pending";
  }

  /** 復旧コードで保留中のログインを終え、トークンを使い始める。 */
  async recoveryLogin(pending: PendingLogin, recoveryCode: string): Promise<void> {
    const tokens = await this.request<TokenResponse>("POST", "/auth/login/recovery", {
      body: { ...pendingRef(pending), recovery_code: recoveryCode },
      anonymous: true,
    });
    this.setTokens(tokens);
  }

  // ---- 承認の画面（CLI と拡張のログイン、ADR 0015 の 3-2） ----

  approvalLookup(userCode: string): Promise<ApprovalLookup> {
    return this.request("POST", "/auth/login/approvals/lookup", { body: { user_code: userCode }, anonymous: true });
  }

  /** 確かめに失敗したあと、同じ操作用のトークンで要求のオプションを取り直す。 */
  async approvalOptions(approvalToken: string): Promise<ServerRequestOptions> {
    const res = await this.request<{ options: ServerRequestOptions }>("POST", "/auth/login/approvals/options", {
      body: { approval_token: approvalToken },
      anonymous: true,
    });
    return res.options;
  }

  approve(approvalToken: string, credential: CredentialBody): Promise<void> {
    return this.request("POST", "/auth/login/approvals/approve", {
      body: { approval_token: approvalToken, credential },
      anonymous: true,
    });
  }

  deny(approvalToken: string): Promise<void> {
    return this.request("POST", "/auth/login/approvals/deny", {
      body: { approval_token: approvalToken },
      anonymous: true,
    });
  }

  cliApprovalLookup(userCode: string): Promise<ApprovalLookup> {
    return this.request("POST", "/auth/cli-approval/lookup", {
      body: { user_code: userCode }, anonymous: true,
    });
  }

  async cliApprovalOptions(approvalToken: string): Promise<ServerRequestOptions> {
    const res = await this.request<{ options: ServerRequestOptions }>("POST", "/auth/cli-approval/options", {
      body: { approval_token: approvalToken }, anonymous: true,
    });
    return res.options;
  }

  approveCli(approvalToken: string, credential: CredentialBody, confirmation: CliApprovalConfirmation): Promise<void> {
    return this.request("POST", "/auth/cli-approval/approve", {
      body: { approval_token: approvalToken, credential, ...confirmation }, anonymous: true,
    });
  }

  denyCli(approvalToken: string): Promise<void> {
    return this.request("POST", "/auth/cli-approval/deny", {
      body: { approval_token: approvalToken }, anonymous: true,
    });
  }

  // ---- 拡張の承認（拡張のログインと範囲の変更、ADR 0014 の 9-4） ----

  /** 新しい拡張のログインを始める（セッション無しで呼べる）。 */
  extensionApprovalStart(req: ExtensionApprovalStartRequest): Promise<ExtensionApprovalStarted> {
    return this.request("POST", "/auth/extension-approvals/start", { body: req, anonymous: true });
  }

  /** 拡張用のセッションの範囲の変更を始める（認証が要る）。 */
  extensionApprovalScopeChange(
    req: ExtensionApprovalScopeChangeRequest,
  ): Promise<ExtensionApprovalScopeChangeResponse> {
    return this.request("POST", "/auth/extension-approvals/scope-change", { body: req });
  }

  /**
   * 承認の画面で、確認コードから要求を引く。ログインしていなくても使えるが、セッションがあれば
   * 送る（要求したアカウント本人なら、アカウントに無い Vault が分かる）。
   */
  extensionApprovalLookup(userCode: string): Promise<ExtensionApprovalLookup> {
    return this.request("POST", "/auth/extension-approvals/lookup", {
      body: { user_code: userCode },
    });
  }

  /** 確かめに失敗したあと、同じ操作用のトークンで要求のオプションを取り直す。 */
  async extensionApprovalOptions(approvalToken: string): Promise<ServerRequestOptions> {
    const res = await this.request<{ options: ServerRequestOptions }>("POST", "/auth/extension-approvals/options", {
      body: { approval_token: approvalToken }, anonymous: true,
    });
    return res.options;
  }

  /** パスキーで承認する（204）。 */
  extensionApprovalApprove(approvalToken: string, credential: CredentialBody): Promise<void> {
    return this.request("POST", "/auth/extension-approvals/approve", {
      body: { approval_token: approvalToken, credential }, anonymous: true,
    });
  }

  /** 拒否する（204）。 */
  extensionApprovalDeny(approvalToken: string): Promise<void> {
    return this.request("POST", "/auth/extension-approvals/deny", {
      body: { approval_token: approvalToken }, anonymous: true,
    });
  }

  /** 承認されたかを 1 回問い合わせる（間隔より早いと 429 `slow_down` の `ApiError`）。 */
  extensionApprovalPoll(pendingId: string, pollSecret: string): Promise<ExtensionApprovalPollResult> {
    return this.request("POST", "/auth/extension-approvals/poll", {
      body: { pending_login_id: pendingId, poll_secret: pollSecret }, anonymous: true,
    });
  }

  /** 待っている要求を取り消す（204）。 */
  extensionApprovalCancel(pendingId: string, pollSecret: string): Promise<void> {
    return this.request("POST", "/auth/extension-approvals/cancel", {
      body: { pending_login_id: pendingId, poll_secret: pollSecret }, anonymous: true,
    });
  }

  async sessions(): Promise<SessionInfo[]> {
    const response = await this.request<{ sessions: SessionInfo[] }>("GET", "/auth/sessions");
    return response.sessions;
  }

  revokeSession(id: string): Promise<void> {
    return this.request("DELETE", `/auth/sessions/${encodeURIComponent(id)}`);
  }

  // ---- パスキー（ADR 0015 の 6） ----

  async passkeys(): Promise<PasskeyInfo[]> {
    const res = await this.request<{ passkeys: PasskeyInfo[] }>("GET", "/account/passkeys");
    return res.passkeys;
  }

  /** 登録を始める。最初のパスキーなら Auth Key を付ける（2 つ目からは step-up が要る）。 */
  passkeyRegistrationOptions(authKey: string | null): Promise<{ challenge_id: string; options: ServerCreationOptions }> {
    return this.request("POST", "/account/passkeys/registration/options", {
      body: authKey === null ? {} : { auth_key: authKey },
    });
  }

  registerPasskey(challengeId: string, credential: CredentialBody, name: string): Promise<RegisterPasskeyResult> {
    return this.request("POST", "/account/passkeys", {
      body: { challenge_id: challengeId, credential, name },
    });
  }

  renamePasskey(id: number, name: string): Promise<void> {
    return this.request("PATCH", `/account/passkeys/${id}`, { body: { name } });
  }

  /**
   * パスキーを消す。パスキーだけで始めたセッションでは `authKey` を付ける（ADR 0017 の 4）。
   */
  deletePasskey(id: number, authKey: string | null = null): Promise<void> {
    return this.request("DELETE", `/account/passkeys/${id}`, reauthBody(authKey));
  }

  /** PRF のロック解除を有効にする challenge を取る（ADR 0017 の 2-1）。 */
  prfOptions(id: number): Promise<{ challenge_id: string; options: ServerRequestOptions }> {
    return this.request("POST", `/account/passkeys/${id}/prf/options`, { body: {} });
  }

  /** PRF Wrap Key で包んだ Account Key を置く。`assertion` に PRF の値は入れない。 */
  enablePrf(
    id: number,
    body: {
      challenge_id: string;
      assertion: CredentialBody;
      prf_wrapped_account_key: string;
      wrap_format: number;
      account_key_id: string;
    },
    authKey: string | null = null,
  ): Promise<void> {
    return this.request("PUT", `/account/passkeys/${id}/prf`, {
      body: authKey === null ? body : { ...body, current_auth_key: authKey },
    });
  }

  /** PRF のロック解除を無効にする（step-up が要る）。 */
  disablePrf(id: number, authKey: string | null = null): Promise<void> {
    return this.request("DELETE", `/account/passkeys/${id}/prf`, reauthBody(authKey));
  }

  /** パスキーだけのログインの challenge を取る（ログインしていなくても呼べる。ADR 0017 の 4）。 */
  passkeyUnlockOptions(): Promise<{ challenge_id: string; options: ServerRequestOptions }> {
    return this.request("POST", "/auth/passkey-unlock/options", { body: {}, anonymous: true });
  }

  /** パスキーだけでログインする。受け取ったトークンを使い始める。 */
  async passkeyUnlock(challengeId: string, credential: CredentialBody, deviceName: string): Promise<PasskeyUnlockResult> {
    const res = await this.request<TokenResponse & PasskeyUnlockResult>("POST", "/auth/passkey-unlock", {
      body: { challenge_id: challengeId, credential, device_name: deviceName },
      anonymous: true,
    });
    this.setTokens(res);
    return {
      account_id: res.account_id,
      email: res.email,
      passkey_id: res.passkey_id,
      prf_wrapped_account_key: res.prf_wrapped_account_key,
      prf_account_key_id: res.prf_account_key_id,
      kdf: res.kdf,
    };
  }

  stepUpOptions(): Promise<{ challenge_id: string; options: ServerRequestOptions }> {
    return this.request("POST", "/account/step-up/options", { body: {} });
  }

  stepUp(challengeId: string, credential: CredentialBody): Promise<void> {
    return this.request("POST", "/account/step-up", { body: { challenge_id: challengeId, credential } });
  }

  async recoveryCodesRemaining(): Promise<number> {
    const res = await this.request<{ remaining: number }>("GET", "/account/recovery-codes");
    return res.remaining;
  }

  async regenerateRecoveryCodes(authKey: string | null = null): Promise<string[]> {
    const res = await this.request<{ recovery_codes: string[] }>("POST", "/account/recovery-codes", {
      body: authKey === null ? {} : { current_auth_key: authKey },
    });
    return res.recovery_codes;
  }

  async logout(signal?: AbortSignal): Promise<void> {
    try {
      if (this.accessToken) await this.request("POST", "/auth/logout", { signal });
    } finally {
      this.clearTokens();
    }
  }

  // ---- 鍵導出の第 2 段（ADR 0012） ----

  masterKdf(): Promise<MasterKdfState> {
    return this.request("GET", "/account/master-kdf");
  }

  /**
   * 第 2 段を切り替える。`vaults` は預けたラップとあわせて全 Vault。成功したら新しい世代を返す。
   * 版 2 のアカウントでは `vaults` を空にし、`account` に新しい Master Key で包んだ Account Key を渡す
   * （ADR 0017 の 1）。
   */
  async switchMasterKdf(
    expectedGeneration: number,
    masterKdf: MasterKdf,
    vaults: VaultRewrap[],
    account: AccountKeyRewrap | null = null,
  ): Promise<number> {
    const res = await this.request<{ master_key_generation: number }>("POST", "/account/master-kdf", {
      body: { expected_generation: expectedGeneration, master_kdf: masterKdf, vaults, ...account },
    });
    return res.master_key_generation;
  }

  /** 切り替えで送るラップの一部を預ける（全 Vault が 1 つの本文に収まらないとき）。 */
  async stageMasterKdfVaults(expectedGeneration: number, masterKdf: MasterKdf, vaults: VaultRewrap[]): Promise<number> {
    const res = await this.request<{ staged: number }>("POST", "/account/master-kdf/staged-vaults", {
      body: { expected_generation: expectedGeneration, master_kdf: masterKdf, vaults },
    });
    return res.staged;
  }

  // ---- 鍵の階層の版 2 への切り替え（ADR 0017 の 1） ----

  /**
   * 版 2 への切り替えで送るラップの一部を預ける。`vaults` を空にすると、切り替えられるかをサーバに
   * 照らさせるだけになる（何も預けない）。`accountKeyId` は試みを見分ける新しい Account Key の ID。
   */
  async stageKeyHierarchyVaults(
    expectedGeneration: number,
    masterKdf: MasterKdf,
    accountKeyId: string,
    vaults: VaultRewrap[],
  ): Promise<number> {
    const res = await this.request<{ staged: number }>("POST", "/account/key-hierarchy/staged-vaults", {
      body: {
        expected_generation: expectedGeneration,
        master_kdf: masterKdf,
        key_hierarchy: 2,
        account_key_id: accountKeyId,
        vaults,
      },
    });
    return res.staged;
  }

  /** 鍵の階層を版 2 に切り替える。`vaults` は、同じ試みで預けたラップとあわせて全 Vault。新しい世代を返す。 */
  async switchKeyHierarchy(
    expectedGeneration: number,
    masterKdf: MasterKdf,
    accountKeyId: string,
    wrappedAccountKey: string,
    vaults: VaultRewrap[],
  ): Promise<number> {
    const res = await this.request<{ master_key_generation: number }>("POST", "/account/key-hierarchy", {
      body: {
        expected_generation: expectedGeneration,
        master_kdf: masterKdf,
        account_key_id: accountKeyId,
        wrapped_account_key: wrappedAccountKey,
        vaults,
      },
    });
    if (!Number.isInteger(res?.master_key_generation)) throw new MalformedResponseError("account/key-hierarchy");
    return res.master_key_generation;
  }

  /** 版 2 への切り替えのために預けたラップのうち、その試みの分だけを消す。 */
  clearKeyHierarchyAttempt(accountKeyId: string): Promise<void> {
    return this.request("DELETE", `/account/key-hierarchy/staged-vaults?account_key_id=${enc(accountKeyId)}`);
  }

  // ---- Account Key の作り直し（ADR 0019） ----

  /**
   * 作り直しを始める。サーバはこのセッションも失効させるので、返ったトークンに入れ替える。消したあとに
   * 残ったパスキーの数を返す。`current_auth_key` は秘密の値。
   */
  async beginAccountKeyRotation(body: {
    current_auth_key: string;
    expected_account_key_id: string;
    expected_generation: number;
    remove_passkeys: number[];
    pending_account_key_id: string;
    pending_wrapped_account_key: string;
    migrate_public_wraps?: boolean;
  }): Promise<{ pendingAccountKeyId: string; passkeys: number }> {
    const generation = this.generation;
    const res = await this.request<{
      pending_account_key_id: string;
      passkeys: number;
      session: TokenResponse;
    }>("POST", "/account/account-key/rotation", { body });
    if (
      typeof res?.pending_account_key_id !== "string" ||
      !Number.isInteger(res.passkeys) ||
      typeof res.session?.access_token !== "string"
    ) {
      throw new MalformedResponseError("account/account-key/rotation");
    }
    // 応答を待つあいだにログアウトした・別のログインに替わったら、届いたトークンを使い始めない
    // （ログインの前の画面に、認証済みのトークンを残さない）。
    if (generation !== this.generation) throw new SessionChangedError();
    this.setTokens(res.session);
    return { pendingAccountKeyId: res.pending_account_key_id, passkeys: res.passkeys };
  }

  /** 作り直しを確定する。新しい世代を返す。 */
  async finalizeAccountKeyRotation(pendingAccountKeyId: string, expectedGeneration: number, encryption?: { key: AccountEncryptionKey; registry: CreatorRegistry }): Promise<number> {
    const res = await this.request<{ master_key_generation: number }>("POST", "/account/account-key/rotation/finalize", {
      body: { pending_account_key_id: pendingAccountKeyId, expected_generation: expectedGeneration, encryption },
    });
    if (!Number.isInteger(res?.master_key_generation)) throw new MalformedResponseError("account/account-key/rotation");
    return res.master_key_generation;
  }

  /** 作り直しを取りやめる（1 つも Vault を切り替えていないときだけ）。 */
  abortAccountKeyRotation(pendingAccountKeyId: string): Promise<void> {
    return this.request("DELETE", "/account/account-key/rotation", {
      body: { pending_account_key_id: pendingAccountKeyId },
    });
  }

  // ---- アカウント（ADR 0016） ----

  /**
   * アカウントの ID・今のメールアドレス・パスキーの数。`GET /account` を知らない古いサーバ（serk-server の
   * `{"error":"not_found"}` の 404）では `null`。
   */
  async account(): Promise<AccountInfo | null> {
    let res: unknown;
    try {
      res = await this.request<unknown>("GET", "/account");
    } catch (err) {
      if (err instanceof ApiError && err.status === 404 && err.code === "not_found") return null;
      throw err;
    }
    if (
      typeof res !== "object" ||
      res === null ||
      typeof (res as AccountInfo).account_id !== "string" ||
      (res as AccountInfo).account_id === "" ||
      typeof (res as AccountInfo).email !== "string" ||
      !Number.isInteger((res as AccountInfo).master_key_generation) ||
      !Number.isInteger((res as AccountInfo).passkeys)
    ) {
      throw new MalformedResponseError("account");
    }
    return res as AccountInfo;
  }

  creatorRegistry(): Promise<CreatorRegistry | null> {
    return this.request("GET", "/account/creator-keys");
  }

  putCreatorRegistry(registry: CreatorRegistry, authKey?: string): Promise<CreatorRegistry> {
    return this.request("PUT", "/account/creator-keys", { body: { registry, current_auth_key: authKey } });
  }

  vaultCreationCapabilities(): Promise<{ public_key_wrap: boolean; receipt_public_key: string }> {
    return this.request("GET", "/account/vault-creation");
  }

  creatorCheckpoint(): Promise<CreatorRegistryPin | null> {
    return this.request("GET", "/account/creator-keys/checkpoint");
  }

  async accountEncryptionKey(): Promise<AccountEncryptionState> {
    const result = await this.request<unknown>("GET", "/account/encryption-key");
    if (!isAccountEncryptionState(result)) throw new MalformedResponseError("account encryption key");
    return result;
  }

  async putAccountEncryptionKey(key: AccountEncryptionKey, authKey?: string): Promise<AccountEncryptionState> {
    const result = await this.request<unknown>("PUT", "/account/encryption-key", {
      body: { key, current_auth_key: authKey },
    });
    if (!isAccountEncryptionState(result)) throw new MalformedResponseError("account encryption key");
    return result;
  }

  /** パスワードを変える。サーバはこのセッションも失効させるので、返ったトークンに入れ替える。 */
  async changePassword(body: PasswordChange): Promise<number> {
    const res = await this.request<{ master_key_generation: number; session: TokenResponse }>(
      "POST",
      "/account/password",
      { body },
    );
    if (!res || !Number.isInteger(res.master_key_generation) || typeof res.session?.access_token !== "string") {
      throw new MalformedResponseError("account/password");
    }
    this.setTokens(res.session);
    return res.master_key_generation;
  }

  /** パスワードの変更で送るラップの一部を預ける（全 Vault が 1 つの本文に収まらないとき）。 */
  async stagePasswordVaults(expectedGeneration: number, masterKdf: MasterKdf, vaults: VaultRewrap[]): Promise<number> {
    const res = await this.request<{ staged: number }>("POST", "/account/password/staged-vaults", {
      body: { expected_generation: expectedGeneration, master_kdf: masterKdf, vaults },
    });
    return res.staged;
  }

  /** メールアドレスを変える。正規化した新しいメールアドレスを返す。 */
  async changeEmail(currentAuthKey: string, newEmail: string): Promise<string> {
    const res = await this.request<{ email: string }>("POST", "/account/email", {
      body: { current_auth_key: currentAuthKey, new_email: newEmail },
    });
    if (typeof res?.email !== "string") throw new MalformedResponseError("account/email");
    return res.email;
  }

  /** アカウントとすべてのデータを消す（204）。 */
  deleteAccount(currentAuthKey: string): Promise<void> {
    return this.request("DELETE", "/account", { body: { current_auth_key: currentAuthKey } });
  }

  // ---- 同期・Vault・アイテム ----

  /**
   * 差分同期の 1 ページを取る。全件の取り直しの続きでは、前のページの継続トークンを渡す。
   * トークンは URL ではなく `CONTINUATION_HEADER` ヘッダーで送る。
   */
  sync(since: number, continuation: string | null = null, vaultIds: readonly string[] | null = null): Promise<SyncPage> {
    const query = new URLSearchParams({ since: String(since) });
    // 拡張用のセッションは、範囲の Vault に絞って取る（ADR 0014 の 2）。
    if (vaultIds !== null) query.set("vault_ids", vaultIds.join(","));
    return this.request("GET", `/sync?${query}`, continuation === null ? {} : { continuation });
  }

  /** Vault の一覧の 1 ページ（`after` は前のページの `cursor`）。 */
  vaultsPage(after = 0): Promise<VaultPage> {
    return this.request("GET", `/vaults?after=${after}`);
  }

  /** Vault を 1 つ取る（拡張用のセッションでは、範囲の Vault だけ）。 */
  vault(vaultId: string): Promise<ServerVault> {
    return this.request("GET", `/vaults/${enc(vaultId)}`);
  }

  /**
   * 拡張用のセッションを発行してもらう（ADR 0014 の 2）。普通のセッションで呼ぶ。受け取った
   * トークンは、このクライアントには入れずに返す（呼び出し側が普通のセッションをログアウトしてから使う）。
   * `replaces` を付けると、サーバが同じトランザクションで古い拡張用のセッションを失効させる。
   */
  issueExtensionSession(vaultIds: readonly string[], deviceName: string, replaces: string | null): Promise<TokenResponse> {
    return this.request("POST", "/auth/extension-sessions", {
      body:
        replaces === null
          ? { vault_ids: vaultIds, device_name: deviceName }
          : { vault_ids: vaultIds, device_name: deviceName, replaces },
    });
  }

  /** ラップに使った鍵を `WrapBinding` の欄で付ける（ADR 0012 の 5-1、ADR 0017 の 1）。 */
  createVault(
    body: {
      id: string;
      encrypted_metadata: string;
      wrapped_key: string;
    } & WrapBinding,
  ): Promise<ServerVault> {
    return this.request("POST", "/vaults", { body });
  }

  /** Vault のメタデータを書き換える（`If-Match` は Vault の `version`）。 */
  updateVault(
    vaultId: string,
    version: number,
    body: { encrypted_metadata: string; key_epoch: number },
  ): Promise<ServerVault> {
    return this.request("PATCH", `/vaults/${enc(vaultId)}`, { body, ifMatch: version });
  }

  /**
   * Vault を中のアイテムと履歴ごと消す。`version`（`If-Match`）と `syncCursor` は、利用者が削除を
   * 決めたときに見ていた値。どちらかが進んでいれば 409 になる。
   */
  deleteVault(vaultId: string, version: number, syncCursor: number): Promise<void> {
    return this.request("DELETE", `/vaults/${enc(vaultId)}?sync_cursor=${syncCursor}`, { ifMatch: version });
  }

  createItem(
    vaultId: string,
    body: { id: string; encrypted_payload: string; revision: number; vault_generation: number; key_epoch: number },
  ): Promise<ServerItem> {
    return this.request("POST", `/vaults/${enc(vaultId)}/items`, { body });
  }

  updateItem(
    vaultId: string,
    itemId: string,
    version: number,
    body: { encrypted_payload: string; revision: number; encrypted_revision: string; key_epoch: number },
  ): Promise<ServerItem> {
    return this.request("PUT", `/vaults/${enc(vaultId)}/items/${enc(itemId)}`, { body, ifMatch: version });
  }

  deleteItem(vaultId: string, itemId: string, version: number, purge = false): Promise<ServerItem | undefined> {
    const q = purge ? "?purge=true" : "";
    return this.request("DELETE", `/vaults/${enc(vaultId)}/items/${enc(itemId)}${q}`, { ifMatch: version });
  }

  restoreItem(vaultId: string, itemId: string, version: number): Promise<ServerItem> {
    return this.request("POST", `/vaults/${enc(vaultId)}/items/${enc(itemId)}/restore`, { ifMatch: version });
  }

  /** 保留中のローテーション。無ければ `null`。 */
  async rotation(vaultId: string): Promise<ServerRotation | null> {
    try {
      return await this.request<ServerRotation>("GET", `/vaults/${enc(vaultId)}/rotation`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return null;
      throw err;
    }
  }

  /** ローテーションを始める（保留中のものがあれば置き換える）。`version` は Vault の `version`。 */
  beginRotation(
    vaultId: string,
    version: number,
    body: { key_epoch: number; wrapped_key: string; encrypted_metadata: string } & WrapBinding,
  ): Promise<ServerRotation> {
    return this.request("POST", `/vaults/${enc(vaultId)}/rotation`, { body, ifMatch: version });
  }

  /** 暗号化し直したかけらを送る。`version` が合わなかったアイテムの ID を返す。 */
  async stageRotation(vaultId: string, rotationId: string, pieces: RotationPiece[]): Promise<string[]> {
    const res = await this.request<{ stale: string[] }>("PUT", `/vaults/${enc(vaultId)}/rotation/items`, {
      body: { rotation_id: rotationId, pieces },
    });
    return res.stale;
  }

  /** 新しい鍵に切り替える。そろっていなければ 409（`rotation_incomplete`）。 */
  commitRotation(vaultId: string, version: number, rotationId: string): Promise<ServerVault> {
    return this.request("POST", `/vaults/${enc(vaultId)}/rotation/commit`, {
      body: { rotation_id: rotationId },
      ifMatch: version,
    });
  }

  abortRotation(vaultId: string): Promise<void> {
    return this.request("DELETE", `/vaults/${enc(vaultId)}/rotation`);
  }

  /**
   * 履歴を新しい順に 1 ページ取る。`before` より古い版だけを、`limit` 件まで。続きがあれば
   * `hasMore` が `true`（最後の版番号を次の `before` にする）。
   */
  async revisionsPage(
    vaultId: string,
    itemId: string,
    before: number | null,
    limit: number,
  ): Promise<{ revisions: ServerRevision[]; hasMore: boolean }> {
    const query = new URLSearchParams({ limit: String(limit) });
    if (before !== null) query.set("before", String(before));
    const res = await this.request<{ revisions: ServerRevision[]; has_more?: boolean }>(
      "GET",
      `/vaults/${enc(vaultId)}/items/${enc(itemId)}/revisions?${query}`,
    );
    return { revisions: res.revisions, hasMore: res.has_more === true };
  }

  async revisions(vaultId: string, itemId: string): Promise<ServerRevision[]> {
    const res = await this.request<{ revisions: ServerRevision[] }>(
      "GET",
      `/vaults/${enc(vaultId)}/items/${enc(itemId)}/revisions`,
    );
    return res.revisions;
  }
}

function enc(id: string): string {
  return encodeURIComponent(id);
}
