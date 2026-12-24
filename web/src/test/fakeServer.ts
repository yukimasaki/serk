/**
 * テスト用の `serk-server` のモック。`fetch` を差し替えて、`/api/v1` の主な振る舞いをまねる。
 *
 * - 同期カウンタ（ユーザーごと）で `version`・`sync_cursor`・削除の記録を付ける
 * - 差分同期は `pageSize` 件ずつに分け、`deleted` → `vaults` → `items` の順に入れる
 * - 削除記録の下限（`tombstoneFloor`）より前のカーソルは、継続トークンが無ければ 410
 *   （`cursor_expired`）。全件の取り直しの続きが下限より前なら、継続トークンを応答に入れる
 * - `If-Match` の 428 / 409、`vault_generation` の 409、履歴、トークンのローテーション
 * - 鍵導出の第 2 段（ADR 0012）：登録の目標、`GET`/`POST /account/master-kdf`、ラップを預ける API、
 *   Vault の作成とローテーションの開始での Master Key の世代の照合、差分同期の `master_key_generation`
 * - 鍵の階層の版 2（ADR 0017 の 1）：`POST /account/key-hierarchy`（預けずに 1 回で切り替える形だけ）、
 *   `GET /account/master-kdf` の `key_hierarchy`・`account_key_id`・`wrapped_account_key`、版 2 の第 2 段の
 *   切り替え（Vault のラップの代わりに `wrapped_account_key`）、Vault の作成とローテーションの開始での
 *   版と Account Key の ID の照合
 * - 版 2 への切り替えの有効・無効（`keyHierarchyV2`、無効なら 409 `key_hierarchy_disabled`）、試みごとに
 *   ラップを預ける API、Vault ごとの `account_key_id`
 * - Account Key の作り直し（ADR 0019）：始める・確定・取りやめ、`GET /account/master-kdf` の保留の欄、
 *   作り直しのあいだの Vault の作成とローテーションの照合（保留の ID だけを受け付ける）
 * - 拡張用のセッション（ADR 0014 の 2）：発行（`replaces` で古いセッションを失効）、範囲の照合
 *   （範囲の Vault の取得・`vault_ids` で絞った差分同期・`master-kdf`・ログアウトだけを通す）、
 *   リフレッシュで範囲を引き継ぐこと。Vault の一覧（`GET /vaults`）と取得（`GET /vaults/{id}`）
 *
 * 暗号文は読めない（実物と同じく、エンベロープ文字列として保存するだけ）。
 */
import type { AccountEncryptionState, CreatorRegistry, CreatorRegistryPin } from "../api/client";
import { vi } from "vitest";
import {
  CONTINUATION_HEADER,
  type Deleted,
  type KdfCost,
  type KdfParams,
  type MasterKdf,
  type ServerItem,
  type ServerRevision,
  type ServerVault,
  type VaultRewrap,
} from "../api/client";

type Matcher = (method: string, path: string) => boolean;

type User = {
  email: string;
  kdf: KdfParams;
  authKey: string;
  /** 第 2 段のパラメータ（`null` は v1）と Master Key の世代。 */
  masterKdf: MasterKdf | null;
  masterGeneration: number;
  /** `GET /account` の `account_id`（`users.public_id`）。 */
  accountId: string;
  /** 鍵の階層の版（ADR 0017 の 1）と、版 2 の Account Key の ID・Master Key で包んだ Account Key。 */
  keyHierarchy: 1 | 2;
  accountKeyId: string | null;
  wrappedAccountKey: string | null;
  /** Account Key の作り直し（ADR 0019）の保留の Account Key（作り直しの途中でなければ `null`）。 */
  pendingAccountKeyId?: string | null;
  pendingWrappedAccountKey?: string | null;
  /** `GET /account` の `recovery_used_at`・`recovery_used_device`（ADR 0018 の 6）。 */
  recoveryUsedAt?: number | null;
  recoveryUsedDevice?: string | null;
};

const sameCost = (a: KdfCost | null, b: KdfCost | null) =>
  a !== null &&
  b !== null &&
  a.memory_kib === b.memory_kib &&
  a.iterations === b.iterations &&
  a.parallelism === b.parallelism;

export class FakeServer {
  /** テストでは軽い Argon2id のコストを返す。 */
  kdf = { memory_kib: 64, iterations: 1, parallelism: 1 };
  /** 登録を受け付けるか（`SERK_SIGNUPS_ALLOWED`）。 */
  signupsAllowed = true;
  /** 招待制か（`SERK_SIGNUPS_ALLOWED=invite`、ADR 0016 の 1-2）。 */
  inviteOnly = false;
  /** 招待コード（区切りなしの大文字）→ 宛先のメールアドレス（`null` は誰でも）と使用済みか。 */
  invites = new Map<string, { email: string | null; used: boolean }>();
  /** 第 2 段の目標（`SERK_KDF_TARGET`）。`null` は設定なし。 */
  kdfTarget: KdfCost | null = null;
  /** アイテムの数の上限（`SERK_ACCOUNT_ITEM_LIMIT`、ゴミ箱のものを含む）。`null` は上限なし。 */
  itemLimit: number | null = null;
  /** 版 2 への切り替えを受け付けるか（`SERK_KEY_HIERARCHY_V2`）。無効なら 409 `key_hierarchy_disabled`。 */
  keyHierarchyV2 = false;
  /** 版 2 への切り替えの route があるか。`false` は、それを知らない古いサーバ（`{"error":"not_found"}` の 404）。 */
  keyHierarchyApi = true;
  /** 版 2 への切り替えで預けたラップ（試みの ID → Vault の ID → ラップ）。 */
  stagedKeyHierarchy = new Map<string, Map<string, VaultRewrap>>();
  /**
   * アカウントの API（ADR 0016：`GET`/`DELETE /account`、パスワードとメールアドレスの変更）があるか。
   * `false` は、それを知らない古いサーバ（`{"error":"not_found"}` の 404）。
   */
  accountApi = false;
  /** パスワードの変更で預けたラップ（Vault の ID ごと）。 */
  stagedPassword = new Map<string, VaultRewrap & { master_kdf: MasterKdf }>();
  /** step-up を済ませたセッション（パスキーのあるアカウントの、アカウントの操作で求める）。 */
  steppedUp = new Set<string>();
  /** 第 2 段の下限（`serk-core` の `MASTER_COST_MIN`）。 */
  masterCostMin: KdfCost = { memory_kib: 65536, iterations: 3, parallelism: 1 };
  private accountCounter = 0;
  /** 切り替えで預けたラップ（Vault の ID ごと。預けたときのパラメータと一緒に持つ）。 */
  staged = new Map<string, VaultRewrap & { master_kdf: MasterKdf }>();
  /** アクセストークンとリフレッシュトークンの持ち主（メールアドレス）。 */
  private tokenOwner = new Map<string, string>();
  pageSize = 100;
  /**
   * パスキーを登録したアカウントの復旧コード（メールアドレスごと、ADR 0015）。入っていれば、
   * ログインは保留中のログイン（202）を返し、復旧コードで終える。
   */
  recoveryCodes = new Map<string, Set<string>>();
  /**
   * パスキーの PRF のラップ（メールアドレスごと、ADR 0017 の 2・4）。パスキーは 1 つ（ID 1）とみなす。
   * `credentialId` は有効にしたアサーションの `rawId`（base64url）。
   */
  prfWraps = new Map<
    string,
    { credentialId: string; wrapped: string; accountKeyId: string; format: number | null }
  >();
  /** パスキーだけのログイン（`SERK_PASSKEY_UNLOCK`）を受け付けるか。 */
  passkeyUnlock = true;
  /** パスキーだけのログインで、ラップの無いパスキー（ロック解除が無効）として 403 `prf_not_enabled` を返す。 */
  prfNotEnabled = false;
  /** 復旧キー（メールアドレスごと、ADR 0018）。確認（`/confirm`）の段は省き、預けたものをすぐ使えるとみなす。 */
  recoveryKeys = new Map<
    string,
    { id: string; wrapped: string; accountKeyId: string; authKey: string; format: number | null }
  >();
  private pendingLogins = new Map<string, { email: string; secret: string; approved: boolean }>();
  /** 承認の画面の origin（`SERK_PUBLIC_URL`）。 */
  publicUrl = "http://localhost";
  /** 次の問い合わせを `slow_down`（429）で断る。 */
  slowDownNext = false;
  /** 問い合わせ（`/auth/login/poll`）を受けた回数。 */
  polls = 0;

  /** 保留中のログインをすべて承認する（承認の画面でパスキーで承認した、の代わり）。 */
  approvePendingLogins(): void {
    for (const p of this.pendingLogins.values()) p.approved = true;
  }

  /** 保留中のログインをすべて消す（拒否した・期限が切れた）。 */
  dropPendingLogins(): void {
    this.pendingLogins.clear();
  }
  users = new Map<string, User>();
  vaults = new Map<string, ServerVault>();
  accountEncryption = new Map<string, AccountEncryptionState>();
  creatorRegistries = new Map<string, CreatorRegistry>();
  creatorCheckpoints = new Map<string, CreatorRegistryPin>();
  items = new Map<string, ServerItem>();
  revisions = new Map<string, ServerRevision[]>();
  tombstones: Deleted[] = [];
  /** 保留中の Vault Key のローテーション（Vault の ID ごと）。 */
  private rotationCounter = 0;
  rotations = new Map<
    string,
    {
      rotation_id: string;
      key_epoch: number;
      wrapped_key: string;
      encrypted_metadata: string;
      base_version: number;
      /** 新しい鍵をラップした Account Key の ID（版 2）。 */
      account_key_id: string | null;
      items: Map<string, { version: number; payload: string }>;
      revisions: Map<string, { version: number; payload: string }>;
    }
  >();
  seq = 0;
  /** 保持期間を過ぎて消した削除記録の番号の最大値。これより前のカーソルは継続トークンが要る。 */
  tombstoneFloor = 0;
  /** 発行した継続トークンと、その続きの位置。使ったら消す。 */
  continuations = new Map<string, number>();
  private continuationSeq = 0;
  /** 差分同期の問い合わせを処理する前に呼ぶ（掃除が走ったことにするなど）。 */
  beforeSync: ((since: number) => void) | null = null;
  /** 有効なアクセストークンと、リフレッシュトークン（使用済みは false）。 */
  access = new Set<string>();
  refresh = new Map<string, boolean>();
  /** セッションの ID → 1 つ前のリフレッシュトークン（新しい組が使われるまで。ADR 0007 の 2-1）。 */
  private previousRefresh = new Map<string, string>();
  requests: { method: string; path: string; headers: Record<string, string>; body: unknown }[] = [];
  private tokenCounter = 0;
  /** セッション（ID ごと）。`scope` は拡張用のセッションの範囲の Vault の ID（普通のセッションは `null`）。 */
  sessions = new Map<
    string,
    {
      email: string;
      scope: string[] | null;
      revoked: boolean;
      /** 理由を付けた失効（401 `session_revoked` を返す。ADR 0018 の 6）。 */
      revokedReason?: { reason: "recovery" | "password_changed"; at: number };
    }
  >();
  /** トークン → セッションの ID。 */
  private tokenSession = new Map<string, string>();
  private sessionCounter = 0;
  private holds: { match: Matcher; gate: Promise<void>; after: boolean }[] = [];
  private failures: { match: Matcher; kind: "network" | "server" | "after" }[] = [];

  /**
   * 次に `match` に当たるリクエストを、返した関数を呼ぶまで止める（応答の遅れをまねる）。
   * `after` が `true` なら、サーバで応答を作ってから止める（その時点の内容が遅れて届く）。
   */
  hold(match: Matcher, after = false): () => void {
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    this.holds.push({ match, gate, after });
    return release;
  }

  /**
   * 次に `match` に当たるリクエストを失敗させる。`network` は通信エラー（処理しない）、
   * `server` は 500（処理しない）、`after` はサーバで処理してから通信エラーにする（応答が失われる）。
   */
  failNext(match: Matcher, kind: "network" | "server" | "after"): void {
    this.failures.push({ match, kind });
  }

  install(): void {
    vi.stubGlobal("fetch", vi.fn((input: string, init?: RequestInit) => this.handle(input, init)));
  }

  /** アクセストークンをすべて失効させる（期限切れをまねる）。 */
  expireAccessTokens(): void {
    this.access.clear();
  }

  private next(): number {
    this.seq += 1;
    return this.seq;
  }

  /** アカウント（Vault はアカウントを分けずに持つので、テストでは 1 つだけ使う）。 */
  user(email: string): User {
    const user = this.users.get(email);
    if (!user) throw new Error("no user");
    return user;
  }

  private issueTokens(email: string, sessionId: string | null = null, scope: string[] | null = null) {
    let id = sessionId;
    if (id === null) {
      this.sessionCounter += 1;
      id = `s${this.sessionCounter}`;
      this.sessions.set(id, { email, scope, revoked: false });
    }
    this.tokenCounter += 1;
    const access = `access-${this.tokenCounter}`;
    const refresh = `refresh-${this.tokenCounter}`;
    this.access.add(access);
    this.refresh.set(refresh, true);
    this.tokenOwner.set(access, email);
    this.tokenOwner.set(refresh, email);
    this.tokenSession.set(access, id);
    this.tokenSession.set(refresh, id);
    return {
      session_id: id,
      token_type: "Bearer",
      access_token: access,
      access_expires_at: Date.now() + 900_000,
      refresh_token: refresh,
      refresh_expires_at: Date.now() + 86_400_000,
    };
  }

  async handle(input: string, init: RequestInit = {}): Promise<Response> {
    const url = new URL(input, "http://localhost");
    const method = init.method ?? "GET";
    const headers = (init.headers ?? {}) as Record<string, string>;
    const body: unknown = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
    this.requests.push({ method, path: url.pathname + url.search, headers, body });
    const hold = this.holds.findIndex((h) => h.match(method, url.pathname));
    if (hold >= 0) {
      const { gate, after } = this.holds.splice(hold, 1)[0]!;
      if (after) {
        const res = await this.process(url, method, headers, body);
        await gate;
        return res;
      }
      await gate;
    }
    const fail = this.failures.findIndex((f) => f.match(method, url.pathname));
    if (fail >= 0) {
      const { kind } = this.failures.splice(fail, 1)[0]!;
      if (kind === "network") throw new TypeError("Failed to fetch");
      if (kind === "server") return new Response(JSON.stringify({ error: "internal" }), { status: 500 });
      await this.process(url, method, headers, body);
      throw new TypeError("Failed to fetch");
    }
    return this.process(url, method, headers, body);
  }

  private async process(
    url: URL,
    method: string,
    headers: Record<string, string>,
    body: unknown,
  ): Promise<Response> {
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const json = (status: number, value: unknown) =>
      new Response(value === undefined ? null : JSON.stringify(value), {
        status,
        headers: { "Content-Type": "application/json" },
      });
    const b = (body ?? {}) as Record<string, unknown>;

    // ---- 認証（トークン不要） ----
    // 実物と同じく、254 文字を超えるメールアドレスは 400 で断る。
    if ((path === "/auth/kdf-params" || path === "/auth/register") && String(b.email).length > 254) {
      return json(400, { error: "invalid_email" });
    }
    if (path === "/auth/kdf-params" && method === "POST") {
      const user = this.users.get(String(b.email));
      return json(200, user?.kdf ?? { ...this.kdf, salt: "AAAAAAAAAAAAAAAAAAAAAA" });
    }
    // 復旧キーでの復旧（ADR 0018）。2 つ目の要素の無いアカウントだけをまねる。
    if (path === "/auth/recovery/start" && method === "POST") {
      const user = this.users.get(String(b.email));
      const key = this.recoveryKeys.get(String(b.email));
      if (!user || !key || key.authKey !== b.recovery_auth_key) return json(401, { error: "invalid_credentials" });
      return json(200, {
        recovery_id: key.id,
        recovery_secret: user.email,
        second_factor_required: false,
        recovery_key_id: key.id,
        account_key_id: key.accountKeyId,
        recovery_wrapped_account_key: key.wrapped,
        kdf: user.kdf,
        master_key_generation: user.masterGeneration,
        master_kdf_target: this.kdfTarget,
        master_kdf_cost: user.masterKdf,
      });
    }
    if (path === "/auth/recovery/complete" && method === "POST") {
      const user = this.user(String(b.recovery_secret));
      if (!this.recoveryKeys.delete(user.email)) return json(401, { error: "invalid_credentials" });
      if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
      if (b.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
      user.wrappedAccountKey = String(b.wrapped_account_key);
      user.masterKdf = b.master_kdf as MasterKdf;
      user.masterGeneration += 1;
      user.authKey = String(b.new_auth_key);
      for (const s of this.sessions.values()) if (s.email === user.email) s.revoked = true;
      return json(200, { master_key_generation: user.masterGeneration, session: this.issueTokens(user.email) });
    }
    // 実物と同じく、登録を閉じていれば（`SERK_SIGNUPS_ALLOWED=false`）どちらも 403 で断る。
    if ((path === "/auth/registration-params" || path === "/auth/register") && !this.signupsAllowed) {
      return json(403, { error: "registration_closed" });
    }
    const inviteOk = (code: unknown, email: unknown) => {
      const invite = this.invites.get(String(code).toUpperCase().replaceAll("-", ""));
      return !!invite && !invite.used && (invite.email === null || invite.email === String(email).toLowerCase());
    };
    if (path === "/auth/registration-params" && method === "GET") {
      if (this.inviteOnly) return json(403, { error: "invite_required" });
      return json(200, { master_kdf_target: this.kdfTarget });
    }
    if (path === "/auth/registration-params" && method === "POST") {
      if (this.inviteOnly && !inviteOk(b.invite_code, b.email)) return json(403, { error: "invite_invalid" });
      return json(200, { master_kdf_target: this.kdfTarget });
    }
    if (path === "/auth/register" && method === "POST" && this.inviteOnly) {
      if (b.invite_code === undefined) return json(403, { error: "invite_required" });
      if (!inviteOk(b.invite_code, b.email)) return json(403, { error: "invite_invalid" });
      if (!this.users.has(String(b.email))) {
        this.invites.get(String(b.invite_code).toUpperCase().replaceAll("-", ""))!.used = true;
      }
    }
    if (path === "/auth/register" && method === "POST") {
      const email = String(b.email);
      // 実物と同じく、目標があれば第 2 段が必須で、目標と同じコストでなければ断る。
      const master = (b.master_kdf ?? null) as MasterKdf | null;
      if ((master === null) !== (this.kdfTarget === null) || (master !== null && !sameCost(master, this.kdfTarget))) {
        return json(409, { error: "kdf_target_changed" });
      }
      if (this.users.has(email)) return json(409, { error: "email_taken" });
      this.users.set(email, {
        email,
        kdf: b.kdf as KdfParams,
        authKey: String(b.auth_key),
        masterKdf: master,
        masterGeneration: master === null ? 0 : 1,
        accountId: `acct-${++this.accountCounter}`,
        keyHierarchy: 1,
        accountKeyId: null,
        wrappedAccountKey: null,
      });
      return json(201, { status: "registered" });
    }
    if (path === "/auth/login" && method === "POST") {
      const user = this.users.get(String(b.email));
      if (!user || user.authKey !== b.auth_key) return json(401, { error: "unauthorized" });
      if (this.recoveryCodes.has(user.email)) {
        const id = `pl-${this.next()}`;
        const secret = `serk_pl_${id}`;
        this.pendingLogins.set(id, { email: user.email, secret, approved: false });
        return json(202, {
          status: "second_factor_required",
          pending_login_id: id,
          poll_secret: secret,
          user_code: "ABCD-EFGH",
          verification_uri: `${this.publicUrl}/login/approve`,
          verification_uri_complete: `${this.publicUrl}/login/approve#code=ABCD-EFGH`,
          expires_at: Date.now() + 600_000,
          interval: 3,
        });
      }
      return json(200, this.issueTokens(user.email));
    }
    if (path === "/auth/login/poll" && method === "POST") {
      this.polls += 1;
      const pending = this.pendingLogins.get(String(b.pending_login_id));
      if (!pending || pending.secret !== b.poll_secret) return json(410, { error: "login_expired" });
      if (this.slowDownNext) {
        this.slowDownNext = false;
        return json(429, { error: "slow_down" });
      }
      if (!pending.approved) return json(202, { status: "pending" });
      this.pendingLogins.delete(String(b.pending_login_id));
      return json(200, this.issueTokens(pending.email));
    }
    if (path === "/auth/passkey-unlock/options" && method === "POST") {
      if (!this.passkeyUnlock) return json(503, { error: "passkey_unlock_disabled" });
      return json(200, { challenge_id: `pu-${this.next()}`, options: fakeRequestOptions() });
    }
    if (path === "/auth/passkey-unlock" && method === "POST") {
      if (!this.passkeyUnlock) return json(503, { error: "passkey_unlock_disabled" });
      const credential = (b.credential ?? {}) as Record<string, unknown>;
      if (JSON.stringify(credential).includes('"prf"')) return json(400, { error: "invalid_json" });
      if (this.prfNotEnabled) return json(403, { error: "prf_not_enabled" });
      const entry = [...this.prfWraps.entries()].find(([, w]) => w.credentialId === credential.rawId);
      if (!entry) return json(401, { error: "unauthorized" });
      const [email, wrap] = entry;
      const user = this.user(email);
      return json(200, {
        ...this.issueTokens(email),
        account_id: user.accountId,
        email,
        passkey_id: 1,
        prf_wrapped_account_key: wrap.wrapped,
        prf_account_key_id: wrap.accountKeyId,
        kdf: user.kdf,
        key_hierarchy: user.keyHierarchy,
        master_key_generation: user.masterGeneration,
        master_kdf: user.masterKdf,
        wrapped_account_key: user.wrappedAccountKey,
      });
    }
    if (path === "/auth/login/recovery" && method === "POST") {
      const pending = this.pendingLogins.get(String(b.pending_login_id));
      if (!pending || pending.secret !== b.poll_secret) return json(410, { error: "login_expired" });
      const codes = this.recoveryCodes.get(pending.email);
      if (!codes?.delete(String(b.recovery_code))) return json(403, { error: "second_factor_failed" });
      this.pendingLogins.delete(String(b.pending_login_id));
      return json(200, this.issueTokens(pending.email));
    }
    if (path === "/auth/refresh" && method === "POST") {
      const token = String(b.refresh_token);
      const known = this.tokenSession.get(token);
      const reissue =
        known !== undefined && this.previousRefresh.get(known) === token && this.sessions.get(known)?.revoked === false;
      if (reissue) {
        // 新しい組がまだ使われていないので、1 つ前のトークンでもう一度発行する。先に渡した組は無効にする。
        for (const [other, valid] of this.refresh) {
          if (valid && this.tokenSession.get(other) === known) this.refresh.set(other, false);
        }
      } else if (this.refresh.get(token) === false) {
        // 実物と同じく、使用済みのリフレッシュトークンを出されたら、そのセッションごと失効させる。
        const reused = this.sessions.get(this.tokenSession.get(token)!);
        if (reused) reused.revoked = true;
        return json(401, { error: "unauthorized" });
      }
      if (!reissue && this.refresh.get(token) !== true) return json(401, { error: "unauthorized" });
      const sessionId = this.tokenSession.get(token)!;
      const refreshed = this.sessions.get(sessionId);
      if (refreshed?.revokedReason) return json(401, { error: "session_revoked", ...refreshed.revokedReason });
      if (refreshed?.revoked) return json(401, { error: "unauthorized" });
      this.refresh.set(token, false);
      this.previousRefresh.set(sessionId, token);
      for (const access of this.access) if (this.tokenSession.get(access) === sessionId) this.access.delete(access);
      // リフレッシュでは同じセッションの行を更新するので、範囲は変わらない。
      return json(200, this.issueTokens(this.tokenOwner.get(token)!, sessionId));
    }

    const auth = headers.Authorization?.replace(/^Bearer /, "");
    if (!auth || !this.access.has(auth)) return json(401, { error: "unauthorized" });
    const session = this.sessions.get(this.tokenSession.get(auth)!)!;
    if (session.revokedReason) return json(401, { error: "session_revoked", ...session.revokedReason });
    if (session.revoked) return json(401, { error: "unauthorized" });
    this.previousRefresh.delete(this.tokenSession.get(auth)!);
    const user = this.user(this.tokenOwner.get(auth)!);

    if (path === "/account/passkeys" && method === "GET") {
      const passkey = {
        id: 1,
        name: "Windows Hello",
        created_at: 0,
        last_used_at: null,
        prf_enabled: this.prfWraps.has(user.email),
        prf_wrap_format: this.prfWraps.get(user.email)?.format ?? null,
      };
      return json(200, { passkeys: this.recoveryCodes.has(user.email) ? [passkey] : [] });
    }
    if (path === "/account/passkeys/1/prf/options" && method === "POST") {
      if (!this.passkeyUnlock) return json(409, { error: "passkey_unlock_disabled" });
      if (user.keyHierarchy !== 2) return json(409, { error: "key_hierarchy_changed" });
      return json(200, { challenge_id: `pe-${this.next()}`, options: fakeRequestOptions() });
    }
    if (path === "/account/passkeys/1/prf" && method === "PUT") {
      const assertion = (b.assertion ?? {}) as Record<string, unknown>;
      if (JSON.stringify(assertion).includes('"prf"')) return json(400, { error: "invalid_json" });
      if (b.wrap_format !== 2) return json(400, { error: "invalid_wrap_format" });
      if (b.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
      this.prfWraps.set(user.email, {
        credentialId: String(assertion.rawId),
        wrapped: String(b.prf_wrapped_account_key),
        format: b.wrap_format,
        accountKeyId: String(b.account_key_id),
      });
      return json(204, undefined);
    }
    if (path === "/account/passkeys/1/prf" && method === "DELETE") {
      this.prfWraps.delete(user.email);
      return json(204, undefined);
    }
    if (path === "/account/recovery-codes" && method === "GET") {
      return json(200, { remaining: this.recoveryCodes.get(user.email)?.size ?? 0 });
    }
    if (path === "/auth/logout" && method === "POST") {
      this.access.delete(auth);
      session.revoked = true;
      return new Response(null, { status: 204 });
    }

    // アカウントの API を知らない古いサーバでは、route が無いので、範囲の照合より前に 404 になる。
    if (!this.accountApi && (path === "/account" || path.startsWith("/account/password") || path === "/account/email")) {
      return json(404, { error: "not_found" });
    }

    // ---- 拡張用のセッション（ADR 0014 の 2） ----
    if (session.scope !== null) {
      const one = path.match(/^\/vaults\/([^/]+)$/);
      const ids = url.searchParams.get("vault_ids")?.split(",") ?? null;
      const allowed =
        ((path === "/account/master-kdf" || path === "/account/creator-keys/checkpoint") && method === "GET") ||
        (one !== null && method === "GET" && session.scope.includes(decodeURIComponent(one[1]!))) ||
        (path === "/sync" && method === "GET" && ids !== null && ids.every((id) => session.scope!.includes(id)));
      if (!allowed) return json(403, { error: "out_of_scope" });
    }
    if (path === "/auth/extension-sessions" && method === "POST") {
      const ids = [...new Set(b.vault_ids as string[])].sort();
      if (ids.length === 0 || ids.length > 100) return json(400, { error: "invalid_vault_ids" });
      if (!ids.every((id) => this.vaults.has(id))) return json(404, { error: "not_found" });
      const replaces = (b.replaces ?? null) as string | null;
      const old = replaces === null ? undefined : this.sessions.get(replaces);
      if (old && old.email === user.email) {
        if (old.scope === null) return json(400, { error: "not_extension_session" });
        old.revoked = true;
      }
      return json(201, this.issueTokens(user.email, null, ids));
    }

    if (path === "/account/creator-keys" && method === "GET") {
      return json(200, this.creatorRegistries.get(user.email) ?? null);
    }
    if (path === "/account/creator-keys" && method === "PUT") {
      if (b.current_auth_key !== user.authKey) return json(403, { error: "reauthentication_required" });
      const registry = b.registry as CreatorRegistry;
      this.creatorRegistries.set(user.email, registry);
      return json(200, registry);
    }
    if (path === "/account/vault-creation" && method === "GET") {
      return json(200, { public_key_wrap: true, receipt_public_key: "A".repeat(43) });
    }
    if (path === "/account/creator-keys/checkpoint" && method === "GET") {
      return json(200, this.creatorCheckpoints.get(user.email) ?? null);
    }
    if (path === "/account/encryption-key" && method === "GET") {
      return json(200, this.accountEncryption.get(user.email) ?? {
        account_id: user.accountId, last_generation: 0, key: null,
      });
    }

    if (path === "/account/encryption-key" && method === "PUT") {
      const key = b.key as NonNullable<AccountEncryptionState["key"]>;
      if (key.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
      const current = this.accountEncryption.get(user.email);
      if (current?.key) return json(409, { error: "account_encryption_key_exists" });
      if (key.generation !== (current?.last_generation ?? 0) + 1) {
        return json(409, { error: "recipient_key_changed" });
      }
      const state = { account_id: user.accountId, last_generation: key.generation, key };
      this.accountEncryption.set(user.email, state);
      return json(200, state);
    }

    // ---- アカウント（ADR 0016） ----
    if (this.accountApi && (path === "/account" || path.startsWith("/account/password") || path === "/account/email")) {
      if (path === "/account" && method === "GET") {
        return json(200, {
          account_id: user.accountId,
          email: user.email,
          master_key_generation: user.masterGeneration,
          passkeys: this.recoveryCodes.has(user.email) ? 1 : 0,
          recovery_used_at: user.recoveryUsedAt ?? null,
          recovery_used_device: user.recoveryUsedDevice ?? null,
        });
      }
      const sessionId = this.tokenSession.get(auth)!;
      const reauth = () => {
        if (b.current_auth_key !== user.authKey) return json(403, { error: "reauthentication_failed" });
        if (this.recoveryCodes.has(user.email) && !this.steppedUp.has(sessionId)) {
          return json(403, { error: "step_up_required" });
        }
        return null;
      };
      const expectedCost = () => this.kdfTarget ?? user.masterKdf ?? this.masterCostMin;
      if (path === "/account/password/staged-vaults" && method === "POST") {
        const master = b.master_kdf as MasterKdf;
        if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
        if (!sameCost(master, expectedCost())) return json(409, { error: "kdf_target_changed" });
        for (const [id, v] of this.stagedPassword) if (v.master_kdf.salt !== master.salt) this.stagedPassword.delete(id);
        for (const v of b.vaults as VaultRewrap[]) {
          if (!this.vaults.has(v.vault_id)) return json(409, { error: "version_conflict" });
          this.stagedPassword.set(v.vault_id, { ...v, master_kdf: master });
        }
        return json(200, { staged: this.stagedPassword.size });
      }
      if (path === "/account/password" && method === "POST") {
        const denied = reauth();
        if (denied) return denied;
        const master = b.master_kdf as MasterKdf;
        if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
        if (!sameCost(master, expectedCost())) return json(409, { error: "kdf_target_changed" });
        // 鍵の階層の版 2（ADR 0017 の 1）：Vault のラップは送らず、新しい Master Key で包んだ Account Key だけを置き換える。
        if (((b.key_hierarchy as number | undefined) ?? 1) !== user.keyHierarchy) {
          return json(409, { error: "key_hierarchy_changed" });
        }
        if (user.keyHierarchy === 2) {
          if (user.pendingAccountKeyId) return json(409, { error: "account_key_rotation_pending" });
          if (b.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
          if ((b.vaults as VaultRewrap[]).length > 0) return json(400, { error: "unexpected_vaults" });
          if (typeof b.wrapped_account_key !== "string") return json(400, { error: "missing_wrapped_account_key" });
          user.wrappedAccountKey = b.wrapped_account_key;
          user.masterKdf = master;
          user.masterGeneration += 1;
          user.authKey = String(b.new_auth_key);
          this.stagedPassword.clear();
          this.staged.clear();
          for (const s of this.sessions.values()) if (s.email === user.email) s.revoked = true;
          const stepped2 = this.steppedUp.has(sessionId);
          const issued2 = this.issueTokens(user.email);
          if (stepped2) this.steppedUp.add(issued2.session_id);
          return json(200, { master_key_generation: user.masterGeneration, session: issued2 });
        }
        const all = new Map<string, VaultRewrap>();
        for (const v of this.stagedPassword.values()) if (v.master_kdf.salt === master.salt) all.set(v.vault_id, v);
        for (const v of b.vaults as VaultRewrap[]) all.set(v.vault_id, v);
        if (all.size !== this.vaults.size) return json(409, { error: "version_conflict" });
        for (const vault of this.vaults.values()) {
          const v = all.get(vault.id);
          if (!v || v.generation !== vault.generation || v.version !== vault.version || v.key_epoch !== vault.key_epoch) {
            return json(409, { error: "version_conflict" });
          }
        }
        for (const vault of [...this.vaults.values()].sort((a, c) => (a.id < c.id ? -1 : 1))) {
          const seq = this.next();
          Object.assign(vault, { wrapped_key: all.get(vault.id)!.wrapped_key, version: seq, sync_cursor: seq });
        }
        user.masterKdf = master;
        user.masterGeneration += 1;
        user.authKey = String(b.new_auth_key);
        this.stagedPassword.clear();
        this.staged.clear();
        // この要求のセッションも含めて、すべて失効させ、この端末に新しいセッションを出す。
        for (const s of this.sessions.values()) if (s.email === user.email) s.revoked = true;
        const stepped = this.steppedUp.has(sessionId);
        const issued = this.issueTokens(user.email);
        if (stepped) this.steppedUp.add(issued.session_id);
        return json(200, { master_key_generation: user.masterGeneration, session: issued });
      }
      if (path === "/account/email" && method === "POST") {
        const denied = reauth();
        if (denied) return denied;
        const email = String(b.new_email).trim().toLowerCase();
        if (email !== user.email && this.users.has(email)) return json(409, { error: "email_taken" });
        const old = user.email;
        this.users.delete(old);
        user.email = email;
        this.users.set(email, user);
        for (const [token, owner] of this.tokenOwner) if (owner === old) this.tokenOwner.set(token, email);
        for (const s of this.sessions.values()) if (s.email === old) s.email = email;
        const codes = this.recoveryCodes.get(old);
        if (codes) {
          this.recoveryCodes.delete(old);
          this.recoveryCodes.set(email, codes);
        }
        return json(200, { email });
      }
      if (path === "/account" && method === "DELETE") {
        const denied = reauth();
        if (denied) return denied;
        this.users.delete(user.email);
        for (const s of this.sessions.values()) if (s.email === user.email) s.revoked = true;
        this.vaults.clear();
        this.items.clear();
        return new Response(null, { status: 204 });
      }
    }
    if (path === "/account/step-up" && method === "POST") {
      this.steppedUp.add(this.tokenSession.get(auth)!);
      return new Response(null, { status: 204 });
    }

    // ---- 鍵導出の第 2 段（ADR 0012） ----
    if (path === "/account/master-kdf" && method === "GET") {
      return json(200, {
        master_key_generation: user.masterGeneration,
        master_kdf: user.masterKdf,
        master_kdf_target: this.kdfTarget,
        key_hierarchy: user.keyHierarchy,
        account_key_id: user.accountKeyId,
        wrapped_account_key: user.wrappedAccountKey,
        pending_account_key_id: user.pendingAccountKeyId ?? null,
        pending_wrapped_account_key: user.pendingWrappedAccountKey ?? null,
      });
    }
    // 版 2 への切り替えの一時保存（実物の `stage_key_hierarchy_vaults`）。空なら照らすだけ。
    const hierarchyCost = () => this.kdfTarget ?? user.masterKdf ?? this.masterCostMin;
    const hierarchyConflict = (): string | null => {
      if (!this.keyHierarchyV2) return "key_hierarchy_disabled";
      if (user.keyHierarchy === 2) return "key_hierarchy_changed";
      if (this.rotations.size > 0) return "rotation_pending";
      if (b.expected_generation !== user.masterGeneration) return "master_key_changed";
      if (!sameCost(b.master_kdf as MasterKdf, hierarchyCost())) return "kdf_target_changed";
      return null;
    };
    if (!this.keyHierarchyApi && path.startsWith("/account/key-hierarchy")) return json(404, { error: "not_found" });
    if (path === "/account/key-hierarchy/staged-vaults" && method === "POST") {
      const conflict = hierarchyConflict();
      if (conflict !== null) return json(409, { error: conflict });
      const attempt = String(b.account_key_id);
      const staged = this.stagedKeyHierarchy.get(attempt) ?? new Map<string, VaultRewrap>();
      for (const v of b.vaults as VaultRewrap[]) {
        if (!this.vaults.has(v.vault_id)) return json(409, { error: "version_conflict" });
        staged.set(v.vault_id, v);
      }
      if (staged.size > 0) this.stagedKeyHierarchy.set(attempt, staged);
      return json(200, { staged: staged.size });
    }
    if (path === "/account/key-hierarchy/staged-vaults" && method === "DELETE") {
      this.stagedKeyHierarchy.delete(url.searchParams.get("account_key_id") ?? "");
      return new Response(null, { status: 204 });
    }

    if (path === "/account/recovery-key" && method === "GET") {
      const key = this.recoveryKeys.get(user.email);
      return json(200, {
        recovery_key_id: key?.id ?? null,
        recovery_created_at: key ? 0 : null,
        recovery_used_at: null,
        recovery_wrap_format: key?.format ?? null,
      });
    }
    if (path === "/account/recovery-key" && method === "PUT") {
      if (b.wrap_format !== 2) return json(400, { error: "invalid_wrap_format" });
      if (b.current_auth_key !== user.authKey) return json(403, { error: "reauthentication_failed" });
      if (b.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
      this.recoveryKeys.set(user.email, {
        id: String(b.recovery_key_id),
        wrapped: String(b.recovery_wrapped_account_key),
        format: b.wrap_format,
        accountKeyId: String(b.account_key_id),
        authKey: String(b.recovery_auth_key),
      });
      return new Response(null, { status: 204 });
    }

    // ---- Account Key の作り直し（ADR 0019） ----
    const sessionId = this.tokenSession.get(auth)!;
    if (path === "/account/account-key/rotation" && method === "POST") {
      if (b.current_auth_key !== user.authKey) return json(403, { error: "reauthentication_failed" });
      if (this.recoveryCodes.has(user.email) && !this.steppedUp.has(sessionId)) {
        return json(403, { error: "step_up_required" });
      }
      if (user.keyHierarchy !== 2) return json(409, { error: "key_hierarchy_changed" });
      if (user.pendingAccountKeyId) return json(409, { error: "account_key_rotation_pending" });
      if (b.expected_account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
      if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
      if (this.rotations.size > 0) return json(409, { error: "rotation_pending" });
      const remove = (b.remove_passkeys ?? []) as number[];
      const hasPasskey = this.recoveryCodes.has(user.email);
      if (remove.some((id) => id !== 1 || !hasPasskey)) return json(400, { error: "unknown_passkey" });
      user.pendingAccountKeyId = String(b.pending_account_key_id);
      user.pendingWrappedAccountKey = String(b.pending_wrapped_account_key);
      // パスキーは 1 つだけ（ID 1）としてまねる。消したら 0 個なので、復旧コードも消す。
      if (remove.length > 0) this.recoveryCodes.delete(user.email);
      for (const s of this.sessions.values()) if (s.email === user.email) s.revoked = true;
      const stepped = this.steppedUp.has(sessionId);
      const issued = this.issueTokens(user.email);
      if (stepped) this.steppedUp.add(issued.session_id);
      return json(200, {
        pending_account_key_id: user.pendingAccountKeyId,
        master_key_generation: user.masterGeneration,
        passkeys: this.recoveryCodes.has(user.email) ? 1 : 0,
        session: issued,
      });
    }
    if (path === "/account/account-key/rotation/finalize" && method === "POST") {
      if (!user.pendingAccountKeyId || b.pending_account_key_id !== user.pendingAccountKeyId) {
        return json(409, { error: "account_key_changed" });
      }
      if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
      const remaining = [...this.vaults.values()]
        .filter((v) => v.account_key_id !== user.pendingAccountKeyId || this.rotations.has(v.id))
        .map((v) => v.id)
        .sort();
      if (remaining.length > 0) return json(409, { error: "account_key_rotation_incomplete", remaining });
      user.accountKeyId = user.pendingAccountKeyId;
      user.wrappedAccountKey = user.pendingWrappedAccountKey!;
      user.pendingAccountKeyId = null;
      user.pendingWrappedAccountKey = null;
      user.masterGeneration += 1;
      if (b.encryption) {
        const { key, registry } = b.encryption as { key: NonNullable<AccountEncryptionState["key"]>; registry: CreatorRegistry };
        this.accountEncryption.set(user.email, { account_id: user.accountId, last_generation: key.generation, key });
        this.creatorRegistries.set(user.email, registry);
      }
      return json(200, { master_key_generation: user.masterGeneration, account_key_id: user.accountKeyId });
    }
    if (path === "/account/account-key/rotation" && method === "DELETE") {
      const pending = user.pendingAccountKeyId;
      if (!pending || b.pending_account_key_id !== pending) return json(409, { error: "account_key_changed" });
      const started =
        [...this.vaults.values()].some((v) => v.account_key_id === pending) ||
        [...this.rotations.values()].some((r) => r.account_key_id === pending);
      if (started) return json(409, { error: "account_key_rotation_started" });
      user.pendingAccountKeyId = null;
      user.pendingWrappedAccountKey = null;
      return new Response(null, { status: 204 });
    }
    // 版 2 への切り替え（実物の `switch_key_hierarchy`。預ける形は使わない）。
    if (path === "/account/key-hierarchy" && method === "POST") {
      if (this.recoveryCodes.has(user.email) && !this.steppedUp.has(sessionId)) {
        return json(403, { error: "step_up_required" });
      }
      const conflict = hierarchyConflict();
      if (conflict !== null) return json(409, { error: conflict });
      const sent = new Map(this.stagedKeyHierarchy.get(String(b.account_key_id)) ?? []);
      for (const v of b.vaults as VaultRewrap[]) sent.set(v.vault_id, v);
      if (sent.size !== this.vaults.size) return json(409, { error: "version_conflict" });
      for (const vault of this.vaults.values()) {
        const v = sent.get(vault.id);
        if (!v || v.generation !== vault.generation || v.version !== vault.version || v.key_epoch !== vault.key_epoch) {
          return json(409, { error: "version_conflict" });
        }
      }
      for (const vault of [...this.vaults.values()].sort((a, c) => (a.id < c.id ? -1 : 1))) {
        const seq = this.next();
        Object.assign(vault, { wrapped_key: sent.get(vault.id)!.wrapped_key, version: seq, sync_cursor: seq });
      }
      user.masterKdf = b.master_kdf as MasterKdf;
      user.masterGeneration += 1;
      user.keyHierarchy = 2;
      user.accountKeyId = String(b.account_key_id);
      user.wrappedAccountKey = String(b.wrapped_account_key);
      for (const vault of this.vaults.values()) vault.account_key_id = user.accountKeyId;
      this.stagedKeyHierarchy.clear();
      return json(200, { master_key_generation: user.masterGeneration, key_hierarchy: 2, account_key_id: user.accountKeyId });
    }
    if (path.startsWith("/account/master-kdf")) {
      if (path === "/account/master-kdf/staged-vaults" && method === "DELETE") {
        this.staged.clear();
        return new Response(null, { status: 204 });
      }
      const master = b.master_kdf as MasterKdf;
      // 実物と同じ照合（`check_switch_preconditions`）。版 2 では、ローテーションの照合を外す（ADR 0017 の 1）。
      if (((b.key_hierarchy as number | undefined) ?? 1) !== user.keyHierarchy) {
        return json(409, { error: "key_hierarchy_changed" });
      }
      if (user.keyHierarchy === 1 && this.rotations.size > 0) return json(409, { error: "rotation_pending" });
      if (user.pendingAccountKeyId) return json(409, { error: "account_key_rotation_pending" });
      if (b.expected_generation !== user.masterGeneration) return json(409, { error: "master_key_changed" });
      if (!sameCost(master, this.kdfTarget)) return json(409, { error: "kdf_target_changed" });
      if (sameCost(user.masterKdf, this.kdfTarget)) return json(409, { error: "kdf_up_to_date" });
      const sent = b.vaults as VaultRewrap[];
      if (user.keyHierarchy === 2) {
        // 版 2 は Vault のラップを置き換えず、Master Key で包んだ Account Key だけを置き換える。
        if (path !== "/account/master-kdf" || method !== "POST") return json(400, { error: "staging_not_needed" });
        if (b.account_key_id !== user.accountKeyId) return json(409, { error: "account_key_changed" });
        if (sent.length > 0 || typeof b.wrapped_account_key !== "string") return json(400, { error: "invalid_vaults" });
        user.masterKdf = master;
        user.masterGeneration += 1;
        user.wrappedAccountKey = b.wrapped_account_key;
        return json(200, { master_key_generation: user.masterGeneration });
      }
      const sameParams = (m: MasterKdf) => sameCost(m, master) && m.salt === master.salt;
      if (path === "/account/master-kdf/staged-vaults" && method === "POST") {
        for (const [id, v] of this.staged) if (!sameParams(v.master_kdf)) this.staged.delete(id);
        for (const v of sent) {
          if (!this.vaults.has(v.vault_id)) return json(409, { error: "version_conflict" });
          this.staged.set(v.vault_id, { ...v, master_kdf: master });
        }
        return json(200, { staged: this.staged.size });
      }
      if (path === "/account/master-kdf" && method === "POST") {
        const all = new Map<string, VaultRewrap>();
        for (const v of this.staged.values()) if (sameParams(v.master_kdf)) all.set(v.vault_id, v);
        for (const v of sent) {
          if (all.has(v.vault_id)) return json(400, { error: "duplicate_vault" });
          all.set(v.vault_id, v);
        }
        if (all.size !== this.vaults.size) return json(409, { error: "version_conflict" });
        for (const vault of this.vaults.values()) {
          const v = all.get(vault.id);
          if (!v || v.generation !== vault.generation || v.version !== vault.version || v.key_epoch !== vault.key_epoch) {
            return json(409, { error: "version_conflict" });
          }
        }
        for (const vault of [...this.vaults.values()].sort((a, c) => (a.id < c.id ? -1 : 1))) {
          const seq = this.next();
          Object.assign(vault, { wrapped_key: all.get(vault.id)!.wrapped_key, version: seq, sync_cursor: seq });
        }
        user.masterKdf = master;
        user.masterGeneration += 1;
        this.staged.clear();
        return json(200, { master_key_generation: user.masterGeneration });
      }
    }

    // ---- 同期 ----
    if (path === "/sync" && method === "GET") {
      const filter = url.searchParams.get("vault_ids")?.split(",") ?? null;
      const inFilter = (vaultId: string) => filter === null || filter.includes(vaultId);
      const since = Number(url.searchParams.get("since") ?? 0);
      this.beforeSync?.(since);
      if (since > this.seq) return json(410, { error: "cursor_ahead" });
      // 実物と同じく、継続トークンはヘッダーでだけ受け付ける。
      const presented = headers[CONTINUATION_HEADER] ?? null;
      const fullSync = since === 0 || (since < this.tombstoneFloor && presented !== null && this.continuations.get(presented) === since);
      if (since > 0 && since < this.tombstoneFloor && !fullSync) return json(410, { error: "cursor_expired" });
      if (since > 0 && fullSync && presented !== null) this.continuations.delete(presented);
      const seqs = [
        ...[...this.vaults.values()].filter((v) => inFilter(v.id)).flatMap((v) => [v.sync_cursor, v.generation]),
        ...[...this.items.values()].filter((i) => inFilter(i.vault_id)).map((i) => i.version),
        ...this.tombstones.filter((t) => inFilter(t.vault_id)).map((t) => t.change_seq),
      ]
        .filter((s) => s > since)
        .sort((a, b) => a - b);
      const unique = [...new Set(seqs)];
      const hasMore = unique.length > this.pageSize;
      const upto = unique.length === 0 ? since : unique[Math.min(this.pageSize, unique.length) - 1]!;
      const inRange = (s: number) => s > since && s <= upto;
      let continuation: string | null = null;
      if (fullSync && hasMore && upto < this.tombstoneFloor) {
        continuation = `cont-${++this.continuationSeq}`;
        this.continuations.set(continuation, upto);
      }
      return json(200, {
        cursor: upto,
        has_more: hasMore,
        continuation,
        deleted: this.tombstones.filter((t) => inFilter(t.vault_id) && inRange(t.change_seq)),
        vaults: [...this.vaults.values()].filter((v) => inFilter(v.id) && (inRange(v.sync_cursor) || inRange(v.generation))),
        items: [...this.items.values()].filter((i) => inFilter(i.vault_id) && inRange(i.version)),
        master_key_generation: user.masterGeneration,
      });
    }

    // ---- Vault ----
    // 世代を付けない要求は、v1（世代 0）のときだけ受け付ける（実物の `check_master_key_generation`）。
    // 版 2 では、世代の代わりに版と Account Key の ID を照らす（実物の `check_wrapping_key`）。
    const wrappingConflict = (): string | null => {
      const sent = (b.key_hierarchy as number | undefined) ?? 1;
      if (sent !== user.keyHierarchy) return "key_hierarchy_changed";
      if (user.keyHierarchy === 2 && user.pendingAccountKeyId) {
        // 作り直しのあいだは、保留の ID だけを受け付ける（実物の `check_wrapping_key`）。
        if (b.account_key_id === user.pendingAccountKeyId) return null;
        return b.account_key_id === user.accountKeyId ? "account_key_rotation_pending" : "account_key_changed";
      }
      if (user.keyHierarchy === 2) return b.account_key_id === user.accountKeyId ? null : "account_key_changed";
      return ((b.master_key_generation as number | undefined) ?? 0) === user.masterGeneration ? null : "master_key_changed";
    };
    if (path === "/vaults" && method === "POST") {
      const conflict = wrappingConflict();
      if (conflict !== null) return json(409, { error: conflict });
      const seq = this.next();
      const vault: ServerVault = {
        id: String(b.id),
        encrypted_metadata: String(b.encrypted_metadata),
        wrapped_key: String(b.wrapped_key),
        generation: seq,
        key_epoch: 1,
        version: seq,
        sync_cursor: seq,
        created_at: Date.now(),
        updated_at: Date.now(),
        account_key_id: user.keyHierarchy === 2 ? String(b.account_key_id) : null,
      };
      this.vaults.set(vault.id, vault);
      return json(201, vault);
    }

    if (path === "/vaults" && method === "GET") {
      const after = Number(url.searchParams.get("after") ?? 0);
      const vaults = [...this.vaults.values()].filter((v) => v.sync_cursor > after).sort((a, c) => a.sync_cursor - c.sync_cursor);
      return json(200, { vaults, cursor: vaults.at(-1)?.sync_cursor ?? after, has_more: false });
    }

    const vm = path.match(/^\/vaults\/([^/]+)$/);
    if (vm && method === "GET") {
      const vault = this.vaults.get(decodeURIComponent(vm[1]!));
      return vault ? json(200, vault) : json(404, { error: "not_found" });
    }
    if (vm && (method === "PATCH" || method === "DELETE")) {
      const vaultId = decodeURIComponent(vm[1]!);
      const vault = this.vaults.get(vaultId);
      if (!vault) return json(404, { error: "not_found" });
      const ifMatch = headers["If-Match"];
      if (!ifMatch) return json(428, { error: "if_match_required" });
      const expected = Number(ifMatch.replace(/"/g, ""));
      if (method === "PATCH") {
        if (expected !== vault.version) {
          return json(409, { error: "version_conflict", current_version: vault.version });
        }
        if (b.key_epoch !== vault.key_epoch) return json(409, { error: "vault_key_changed" });
        const seq = this.next();
        if (typeof b.encrypted_metadata === "string") vault.encrypted_metadata = b.encrypted_metadata;
        if (typeof b.wrapped_key === "string") vault.wrapped_key = b.wrapped_key;
        vault.version = seq;
        vault.sync_cursor = seq;
        vault.updated_at = Date.now();
        return json(200, vault);
      }
      const cursor = url.searchParams.get("sync_cursor");
      if (cursor === null) return json(400, { error: "sync_cursor_required" });
      if (expected !== vault.version || Number(cursor) !== vault.sync_cursor) {
        return json(409, {
          error: "version_conflict",
          current_version: vault.version,
          current_sync_cursor: vault.sync_cursor,
        });
      }
      this.removeVault(vaultId);
      return new Response(null, { status: 204 });
    }

    // ---- Vault Key のローテーション（ADR 0013） ----
    const rm = path.match(/^\/vaults\/([^/]+)\/rotation(\/items|\/commit)?$/);
    if (rm) {
      const vaultId = decodeURIComponent(rm[1]!);
      const vault = this.vaults.get(vaultId);
      if (!vault) return json(404, { error: "not_found" });
      const status = () => {
        const r = this.rotations.get(vaultId)!;
        return {
          rotation_id: r.rotation_id,
          key_epoch: r.key_epoch,
          wrapped_key: r.wrapped_key,
          encrypted_metadata: r.encrypted_metadata,
          base_version: r.base_version,
          missing: this.rotationMissing(vaultId),
        };
      };
      if (!rm[2] && method === "GET") {
        return this.rotations.has(vaultId) ? json(200, status()) : json(404, { error: "not_found" });
      }
      if (!rm[2] && method === "DELETE") {
        this.rotations.delete(vaultId);
        return new Response(null, { status: 204 });
      }
      if (!rm[2] && method === "POST") {
        if (Number(headers["If-Match"]?.replace(/"/g, "")) !== vault.version) {
          return json(409, { error: "version_conflict", current_version: vault.version });
        }
        if (b.key_epoch !== vault.key_epoch + 1) return json(409, { error: "vault_key_changed" });
        const conflict = wrappingConflict();
        if (conflict !== null) return json(409, { error: conflict });
        this.rotations.set(vaultId, {
          rotation_id: `rot_${++this.rotationCounter}`,
          key_epoch: Number(b.key_epoch),
          wrapped_key: String(b.wrapped_key),
          encrypted_metadata: String(b.encrypted_metadata),
          base_version: vault.version,
          account_key_id: user.keyHierarchy === 2 ? String(b.account_key_id) : null,
          items: new Map(),
          revisions: new Map(),
        });
        return json(201, status());
      }
      const r = this.rotations.get(vaultId);
      if (!r) return json(409, { error: "no_rotation" });
      if (b.rotation_id !== r.rotation_id) return json(409, { error: "rotation_changed" });
      if (rm[2] === "/items" && method === "PUT") {
        const stale: string[] = [];
        for (const p of b.pieces as { id: string; version: number; revision_number?: number; encrypted_payload: string }[]) {
          const item = this.items.get(`${vaultId}/${p.id}`);
          const revisionMissing =
            p.revision_number !== undefined &&
            !(this.revisions.get(`${vaultId}/${p.id}`) ?? []).some((r) => r.revision_number === p.revision_number);
          if (!item || item.version !== p.version || revisionMissing) {
            if (!stale.includes(p.id)) stale.push(p.id);
            continue;
          }
          if (p.revision_number === undefined) r.items.set(p.id, { version: p.version, payload: p.encrypted_payload });
          else r.revisions.set(`${p.id}/${p.revision_number}`, { version: p.version, payload: p.encrypted_payload });
        }
        return json(200, { stale });
      }
      if (rm[2] === "/commit" && method === "POST") {
        if (Number(headers["If-Match"]?.replace(/"/g, "")) !== vault.version) {
          return json(409, { error: "version_conflict", current_version: vault.version });
        }
        if (r.base_version !== vault.version || r.key_epoch !== vault.key_epoch + 1) {
          return json(409, { error: "rotation_stale" });
        }
        // 版 2：始めたときの Account Key が、作り直しのあいだは保留の ID、外では今の ID でなければ古い。
        if (user.keyHierarchy === 2 && r.account_key_id !== (user.pendingAccountKeyId ?? user.accountKeyId)) {
          return json(409, { error: "rotation_stale" });
        }
        const missing = this.rotationMissing(vaultId);
        if (missing.length > 0) return json(409, { error: "rotation_incomplete", missing });
        for (const [key, item] of this.items) {
          if (!key.startsWith(`${vaultId}/`)) continue;
          item.encrypted_payload = r.items.get(item.id)!.payload;
          item.version = this.next();
          for (const rev of this.revisions.get(key) ?? []) {
            rev.encrypted_payload = r.revisions.get(`${item.id}/${rev.revision_number}`)!.payload;
          }
        }
        const seq = this.next();
        Object.assign(vault, {
          wrapped_key: r.wrapped_key,
          encrypted_metadata: r.encrypted_metadata,
          key_epoch: r.key_epoch,
          version: seq,
          sync_cursor: seq,
          account_key_id: r.account_key_id ?? vault.account_key_id ?? null,
          key_wrap_kind: "symmetric",
          recipient_key_id: undefined,
          recipient_key_generation: undefined,
        });
        this.rotations.delete(vaultId);
        return json(200, vault);
      }
    }

    // ---- アイテム ----
    const m = path.match(/^\/vaults\/([^/]+)\/items(?:\/([^/]+))?(\/restore|\/revisions)?$/);
    if (m) {
      const vaultId = decodeURIComponent(m[1]!);
      const itemId = m[2] ? decodeURIComponent(m[2]) : undefined;
      const vault = this.vaults.get(vaultId);
      if (!vault) return json(404, { error: "not_found" });
      const touch = () => {
        const seq = this.next();
        vault.sync_cursor = seq;
        return seq;
      };
      if (!itemId && method === "POST") {
        if (b.vault_generation !== vault.generation) return json(409, { error: "vault_generation_mismatch" });
        if (b.key_epoch !== vault.key_epoch) return json(409, { error: "vault_key_changed" });
        if (b.revision !== 1) return json(409, { error: "revision_mismatch" });
        const key = `${vaultId}/${String(b.id)}`;
        if (this.items.has(key)) return json(409, { error: "item_exists" });
        if (this.itemLimit !== null && this.items.size >= this.itemLimit) {
          return json(409, { error: "item_limit_exceeded", limit: this.itemLimit });
        }
        const seq = touch();
        const item: ServerItem = {
          id: String(b.id),
          vault_id: vaultId,
          encrypted_payload: String(b.encrypted_payload),
          version: seq,
          revision: 1,
          created_at: Date.now(),
          updated_at: Date.now(),
          deleted_at: null,
        };
        this.items.set(key, item);
        return json(201, item);
      }
      const key = `${vaultId}/${itemId}`;
      const item = this.items.get(key);
      if (!item) return json(404, { error: "not_found" });
      if (m[3] === "/revisions" && method === "GET") {
        const all = [...(this.revisions.get(key) ?? [])].reverse();
        const limit = url.searchParams.get("limit");
        if (limit === null) return json(200, { revisions: all, has_more: false });
        const before = Number(url.searchParams.get("before") ?? Number.MAX_SAFE_INTEGER);
        const rest = all.filter((r) => r.revision_number < before);
        const page = rest.slice(0, Number(limit));
        return json(200, { revisions: page, has_more: rest.length > page.length });
      }
      const ifMatch = headers["If-Match"];
      if (!ifMatch) return json(428, { error: "if_match_required" });
      if (Number(ifMatch.replace(/"/g, "")) !== item.version) {
        return json(409, { error: "version_conflict", current_version: item.version });
      }
      if (m[3] === "/restore" && method === "POST") {
        if (item.deleted_at === null) return json(409, { error: "item_not_deleted" });
        item.deleted_at = null;
        item.version = touch();
        return json(200, item);
      }
      if (method === "PUT") {
        if (item.deleted_at !== null) return json(409, { error: "item_deleted" });
        if (b.revision !== item.revision + 1) return json(409, { error: "revision_mismatch" });
        if (b.key_epoch !== vault.key_epoch) return json(409, { error: "vault_key_changed" });
        const list = this.revisions.get(key) ?? [];
        list.push({
          revision_number: item.revision,
          encrypted_payload: String(b.encrypted_revision),
          created_at: Date.now(),
        });
        this.revisions.set(key, list);
        item.encrypted_payload = String(b.encrypted_payload);
        item.revision = item.revision + 1;
        item.version = touch();
        item.updated_at = Date.now();
        return json(200, item);
      }
      if (method === "DELETE") {
        const seq = touch();
        if (url.searchParams.get("purge") === "true") {
          this.items.delete(key);
          this.revisions.delete(key);
          this.tombstones.push({ vault_id: vaultId, item_id: itemId!, change_seq: seq, deleted_at: Date.now() });
          return new Response(null, { status: 204 });
        }
        item.deleted_at = Date.now();
        item.version = seq;
        return json(200, item);
      }
    }
    return json(404, { error: "not_found" });
  }

  /** 今の `version` で暗号化し直した現行か履歴がそろっていないアイテム（実物と同じ判定）。 */
  rotationMissing(vaultId: string): string[] {
    const r = this.rotations.get(vaultId);
    const out: string[] = [];
    for (const [key, item] of this.items) {
      if (!key.startsWith(`${vaultId}/`)) continue;
      const staged = r?.items.get(item.id);
      const revisionsOk = (this.revisions.get(key) ?? []).every(
        (rev) => r?.revisions.get(`${item.id}/${rev.revision_number}`)?.version === item.version,
      );
      if (staged?.version !== item.version || !revisionsOk) out.push(item.id);
    }
    return out;
  }

  /** Vault を中のアイテムと履歴ごと消し、Vault の削除の記録だけを残す（実物の `DELETE /vaults/{id}` と同じ）。 */
  removeVault(vaultId: string): void {
    const seq = this.next();
    this.vaults.delete(vaultId);
    this.rotations.delete(vaultId);
    for (const key of [...this.items.keys()]) {
      if (key.startsWith(`${vaultId}/`)) {
        this.items.delete(key);
        this.revisions.delete(key);
      }
    }
    this.tombstones = this.tombstones.filter((t) => t.vault_id !== vaultId);
    this.tombstones.push({ vault_id: vaultId, item_id: null, change_seq: seq, deleted_at: Date.now() });
  }

  /** ほかの端末がアイテムを完全削除したことにする（削除の記録を残す）。 */
  purgeItem(vaultId: string, itemId: string): void {
    const key = `${vaultId}/${itemId}`;
    const vault = this.vaults.get(vaultId);
    if (!vault || !this.items.has(key)) throw new Error("no item");
    const seq = this.next();
    vault.sync_cursor = seq;
    this.items.delete(key);
    this.revisions.delete(key);
    this.tombstones.push({ vault_id: vaultId, item_id: itemId, change_seq: seq, deleted_at: Date.now() });
  }

  /** ほかの端末がアイテムを書き換えたことにする（暗号文はそのまま、版だけ進める）。 */
  bumpItem(vaultId: string, itemId: string): void {
    const item = this.items.get(`${vaultId}/${itemId}`);
    const vault = this.vaults.get(vaultId);
    if (!item || !vault) throw new Error("no item");
    const seq = this.next();
    vault.sync_cursor = seq;
    item.version = seq;
  }
}

/** パスキーの確かめのオプション（テスト用の固定の challenge。`allowCredentials` は空）。 */
function fakeRequestOptions() {
  return { publicKey: { challenge: "AAAAAAAAAAAAAAAAAAAAAA", rpId: "localhost", allowCredentials: [], userVerification: "required" } };
}
