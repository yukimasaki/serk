/**
 * ポップアップと service worker のあいだのメッセージ。
 *
 * service worker は、拡張のページ（ポップアップ）からのメッセージだけを受け付ける。ページの
 * JavaScript や content script からのメッセージは、この経路では受けない。
 * 応答には鍵も、アイテムの値（パスワードなど）も入れない。値は、選ばれた候補のドキュメントの
 * content script にだけ渡す（`core/autofill`）。例外は次の 3 つ。
 * - ユーザー名：アイテムを見分けるために、一覧と候補に出す
 * - ワンタイムパスワードのコード（`getTotp`）：表示するために返す。コードを作る元のセットアップキーは返さない
 * - ユーザー名とパスワードの値（`getLoginField`）：利用者がコピーのボタンを押したときに、その 1 つだけを返す。
 *   ポップアップは表示も保存もせず、クリップボードに入れる
 */

import type { RestoreScope } from "@web/vault/serverRestore";
import { parseDigest, type ClipboardDigest } from "./clipboardDigest";

/** 確認済みの基準より古い Vault かアイテムが届いた（通知）。 */
export const ROLLBACK = "サーバが古いデータを返しました。";

/** 常駐サービスが形 3（`:c:` の Vault では形 2）に対応していない（ADR 0014 の 9-2 の「版の組み合わせ」）。 */
export const AGENT_UPDATE_REQUIRED = "Windows サービスを更新してください。";
/** 署名の鍵の一覧の確認値が取れない・合わない（ADR 0014 の 9-2）。 */
export const CREATOR_PIN_REREGISTER = "署名鍵のチェックポイントを登録し直してください。";
/** サーバの一覧が、常駐サービスの控えより古い。登録し直しても常駐サービスが断るので、案内しない（#361）。 */
export const CREATOR_REGISTRY_OLDER = "サーバの署名鍵の一覧が古くなっています。サーバの管理者に連絡してください。";
/** Vault の鍵情報（Account Key・受取先の鍵・署名の鍵・ラップのダイジェスト）が合わない（ADR 0014 の 9-2）。 */
export const VAULT_KEY_REWRAP = "Vault の鍵を保存し直してください。";
/** アカウントかサーバの origin が合わない（ADR 0014 の 9-2）。 */
export const ACCOUNT_MISMATCH = "アカウントの登録を確認してください。";

/** `creatorIssue` の案内と重ねて出さない通知。 */
export const CREATOR_ISSUE_NOTICES = [CREATOR_PIN_REREGISTER, CREATOR_REGISTRY_OLDER, VAULT_KEY_REWRAP, ACCOUNT_MISMATCH, AGENT_UPDATE_REQUIRED];

export type LoginRequest = {
  type: "login";
  serverUrl: string;
  email: string;
  password: string;
  /** 置いてある Secret Key を使うときは `null`。 */
  secretKey: string | null;
  /** Secret Key をこの端末に置く。 */
  storeSecretKey: boolean;
  /** 出す Vault を選び直す（`false` なら、選んである Vault で拡張用のセッションを発行し直す）。 */
  reselect: boolean;
};

/** サーバの復元を確認する（ADR 0019 の 7-1）。`shown` は、確認の画面に出した範囲。 */
export type ConfirmRestoreRequest = Omit<LoginRequest, "type" | "reselect"> & { type: "confirmRestore"; shown: RestoreScope };

export type Request =
  | { type: "getState" }
  | { type: "acknowledgeRecoveryNotice"; id: string }
  | LoginRequest
  | ConfirmRestoreRequest
  /** 復元を確認したあとの、マスターパスワードの案内を閉じる。 */
  | { type: "dismissRestoreNotice" }
  | { type: "select"; vaultIds: string[] }
  /** 2 段階認証の承認の画面を、もう一度タブで開く（ADR 0015 の 3-2）。 */
  | { type: "openApproval" }
  /** 承認の代わりに、復旧コードでログインを終える。 */
  | { type: "recoveryLogin"; code: string }
  /** 承認を待つのをやめる。 */
  | { type: "cancelApproval" }
  | { type: "cancelSelect" }
  /** 前と違うアカウントで止めたとき（`View.accountChanged`）、前のアカウントの記録をこの拡張から消す。 */
  | { type: "forgetChangedAccount"; previousId: string }
  | { type: "unlock"; password: string; secretKey: string | null }
  /** 常駐エージェント（Windows Hello）でロックを解除する（ADR 0014 の 6）。 */
  | { type: "unlockAgent" }
  | { type: "lock" }
  | { type: "sync" }
  | { type: "logout" }
  | { type: "setAutoLock"; minutes: number }
  | { type: "trustCreatorCheckpoint"; contents: string }
  /** タブの候補を求める（ポップアップを開いたとき）。 */
  | { type: "candidates"; tabId: number }
  /** 選んだ候補の値を入れる（アイテムの設定によって、送る）。 */
  | { type: "fill"; candidateId: string }
  | { type: "setItemOptions"; vaultId: string; itemId: string; fillOnly: boolean; hostOnly: boolean }
  /**
   * アイテムのワンタイムパスワードの今のコード。コードは service worker で作り、セットアップキーは
   * ポップアップに渡さない。
   */
  | { type: "getTotp"; vaultId: string; itemId: string }
  /** コピーするユーザー名かパスワード（利用者がコピーのボタンを押したときだけ）。 */
  | { type: "getLoginField"; vaultId: string; itemId: string; field: LoginField }
  /**
   * クリップボードへの書き込みの前と後（#430）。`begin` の応答を待ってから書き込む。値は渡さず、照合の値だけを渡す。
   * service worker が、30 秒あとか、ロックしたときに、中身がその値のままなら消す。
   */
  | { type: "clipboard"; step: "begin"; digest: ClipboardDigest }
  | { type: "clipboard"; step: "done" | "failed" }
  /** 常駐エージェントの範囲で、WebUI のパスキーの承認によるログインを始める（ADR 0014 の 9-4）。 */
  | { type: "agentPasskeyStart"; serverUrl: string; email: string; extensionId: string }
  /** 始めた承認を 1 回問い合わせる（間隔より早いとサーバが 429 を返す）。 */
  | { type: "agentPasskeyPoll"; pendingId: string; pollSecret: string }
  /** 待っている承認を取り消す。 */
  | { type: "agentPasskeyCancel"; pendingId: string; pollSecret: string }
  /** 拡張に出す Vault の変更を始める（ADR 0014 の 9-4）。承認が要れば `View.agentPasskeyPending` に待ちが入る。 */
  | { type: "scopeChangeStart" }
  /**
   * 拡張だけで解錠する形から、常駐エージェントにつなぐ形への切り替えを始める（ADR 0014 の 9-4）。先に
   * Windows Hello で鍵を受け取れるかを試し、開けない Vault があれば始めない。承認が要れば
   * `View.agentPasskeyPending` に待ちが入る。取りやめは `scopeChangeCancel`。
   */
  | { type: "agentSwitchStart" }
  /** 試した結果、一部の Vault を開けないと分かったうえで、切り替えを続ける（`View.agentSwitch` が `confirm` のとき）。 */
  | { type: "agentSwitchContinue" }
  /** 拡張に出す Vault の変更を取りやめる（始める前でも、承認を待っているあいだでも）。 */
  | { type: "scopeChangeCancel" }
  /** サーバに届かないまま変更を取りやめたあと（`View.scopeChange` の `unsent`）、範囲を縮める要求を送り直す。 */
  | { type: "scopeShrinkRetry" }
  /** 常駐エージェントに、署名鍵のチェックポイントの登録の要求を始めさせる（ADR 0020 の `checkpoint_begin`）。 */
  | { type: "checkpointBegin" };

/** コピーできるログイン情報のフィールド。 */
export type LoginField = "username" | "password";

export type Status = "signedOut" | "needsLogin" | "approving" | "locked" | "selecting" | "unlocked";

export type VaultView = {
  id: string;
  /** 復号できなければ `null`。 */
  name: string | null;
  /** 高機密の印（#125）。復号できなければ偽。 */
  sensitive: boolean;
  itemCount: number;
  /** `needsUnlock`：鍵が替わった（ローテーション）ので解錠し直す。`rollback`：サーバが古い鍵を返した。 */
  state: "ok" | "needsUnlock" | "rollback" | "missing";
};

export type ItemView = {
  vaultId: string;
  id: string;
  title: string;
  kind: string;
  /** ログイン情報のユーザー名（無ければ無い）。 */
  username?: string;
  /** パスワードがある（`getLoginField` で求められる）。 */
  hasPassword?: true;
  /** 「入力のみ」（送信しない）。 */
  fillOnly: boolean;
  /** 「ホストが一致したときだけ」候補にする。 */
  hostOnly: boolean;
  /** ワンタイムパスワードのフィールドがある（`getTotp` でコードを求められる）。 */
  hasTotp?: boolean;
};

/** 候補を求めたページ。 */
export type PageView = {
  /** トップのページのホスト（ASCII）。 */
  host: string;
  /** URL の一致するログイン情報がある（入力できるフィールドが無くて、候補が無いときも真）。 */
  urlMatched: boolean;
};

/** タブの候補（ログイン情報）。パスワードは入れない。 */
export type MatchView = {
  id: string;
  vaultId: string;
  itemId: string;
  title: string;
  username: string;
  /** 入力欄のあるフレームのホスト（ASCII。国際化ドメイン名は `xn--` のまま）。 */
  host: string;
  /** フレームの列か送り先に http がある。 */
  insecure: boolean;
  /** 入れて送る（`false` なら入れるだけ）。 */
  submit: boolean;
};

export type CandidateView = {
  id: string;
  name: string | null;
  /** 高機密の印（#125）。復号できなければ偽。 */
  sensitive: boolean;
  selected: boolean;
};

/**
 * パスキー承認ログインの待ち（ADR 0014 の 9-4）。ポップアップを閉じても、開き直したら確認コードの表示と
 * 問い合わせを再開できるようにする（`chrome.storage.session` の控えからの復元。期限が切れていれば無い）。
 */
export type AgentPasskeyPending = {
  pendingLoginId: string;
  pollSecret: string;
  userCode: string;
  /** 承認の画面の URL（サーバの origin の承認の画面として確かめたもの。空ならリンクを出さない）。 */
  verificationUri: string;
  expiresAt: number;
  /** 問い合わせの間隔（秒）。 */
  interval: number;
  /** ログインではなく、拡張に出す Vault の変更の待ち。 */
  scopeChange?: true;
};

/** 拡張の候補が止まった理由（ADR 0014 の 9-2、ADR 0020）。 */
export type CreatorIssueKind =
  | "checkpointReregister"
  | "registryOlder"
  | "vaultKeyRewrap"
  | "accountMismatch"
  | "agentUpdateRequired"
  | "none";

export type CreatorIssue = {
  kind: CreatorIssueKind;
  /** 対象の Vault ID。 */
  vaultIds: string[];
  /** チェックポイントの登録でまだ確認できなかった件数。 */
  remainingUnverified: number;
};

export type View = {
  status: Status;
  /**
   * 2 段階認証の承認を待っているログイン（`approving` のときだけ）。`userCode` は承認の画面に出るコード、
   * `pageUrl` は承認の画面の URL（サーバにパスキーの設定が無ければ `null` で、復旧コードだけで通る）、
   * `canOpen` は拡張がその画面をタブで開けるか（ログイン先のサーバと同じオリジンのときだけ）。
   */
  approval: { userCode: string; canOpen: boolean; pageUrl: string | null } | null;
  serverUrl: string | null;
  email: string | null;
  secretKeyStored: boolean;
  /** 実際に使う自動ロックの時間（分。1 分未満や端数もある）。`autoLockChoices` のどれか。 */
  autoLockMinutes: number;
  /** 選べる自動ロックの時間（分）。 */
  autoLockChoices: number[];
  /** 選ぶ画面の Vault（`selecting` のときだけ）。 */
  candidates: CandidateView[];
  vaults: VaultView[];
  items: ItemView[];
  notices: string[];
  /** 署名鍵の状態で止まっているときの理由と主操作。`notices` は表示互換のため残す。 */
  creatorIssue: CreatorIssue | null;
  recoveryNotice: { id: string; text: string } | null;
  syncing: boolean;
  /** 最後に求めたタブの候補。 */
  matches: MatchView[];
  /** 候補を求めたページ。求めていないか、http・https のページでなければ無い。 */
  page?: PageView;
  /**
   * 常駐エージェントにつなぐ形のアカウントなら、つながっているか（ADR 0014 の 6）。拡張だけで解錠する形なら `null`。
   */
  agent: "connected" | "disconnected" | null;
  /**
   * 常駐エージェントに鍵を求めているあいだの、受取先（使い捨ての公開鍵）の指紋。承認の画面の「受取先の指紋」と
   * 見比べてもらう（#135）。求めていなければ `null`。
   */
  agentFingerprint: string | null;
  /**
   * 前にログインしたアカウントと違うので、ログインを止めた（ADR 0016 の 3-3 の `changed`）。そのメールアドレス。
   * `previousId` は削除の対象の前の `account_id`。ポップアップは文と［この端末から削除］（`forgetChangedAccount`）を
   * 出し、押したときにこの ID を付けて送る（ほかのポップアップで対象が変わっていたら、service worker は消さない）。
   */
  accountChanged: { email: string; previousId: string } | null;
  /**
   * サーバの状態が控えより古くて止まっているとき（ADR 0019 の 7-1）、復元の確認の画面に渡すもの。食い違いが
   * 無ければ無い。常駐エージェントにつなぐ形では、解錠中と、Windows Hello での解錠で止まったときだけ出す。
   */
  restore?: {
    serverUrl: string;
    email: string;
    /** 前に確かめたものより古いもの（分かる範囲だけ）。 */
    scope: RestoreScope;
    /** この確認で使える Secret Key を持っている（入力しなくてよい）。 */
    secretKeyStored: boolean;
    /** 確認のあとも、この端末に Secret Key を保存しておくか（今の設定のまま）。 */
    storeSecretKey: boolean;
  };
  /**
   * 復元を確認したあとの案内（解錠中だけ）。`confirmed` は、マスターパスワードも戻っていることの案内（閉じるまで）。
   * `accountKey` と `vaults`（拡張に出している Vault のうちの数）は、鍵が古いもののまま（作り直すまで）。`signers` は、
   * 確認した一覧で有効に戻った、失効した署名鍵の数（閉じるまで）。
   */
  restored?: { confirmed: boolean; accountKey: boolean; vaults: number; signers?: number };
  /** 続けているパスキー承認ログインの待ち（期限内のものだけ）。 */
  agentPasskeyPending?: AgentPasskeyPending;
  /**
   * 拡張に出す Vault の変更（ADR 0014 の 9-4。ロック中だけ）。`needed` は変更が要る、`pending` は承認を待っている、
   * `declined` は取りやめて前の範囲のまま使っている、`unsent` は取りやめたが、外れた Vault を範囲から外す要求が
   * サーバに届いていない（届くまで解錠できない。`scopeShrinkRetry` で送り直せる）。`signsOut` は、取りやめるとログアウトするか（ポリシーから
   * 外れた Vault があり、サーバに断られたか残す Vault が無いので、前のセッションを失効させる）。縮める
   * 要求がまだ届いていなければ偽で、押したあとに断られると、偽でもログアウトになる。`empty` は、ポリシーの一覧が空で、承認を始められない。
   */
  scopeChange?: { state: "needed" | "pending" | "declined" | "unsent"; signsOut: boolean; empty?: true };
  /**
   * 拡張だけで解錠する形から、常駐エージェントにつなぐ形への切り替え（ADR 0014 の 9-4）。`available` は切り替え
   * られる（ポリシーに拡張に出す Vault がある）、`trying` は Windows Hello で鍵を受け取れるかを試している、`confirm` は
   * 一部の Vault（`agentSwitchUnopened`）を開けなかったので、続けるかを選んでもらう、`pending` は承認を待っている。
   * どれでも今の形のまま使えるが、`trying` のあいだは、ロックの解除と同期が、試し終わるまで待たされる。
   */
  agentSwitch?: "available" | "trying" | "confirm" | "pending";
  /** Windows Hello で鍵を試して、開けなかった Vault（`confirm` のときだけ）。名前はロック中なら `null`。 */
  agentSwitchUnopened?: { id: string; name: string | null }[];
  /** 切り替えられるかを、裏で常駐エージェントに確かめている。終わるまでポップアップが読み直す。 */
  agentChecking?: true;
};

export type Response =
  | {
      ok: true;
      view: View;
      message?: string;
      done?: boolean;
      acknowledgedRecoveryNotice?: boolean;
      /** 始めた承認の要求（`agentPasskeyStart` の応答）。 */
      agentPasskeyStarted?: {
        pendingLoginId: string;
        pollSecret: string;
        userCode: string;
        verificationUri: string;
        verificationUriComplete: string;
        expiresAt: number;
        /** ポーリングの間隔（秒）。 */
        interval: number;
      };
      /** 承認の問い合わせの結果（`agentPasskeyPoll` の応答）。`expired` は期限切れ・拒否・取り消し。 */
      agentPasskeyPollStatus?: "pending" | "issued" | "expired";
      /**
       * ワンタイムパスワードの今のコード（`getTotp` の応答）。`remaining` は次に替わるまでの秒数、
       * `period` はコードが替わる間隔（秒）。セットアップキーは入れない。
       */
      totp?: { code: string; remaining: number; period: number };
      /** コピーする値（`getLoginField` の応答だけ）。 */
      value?: string;
    }
  | { ok: false; error: string; view: View };

/** メッセージの送り手が、この拡張のページ（ポップアップ）か。 */
export function isTrustedSender(
  sender: { id?: string; url?: string; origin?: string },
  extensionId: string,
  extensionOrigin: string,
): boolean {
  if (sender.id !== extensionId) return false;
  // content script の送り手は、ページの URL を持つ。拡張のページだけが拡張の origin を持つ。
  const url = sender.url ?? "";
  return url.startsWith(`${extensionOrigin}/`) && (sender.origin === undefined || sender.origin === extensionOrigin);
}

function isRestoreScope(value: unknown): value is RestoreScope {
  if (typeof value !== "object" || value === null) return false;
  const { accountKey, vaults, creators, items } = value as Record<string, unknown>;
  const count = (n: unknown) => Number.isSafeInteger(n) && (n as number) >= 0;
  return typeof accountKey === "boolean" && typeof creators === "boolean" && count(vaults) && count(items);
}

/** 受け取ったメッセージの形を確かめる。違えば `null`。 */
export function parseRequest(value: unknown): Request | null {
  if (typeof value !== "object" || value === null) return null;
  const r = value as Record<string, unknown>;
  const str = (v: unknown) => typeof v === "string";
  const strOrNull = (v: unknown) => v === null || typeof v === "string";
  switch (r.type) {
    case "getState":
    case "dismissRestoreNotice":
    case "openApproval":
    case "cancelApproval":
    case "cancelSelect":
    case "unlockAgent":
    case "scopeChangeStart":
    case "agentSwitchStart":
    case "agentSwitchContinue":
    case "scopeChangeCancel":
    case "scopeShrinkRetry":
    case "checkpointBegin":
    case "lock":
    case "sync":
    case "logout":
      return { type: r.type };
    case "forgetChangedAccount":
      if (!str(r.previousId)) return null;
      return { type: "forgetChangedAccount", previousId: r.previousId as string };
    case "login":
      if (!str(r.serverUrl) || !str(r.email) || !str(r.password) || !strOrNull(r.secretKey)) return null;
      if (typeof r.storeSecretKey !== "boolean" || typeof r.reselect !== "boolean") return null;
      return r as unknown as LoginRequest;
    case "confirmRestore": {
      if (!str(r.serverUrl) || !str(r.email) || !str(r.password) || !strOrNull(r.secretKey)) return null;
      if (typeof r.storeSecretKey !== "boolean" || !isRestoreScope(r.shown)) return null;
      return r as unknown as ConfirmRestoreRequest;
    }
    case "acknowledgeRecoveryNotice":
      if (typeof r.id !== "string" || r.id.length === 0) return null;
      return { type: "acknowledgeRecoveryNotice", id: r.id };
    case "recoveryLogin":
      if (!str(r.code)) return null;
      return { type: "recoveryLogin", code: r.code as string };
    case "select":
      if (!Array.isArray(r.vaultIds) || !r.vaultIds.every(str)) return null;
      return { type: "select", vaultIds: r.vaultIds as string[] };
    case "unlock":
      if (!str(r.password) || !strOrNull(r.secretKey)) return null;
      return { type: "unlock", password: r.password as string, secretKey: r.secretKey as string | null };
    case "trustCreatorCheckpoint":
      if (typeof r.contents !== "string" || r.contents.length > 4096) return null;
      return { type: "trustCreatorCheckpoint", contents: r.contents };
    case "setAutoLock":
      if (typeof r.minutes !== "number") return null;
      return { type: "setAutoLock", minutes: r.minutes };
    case "candidates":
      if (!Number.isSafeInteger(r.tabId)) return null;
      return { type: "candidates", tabId: r.tabId as number };
    case "fill":
      if (!str(r.candidateId)) return null;
      return { type: "fill", candidateId: r.candidateId as string };
    case "setItemOptions":
      if (!str(r.vaultId) || !str(r.itemId) || typeof r.fillOnly !== "boolean" || typeof r.hostOnly !== "boolean") return null;
      return { type: "setItemOptions", vaultId: r.vaultId as string, itemId: r.itemId as string, fillOnly: r.fillOnly, hostOnly: r.hostOnly };
    case "getTotp":
      if (!str(r.vaultId) || !str(r.itemId)) return null;
      return { type: "getTotp", vaultId: r.vaultId as string, itemId: r.itemId as string };
    case "getLoginField":
      if (!str(r.vaultId) || !str(r.itemId) || (r.field !== "username" && r.field !== "password")) return null;
      return { type: "getLoginField", vaultId: r.vaultId as string, itemId: r.itemId as string, field: r.field };
    case "clipboard":
      if (r.step === "begin") {
        const digest = parseDigest(r.digest);
        return digest && { type: "clipboard", step: "begin", digest };
      }
      if (r.step !== "done" && r.step !== "failed") return null;
      return { type: "clipboard", step: r.step };
    case "agentPasskeyStart":
      if (!str(r.serverUrl) || !str(r.email) || !str(r.extensionId)) return null;
      return {
        type: "agentPasskeyStart",
        serverUrl: r.serverUrl as string,
        email: r.email as string,
        extensionId: r.extensionId as string,
      };
    case "agentPasskeyPoll":
    case "agentPasskeyCancel":
      if (!str(r.pendingId) || !str(r.pollSecret)) return null;
      return { type: r.type, pendingId: r.pendingId as string, pollSecret: r.pollSecret as string };
    default:
      return null;
  }
}
