import { useEffect, useId, useRef, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { Card } from "@/components/m3e/card";
import { Checkbox } from "@/components/m3e/checkbox";
import { TextField } from "@/components/m3e/text-field";
import { ApiError, type ApiClient, type PendingLogin } from "../api/client";
import {
  FORGET_FAILED,
  forgetDeviceAccount,
  forgetPrompt,
  getDeviceAccount,
  isDeviceAccount,
  saveDeviceAccount,
  savedSecretKey,
  useDeviceAccount,
} from "../lib/deviceAccount";
import { FORGOT_PASSWORD_PATH } from "../lib/forgotPassword";
import { PasskeyCancelledError, getPasskey } from "../lib/webauthn";
import type { AccountConfirmation } from "../vault/accountRecords";
import { loadWasm } from "../wasm";
import {
  VaultSession,
  checkRegistrationTarget,
  checkSignupsOpen,
  describeAuthError,
  isInviteRequired,
  isRegistrationClosed,
  newSecretKey,
  registerAccount,
  RegistrationNotSentError,
  UserError,
} from "../vault/session";
import { CopyButton } from "./CopyButton";
import { PrintCancelledError, PrintNotOpenedError, printEmergencyKit } from "./EmergencyKit";

type Mode = "login" | "register";

export function AuthScreen({
  api,
  notice,
  info = null,
  preferRecovery = false,
  resumeEmail = null,
  onLogin,
}: {
  api: ApiClient;
  notice: string | null;
  /** 復旧コードでログインし直すアカウントのメールアドレス（入れておく）。 */
  resumeEmail?: string | null;
  /** エラーではない知らせ（アカウントを削除した）。 */
  info?: string | null;
  /** 2 つ目の要素の画面を、復旧コードの入力から始める（削除のために復旧コードでログインし直す）。 */
  preferRecovery?: boolean;
  /**
   * `afterLogin` はログインの直後に Vault の画面で出すエラー。`openPasskeys` は、復旧コードで
   * ログインしたので、ログインの直後に設定のパスキーの節を開く（ADR 0015 の 5）。
   */
  onLogin: (session: VaultSession, afterLogin?: string, openPasskeys?: boolean) => void;
}) {
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState(resumeEmail ?? "");
  const [registered, setRegistered] = useState(false);

  return (
    <AuthLayout>
      {mode === "login" ? (
        <LoginForm
          api={api}
          email={email}
          onEmailChange={setEmail}
          onLogin={onLogin}
          preferRecovery={preferRecovery}
          showForm={registered}
          onSwitch={() => {
            setRegistered(false);
            setMode("register");
          }}
          messages={
            <>
              {notice && <ErrorMessage>{notice}</ErrorMessage>}
              {info && <InfoMessage>{info}</InfoMessage>}
              {registered && <InfoMessage>登録しました。</InfoMessage>}
            </>
          }
        />
      ) : (
        <RegisterFlow
          api={api}
          email={email}
          onEmailChange={setEmail}
          onRegistered={() => {
            setRegistered(true);
            setMode("login");
          }}
          onSwitch={() => setMode("login")}
          messages={notice && <ErrorMessage>{notice}</ErrorMessage>}
        />
      )}
    </AuthLayout>
  );
}

/** ログイン・新規登録・ロックの解除の画面の枠。ワイヤーフレームの「ログイン」の画面（#93）。 */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="grid min-h-dvh grid-rows-[auto_1fr] bg-surface-container max-[700px]:bg-surface">
      <header className="px-7 py-6 max-[700px]:p-5">
        <span className="text-title-large-emphasized">serk</span>
      </header>
      <main className="grid place-items-center px-5 pt-2 pb-18 max-[700px]:place-items-start max-[700px]:pt-6 max-[700px]:pb-10">
        <Card
          variant="elevated"
          className="w-full max-w-[400px] gap-0 px-8 py-8 max-[700px]:mx-auto max-[700px]:rounded-none max-[700px]:bg-transparent max-[700px]:p-0 max-[700px]:shadow-none"
        >
          {children}
        </Card>
      </main>
    </div>
  );
}

export function FormTitle({ id, children }: { id: string; children: ReactNode }) {
  return (
    <h1 id={id} className="mb-6 text-headline-small">
      {children}
    </h1>
  );
}

export function ErrorMessage({ children }: { children: ReactNode }) {
  return (
    <Alert variant="destructive" className="py-3">
      {children}
    </Alert>
  );
}

function InfoMessage({ children }: { children: ReactNode }) {
  return (
    <Alert variant="info" role="status" className="py-3">
      {children}
    </Alert>
  );
}

/** 送信のボタンと、下に並べる文字のボタン（画面の切り替え）。 */
function FormActions({ children, alt }: { children: ReactNode; alt?: ReactNode }) {
  return (
    <div className="mt-2 flex flex-col gap-4">
      {children}
      {alt && <div className="flex justify-center">{alt}</div>}
    </div>
  );
}

const formClass = "flex flex-col gap-4";

function LoginForm({
  api,
  email,
  onEmailChange,
  onLogin,
  preferRecovery = false,
  showForm,
  onSwitch,
  messages,
}: {
  api: ApiClient;
  email: string;
  onEmailChange: (email: string) => void;
  onLogin: (session: VaultSession, afterLogin?: string, openPasskeys?: boolean) => void;
  preferRecovery?: boolean;
  /** 保存したアカウントがあっても、3 つとも入力させる（登録の直後。登録したアカウントでログインするため）。 */
  showForm: boolean;
  onSwitch: () => void;
  messages?: ReactNode;
}) {
  const saved = useDeviceAccount();
  /**
   * マスターパスワードだけで入るアカウント（保存したアカウントのメールアドレス）。`null` なら 3 つとも入力させる。
   * 画面を開いたときと［戻る］を押したときに決め、ほかのタブで保存が変わっても入力中のログイン先を変えない。
   * 利用者が［別のアカウントでログイン］を選んだときと、登録の直後は `null`。
   */
  // 復旧コードでログインし直すときは、そのアカウントを保存していればマスターパスワードだけで入る。ほかの
  // アカウントを保存していれば 3 つとも入力させ、メールアドレスはログインし直すアカウントにしておく。
  const [pinned, setPinned] = useState<string | null>(() =>
    showForm || (preferRecovery && email !== "" && !isDeviceAccount(saved, email)) ? null : (saved?.email ?? null),
  );
  const quick = pinned !== null;
  /** 表示中のアカウントの Secret Key が今も保存されているか（ほかのタブで消されたら、同じアカウントのまま入力させる）。 */
  const keySaved = pinned !== null && isDeviceAccount(saved, pinned);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [remember, setRemember] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [factor, setFactor] = useState<PendingFactor | null>(null);
  /** 同期を始める前の確かめ（ADR 0016 の 3-3）。 */
  const [confirming, setConfirming] = useState<PendingConfirm | null>(null);
  /** パスキーだけのログインで、この端末に保存していない Secret Key を聞いている（ADR 0017 の 4）。 */
  const [askingKey, setAskingKey] = useState<PendingSecretKey | null>(null);
  const titleId = useId();
  const rememberId = useId();

  /** パスキーだけでログインする（メールアドレスもマスターパスワードも聞かない。ADR 0017 の 4）。 */
  const passkeyLogin = async () => {
    setBusy(true);
    setError(null);
    const confirmAccount = (kind: AccountConfirmation) =>
      new Promise<boolean>((resolve) => setConfirming({ kind, resolve }));
    const askSecretKey = (accountEmail: string) =>
      new Promise<string | null>((resolve) => setAskingKey({ email: accountEmail, resolve }));
    try {
      const session = await VaultSession.loginWithPasskey(api, askSecretKey, undefined, undefined, confirmAccount);
      onLogin(session);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
      setBusy(false);
    } finally {
      setConfirming(null);
      setAskingKey(null);
    }
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    // 今の保存を読み、確かめる文と書く直前の照合に同じ値を使う（ログインのあいだや確かめのあいだに
    // ほかのタブで変わったら、上書きしない）。
    const expected = getDeviceAccount()?.email ?? null;
    // ほかのアカウントを保存していれば、置き換える前に確かめる（保存を消すのは利用者が選んだときだけ）。
    if (!quick && remember && expected !== null && !isDeviceAccount({ email: expected }, email)) {
      if (!window.confirm(`${expected} の Secret Key をこの端末から削除し、${email.trim()} を保存しますか？`)) return;
    }
    setBusy(true);
    setError(null);
    // パスキーを登録したアカウントは、2 つ目の要素の画面を出し、終えるかキャンセルするまで待つ。
    let viaRecoveryCode = false;
    const secondFactor = (pending: PendingLogin) =>
      new Promise<void>((resolve, reject) =>
        setFactor({
          pending,
          resolve: (method) => {
            viaRecoveryCode = method === "recovery";
            resolve();
          },
          reject,
        }),
      );
    const confirmAccount = (kind: AccountConfirmation) =>
      new Promise<boolean>((resolve) => setConfirming({ kind, resolve }));
    try {
      await loadWasm();
      const loginEmail = pinned ?? email.trim();
      const key = keySaved ? savedSecretKey(pinned) : secretKey;
      if (key === null) throw new UserError("この端末に保存した Secret Key を読めませんでした。");
      // 初回の同期までがログイン。失敗したらセッションは失効し、鍵束も捨てられている。
      const session = await VaultSession.login(
        api,
        loginEmail,
        password,
        key,
        undefined,
        undefined,
        secondFactor,
        confirmAccount,
      );
      const stored = !quick && remember ? await saveDeviceAccount(loginEmail, key, expected) : "saved";
      setPassword("");
      setSecretKey("");
      onLogin(
        session,
        stored === "failed"
          ? "この端末に保存できませんでした。"
          : stored === "changed"
            ? "ほかのタブで別のアカウントが保存されたため、この端末に保存しませんでした。"
            : undefined,
        viaRecoveryCode,
      );
    } catch (err) {
      setError(describeAuthError(err));
      setBusy(false);
    } finally {
      setFactor(null);
      setConfirming(null);
    }
  };

  const switchAccount = () => {
    setPinned(null);
    setPassword("");
    setError(null);
  };

  /** マスターパスワードが分からない・サーバにつながらないときでも、保存を消せるようにする。 */
  const forgetSaved = async () => {
    if (pinned === null || !window.confirm(forgetPrompt(pinned))) return;
    const result = await forgetDeviceAccount(pinned);
    if (result === "failed") {
      setError(FORGET_FAILED);
      return;
    }
    setPinned(null);
    setPassword("");
    setError(null);
  };

  const backToSaved = () => {
    if (!saved) return;
    setPinned(saved.email);
    setPassword("");
    setSecretKey("");
    setRemember(false);
    setError(null);
  };

  if (confirming) {
    return (
      <AccountConfirmForm
        kind={confirming.kind}
        onAnswer={(ok) => {
          setConfirming(null);
          confirming.resolve(ok);
        }}
      />
    );
  }

  if (askingKey) {
    return (
      <SecretKeyForm
        email={askingKey.email}
        onAnswer={(key) => {
          setAskingKey(null);
          askingKey.resolve(key);
        }}
      />
    );
  }

  if (factor) {
    return (
      <SecondFactorForm
        api={api}
        initialMode={preferRecovery ? "recovery" : "passkey"}
        pending={factor.pending}
        onDone={factor.resolve}
        onCancel={(err) => factor.reject(err ?? new UserError("ログインをキャンセルしました。"))}
      />
    );
  }

  return (
    <form className={formClass} onSubmit={submit} aria-labelledby={titleId}>
      <FormTitle id={titleId}>ログイン</FormTitle>
      {messages}
      {/* ログインの処理中は、入力・保存の選択・画面の切り替えを止める（送信したときの値で進むため）。 */}
      <fieldset disabled={busy} className="contents">
      {quick ? (
        <AccountBadge email={pinned} />
      ) : (
        <EmailInput value={email} onChange={onEmailChange} />
      )}
      <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
      {!keySaved && <SecretKeyInput value={secretKey} onChange={setSecretKey} />}
      {!quick && (
        <>
          <label htmlFor={rememberId} className="flex cursor-pointer items-center gap-4 py-2 pl-[11px] text-body-large">
            <Checkbox
              id={rememberId}
              checked={remember}
              disabled={busy}
              onCheckedChange={(checked) => {
                if (!busy) setRemember(checked);
              }}
            />
            この端末に保存
          </label>
        </>
      )}
      </fieldset>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <FormActions
        alt={
          <div className="flex flex-wrap justify-center gap-2">
            {quick && (
              <>
                <Button type="button" variant="text" disabled={busy} onClick={switchAccount}>
                  別のアカウントでログイン
                </Button>
                {keySaved && (
                  <Button type="button" variant="text" disabled={busy} onClick={() => void forgetSaved()}>
                    この端末から削除
                  </Button>
                )}
              </>
            )}
            {saved !== null && !quick && (
              <Button type="button" variant="text" disabled={busy} onClick={backToSaved}>
                戻る
              </Button>
            )}
            <Button type="button" variant="text" disabled={busy} onClick={onSwitch}>
              アカウントを作成
            </Button>
            <a
              href={FORGOT_PASSWORD_PATH}
              className="inline-flex h-10 items-center px-3 text-label-large text-primary"
              aria-disabled={busy || undefined}
            >
              マスターパスワードを忘れた場合
            </a>
          </div>
        }
      >
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? "ログイン中…" : "ログイン"}
        </Button>
        <Button type="button" variant="outlined" className="w-full" disabled={busy} onClick={() => void passkeyLogin()}>
          パスキーでログイン
        </Button>
      </FormActions>
    </form>
  );
}

type PendingSecretKey = { email: string; resolve: (key: string | null) => void };

/** パスキーだけのログインで、この端末に保存していない Secret Key を聞く。 */
function SecretKeyForm({ email, onAnswer }: { email: string; onAnswer: (key: string | null) => void }) {
  const [secretKey, setSecretKey] = useState("");
  const titleId = useId();
  return (
    <form
      className={formClass}
      aria-labelledby={titleId}
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        onAnswer(secretKey);
      }}
    >
      <FormTitle id={titleId}>パスキーでログイン</FormTitle>
      <AccountBadge email={email} />
      <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      <FormActions
        alt={
          <Button type="button" variant="text" onClick={() => onAnswer(null)}>
            キャンセル
          </Button>
        }
      >
        <Button type="submit" className="w-full">
          ログイン
        </Button>
      </FormActions>
    </form>
  );
}

/** 保存したアカウント・ロック中のアカウントの表示（頭文字とメールアドレス）。 */
function AccountBadge({ email }: { email: string }) {
  return (
    <div className="mb-2 flex items-center gap-3">
      <span
        aria-hidden="true"
        className="grid size-10 shrink-0 place-items-center rounded-full bg-primary-container text-title-medium text-on-primary-container uppercase"
      >
        {email.slice(0, 1)}
      </span>
      <span className="min-w-0 truncate text-title-medium">{email}</span>
    </div>
  );
}

/** 2 つ目の要素をどちらで通ったか。 */
type FactorMethod = "passkey" | "recovery";

type PendingFactor = {
  pending: PendingLogin;
  resolve: (method: FactorMethod) => void;
  reject: (err: unknown) => void;
};

type PendingConfirm = { kind: AccountConfirmation; resolve: (ok: boolean) => void };

/** 確かめの題と、続けるボタンの名前（ADR 0016 の 3-3）。 */
const CONFIRM_TEXT: Record<AccountConfirmation, { title: string; action: string }> = {
  rebuild: { title: "今回の同期では、サーバのデータが古い状態に戻されていても検出できません。続けますか？", action: "続ける" },
  newAccount: { title: "このブラウザで初めてのアカウントです。続けますか？", action: "続ける" },
  changed: { title: "前にログインしたアカウントと違います。別のアカウントとして使いますか？", action: "別のアカウントとして使う" },
};

const RECOVERY_CONFIRM_DETAIL: Record<AccountConfirmation, string> = {
  rebuild: "今回の同期ではデータの巻き戻しを検出できません。",
  newAccount: "この端末で初めてのアカウントです。",
  changed: "前回とは別のアカウントです。",
};

/**
 * 同期を始める前の確かめ。この端末に、このアカウントの巻き戻しの検出の記録が無いまま始めるときと、前に
 * ログインしたアカウントと違う `account_id` が返ったときに出す（ADR 0016 の 3-3）。
 */
export function AccountConfirmForm({ kind, onAnswer, afterRecovery = false }: {
  kind: AccountConfirmation;
  onAnswer: (ok: boolean) => void;
  afterRecovery?: boolean;
}) {
  const titleId = useId();
  const text = CONFIRM_TEXT[kind];
  return (
    <div className={formClass} role="alertdialog" aria-labelledby={titleId}>
      <FormTitle id={titleId}>
        {afterRecovery ? `マスターパスワードを再設定しました。${RECOVERY_CONFIRM_DETAIL[kind]}` : text.title}
      </FormTitle>
      <FormActions
        alt={
          <Button type="button" variant="text" onClick={() => onAnswer(false)}>
            {afterRecovery ? "ログインをキャンセル" : "キャンセル"}
          </Button>
        }
      >
        <Button type="button" className="w-full" onClick={() => onAnswer(true)}>
          {afterRecovery ? "ログインして同期" : text.action}
        </Button>
      </FormActions>
    </div>
  );
}

/**
 * ログインの 2 つ目の要素（ADR 0015 の 3-1）。パスキーで確かめるか、復旧コードを入れる。
 * 終えたら `ApiClient` がトークンを持ち、`onDone` を呼ぶ。
 */
export function SecondFactorForm({
  api,
  pending,
  initialMode = "passkey",
  onDone,
  onCancel,
}: {
  api: ApiClient;
  pending: PendingLogin;
  /** 最初に出す方法（削除のために復旧コードでログインし直すときは `recovery`）。 */
  initialMode?: "passkey" | "recovery";
  onDone: (method: FactorMethod) => void;
  onCancel: (err?: unknown) => void;
}) {
  const [mode, setMode] = useState<"passkey" | "recovery">(initialMode);
  const [code, setCode] = useState("");
  // 保留中のログインの期限が来たら、ログインの画面に戻す（導出した鍵を Worker に残し続けない）。
  useEffect(() => {
    const t = setTimeout(
      () => onCancel(new UserError("ログインの有効期限が切れました。もう一度ログインしてください。")),
      Math.max(0, pending.expires_at - Date.now()),
    );
    return () => clearTimeout(t);
  }, [pending, onCancel]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();

  const fail = (err: unknown) => {
    // 保留中のログインが切れた・消えたら、ログインの画面に戻す。
    if (err instanceof ApiError && (err.status === 410 || err.status === 429)) {
      onCancel(err);
      return;
    }
    if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
    setBusy(false);
  };

  const verifyPasskey = async () => {
    setBusy(true);
    setError(null);
    try {
      const options = await api.passkeyLoginOptions(pending);
      const credential = await getPasskey(options);
      await api.passkeyLogin(pending, credential);
      onDone("passkey");
    } catch (err) {
      fail(err);
    }
  };

  const submitRecoveryCode = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.recoveryLogin(pending, code.trim());
      setCode("");
      onDone("recovery");
    } catch (err) {
      fail(err);
    }
  };

  const cancel = (
    <Button type="button" variant="text" onClick={() => onCancel()} disabled={busy}>
      キャンセル
    </Button>
  );

  if (mode === "recovery") {
    return (
      <form className={formClass} onSubmit={submitRecoveryCode} aria-labelledby={titleId}>
        <FormTitle id={titleId}>2 段階認証</FormTitle>
        <TextField
          label="復旧コード"
          required
          autoComplete="one-time-code"
          spellCheck={false}
          placeholder="XXXX-XXXX-XXXX-XXXX"
          className="font-mono"
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <FormActions
          alt={
            <div className="flex flex-wrap justify-center gap-2">
              <Button
                type="button"
                variant="text"
                disabled={busy}
                onClick={() => {
                  setError(null);
                  setMode("passkey");
                }}
              >
                パスキーを使用
              </Button>
              {cancel}
            </div>
          }
        >
          <Button type="submit" className="w-full" disabled={busy}>
            {busy ? "ログイン中…" : "ログイン"}
          </Button>
        </FormActions>
      </form>
    );
  }

  return (
    <div className={formClass} role="group" aria-labelledby={titleId}>
      <FormTitle id={titleId}>2 段階認証</FormTitle>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <FormActions
        alt={
          <div className="flex flex-wrap justify-center gap-2">
            <Button
              type="button"
              variant="text"
              disabled={busy}
              onClick={() => {
                setError(null);
                setMode("recovery");
              }}
            >
              復旧コードを使用
            </Button>
            {cancel}
          </div>
        }
      >
        <Button type="button" className="w-full" disabled={busy} onClick={verifyPasskey}>
          {busy ? "認証中…" : "パスキーで認証"}
        </Button>
      </FormActions>
    </div>
  );
}

export const MIN_PASSWORD_LENGTH = 12;

/**
 * 新規登録。Secret Key は登録の API を呼ぶ前に作って表示し、利用者が保管したことを確かめてから登録する。
 * 登録を一度送ったあとは、同じ Secret Key のまま（作り直さずに）やり直せるようにする。
 */
function RegisterFlow({
  api,
  email,
  onEmailChange,
  onRegistered,
  onSwitch,
  messages,
}: {
  api: ApiClient;
  email: string;
  onEmailChange: (email: string) => void;
  onRegistered: () => void;
  onSwitch: () => void;
  messages?: ReactNode;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  /** 招待コード（招待制のサーバ。ADR 0016 の 1-2）。確かめたコードで登録する。 */
  const [inviteCode, setInviteCode] = useState("");
  const [secretKey, setSecretKey] = useState<string | null>(null);
  const [stored, setStored] = useState(false);
  /**
   * 登録されたかどうかが分からない失敗（通信の失敗・サーバのエラー）があった。この Secret Key で
   * 登録が済んでいるかもしれないので、入力画面に戻して Secret Key を作り直させない。
   */
  const [uncertain, setUncertain] = useState(false);
  const [alreadyRegistered, setAlreadyRegistered] = useState(false);
  /**
   * 登録が済んだメールアドレスと Secret Key。緊急キットを出せる画面を出す（この画面を離れるまで持つ）。
   * 登録の要求に使った値を持ち、そのあとの画面の状態からは取らない。
   */
  const [registered, setRegistered] = useState<{ email: string; secretKey: string } | null>(null);
  const [printError, setPrintError] = useState<string | null>(null);
  /** 緊急キットの印刷の準備中。もう一度押させない。 */
  const [printing, setPrinting] = useState(false);
  /** 登録の完了の画面を離れたら送る、準備中の印刷の取り消しの合図。 */
  const leave = useRef(new AbortController());
  useEffect(() => {
    // StrictMode は開発版で、マウントの直後に片付けと設定をもう一度行う。設定のたびに作り直す。
    const controller = new AbortController();
    leave.current = controller;
    return () => controller.abort();
  }, []);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  /**
   * 登録できるか。`checking` は画面を開いたときの確認の応答待ちで、入力欄を出さない。`closed` は
   * サーバが登録を閉じている（403 `registration_closed`）。確かめられなかった（通信の失敗など）ときは
   * `open` にして入力欄を出し、［次へ］でもう一度確かめる。
   */
  const [signups, setSignups] = useState<"checking" | "open" | "invite" | "closed">("checking");
  /** ［次へ］の処理中（確認から Secret Key の表示まで）。多重に始めない。 */
  const [preparing, setPreparing] = useState(false);
  /** 同じ描画のあいだに 2 回押されても、2 回目を止める（state は次の描画まで変わらないため）。 */
  const preparingRef = useRef(false);
  /** 画面を離れたら、確かめの通信を中止する。 */
  const unmounted = useRef(new AbortController());
  useEffect(() => {
    const controller = new AbortController();
    unmounted.current = controller;
    return () => controller.abort();
  }, []);
  const titleId = useId();
  const storedId = useId();

  // 画面を開いたときに、登録できるかを確かめる。確かめられなかった（通信の失敗など）ときは入力欄を
  // 出しておき、［次へ］でもう一度確かめる。
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    checkSignupsOpen(api, { signal: controller.signal }).then(
      () => {
        if (active) setSignups("open");
      },
      (err: unknown) => {
        if (active) setSignups(isRegistrationClosed(err) ? "closed" : isInviteRequired(err) ? "invite" : "open");
      },
    );
    return () => {
      active = false;
      controller.abort();
    };
  }, [api]);

  const next = async (e: FormEvent) => {
    e.preventDefault();
    if (preparingRef.current) return;
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`マスターパスワードは ${MIN_PASSWORD_LENGTH} 文字以上にしてください。`);
      return;
    }
    if (password !== confirm) {
      setError("マスターパスワードが一致しません。");
      return;
    }
    setError(null);
    preparingRef.current = true;
    setPreparing(true);
    try {
      // Secret Key を作る前に、登録できるかを確かめ直す（画面を開いたあとに閉じられたときのため）。
      // 招待制のサーバでは、招待コードとメールアドレスの組を確かめる（違うアドレスで Secret Key を作らない）。
      const invite = signups === "invite" ? { code: inviteCode.trim(), email: email.trim() } : null;
      const target = await checkSignupsOpen(api, { signal: unmounted.current.signal, invite });
      if (unmounted.current.signal.aborted) return;
      await loadWasm();
      // 第 2 段の目標がこの端末で扱える範囲かも、Secret Key を作る前に確かめる（登録の直前にも確かめ直す）。
      checkRegistrationTarget(target);
      setSecretKey(newSecretKey());
    } catch (err) {
      if (isRegistrationClosed(err)) setSignups("closed");
      else if (isInviteRequired(err)) {
        // 画面を開いたあとに招待制になった。招待コードを入力させる。
        setSignups("invite");
        setError(describeAuthError(err));
      } else setError(describeAuthError(err));
    } finally {
      preparingRef.current = false;
      setPreparing(false);
    }
  };

  const register = async (e: FormEvent) => {
    e.preventDefault();
    if (!secretKey || busy) return;
    const sent = { email: email.trim(), secretKey };
    setBusy(true);
    setError(null);
    // 前の試みの結果が分からないときだけ、409 を「前回の登録が済んでいたかもしれない」と読む
    // （送る前に失敗した試みや、断られたと分かっている試みのあとの 409 は、ほかのアカウントの重複）。
    const retry = uncertain;
    try {
      await registerAccount(
        api,
        sent.email,
        password,
        sent.secretKey,
        undefined,
        signups === "invite" ? inviteCode.trim() : null,
      );
      setPassword("");
      setConfirm("");
      setRegistered(sent);
    } catch (err) {
      // 招待制のサーバでは、前回の登録が済んでいればコードは使用済みなので、やり直しは 409 ではなく
      // `invite_invalid` で断られる。これも、前回の登録が済んでいたかもしれないと読む。
      const inviteUsed =
        err instanceof RegistrationNotSentError &&
        err.cause instanceof ApiError &&
        err.cause.code === "invite_invalid";
      if (retry && ((err instanceof ApiError && err.status === 409) || inviteUsed)) {
        // 前回の登録がサーバで完了していた可能性がある。その場合はこの Secret Key で入れる。
        setAlreadyRegistered(true);
        // 招待コードが使えなくなっただけ（取り消し・期限切れ）のこともあるので、登録済みとは言い切らない。
        setError(
          inviteUsed
            ? "招待コードが使えません。前回の登録が完了していれば、この Secret Key でログインできます。"
            : "このメールアドレスは登録済みです。前回の登録が完了していれば、この Secret Key でログインできます。",
        );
      } else {
        // 4xx は、サーバが登録を断ったと確定している（初回の 409 は、ほかの登録が先にある）。
        // 通信の失敗と 5xx は、登録されたかどうかが分からない。
        // 登録の要求を送る前の失敗（RegistrationNotSentError）も、登録されていないと言える。
        const rejected =
          err instanceof RegistrationNotSentError ||
          (err instanceof ApiError && err.status >= 400 && err.status < 500);
        if (!rejected) setUncertain(true);
        setError(describeAuthError(err));
      }
      setBusy(false);
    }
  };

  if (registered) {
    return (
      <section className={formClass} aria-labelledby={titleId}>
        <FormTitle id={titleId}>アカウントを作成しました</FormTitle>
        <Button
          type="button"
          variant="tonal"
          className="w-full"
          disabled={printing}
          onClick={() => {
            setPrintError(null);
            setPrinting(true);
            printEmergencyKit(
              {
              serverUrl: window.location.origin,
              email: registered.email,
              secretKey: registered.secretKey,
              createdAt: new Date(),
              },
              { cancelled: () => leave.current.signal.aborted, signal: leave.current.signal },
            )
              .catch((err: unknown) => {
                if (err instanceof PrintCancelledError) return;
                setPrintError(
                  err instanceof PrintNotOpenedError ? "印刷の画面を開けませんでした。もう一度お試しください。" : "緊急キットを印刷できませんでした。",
                );
              })
              .finally(() => {
                if (!leave.current.signal.aborted) setPrinting(false);
              });
          }}
        >
          緊急キットを印刷
        </Button>
        {printError && <ErrorMessage>{printError}</ErrorMessage>}
        <FormActions>
          <Button
            type="button"
            className="w-full"
            onClick={() => {
              leave.current.abort();
              onRegistered();
            }}
          >
            ログイン
          </Button>
        </FormActions>
      </section>
    );
  }

  if (signups === "checking" && !secretKey) {
    return (
      <section className={formClass} aria-labelledby={titleId}>
        <FormTitle id={titleId}>アカウントを作成</FormTitle>
        {messages}
        <p role="status" className="text-body-large text-on-surface-variant">
          確認中…
        </p>
        <FormActions
          alt={
            <Button type="button" variant="text" onClick={onSwitch}>
              ログイン
            </Button>
          }
        >
          {null}
        </FormActions>
      </section>
    );
  }

  if (signups === "closed" && !secretKey) {
    return (
      <section className={formClass} aria-labelledby={titleId}>
        <FormTitle id={titleId}>アカウントを作成</FormTitle>
        {messages}
        <ErrorMessage>このサーバはアカウントの登録を受け付けていません。</ErrorMessage>
        <FormActions>
          <Button type="button" className="w-full" onClick={onSwitch}>
            ログイン
          </Button>
        </FormActions>
      </section>
    );
  }

  if (secretKey) {
    return (
      <form className={formClass} onSubmit={register} aria-labelledby={titleId}>
        <FormTitle id={titleId}>Secret Key</FormTitle>
        {messages}
        <div className="flex flex-col gap-3">
          <code
            data-testid="secret-key"
            className="rounded-md bg-surface-container-highest px-4 py-3.5 font-mono text-title-medium break-all text-on-surface"
          >
            {secretKey}
          </code>
          <div>
            <CopyButton value={secretKey} label="Secret Key をコピー" />
          </div>
        </div>
        <p className="flex items-start gap-3 rounded-md bg-sensitive-container px-4 py-3 text-body-medium text-on-sensitive-container">
          <WarningIcon />
          <span>この画面を閉じると再表示できません</span>
        </p>
        <label htmlFor={storedId} className="flex cursor-pointer items-center gap-4 py-2 pl-[11px] text-body-large">
          <Checkbox id={storedId} checked={stored} onCheckedChange={(checked) => setStored(checked)} />
          Secret Key を保管しました
        </label>
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <FormActions
          alt={
            !uncertain &&
            !alreadyRegistered && (
              <Button
                type="button"
                variant="text"
                // 登録の要求の応答を待つあいだは戻らせない（戻って別の Secret Key を作ったあとに
                // 最初の登録が通ると、控えた Secret Key と登録した Secret Key が食い違う）。
                disabled={busy}
                onClick={() => {
                  setSecretKey(null);
                  setStored(false);
                  setError(null);
                }}
              >
                戻る
              </Button>
            )
          }
        >
          {alreadyRegistered ? (
            <Button type="button" className="w-full" onClick={onRegistered}>
              ログイン
            </Button>
          ) : (
            <Button type="submit" className="w-full" disabled={!stored || busy}>
              {busy ? "作成中…" : "アカウントを作成"}
            </Button>
          )}
        </FormActions>
      </form>
    );
  }

  return (
    <form className={formClass} onSubmit={next} aria-labelledby={titleId}>
      <FormTitle id={titleId}>アカウントを作成</FormTitle>
      {messages}
      {/* 確かめのあいだは入力を変えさせない（確かめる前の値で Secret Key の画面に進むため）。 */}
      <fieldset disabled={preparing} className="contents">
        <EmailInput value={email} onChange={onEmailChange} />
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="new-password" />
        <PasswordInput label="マスターパスワード（確認）" value={confirm} onChange={setConfirm} autoComplete="new-password" />
        {signups === "invite" && (
          <TextField
            label="招待コード"
            required
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX-XXXX-XXXX"
            className="font-mono"
            value={inviteCode}
            onChange={(e) => setInviteCode(e.target.value)}
          />
        )}
      </fieldset>
      {error && <ErrorMessage>{error}</ErrorMessage>}
      <FormActions
        alt={
          <Button type="button" variant="text" onClick={onSwitch}>
            ログイン
          </Button>
        }
      >
        <Button type="submit" className="w-full" disabled={preparing}>
          {preparing ? "確認中…" : "次へ"}
        </Button>
      </FormActions>
    </form>
  );
}

export function UnlockScreen({ session, onLogout }: { session: VaultSession; onLogout: () => void }) {
  const { lockReason } = useSyncExternalStore(session.subscribe, session.getSnapshot);
  /** 利用者が［Secret Key を入力］を選んだ（保存した Secret Key が古いときなど。保存は消さない）。 */
  const [manualKey, setManualKey] = useState(false);
  // この端末に保存したアカウントなら、Secret Key を聞かない。
  const saved = useDeviceAccount();
  const keySaved = !manualKey && isDeviceAccount(saved, session.email);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await loadWasm();
      const key = keySaved ? savedSecretKey(session.email) : secretKey;
      if (key === null) throw new UserError("この端末に保存した Secret Key を読めませんでした。");
      await session.unlock(password, key);
    } catch (err) {
      setError(describeAuthError(err));
      setBusy(false);
    }
  };

  /** ログインに使ったパスキーで解除する（パスキーだけでログインしたセッション。ADR 0017 の 5）。 */
  const passkeyUnlock = async () => {
    setBusy(true);
    setError(null);
    try {
      // 保存した Secret Key を使わないとき（保存していない、［Secret Key を入力］を選んだ）は、入力した値で開く。
      if (!keySaved && secretKey.trim() === "") throw new UserError("Secret Key を入力してください。");
      await session.unlockWithPasskey(keySaved ? null : secretKey);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <form className={formClass} onSubmit={submit} aria-labelledby={titleId}>
        <h1 id={titleId} className="sr-only">
          ロック中
        </h1>
        <AccountBadge email={session.email} />
        {lockReason && <InfoMessage>{lockReason}</InfoMessage>}
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
        {!keySaved && <SecretKeyInput value={secretKey} onChange={setSecretKey} />}
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <FormActions
          alt={
            <div className="flex flex-wrap justify-center gap-2">
              {keySaved && (
                <Button
                  type="button"
                  variant="text"
                  disabled={busy}
                  onClick={() => {
                    setManualKey(true);
                    setError(null);
                  }}
                >
                  Secret Key を入力
                </Button>
              )}
              <Button type="button" variant="text" onClick={onLogout}>
                ログアウト
              </Button>
            </div>
          }
        >
          <Button type="submit" className="w-full" disabled={busy}>
            <LockIcon />
            {busy ? "ロックを解除中…" : "ロックを解除"}
          </Button>
          {session.canUnlockWithPasskey && (
            <Button type="button" variant="outlined" className="w-full" disabled={busy} onClick={() => void passkeyUnlock()}>
              パスキーでロックを解除
            </Button>
          )}
        </FormActions>
      </form>
    </AuthLayout>
  );
}

export function EmailInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <TextField
      label="メールアドレス"
      type="email"
      required
      autoComplete="username"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

export function PasswordInput({
  label,
  value,
  onChange,
  autoComplete,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete: string;
}) {
  return (
    <TextField
      label={label}
      type="password"
      required
      autoComplete={autoComplete}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

export function SecretKeyInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <TextField
      label="Secret Key"
      type="password"
      required
      autoComplete="off"
      spellCheck={false}
      placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X"
      className="font-mono"
      value={value}
      onChange={(e) => onChange(e.target.value)}
    />
  );
}

function WarningIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="mt-0.5 size-5 shrink-0 fill-none stroke-current stroke-2 [stroke-linecap:round] [stroke-linejoin:round]"
    >
      <path d="M12 3.5 2.5 20h19L12 3.5zM12 10v4.5M12 17.2v.1" />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      data-icon="inline-start"
      className="fill-none stroke-current stroke-2 [stroke-linecap:round] [stroke-linejoin:round]"
    >
      <rect x="5" y="10.5" width="14" height="10" rx="2" />
      <path d="M8 10.5V7.5a4 4 0 0 1 8 0v3" />
    </svg>
  );
}
