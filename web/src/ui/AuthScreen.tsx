import { useId, useState, useSyncExternalStore, type FormEvent } from "react";
import { ApiError, type ApiClient } from "../api/client";
import { loadWasm } from "../wasm";
import { VaultSession, describeAuthError, newSecretKey, registerAccount } from "../vault/session";
import { CopyButton } from "./CopyButton";

type Mode = "login" | "register";

export function AuthScreen({
  api,
  notice,
  onLogin,
}: {
  api: ApiClient;
  notice: string | null;
  onLogin: (session: VaultSession) => void;
}) {
  const [mode, setMode] = useState<Mode>("login");
  const [email, setEmail] = useState("");
  const [registered, setRegistered] = useState(false);

  return (
    <main className="auth">
      <h1 className="brand">serk</h1>
      {notice && <p role="alert" className="notice notice-error">{notice}</p>}
      {registered && mode === "login" && (
        <p role="status" className="notice notice-info">
          登録しました。
        </p>
      )}
      {mode === "login" ? (
        <LoginForm
          api={api}
          email={email}
          onEmailChange={setEmail}
          onLogin={onLogin}
          onSwitch={() => {
            setRegistered(false);
            setMode("register");
          }}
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
        />
      )}
    </main>
  );
}

function LoginForm({
  api,
  email,
  onEmailChange,
  onLogin,
  onSwitch,
}: {
  api: ApiClient;
  email: string;
  onEmailChange: (email: string) => void;
  onLogin: (session: VaultSession) => void;
  onSwitch: () => void;
}) {
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      // 初回の同期までがログイン。失敗したらセッションは失効し、鍵束も捨てられている。
      const session = await VaultSession.login(api, email.trim(), password, secretKey);
      setPassword("");
      setSecretKey("");
      onLogin(session);
    } catch (err) {
      setError(describeAuthError(err));
      setBusy(false);
    }
  };

  return (
    <form className="card" onSubmit={submit} aria-labelledby="login-title">
      <h2 id="login-title">ログイン</h2>
      <EmailInput value={email} onChange={onEmailChange} />
      <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
      <SecretKeyInput value={secretKey} onChange={setSecretKey} />
      {error && <p role="alert" className="notice notice-error">{error}</p>}
      <button type="submit" className="primary" disabled={busy}>
        {busy ? "ログイン中…" : "ログイン"}
      </button>
      <button type="button" className="link" onClick={onSwitch}>
        新規登録
      </button>
    </form>
  );
}

const MIN_PASSWORD_LENGTH = 12;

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
}: {
  api: ApiClient;
  email: string;
  onEmailChange: (email: string) => void;
  onRegistered: () => void;
  onSwitch: () => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [secretKey, setSecretKey] = useState<string | null>(null);
  const [stored, setStored] = useState(false);
  /** 登録を一度でも送った。 */
  const [attempted, setAttempted] = useState(false);
  /**
   * 登録されたかどうかが分からない失敗（通信の失敗・サーバのエラー）があった。この Secret Key で
   * 登録が済んでいるかもしれないので、入力画面に戻して Secret Key を作り直させない。
   */
  const [uncertain, setUncertain] = useState(false);
  const [alreadyRegistered, setAlreadyRegistered] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const next = async (e: FormEvent) => {
    e.preventDefault();
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`マスターパスワードは ${MIN_PASSWORD_LENGTH} 文字以上にしてください。`);
      return;
    }
    if (password !== confirm) {
      setError("マスターパスワードが一致しません。");
      return;
    }
    setError(null);
    try {
      await loadWasm();
      setSecretKey(newSecretKey());
    } catch (err) {
      setError(describeAuthError(err));
    }
  };

  const register = async (e: FormEvent) => {
    e.preventDefault();
    if (!secretKey) return;
    setBusy(true);
    setError(null);
    const retry = attempted;
    setAttempted(true);
    try {
      await registerAccount(api, email.trim(), password, secretKey);
      setPassword("");
      setConfirm("");
      onRegistered();
    } catch (err) {
      if (retry && err instanceof ApiError && err.status === 409) {
        // 前回の登録がサーバで完了していた可能性がある。その場合はこの Secret Key で入れる。
        setAlreadyRegistered(true);
        setError("このメールアドレスは登録済みです。前回の登録が完了していれば、この Secret Key でログインできます。");
      } else {
        // 4xx は、サーバが登録を断ったと確定している（初回の 409 は、ほかの登録が先にある）。
        // 通信の失敗と 5xx は、登録されたかどうかが分からない。
        const rejected = err instanceof ApiError && err.status >= 400 && err.status < 500;
        if (!rejected) setUncertain(true);
        setError(describeAuthError(err));
      }
      setBusy(false);
    }
  };

  if (secretKey) {
    return (
      <form className="card" onSubmit={register} aria-labelledby="secret-key-title">
        <h2 id="secret-key-title">Secret Key</h2>
        <p>ログインに必要です。再表示できないため、安全な場所に保管してください。</p>
        <div className="secret-key-box">
          <code data-testid="secret-key">{secretKey}</code>
          <CopyButton value={secretKey} label="Secret Key をコピー" />
        </div>
        <label className="checkbox">
          <input type="checkbox" checked={stored} onChange={(e) => setStored(e.target.checked)} />
          Secret Key を保管しました
        </label>
        {error && <p role="alert" className="notice notice-error">{error}</p>}
        {alreadyRegistered ? (
          <button type="button" className="primary" onClick={onRegistered}>
            ログイン
          </button>
        ) : (
          <button type="submit" className="primary" disabled={!stored || busy}>
            {busy ? "登録中…" : "登録"}
          </button>
        )}
        {!uncertain && !alreadyRegistered && (
          <button
            type="button"
            className="link"
            onClick={() => {
              setSecretKey(null);
              setStored(false);
              setAttempted(false);
              setError(null);
            }}
          >
            戻る
          </button>
        )}
      </form>
    );
  }

  return (
    <form className="card" onSubmit={next} aria-labelledby="register-title">
      <h2 id="register-title">新規登録</h2>
      <EmailInput value={email} onChange={onEmailChange} />
      <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="new-password" />
      <PasswordInput label="マスターパスワード（確認）" value={confirm} onChange={setConfirm} autoComplete="new-password" />
      {error && <p role="alert" className="notice notice-error">{error}</p>}
      <button type="submit" className="primary">
        次へ
      </button>
      <button type="button" className="link" onClick={onSwitch}>
        ログインに戻る
      </button>
    </form>
  );
}

export function UnlockScreen({ session, onLogout }: { session: VaultSession; onLogout: () => void }) {
  const { lockReason } = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await session.unlock(password, secretKey);
    } catch (err) {
      setError(describeAuthError(err));
      setBusy(false);
    }
  };

  return (
    <main className="auth">
      <h1 className="brand">serk</h1>
      <form className="card" onSubmit={submit} aria-labelledby="unlock-title">
        <h2 id="unlock-title">ロック中</h2>
        <p className="muted">{session.email}</p>
        {lockReason && <p role="status" className="notice notice-info">{lockReason}</p>}
        <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
        <SecretKeyInput value={secretKey} onChange={setSecretKey} />
        {error && <p role="alert" className="notice notice-error">{error}</p>}
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "ロック解除中…" : "ロック解除"}
        </button>
        <button type="button" className="link" onClick={onLogout}>
          ログアウト
        </button>
      </form>
    </main>
  );
}

function EmailInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const id = useId();
  return (
    <div className="form-row">
      <label htmlFor={id}>メールアドレス</label>
      <input id={id} type="email" required autoComplete="username" value={value} onChange={(e) => onChange(e.target.value)} />
    </div>
  );
}

function PasswordInput({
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
  const id = useId();
  return (
    <div className="form-row">
      <label htmlFor={id}>{label}</label>
      <input
        id={id}
        type="password"
        required
        autoComplete={autoComplete}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}

function SecretKeyInput({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const id = useId();
  return (
    <div className="form-row">
      <label htmlFor={id}>Secret Key</label>
      <input
        id={id}
        type="password"
        required
        autoComplete="off"
        spellCheck={false}
        placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}
