import { useId, useState, type FormEvent } from "react";
import type { ApiClient } from "../api/client";
import { VaultSession, describeAuthError, registerAccount } from "../vault/session";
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
  const [registeredKey, setRegisteredKey] = useState<string | null>(null);

  return (
    <main className="auth">
      <h1 className="brand">serk</h1>
      {notice && <p role="alert" className="notice notice-error">{notice}</p>}
      {registeredKey ? (
        <SecretKeyNotice
          secretKey={registeredKey}
          onDone={() => {
            setMode("login");
            setRegisteredKey(null);
          }}
        />
      ) : mode === "login" ? (
        <LoginForm
          api={api}
          email={email}
          onEmailChange={setEmail}
          onLogin={onLogin}
          onSwitch={() => setMode("register")}
        />
      ) : (
        <RegisterForm
          api={api}
          email={email}
          onEmailChange={setEmail}
          onRegistered={setRegisteredKey}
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
      const session = await VaultSession.login(api, email.trim(), password, secretKey);
      setPassword("");
      setSecretKey("");
      await session.sync();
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

function RegisterForm({
  api,
  email,
  onEmailChange,
  onRegistered,
  onSwitch,
}: {
  api: ApiClient;
  email: string;
  onEmailChange: (email: string) => void;
  onRegistered: (secretKey: string) => void;
  onSwitch: () => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`マスターパスワードは ${MIN_PASSWORD_LENGTH} 文字以上にしてください。`);
      return;
    }
    if (password !== confirm) {
      setError("マスターパスワードが一致しません。");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const secretKey = await registerAccount(api, email.trim(), password);
      setPassword("");
      setConfirm("");
      onRegistered(secretKey);
    } catch (err) {
      setError(describeAuthError(err));
      setBusy(false);
    }
  };

  return (
    <form className="card" onSubmit={submit} aria-labelledby="register-title">
      <h2 id="register-title">新規登録</h2>
      <EmailInput value={email} onChange={onEmailChange} />
      <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="new-password" />
      <PasswordInput label="マスターパスワード（確認）" value={confirm} onChange={setConfirm} autoComplete="new-password" />
      {error && <p role="alert" className="notice notice-error">{error}</p>}
      <button type="submit" className="primary" disabled={busy}>
        {busy ? "登録中…" : "登録"}
      </button>
      <button type="button" className="link" onClick={onSwitch}>
        ログインに戻る
      </button>
    </form>
  );
}

function SecretKeyNotice({ secretKey, onDone }: { secretKey: string; onDone: () => void }) {
  return (
    <section className="card" aria-labelledby="secret-key-title">
      <h2 id="secret-key-title">Secret Key</h2>
      <p>再表示できません。安全な場所に保管してください。</p>
      <div className="secret-key-box">
        <code data-testid="secret-key">{secretKey}</code>
        <CopyButton value={secretKey} label="Secret Key をコピー" />
      </div>
      <button type="button" className="primary" onClick={onDone}>
        保管しました
      </button>
    </section>
  );
}

export function UnlockScreen({ session, onLogout }: { session: VaultSession; onLogout: () => void }) {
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
