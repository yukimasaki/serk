import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from "react";
import type { Request, View } from "../core/messages";
import { normalizeServerUrl } from "../core/serverUrl";
import { AUTO_LOCK_CHOICES } from "../core/storage";
import type { Bridge } from "./bridge";

const input = "w-full rounded border border-gray-300 px-2 py-1 text-sm";
const button = "rounded bg-gray-900 px-3 py-1 text-sm text-white disabled:opacity-50";
const subtle = "rounded border border-gray-300 px-3 py-1 text-sm disabled:opacity-50";

export function App({ bridge }: { bridge: Bridge }) {
  const [view, setView] = useState<View | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reselect, setReselect] = useState(false);

  const send = useCallback(
    async (req: Request): Promise<boolean> => {
      setBusy(true);
      setError(null);
      try {
        const res = await bridge.send(req);
        setView(res.view);
        if (!res.ok) setError(res.error);
        return res.ok;
      } catch {
        setError("拡張と通信できません。");
        return false;
      } finally {
        setBusy(false);
      }
    },
    [bridge],
  );

  // ポップアップを開いたら、今の状態を読む（開いたことは操作として数える）。
  useEffect(() => {
    let active = true;
    bridge.send({ type: "getState" }).then(
      (res) => {
        if (!active) return;
        setView(res.view);
        if (!res.ok) setError(res.error);
      },
      () => {
        if (active) setError("拡張と通信できません。");
      },
    );
    return () => {
      active = false;
    };
  }, [bridge]);

  // 裏で同期しているあいだは、終わるまで読み直す（service worker が起きた直後など）。
  const syncing = view?.syncing ?? false;
  useEffect(() => {
    if (!syncing || busy) return;
    const timer = setTimeout(() => {
      bridge.send({ type: "getState" }).then(
        (res) => setView(res.view),
        () => undefined,
      );
    }, 500);
    return () => clearTimeout(timer);
  }, [bridge, syncing, busy, view]);

  if (!view) return <Shell>{error ? <p role="alert">{error}</p> : <p>読み込み中…</p>}</Shell>;

  let body: ReactNode;
  if (view.status === "signedOut" || view.status === "needsLogin" || reselect) {
    body = (
      <LoginForm
        view={view}
        busy={busy}
        reselect={reselect || view.status === "signedOut"}
        onCancel={reselect ? () => setReselect(false) : null}
        onSubmit={async (req) => {
          if (!(await bridge.requestHost(req.serverUrl))) {
            setError("サーバへのアクセスが許可されていません。");
            return;
          }
          if (await send(req)) setReselect(false);
        }}
      />
    );
  } else if (view.status === "selecting") {
    body = <SelectForm view={view} busy={busy} onSubmit={(ids) => void send({ type: "select", vaultIds: ids })} onCancel={() => void send({ type: "cancelSelect" })} />;
  } else if (view.status === "locked") {
    body = (
      <>
        <UnlockForm view={view} busy={busy} onSubmit={(password, secretKey) => void send({ type: "unlock", password, secretKey })} />
        <div className="mt-3 flex gap-2">
          <button type="button" className={subtle} disabled={busy} onClick={() => setReselect(true)}>
            Vault を選び直す
          </button>
          <button type="button" className={subtle} disabled={busy} onClick={() => void send({ type: "logout" })}>
            ログアウト
          </button>
        </div>
      </>
    );
  } else {
    body = <Unlocked view={view} busy={busy} send={send} onReselect={() => setReselect(true)} />;
  }

  return (
    <Shell>
      {view.notices.map((n) => (
        <p key={n} className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900" role="status">
          {n}
        </p>
      ))}
      {error && (
        <p className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="alert">
          {error}
        </p>
      )}
      {body}
    </Shell>
  );
}

function Shell({ children }: { children: ReactNode }) {
  return (
    <main className="p-3 text-gray-900">
      <h1 className="mb-3 text-base font-semibold">serk</h1>
      {children}
    </main>
  );
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <label className="mb-2 block text-sm">
      <span className="mb-1 block">{label}</span>
      {children}
    </label>
  );
}

function LoginForm(props: {
  view: View;
  busy: boolean;
  reselect: boolean;
  onCancel: (() => void) | null;
  onSubmit: (req: Extract<Request, { type: "login" }>) => Promise<void>;
}) {
  const { view } = props;
  const [serverUrl, setServerUrl] = useState(view.serverUrl ?? "https://");
  const [email, setEmail] = useState(view.email ?? "");
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  const [storeSecretKey, setStoreSecretKey] = useState(true);
  const origin = normalizeServerUrl(serverUrl);
  const sameAccount = view.secretKeyStored && origin === view.serverUrl && email.trim().toLowerCase() === view.email?.toLowerCase();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!origin) return;
    const pw = password;
    setPassword("");
    void props.onSubmit({
      type: "login",
      serverUrl: origin,
      email,
      password: pw,
      secretKey: secretKey.trim() === "" ? null : secretKey,
      storeSecretKey,
      reselect: props.reselect,
    });
    setSecretKey("");
  };

  return (
    <form onSubmit={submit} aria-label="ログイン">
      <Field label="サーバの URL">
        <input className={input} value={serverUrl} onChange={(e) => setServerUrl(e.target.value)} autoComplete="url" required />
      </Field>
      {serverUrl !== "" && !origin && <p className="mb-2 text-xs text-red-800">https の URL を入力してください（http は localhost だけ）。</p>}
      <Field label="メールアドレス">
        <input className={input} type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" required />
      </Field>
      <Field label="マスターパスワード">
        <input className={input} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      <Field label={sameAccount ? "Secret Key（保存済み）" : "Secret Key"}>
        <input className={input} type="password" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required={!sameAccount} />
      </Field>
      <label className="mb-3 flex items-center gap-2 text-sm">
        <input type="checkbox" checked={storeSecretKey} onChange={(e) => setStoreSecretKey(e.target.checked)} />
        この端末に Secret Key を保存する
      </label>
      <div className="flex gap-2">
        <button className={button} type="submit" disabled={props.busy || !origin}>
          ログイン
        </button>
        {props.onCancel && (
          <button type="button" className={subtle} onClick={props.onCancel}>
            キャンセル
          </button>
        )}
      </div>
    </form>
  );
}

function SelectForm(props: { view: View; busy: boolean; onSubmit: (ids: string[]) => void; onCancel: () => void }) {
  const [selected, setSelected] = useState(() => new Set(props.view.candidates.filter((c) => c.selected).map((c) => c.id)));
  const toggle = (id: string) =>
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  return (
    <form
      aria-label="拡張で使う Vault"
      onSubmit={(e) => {
        e.preventDefault();
        props.onSubmit([...selected]);
      }}
    >
      <h2 className="mb-1 text-sm font-semibold">拡張で使う Vault</h2>
      <p className="mb-2 rounded bg-amber-50 p-2 text-xs text-amber-900">
        サイトのログイン情報の Vault だけを選んでください。本番の API キーやリカバリーコードなど、高機密のアイテムを入れた Vault は選ばないでください。
      </p>
      {props.view.candidates.length === 0 && <p className="mb-2 text-sm">Vault がありません。</p>}
      <ul className="mb-3">
        {props.view.candidates.map((c) => (
          <li key={c.id}>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={selected.has(c.id)} onChange={() => toggle(c.id)} />
              {c.name ?? "（名前を復号できません）"}
            </label>
          </li>
        ))}
      </ul>
      <div className="flex gap-2">
        <button className={button} type="submit" disabled={props.busy || selected.size === 0}>
          保存
        </button>
        <button type="button" className={subtle} disabled={props.busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </div>
    </form>
  );
}

function UnlockForm(props: { view: View; busy: boolean; onSubmit: (password: string, secretKey: string | null) => void }) {
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState("");
  return (
    <form
      aria-label="ロックを解除"
      onSubmit={(e) => {
        e.preventDefault();
        const pw = password;
        setPassword("");
        setSecretKey("");
        props.onSubmit(pw, secretKey.trim() === "" ? null : secretKey);
      }}
    >
      <p className="mb-2 text-sm">{props.view.email}</p>
      <Field label="マスターパスワード">
        <input className={input} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      {!props.view.secretKeyStored && (
        <Field label="Secret Key">
          <input className={input} type="password" value={secretKey} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required />
        </Field>
      )}
      <button className={button} type="submit" disabled={props.busy}>
        ロックを解除
      </button>
    </form>
  );
}

function Unlocked(props: { view: View; busy: boolean; send: (req: Request) => Promise<boolean>; onReselect: () => void }) {
  const { view, busy, send } = props;
  const needsUnlock = view.vaults.some((v) => v.state === "needsUnlock");
  const stateLabel: Record<string, string> = { needsUnlock: "要ロック解除", rollback: "古いデータ", missing: "見つかりません" };
  return (
    <>
      <ul className="mb-2" aria-label="Vault">
        {view.vaults.map((v) => (
          <li key={v.id} className="text-sm">
            {v.name ?? "（名前なし）"}：{v.itemCount} 件{v.state !== "ok" && <span className="ml-1 text-amber-800">（{stateLabel[v.state]}）</span>}
          </li>
        ))}
      </ul>
      {needsUnlock && (
        <div className="mb-3">
          <UnlockForm view={view} busy={busy} onSubmit={(password, secretKey) => void send({ type: "unlock", password, secretKey })} />
        </div>
      )}
      <ul className="mb-3 max-h-60 overflow-auto border-t border-gray-200" aria-label="アイテム">
        {view.items.map((i) => (
          <li key={`${i.vaultId}/${i.id}`} className="border-b border-gray-100 py-1 text-sm">
            {i.title}
          </li>
        ))}
      </ul>
      <div className="mb-3 flex flex-wrap gap-2">
        <button type="button" className={button} disabled={busy} onClick={() => void send({ type: "lock" })}>
          ロック
        </button>
        <button type="button" className={subtle} disabled={busy || view.syncing} onClick={() => void send({ type: "sync" })}>
          同期
        </button>
        <button type="button" className={subtle} disabled={busy} onClick={props.onReselect}>
          Vault を選び直す
        </button>
        <button type="button" className={subtle} disabled={busy} onClick={() => void send({ type: "logout" })}>
          ログアウト
        </button>
      </div>
      <label className="flex items-center gap-2 text-sm">
        自動ロック
        <select
          className="rounded border border-gray-300 px-1 py-0.5"
          value={view.autoLockMinutes}
          disabled={busy}
          onChange={(e) => void send({ type: "setAutoLock", minutes: Number(e.target.value) })}
        >
          {AUTO_LOCK_CHOICES.map((m) => (
            <option key={m} value={m}>
              {m < 60 ? `${m} 分` : `${m / 60} 時間`}
            </option>
          ))}
        </select>
      </label>
    </>
  );
}
