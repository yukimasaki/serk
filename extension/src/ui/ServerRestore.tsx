/** サーバの復元の確認（ADR 0019 の 7-1、#339）。文言と流れは WebUI（`web/src/ui/ServerRestore.tsx`）とそろえる。 */
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import type { ConfirmRestoreRequest, View } from "../core/messages";
import { Field, Fingerprint, button, input, subtle } from "./parts";

/** 止まった場所に置く、確認の画面への入口。`reason` は、古いことを言うエラーをほかに出していなければ真。 */
export function RestoreEntry(props: { busy: boolean; reason: boolean; onOpen: () => void }) {
  return (
    <div className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800">
      {props.reason && <p className="mb-2">サーバのデータが、前回の確認より古くなっています</p>}
      <button type="button" className={subtle} disabled={props.busy} onClick={props.onOpen}>
        サーバの復元を確認
      </button>
    </div>
  );
}

/** 確認の画面。チェックを入れるまで進めない。範囲が広がったら、チェックとパスワードを入れ直してもらう。 */
export function RestoreForm(props: {
  restore: NonNullable<View["restore"]>;
  /** ログインの画面で入れた Secret Key（保存していないとき）。 */
  initialSecretKey: string;
  busy: boolean;
  /** 常駐エージェントに鍵を求めているあいだの、受取先の指紋。 */
  fingerprint: string | null;
  onSubmit: (req: ConfirmRestoreRequest) => void;
  onCancel: () => void;
}) {
  const { restore, busy } = props;
  const { scope } = restore;
  /** 利用者が［Secret Key を入力］を選んだ（保存した Secret Key が古いとき）。 */
  const [manualKey, setManualKey] = useState(false);
  const keySaved = restore.secretKeyStored && !manualKey;
  const [confirmed, setConfirmed] = useState(false);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState(props.initialSecretKey);
  // 読み直すたびに別のオブジェクトで届くので、中身で比べる。
  const shown = JSON.stringify([scope.accountKey, scope.vaults, scope.creators, scope.items]);
  const [asked, setAsked] = useState(shown);
  if (asked !== shown) {
    setAsked(shown);
    setConfirmed(false);
    setPassword("");
  }
  // 開いたときと、範囲を替えて聞き直すときに、見出しへフォーカスを移す（押したボタンは無くなるか、押せなくなる）。
  const title = useRef<HTMLHeadingElement>(null);
  useEffect(() => title.current?.focus(), [shown]);
  const older = [
    scope.accountKey && "アカウントの鍵",
    scope.vaults > 0 && `Vault ${scope.vaults} 個`,
    scope.creators && "署名鍵の一覧",
    scope.items > 0 && `アイテム ${scope.items} 個`,
  ].filter((label) => label !== false);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!confirmed || busy) return;
    const { serverUrl, email, storeSecretKey } = restore;
    props.onSubmit({ type: "confirmRestore", serverUrl, email, password, secretKey: keySaved ? null : secretKey, storeSecretKey, shown: scope });
  };

  return (
    <form aria-labelledby="restore-title" onSubmit={submit}>
      <h2 id="restore-title" ref={title} tabIndex={-1} className="mb-2 text-sm font-semibold outline-none">
        サーバの復元を確認
      </h2>
      <p className="mb-2 text-sm">{restore.email}</p>
      {older.length > 0 && (
        <section className="mb-2 text-sm">
          <h3 className="font-semibold">前回の確認より古いデータ</h3>
          <ul className="list-disc pl-5">
            {older.map((label) => (
              <li key={label}>{label}</li>
            ))}
          </ul>
        </section>
      )}
      <p className="mb-2 rounded bg-red-50 p-2 text-sm text-red-800" role="note">
        バックアップから復元したことを確認してください。確認できないまま続けると、漏えいした古い鍵が使われるおそれがあります。
      </p>
      <label className="mb-2 flex items-center gap-2 text-sm">
        <input type="checkbox" checked={confirmed} disabled={busy} onChange={(e) => setConfirmed(e.target.checked)} />
        バックアップから復元したことを確認した
      </label>
      <Field label="マスターパスワード">
        <input className={input} spellCheck={false} type="password" value={password} disabled={busy} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </Field>
      {!keySaved && (
        <Field label="Secret Key">
          <input className={input} spellCheck={false} type="password" value={secretKey} disabled={busy} onChange={(e) => setSecretKey(e.target.value)} autoComplete="off" required />
        </Field>
      )}
      {props.fingerprint && <Fingerprint value={props.fingerprint} />}
      <div className="flex flex-wrap gap-2">
        <button type="submit" className={button} disabled={busy || !confirmed}>
          {busy ? "確認中…" : "復元を確認"}
        </button>
        {keySaved && (
          <button type="button" className={subtle} disabled={busy} onClick={() => setManualKey(true)}>
            Secret Key を入力
          </button>
        )}
        <button type="button" className={subtle} disabled={busy} onClick={props.onCancel}>
          キャンセル
        </button>
      </div>
    </form>
  );
}

function Notice({ children, action }: { children: ReactNode; action: ReactNode }) {
  return (
    <div className="mb-2 rounded bg-amber-50 p-2 text-sm text-amber-900">
      <p role="status" className="mb-2">
        {children}
      </p>
      {action}
    </div>
  );
}

/** 復元を確認したあとの案内。鍵の作り直しは拡張ではできないので、WebUI を開く。 */
export function RestoredNotices(props: { view: View; busy: boolean; onDismiss: () => void }) {
  const { restored, serverUrl } = props.view;
  if (!restored) return null;
  const openWebUi = serverUrl !== null && (
    <a className={`${subtle} inline-block`} href={serverUrl} target="_blank" rel="noreferrer">
      WebUI を開く
    </a>
  );
  return (
    <>
      {restored.confirmed && (
        <Notice
          action={
            <button type="button" className={subtle} disabled={props.busy} onClick={props.onDismiss}>
              閉じる
            </button>
          }
        >
          マスターパスワードも、復元した時点のものに戻っています
        </Notice>
      )}
      {restored.signers !== undefined && (
        <Notice action={null}>
          失効した署名鍵 {restored.signers} 個が、有効に戻っています。CLI で serk account restore-vault-creators を実行してください
        </Notice>
      )}
      {restored.accountKey && <Notice action={openWebUi}>アカウントの鍵が、復元した時点のものに戻っています。再生成してください</Notice>}
      {!restored.accountKey && restored.vaults > 0 && (
        <Notice action={openWebUi}>
          {restored.vaults} 個の Vault の鍵が、復元した時点のものに戻っています。ローテーションしてください
        </Notice>
      )}
    </>
  );
}
