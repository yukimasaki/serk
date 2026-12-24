import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { Checkbox } from "@/components/m3e/checkbox";
import { isDeviceAccount, savedSecretKey, useDeviceAccount } from "../lib/deviceAccount";
import type { RestoreScope } from "../vault/serverRestore";
import { AccountBadge, AuthLayout, ErrorMessage, FormTitle, PasswordInput, SecretKeyInput } from "./AuthScreen";

/** 止まった場所に置く、確認の画面への入口。 */
export const CONFIRM_RESTORE = "サーバの復元を確認";

/**
 * サーバの復元の確認の画面（ADR 0019 の 7-1、#339）。ログイン・ロックの解除・Vault の画面の、巻き戻しで止まった
 * 場所から開く。チェックを入れるまで進めない。
 */
export function ServerRestoreForm({
  email,
  scope,
  initialSecretKey = "",
  busy,
  error,
  onSubmit,
  onCancel,
}: {
  email: string;
  /** 前に確かめたものより古いもの（分かる範囲だけ）。別の値に替えると、チェックとパスワードを入れ直してもらう。 */
  scope: RestoreScope;
  initialSecretKey?: string;
  busy: boolean;
  error: string | null;
  onSubmit: (password: string, secretKey: string) => void;
  onCancel: () => void;
}) {
  const saved = useDeviceAccount();
  /** 利用者が［Secret Key を入力］を選んだ（保存した Secret Key が古いとき）。 */
  const [manualKey, setManualKey] = useState(false);
  const keySaved = !manualKey && isDeviceAccount(saved, email);
  const [confirmed, setConfirmed] = useState(false);
  const [password, setPassword] = useState("");
  const [secretKey, setSecretKey] = useState(initialSecretKey);
  const [keyError, setKeyError] = useState<string | null>(null);
  const titleId = useId();
  const checkId = useId();
  const [asked, setAsked] = useState(scope);
  if (asked !== scope) {
    setAsked(scope);
    setConfirmed(false);
    setPassword("");
  }
  // 開いたときと、範囲を替えて聞き直すときに、見出しへフォーカスを移す（押したボタンは無くなるか、押せなくなる）。
  const titleRef = useRef<HTMLHeadingElement>(null);
  useEffect(() => titleRef.current?.focus(), [scope]);
  const { accountKey, vaults, creators, items } = scope;
  const older = [
    accountKey && "アカウントの鍵",
    vaults > 0 && `Vault ${vaults} 個`,
    creators && "署名鍵の一覧",
    items > 0 && `アイテム ${items} 個`,
  ].filter((label) => label !== false);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!confirmed || busy) return;
    const key = keySaved ? savedSecretKey(email) : secretKey;
    if (key === null) {
      setKeyError("このデバイスに保存した Secret Key を読めませんでした。");
      return;
    }
    setKeyError(null);
    onSubmit(password, key);
  };

  return (
    <AuthLayout>
      <form className="flex flex-col gap-4" onSubmit={submit} aria-labelledby={titleId}>
        <FormTitle id={titleId} focusRef={titleRef}>サーバの復元を確認</FormTitle>
        <AccountBadge email={email} />
        {older.length > 0 && (
          <section>
            <h2 className="text-title-small">前回の確認より古いデータ</h2>
            <ul className="mt-1 list-disc pl-5 text-body-medium text-on-surface-variant">
              {older.map((label) => (
                <li key={label}>{label}</li>
              ))}
            </ul>
          </section>
        )}
        <Alert variant="destructive" role="note" className="py-3">
          バックアップから復元したことを確認してください。確認できないまま続けると、漏えいした古い鍵が使われるおそれがあります。
        </Alert>
        <fieldset disabled={busy} className="contents">
          <label htmlFor={checkId} className="flex cursor-pointer items-center gap-4 py-2 pl-[11px] text-body-large">
            <Checkbox
              id={checkId}
              checked={confirmed}
              disabled={busy}
              onCheckedChange={(checked) => {
                if (!busy) setConfirmed(checked);
              }}
            />
            バックアップから復元したことを確認した
          </label>
          <input type="email" name="username" autoComplete="username" value={email} readOnly hidden />
          <PasswordInput label="マスターパスワード" value={password} onChange={setPassword} autoComplete="current-password" />
          {!keySaved && <SecretKeyInput value={secretKey} onChange={setSecretKey} />}
        </fieldset>
        {(keyError ?? error) && <ErrorMessage>{keyError ?? error}</ErrorMessage>}
        <div className="mt-2 flex flex-col gap-4">
          <Button type="submit" className="w-full" disabled={busy || !confirmed}>
            {busy ? "確認中…" : "復元を確認"}
          </Button>
          <div className="flex flex-wrap justify-center gap-2">
            {keySaved && (
              <Button type="button" variant="text" disabled={busy} onClick={() => setManualKey(true)}>
                Secret Key を入力
              </Button>
            )}
            <Button type="button" variant="text" disabled={busy} onClick={onCancel}>
              キャンセル
            </Button>
          </div>
        </div>
      </form>
    </AuthLayout>
  );
}
