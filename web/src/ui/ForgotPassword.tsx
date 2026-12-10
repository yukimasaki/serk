import { useEffect, useId, useMemo, useState } from "react";
import { ApiClient } from "../api/client";
import { checkSignupsOpen, isRegistrationClosed } from "../vault/session";
import { AuthLayout, FormTitle } from "./AuthScreen";

/**
 * マスターパスワードを忘れたときの画面（ADR 0016 の 4-1・4-2）。ログインしていなくても開ける。
 *
 * serk もサーバの管理者もパスワードを戻せないので、取り戻せる場合と、アカウントを削除して作り直す道を
 * 並べる。登録を閉じたサーバでは、作り直せないことも出す（`registration-params` で見る）。
 */
export function ForgotPassword({ api: given }: { api?: ApiClient }) {
  const api = useMemo(() => given ?? new ApiClient(), [given]);
  const titleId = useId();
  const [closed, setClosed] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    checkSignupsOpen(api, { signal: controller.signal }).then(
      () => undefined,
      (err: unknown) => {
        if (!controller.signal.aborted && isRegistrationClosed(err)) setClosed(true);
      },
    );
    return () => controller.abort();
  }, [api]);

  return (
    <AuthLayout>
      <section aria-labelledby={titleId} className="flex flex-col gap-4">
        <FormTitle id={titleId}>マスターパスワードを忘れた場合</FormTitle>
        <ul className="flex list-disc flex-col gap-3 pl-5 text-body-medium">
          <li>serk もサーバの管理者も、マスターパスワードを戻せません。</li>
          <li>緊急キットにマスターパスワードを書いていれば、それと Secret Key でログインできます。</li>
          <li>パスキーを登録したアカウントは、パスキーか未使用の復旧コードも要ります。</li>
          <li>
            どれも無ければ、管理者にアカウントの削除を頼み、作り直します。すべての Vault・アイテム・履歴は消えます。
          </li>
          <li>ロックしていない端末があれば、削除の前に、そこで要るアイテムを控えてください。</li>
          {closed && <li>このサーバは登録を閉じているので、このままでは作り直せません。</li>}
        </ul>
        <p className="text-body-small text-on-surface-variant">
          管理者の削除：<code className="font-mono break-all">serk-server account delete --email &lt;メールアドレス&gt;</code>
        </p>
        <a href="/" className="self-center px-3 py-2 text-label-large text-primary">
          ログインに戻る
        </a>
      </section>
    </AuthLayout>
  );
}
