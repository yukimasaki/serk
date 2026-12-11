import { useEffect, useId, useMemo, useState } from "react";
import { Button } from "@/components/m3e/button";
import { ApiClient } from "../api/client";
import { checkSignupsOpen, isInviteRequired, isRegistrationClosed } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

/**
 * マスターパスワードを忘れたときの画面（ADR 0016 の 4-1・4-2）。ログインしていなくても開ける。
 * 利用者が取れる道（緊急キットでログインする、アカウントを作り直す）だけを並べる。登録を閉じたサーバでは、
 * 作り直せないこと、招待制のサーバでは新しい招待コードが要ることを 1 行で出す（`registration-params` で見る）。
 */
export function ForgotPassword({ api: given, onRecover }: { api?: ApiClient; onRecover?: () => void }) {
  const api = useMemo(() => given ?? new ApiClient(), [given]);
  const titleId = useId();
  const kitId = useId();
  const recreateId = useId();
  /** 作り直すのに要るもの（登録を閉じている・招待制）。 */
  const [signups, setSignups] = useState<"open" | "closed" | "invite">("open");
  useEffect(() => {
    const controller = new AbortController();
    checkSignupsOpen(api, { signal: controller.signal }).then(
      () => undefined,
      (err: unknown) => {
        if (controller.signal.aborted) return;
        if (isRegistrationClosed(err)) setSignups("closed");
        else if (isInviteRequired(err)) setSignups("invite");
      },
    );
    return () => controller.abort();
  }, [api]);

  return (
    <AuthLayout>
      <section aria-labelledby={titleId} className="flex flex-col gap-6">
        <h1 id={titleId} className="sr-only">
          マスターパスワードを忘れた場合
        </h1>
        {onRecover && (
          <section className="flex flex-col gap-4">
            <FormTitle id={titleId + "-recover"}>マスターパスワードを忘れた場合</FormTitle>
            <Button type="button" className="w-full" onClick={onRecover}>復旧キーを使用</Button>
          </section>
        )}
        <section aria-labelledby={kitId} className="flex flex-col gap-4">
          <FormTitle id={kitId}>緊急キットでログイン</FormTitle>
          <Button type="button" variant={onRecover ? "tonal" : "filled"} className="w-full" onClick={() => window.location.assign("/")}>
            ログインに戻る
          </Button>
        </section>
        <section aria-labelledby={recreateId} className="flex flex-col gap-3">
          <h2 id={recreateId} className="text-title-medium">
            アカウントを作り直す（すべてのデータを削除）
          </h2>
          {signups === "closed" && <ErrorMessage>このサーバは登録を受け付けていません</ErrorMessage>}
          {signups === "invite" && <ErrorMessage>新しい招待コードが必要です</ErrorMessage>}
          <code className="rounded-md bg-surface-container-highest px-4 py-3 font-mono text-body-small break-all">
            serk-server account delete --email &lt;メールアドレス&gt;
          </code>
        </section>
      </section>
    </AuthLayout>
  );
}
