import { useEffect, useId, useMemo, useState } from "react";
import { Button, buttonVariants } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { ApiClient } from "../api/client";
import { checkSignupsOpen, isInviteRequired, isRegistrationClosed } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle, OrDivider } from "./AuthScreen";

/**
 * マスターパスワードを忘れたときの画面（ADR 0016 の 4-1・4-2）。ログインしていなくても開ける。
 * 復旧キーでの再設定、緊急キットでのログイン、アカウントの作り直しを並べる。登録を閉じたサーバでは、
 * 作り直せないこと、招待制のサーバでは新しい招待コードが要ることを 1 行で出す（`registration-params` で見る）。
 */
export function ForgotPassword({ api: given, onRecover }: { api?: ApiClient; onRecover?: () => void }) {
  const api = useMemo(() => given ?? new ApiClient(), [given]);
  const titleId = useId();
  const kitId = useId();
  const kitRequirementsId = useId();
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

  const actionClass = "h-auto min-h-10 w-full whitespace-normal py-2 text-center";

  return (
    <AuthLayout
      below={
        <a href="/" className="inline-flex min-h-10 items-center px-3 py-2 text-center text-label-large text-primary">
          ログインに戻る
        </a>
      }
    >
      <section aria-labelledby={titleId}>
        <FormTitle id={titleId}>
          <span className="inline-block max-w-full">マスターパスワードを</span><wbr /><span className="inline-block max-w-full">忘れた場合</span>
        </FormTitle>
        <div className="flex flex-col gap-4">
          {onRecover && (
            <>
              <Button type="button" variant="filled" className={actionClass} onClick={onRecover}>
                復旧キーを使用
              </Button>
              <OrDivider />
            </>
          )}
          <section aria-labelledby={kitId} className="flex flex-col gap-3">
            <h2 id={kitId} className="text-title-medium">緊急キット</h2>
            <div id={kitRequirementsId} className="space-y-2 text-body-small text-on-surface-variant">
              <p>記入したマスターパスワードと Secret Key</p>
              <dl>
                <dt>パスキー登録済みの場合</dt>
                <dd>パスキーまたは未使用の復旧コード</dd>
              </dl>
            </div>
            <a href="/" aria-describedby={kitRequirementsId} className={cn(buttonVariants({ variant: "outlined" }), actionClass)}>
              緊急キットでログイン
            </a>
          </section>
        </div>
        <section aria-labelledby={recreateId} className="mt-6 flex flex-col gap-3 border-t border-outline-variant pt-5">
          <h2 id={recreateId} className="text-title-medium">
            アカウントを作り直す<wbr /><span className="inline-block max-w-full">（すべてのデータを削除）</span>
          </h2>
          {signups === "closed" && <ErrorMessage>このサーバは登録を受け付けていません</ErrorMessage>}
          {signups === "invite" && <ErrorMessage>新しい招待コードが必要です</ErrorMessage>}
          <code className="rounded-md bg-surface-container-highest px-4 py-3 font-mono text-body-small wrap-anywhere">
            serk-server account delete --email <span className="inline-block max-w-full">&lt;メールアドレス&gt;</span>
          </code>
        </section>
      </section>
    </AuthLayout>
  );
}
