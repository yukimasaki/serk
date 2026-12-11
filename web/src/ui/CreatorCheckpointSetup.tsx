import { useId, useState } from "react";
import { Button } from "@/components/m3e/button";
import { ApiClient } from "../api/client";
import { PasskeyCancelledError } from "../lib/webauthn";
import { UserError, VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

export function CreatorCheckpointSetup({ requestId }: { requestId: string | null }) {
  const title = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const register = async (id: string) => {
    setBusy(true);
    setError(null);
    let session: VaultSession | null = null;
    try {
      session = await VaultSession.loginWithPasskey(new ApiClient(), async () => {
        throw new UserError("このブラウザでパスキーによる解錠を設定してください。");
      });
      await session.sendCreatorCheckpoint(id);
      setDone(true);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) {
        setError(err instanceof Error ? err.message : "署名鍵の確認値を登録できませんでした。");
      }
    } finally {
      setBusy(false);
      await session?.logout();
    }
  };

  return (
    <AuthLayout>
      <section aria-labelledby={title} className="flex flex-col gap-4">
        <FormTitle id={title}>署名鍵の確認値を登録</FormTitle>
        {done ? <p role="status">登録しました。</p> :
          requestId && /^[A-Za-z0-9_-]{22}$/.test(requestId) ? (
            <>
              {error && <ErrorMessage>{error}</ErrorMessage>}
              <Button disabled={busy} onClick={() => void register(requestId)}>
                {busy ? "確認中…" : "パスキーで続行"}
              </Button>
            </>
          ) : <ErrorMessage>確認値の登録要求がありません。</ErrorMessage>}
      </section>
    </AuthLayout>
  );
}
