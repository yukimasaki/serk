import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/m3e/button";
import { ApiClient } from "../api/client";
import { localCheckpointTransport } from "../lib/creatorCheckpointTransfer";
import { PasskeyCancelledError } from "../lib/webauthn";
import { UserError, VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

export function CreatorCheckpointSetup({ requestId }: { requestId: string | null }) {
  const title = useId();
  const validRequest = requestId && /^[A-Za-z0-9_-]{22}$/.test(requestId) ? requestId : null;
  const started = useRef<string | null>(null);
  const [busy, setBusy] = useState(validRequest !== null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  const register = useCallback(async (id: string) => {
    setBusy(true);
    setError(null);
    let session: VaultSession | null = null;
    try {
      const offer = await localCheckpointTransport().offer(id);
      session = await VaultSession.loginWithPasskey(new ApiClient(), async () => {
        throw new UserError("このブラウザでパスキーによる解錠を設定してください。");
      });
      await session.sendCreatorCheckpoint(offer);
      setDone(true);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) {
        setError(err instanceof Error ? err.message : "署名鍵の確認値を登録できませんでした。");
      }
    } finally {
      setBusy(false);
      await session?.logout();
    }
  }, []);

  useEffect(() => {
    if (validRequest && started.current !== validRequest) {
      started.current = validRequest;
      void register(validRequest);
    }
  }, [validRequest, register]);

  return (
    <AuthLayout>
      <section aria-labelledby={title} className="flex flex-col gap-4">
        <FormTitle id={title}>署名鍵の確認値を登録</FormTitle>
        {done ? <p role="status">登録しました。</p> :
          validRequest ? (
            <>
              {error && <ErrorMessage>{error}</ErrorMessage>}
              {busy ? <p role="status">確認中…</p> :
                <Button onClick={() => void register(validRequest)}>パスキーで再試行</Button>}
            </>
          ) : <ErrorMessage>確認値の登録要求がありません。</ErrorMessage>}
      </section>
    </AuthLayout>
  );
}
