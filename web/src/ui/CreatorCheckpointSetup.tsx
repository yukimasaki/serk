import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/m3e/button";
import { ApiClient } from "../api/client";
import { localCheckpointTransport } from "../lib/creatorCheckpointTransfer";
import { PasskeyCancelledError } from "../lib/webauthn";
import { UserError, VaultSession } from "../vault/session";
import { AuthLayout, AuthPurposeProvider, AuthScreen, ErrorMessage, FormTitle } from "./AuthScreen";

export function CreatorCheckpointSetup({
  requestId, registration = false,
}: { requestId: string | null; registration?: boolean }) {
  const title = useId();
  const validRequest = requestId && /^[A-Za-z0-9_-]{22}$/.test(requestId) ? requestId : null;
  const started = useRef<string | null>(null);
  const [busy, setBusy] = useState(validRequest !== null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);
  const [passwordLogin, setPasswordLogin] = useState(false);
  const [api] = useState(() => new ApiClient());

  const register = useCallback(async (id: string, authenticated?: VaultSession) => {
    setBusy(true);
    setError(null);
    let session: VaultSession | null = authenticated ?? null;
    try {
      const offer = await localCheckpointTransport(registration).offer(id);
      session ??= await VaultSession.loginWithPasskey(api, async () => {
        throw new UserError("このブラウザでパスキーのロック解除を設定してください。");
      });
      if (registration) await session.registerLocalCreator(offer);
      else await session.sendCreatorCheckpoint(offer);
      setDone(true);
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) {
        setError(err instanceof Error ? err.message : "署名鍵のチェックポイントを登録できませんでした。");
      }
    } finally {
      try {
        await session?.logout();
      } finally {
        setBusy(false);
      }
    }
  }, [api, registration]);

  useEffect(() => {
    if (validRequest && started.current !== validRequest) {
      started.current = validRequest;
      void register(validRequest);
    }
  }, [validRequest, register]);

  if (passwordLogin && validRequest) {
    return (
      <AuthPurposeProvider value={{ source: "CLI", title: "Vault 作成用の公開鍵を登録" }}>
        <AuthScreen api={api} notice={null} creatorRegistration onLogin={(session) => {
          setPasswordLogin(false);
          void register(validRequest, session);
        }} />
      </AuthPurposeProvider>
    );
  }

  return (
    <AuthLayout>
      <section aria-labelledby={title} className="flex flex-col gap-4">
        <FormTitle id={title} source="CLI">{registration ? "Vault 作成用の公開鍵を登録" : "署名鍵のチェックポイントを登録"}</FormTitle>
        {done ? <p role="status">登録しました。</p> :
          validRequest ? (
            <>
              {error && <ErrorMessage>{error}</ErrorMessage>}
              {busy ? <p role="status">確認中…</p> :
                <>
                  <Button onClick={() => void register(validRequest)}>パスキーで再試行</Button>
                  {registration && <Button variant="outlined" onClick={() => setPasswordLogin(true)}>別の方法でログイン</Button>}
                </>}
            </>
          ) : <ErrorMessage>チェックポイントの登録要求がありません。</ErrorMessage>}
      </section>
    </AuthLayout>
  );
}
