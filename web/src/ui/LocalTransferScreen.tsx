import { useState } from "react";
import { Button } from "@/components/m3e/button";
import type { VaultSession } from "../vault/session";
import type { LocalTransferOffer } from "../vault/localTransfer";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Received = { offer: LocalTransferOffer; vaultName: string; extension: boolean | null };

export function LocalTransferScreen({ session, requestId, onClose }: { session: VaultSession; requestId: string; onClose: () => void }) {
  const [request, setRequest] = useState<Received | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      setRequest(await session.localVaultOffer(requestId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  const finish = async () => {
    if (!request) return;
    setBusy(true);
    setError(null);
    try {
      await session.submitLocalVault(request.offer);
      setDone(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <section className="flex flex-col gap-4" aria-labelledby="local-transfer-title">
        <FormTitle id="local-transfer-title">Vault の鍵を預ける</FormTitle>
        {done ? (
          <div role="status">Windows Hello で鍵の預託を承認してください。</div>
        ) : request ? (
          <>
            <p><strong>{request.vaultName}</strong></p>
            {request.extension !== null && (
              <p>ブラウザ拡張：{request.extension ? "使用できます" : "使用できません"}</p>
            )}
            <Button type="button" disabled={busy} onClick={() => void finish()}>鍵を預ける</Button>
          </>
        ) : (
          <Button type="button" disabled={busy} onClick={() => void start()}>預託する Vault を確認</Button>
        )}
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <Button type="button" variant="ghost" onClick={onClose}>{done ? "Vault に戻る" : "キャンセル"}</Button>
      </section>
    </AuthLayout>
  );
}
