import { useState } from "react";
import { Button } from "@/components/m3e/button";
import type { VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Draft = { code: string; sealed: string };

export function LocalPairingScreen({ session }: { session: VaultSession }) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      setDraft(await session.prepareLocalPairing());
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  const finish = () => {
    if (!draft) return;
    setError(null);
    try {
      session.saveLocalPairing(draft.sealed);
      setDraft(null);
      setDone(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    }
  };

  return (
    <AuthLayout>
      <section className="flex flex-col gap-4" aria-labelledby="local-pairing-title">
        <FormTitle id="local-pairing-title">Windows サービスの登録</FormTitle>
        {done ? <div role="status">登録しました。</div> : draft ? (
          <>
            <label htmlFor="pairing-code">ペアリングコード</label>
            <output id="pairing-code" className="break-all font-mono" aria-label="ペアリングコード">{draft.code}</output>
            <p><code>serk agent pair-web</code> に入力し、Windows Hello で承認したあとに保存してください。</p>
            <Button type="button" onClick={finish}>登録を保存</Button>
          </>
        ) : (
          <Button type="button" disabled={busy} onClick={() => void start()}>ペアリングコードを生成</Button>
        )}
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <a href="/" className="text-primary underline">{done ? "Vault に戻る" : "キャンセル"}</a>
      </section>
    </AuthLayout>
  );
}
