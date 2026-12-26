import { useState } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import type { VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Draft = { code: string; sealed: string };

export function LocalPairingScreen({ session, onClose, replace }: {
  session: VaultSession; onClose: () => void; replace: boolean;
}) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [receipt, setReceipt] = useState("");

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      setDraft(await session.prepareLocalPairing(replace));
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  const finish = async () => {
    if (!draft) return;
    setError(null);
    setBusy(true);
    try {
      await session.saveLocalPairing(draft.sealed, receipt);
      setDraft(null);
      setReceipt("");
      setDone(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "登録できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <section className="flex flex-col gap-4" aria-labelledby="local-pairing-title">
        <FormTitle id="local-pairing-title" source="CLI">{replace ? "Windows サービスの登録を更新" : "Windows サービスの登録"}</FormTitle>
        {done ? <div role="status">登録しました。</div> : draft ? (
          <>
            <label htmlFor="pairing-code">ペアリングコード</label>
            <output id="pairing-code" className="rounded-sm bg-surface-container-high px-4 py-3 font-mono break-all" aria-label="ペアリングコード">{draft.code}</output>
            <p><code>{replace ? "serk agent pair-web --replace" : "serk agent pair-web"}</code> にペアリングコードを入力し、Windows Hello で承認してください。</p>
            <TextField label="登録確認コード" className="font-mono" value={receipt} maxLength={43}
              autoComplete="off" spellCheck={false} onChange={(event) => setReceipt(event.target.value)} />
            <Button type="button" disabled={busy || receipt.length !== 43} onClick={() => void finish()}>登録を保存</Button>
          </>
        ) : (
          <Button type="button" disabled={busy} onClick={() => void start()}>ペアリングコードを生成</Button>
        )}
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <Button type="button" variant="ghost" onClick={onClose}>{done ? "Vault に戻る" : "キャンセル"}</Button>
      </section>
    </AuthLayout>
  );
}
