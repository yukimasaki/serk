import { useCallback, useEffect, useRef, useState } from "react";
import { Button } from "@/components/m3e/button";
import { VaultDock, VaultId } from "../brand";
import type { LocalTransferOffer } from "../vault/localTransfer";
import type { VaultSession } from "../vault/session";
import { ErrorMessage } from "./AuthScreen";
import { DEPOSIT_TITLE } from "./depositTitle";

type Received = { offer: LocalTransferOffer; vaultId: string; vaultName: string; extension: boolean | null };

/**
 * CLI から開いて、Vault の鍵をこの PC の Windows サービスに保存する画面（ADR 0021）。開いたら要求を読み、
 * 対象の Vault の名前と ID を出す。鍵は、［保存］を押すまで送らない。
 */
export function LocalTransferScreen({
  session,
  requestId,
  onClose,
}: {
  session: VaultSession;
  requestId: string;
  onClose: () => void;
}) {
  const [request, setRequest] = useState<Received | null>(null);
  const [busy, setBusy] = useState(true);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      setRequest(await session.localVaultOffer(requestId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "要求を読み込めませんでした。");
    } finally {
      setBusy(false);
    }
  }, [session, requestId]);

  // StrictMode で 2 回呼ばれても、読み込みは 1 回にする
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void load();
  }, [load]);

  const retry = () => {
    setBusy(true);
    setError(null);
    void load();
  };

  const save = async () => {
    if (!request) return;
    setBusy(true);
    setError(null);
    try {
      await session.submitLocalVault(request.offer);
      setDone(true);
    } catch (e) {
      setError(e instanceof Error ? e.message : "鍵を保存できませんでした。");
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="deposit-page">
      <div className="deposit-dock">
        {/* Windows Hello の承認の結果はここに届かないので、送ったあとも溝に収めない（収まった形は「使える」を表す） */}
        {request && <VaultDock vaultId={request.vaultId} size={300} state="raised" />}
      </div>
      <section className="min-w-0" aria-labelledby="local-transfer-title">
        <h1 id="local-transfer-title" className="text-[44px] leading-[1.25] font-bold max-[940px]:text-[32px]">
          {DEPOSIT_TITLE}
        </h1>
        {request ? (
          <>
            <p className="mt-8 text-[25px] leading-[1.4] font-bold [overflow-wrap:anywhere]">{request.vaultName}</p>
            <VaultId vaultId={request.vaultId} className="mt-1" />
            {request.extension !== null && (
              <p className="mt-3 text-[14px] text-on-surface-variant">
                拡張機能：{request.extension ? "使用できます" : "使用できません"}
              </p>
            )}
          </>
        ) : (
          busy && (
            <p role="status" className="mt-8 text-on-surface-variant">
              読み込み中…
            </p>
          )
        )}
        {done && (
          <p role="status" className="mt-6 text-[16px] font-bold">
            Windows Hello で承認してください
          </p>
        )}
        {error && (
          <div className="mt-6 max-w-[416px]">
            <ErrorMessage>{error}</ErrorMessage>
          </div>
        )}
        <div className="deposit-actions">
          {!done &&
            (request ? (
              <Button type="button" disabled={busy} onClick={() => void save()}>
                {busy ? "送信中…" : "保存"}
              </Button>
            ) : (
              error && (
                <Button type="button" onClick={retry}>
                  再試行
                </Button>
              )
            ))}
          <Button type="button" variant="outlined" onClick={onClose}>
            {done ? "Vault に戻る" : "キャンセル"}
          </Button>
        </div>
      </section>
    </main>
  );
}
