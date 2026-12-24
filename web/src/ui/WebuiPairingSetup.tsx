import { useCallback, useEffect, useId, useRef, useState } from "react";
import { Button } from "@/components/m3e/button";
import { ApiClient } from "../api/client";
import { ExtensionHostPermissionError, webuiPairingTransport } from "../lib/creatorCheckpointTransfer";
import { fromBase64Url } from "../lib/encoding";
import { codeOptions, formattedCode } from "../lib/pairingCode";
import { PasskeyCancelledError } from "../lib/webauthn";
import { UserError, VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Phase = "unlocking" | "locked" | "ready" | "pairing" | "done" | "cancelled" | "failed";

/**
 * ペアリングの画面（#277）。`#pair=<要求の ID>&service=<B>` で開く。解錠してから、［登録を開始］で
 * サービスの要求を始め、Windows の承認の画面と同じコードを 3 つの候補から選ばせる。
 * 正しいコードを選び、かつ登録確認（receipt）を確かめられたときだけ、ペアリング鍵を保存する。
 */
export function WebuiPairingSetup({ requestId, servicePublic, replace }: {
  requestId: string; servicePublic: string; replace: boolean;
}) {
  const title = useId();
  const [api] = useState(() => new ApiClient());
  const [session, setSession] = useState<VaultSession | null>(null);
  const [phase, setPhase] = useState<Phase>("unlocking");
  const [error, setError] = useState<string | null>(null);
  const [options, setOptions] = useState<string[]>([]);
  const [code, setCode] = useState<string | null>(null);
  const [chosen, setChosen] = useState<boolean | null>(null);
  const [receipt, setReceipt] = useState<string | null>(null);
  const [sealed, setSealed] = useState<string | null>(null);
  const [transport] = useState(() => webuiPairingTransport());
  /** 要求を始めた（取り消しを送る意味がある）。 */
  const begun = useRef(false);
  /** 終わった（保存した・取りやめた・失敗した）。遅れて届いた返事は捨てる。 */
  const finished = useRef(false);
  /** 保存は 1 回だけ。 */
  const saved = useRef(false);

  const unlock = useCallback(async () => {
    try {
      const next = await VaultSession.loginWithPasskey(api, async () => {
        throw new UserError("このブラウザでパスキーのロック解除を設定してください。");
      });
      setSession(next);
      setPhase("ready");
    } catch (err) {
      if (!(err instanceof PasskeyCancelledError)) {
        setError(err instanceof Error ? err.message : "ロックを解除できませんでした。");
      }
      setPhase("locked");
    }
  }, [api]);

  /** 解錠をやり直す（画面のボタンから）。 */
  const retry = () => {
    setPhase("unlocking");
    setError(null);
    void unlock();
  };

  /** 最初の解錠を始めた（StrictMode で 2 回呼ばれても 1 回にする）。 */
  const started = useRef(false);

  useEffect(() => {
    if (!started.current) {
      started.current = true;
      void unlock();
    }
  }, [unlock]);

  const stop = useCallback((kind: "cancelled" | "failed", message: string) => {
    if (finished.current) return;
    finished.current = true;
    session?.clearWebuiPairing();
    if (begun.current) void transport.cancel(requestId).catch(() => undefined);
    setOptions([]);
    setCode(null);
    setSealed(null);
    setPhase(kind);
    setError(message);
  }, [session, transport, requestId]);

  const fail = useCallback((err: unknown) => {
    if (err instanceof ExtensionHostPermissionError) {
      // 許可が無いだけなので、途中の状態を捨てて、開始の前に戻す（許可してからやり直せる）。
      session?.clearWebuiPairing();
      // サービスの側に途中の登録が残っていれば取り消す（許可が無ければ届かないだけ）。
      if (begun.current) void transport.cancel(requestId).catch(() => undefined);
      begun.current = false;
      setOptions([]);
      setCode(null);
      setSealed(null);
      setPhase("ready");
      setError("Chrome 拡張機能のアイコンを開き、ログイン画面で［このサーバを許可］を押してください。");
      return;
    }
    const detail = err instanceof Error ? err.message : "";
    stop("failed", `登録できませんでした。もう一度 AI エージェントに頼んでください。${detail ? `（${detail}）` : ""}`);
  }, [session, stop, transport, requestId]);

  // ロックされたら、途中の状態を捨てて終わる。
  useEffect(() => {
    if (!session) return;
    return session.subscribe(() => {
      if (session.getSnapshot().locked) {
        stop("failed", "登録できませんでした。ロックされました。もう一度 AI エージェントに頼んでください。");
      }
    });
  }, [session, stop]);

  // ページを離れたら、途中の状態を捨てる（取り消しも送っておく）。
  useEffect(() => {
    if (!session) return;
    const leave = () => {
      session.clearWebuiPairing();
      if (begun.current && !finished.current) void transport.cancel(requestId).catch(() => undefined);
    };
    window.addEventListener("pagehide", leave);
    return () => {
      window.removeEventListener("pagehide", leave);
      leave();
    };
  }, [session, transport, requestId]);

  // 正しいコードを選び、登録確認（receipt）も確かめられたときだけ保存する（届く順は問わない）。
  useEffect(() => {
    if (!session || chosen !== true || receipt === null || sealed === null || saved.current || finished.current) return;
    saved.current = true;
    void session.saveLocalPairing(sealed, receipt).then(
      () => {
        finished.current = true;
        setPhase("done");
      },
      fail,
    );
  }, [chosen, receipt, sealed, session, fail]);

  const start = async () => {
    if (!session || phase !== "ready") return;
    setPhase("pairing");
    setError(null);
    try {
      begun.current = true;
      const commitment = await session.beginWebuiPairing(requestId, fromBase64Url(servicePublic), replace);
      if (finished.current) return;
      const reply = await transport.commit(requestId, commitment);
      if (finished.current) return;
      const responded = await session.respondWebuiPairing(reply);
      if (finished.current) return;
      setCode(responded.code);
      setSealed(responded.sealed);
      setOptions(codeOptions(responded.code));
      void transport
        .reveal(requestId, responded.browserPublic, responded.browserRandom)
        .then((result) => {
          if (!finished.current) setReceipt(result.receipt);
        })
        .catch(fail);
    } catch (err) {
      fail(err);
    }
  };

  // receipt が届いたあとは、Windows の画面は閉じていて、サービスの側は登録済み（`--replace` でやり直す）。
  const abort = () => {
    stop(
      "cancelled",
      receipt === null
        ? "登録を中止しました。Windows の画面で［拒否］を選択してください。"
        : "登録を中止しました。AI エージェントに登録の更新を頼んでください。",
    );
  };

  const choose = (option: string) => {
    if (chosen !== null || finished.current) return;
    if (option === code) {
      setChosen(true);
    } else {
      setChosen(false);
      abort();
    }
  };

  const noSameCode = () => {
    if (chosen !== null || finished.current) return;
    setChosen(false);
    abort();
  };

  const cancel = () => {
    if (phase === "pairing") {
      abort();
    } else if (!finished.current) {
      finished.current = true;
      setPhase("cancelled");
      setError("登録を中止しました。");
    }
  };

  return (
    <AuthLayout>
      <section aria-labelledby={title} className="flex flex-col gap-4">
        <FormTitle id={title} source="CLI">
          {replace ? "Windows サービスの登録を更新" : "Windows サービスの登録"}
        </FormTitle>
        {phase === "done" ? (
          <p role="status">登録しました。</p>
        ) : phase === "pairing" || phase === "cancelled" || phase === "failed" ? (
          <>
            {code !== null && chosen === null && (
              <>
                <p>Windows の画面と同じコードを選択</p>
                <div role="group" aria-label="確認コードの候補" className="flex flex-wrap gap-2">
                  {options.map((option) => (
                    <Button key={option} type="button" variant="outlined" onClick={() => choose(option)}>
                      {formattedCode(option)}
                    </Button>
                  ))}
                </div>
                <Button type="button" variant="ghost" onClick={noSameCode}>同じコードがない</Button>
              </>
            )}
            {chosen === null && phase === "pairing" && (
              <Button type="button" variant="ghost" onClick={cancel}>キャンセル</Button>
            )}
            {chosen === true && receipt === null && <p role="status">Windows で承認してください</p>}
            {chosen === null && receipt !== null && <p role="status">同じコードを選択してください</p>}
            {chosen === true && receipt !== null && <p role="status">登録を保存しています…</p>}
          </>
        ) : phase === "ready" || phase === "locked" || phase === "unlocking" ? (
          <>
            {session && <p>{session.email}</p>}
            {phase === "unlocking" && <p role="status">ロックを解除しています…</p>}
            {phase === "locked" && <Button type="button" onClick={retry}>パスキーで再試行</Button>}
            {phase === "ready" && (
              <Button type="button" onClick={() => void start()}>
                {replace ? "更新を開始" : "登録を開始"}
              </Button>
            )}
            {phase !== "unlocking" && <Button type="button" variant="ghost" onClick={cancel}>キャンセル</Button>}
          </>
        ) : null}
        {error && <ErrorMessage>{error}</ErrorMessage>}
      </section>
    </AuthLayout>
  );
}
