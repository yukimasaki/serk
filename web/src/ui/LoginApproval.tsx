import { useId, useMemo, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { ApiClient, ApiError, type ApprovalLookup } from "../api/client";
import { normalizeDeviceName } from "../lib/deviceName";
import { formatTime } from "../lib/format";
import { PasskeyCancelledError, PasskeyUnsupportedError, getPasskey, type ServerRequestOptions } from "../lib/webauthn";
import { describeAuthError } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Step =
  | { kind: "code" }
  | { kind: "confirm"; lookup: ApprovalLookup; options: ServerRequestOptions | null }
  | { kind: "approved" }
  | { kind: "denied" };

/**
 * CLI と拡張のログインを、パスキーで承認する画面（ADR 0015 の 3-2）。ログインしていなくても開ける。
 * コードで照会し、端末の名前と時刻を出してから、パスキーで承認するか拒否する。
 */
export function LoginApproval({
  api: given, initialCode = "", cli = false,
}: { api?: ApiClient; initialCode?: string; cli?: boolean }) {
  const api = useMemo(() => given ?? new ApiClient(), [given]);
  const [code, setCode] = useState(initialCode);
  const [confirmedCode, setConfirmedCode] = useState("");
  const [confirmedName, setConfirmedName] = useState("");
  const [step, setStep] = useState<Step>({ kind: "code" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();

  const lookup = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const found = await (cli ? api.cliApprovalLookup(code.trim()) : api.approvalLookup(code.trim()));
      setConfirmedCode("");
      setConfirmedName("");
      setStep({ kind: "confirm", lookup: found, options: found.options });
    } catch (err) {
      setError(describeAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  if (step.kind === "approved" || step.kind === "denied") {
    return (
      <AuthLayout>
        <div className="flex flex-col gap-4" role="status" aria-labelledby={titleId}>
          <FormTitle id={titleId}>{step.kind === "approved" ? "承認しました" : "拒否しました"}</FormTitle>
        </div>
      </AuthLayout>
    );
  }

  if (step.kind === "code") {
    return (
      <AuthLayout>
        <form className="flex flex-col gap-4" onSubmit={lookup} aria-labelledby={titleId}>
          <FormTitle id={titleId}>ログインの承認</FormTitle>
          <TextField
            label="コード"
            required
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX"
            className="font-mono"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" className="mt-2 w-full" disabled={busy}>
            {busy ? "確認中…" : "次へ"}
          </Button>
        </form>
      </AuthLayout>
    );
  }

  const { lookup: found } = step;
  const comparableCode = (value: string) => value.toUpperCase().replace(/[ -]/g, "")
    .replaceAll("O", "0").replace(/[IL]/g, "1");
  const codeMatches = confirmedCode.trim() !== "" && comparableCode(confirmedCode) === comparableCode(code);
  const canApprove = !cli || (confirmedName.trim() === found.device_name && codeMatches);
  const approve = async () => {
    if (!canApprove) return;
    setBusy(true);
    setError(null);
    try {
      // 前の確かめに失敗していたら、同じ操作用のトークンで challenge を取り直す。
      const options = step.options ?? (await (cli
        ? api.cliApprovalOptions(found.approval_token)
        : api.approvalOptions(found.approval_token)));
      setStep({ ...step, options });
      const credential = await getPasskey(options);
      setStep({ ...step, options: null });
      if (cli) {
        await api.approveCli(found.approval_token, credential, {
          user_code: confirmedCode,
          confirmed_device_name: confirmedName.trim(),
        });
      } else {
        await api.approve(found.approval_token, credential);
      }
      setStep({ kind: "approved" });
    } catch (err) {
      if (expired(err)) restart();
      else if (err instanceof ApiError && err.code === "cli_approval_confirmation_mismatch") {
        setError("端末名とコードが一致するか確認してください。");
      } else if (cli && (err instanceof PasskeyCancelledError || err instanceof PasskeyUnsupportedError)) {
        setError("パスキーが表示されない場合は、CLI でパスワードを使ってログインしてください。");
      } else if (cli && err instanceof ApiError && err.status === 401) {
        setError("パスキーを確認できませんでした。CLI でパスワードを使ってログインしてください。");
      } else if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
    } finally {
      setBusy(false);
    }
  };
  /** 保留中のログインが切れた・消えた・承認済みになった。コードの入力に戻す。 */
  const expired = (err: unknown) =>
    err instanceof ApiError && (err.status === 404 || err.status === 410 || err.code === "login_not_pending");
  const restart = () => {
    setStep({ kind: "code" });
    setError("ログインの有効期限が切れました。端末でもう一度ログインしてください。");
  };
  const deny = async () => {
    setBusy(true);
    setError(null);
    try {
      if (cli) await api.denyCli(found.approval_token);
      else await api.deny(found.approval_token);
      setStep({ kind: "denied" });
    } catch (err) {
      if (expired(err)) restart();
      else setError(describeAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthLayout>
      <div className="flex flex-col gap-4" role="group" aria-labelledby={titleId}>
        <FormTitle id={titleId}>ログインの承認</FormTitle>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-body-large">
          <dt className="text-on-surface-variant">{cli ? "要求元の端末名（申告）" : "端末"}</dt>
          <dd className="min-w-0 break-words">{normalizeDeviceName(found.device_name)}</dd>
          <dt className="text-on-surface-variant">開始</dt>
          <dd>{formatTime(found.created_at)}</dd>
          {!cli && <>
            <dt className="col-span-2 text-on-surface-variant">端末に表示されたコード</dt>
            <dd className="col-span-2 font-mono text-headline-small">{code.trim().toUpperCase()}</dd>
          </>}
        </dl>
        {cli && <>
          <TextField
            label="CLI に表示された端末名"
            autoComplete="off"
            spellCheck={false}
            value={confirmedName}
            disabled={busy}
            onChange={(event) => setConfirmedName(event.target.value)}
          />
          <TextField
            label="CLI に表示されたコード"
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX"
            value={confirmedCode}
            disabled={busy}
            onChange={(event) => setConfirmedCode(event.target.value)}
          />
        </>}
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <div className="mt-2 flex flex-col gap-3">
          <Button className="w-full" disabled={busy || !canApprove} onClick={approve}>
            {busy ? "確認中…" : "パスキーで承認"}
          </Button>
          <Button variant="outlined" className="w-full" disabled={busy} onClick={deny}>
            拒否
          </Button>
        </div>
      </div>
    </AuthLayout>
  );
}
