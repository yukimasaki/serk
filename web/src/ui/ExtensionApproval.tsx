import { useId, useMemo, useState, type FormEvent } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { ApiClient, ApiError, type ExtensionApprovalLookup } from "../api/client";
import { normalizeDeviceName } from "../lib/deviceName";
import { formatTime } from "../lib/format";
import { PasskeyCancelledError, getPasskey, type ServerRequestOptions } from "../lib/webauthn";
import { describeAuthError } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

type Step =
  | { kind: "code" }
  | { kind: "confirm"; lookup: ExtensionApprovalLookup; options: ServerRequestOptions | null }
  | { kind: "approved" }
  | { kind: "denied" };

/**
 * 拡張のログインと範囲の変更を、パスキーで承認する画面（ADR 0014 の 9-4）。ログインしていなくても開ける。
 * コードで照会し、要求の内容を出してから、パスキーで承認するか拒否する。
 *
 * 解錠済みの WebUI から開くときは、そのセッションの `api` と復号済みの Vault の名前を渡し、
 * `requireVaultNames` で名前の揃っていない Vault の承認を止める（ADR 0014 の 9-4）。
 */
export function ExtensionApproval({
  api: given,
  initialCode = "",
  vaultNames,
  requireVaultNames = false,
  onClose,
}: {
  api?: ApiClient;
  initialCode?: string;
  /** Vault の ID から名前への対応。分かる Vault だけ「名前（ID）」で出す。 */
  vaultNames?: Readonly<Record<string, string>>;
  /** 範囲に入る Vault の名前を 1 つでも復号できなければ承認させない（解錠済みの WebUI から開いたとき）。 */
  requireVaultNames?: boolean;
  /** 渡されたら［戻る］を出して、承認の画面を閉じられるようにする。 */
  onClose?: () => void;
}) {
  const api = useMemo(() => given ?? new ApiClient(), [given]);
  const [code, setCode] = useState(initialCode);
  const [step, setStep] = useState<Step>({ kind: "code" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const titleId = useId();

  const lookup = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const found = await api.extensionApprovalLookup(code.trim());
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
          {onClose && (
            <Button type="button" variant="text" className="w-full" onClick={onClose}>
              戻る
            </Button>
          )}
        </div>
      </AuthLayout>
    );
  }

  if (step.kind === "code") {
    return (
      <AuthLayout>
        <form className="flex flex-col gap-4" onSubmit={lookup} aria-labelledby={titleId}>
          <FormTitle id={titleId}>拡張の承認</FormTitle>
          <TextField
            label="コード"
            required
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX"
            className="font-mono"
            supportingText="自分の手元の拡張に出ているコードだけを入力する。人から送られたコードを入力しない。"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" className="mt-2 w-full" disabled={busy}>
            {busy ? "確認中…" : "確認"}
          </Button>
          {onClose && (
            <Button type="button" variant="text" className="w-full" onClick={onClose}>
              戻る
            </Button>
          )}
        </form>
      </AuthLayout>
    );
  }

  const found = step.lookup;
  const scopeChange = found.kind === "scope_change";
  /** 解錠済みの WebUI から開いたとき、範囲に入る Vault の名前を引けない ID（ADR 0014 の 9-4）。 */
  const namesMissing =
    requireVaultNames && found.vault_ids.some((id) => vaultNameOf(vaultNames, id) === undefined);
  /** 要求が切れた・消えた・承認済みになった。コードの入力に戻す。 */
  const expired = (err: unknown) =>
    err instanceof ApiError && (err.status === 404 || err.status === 410 || err.code === "login_not_pending");
  const restart = () => {
    setStep({ kind: "code" });
    setError("承認の有効期限が切れました。拡張でもう一度やり直してください。");
  };
  const approve = async () => {
    setBusy(true);
    setError(null);
    try {
      // 前の確かめに失敗していたら、同じ操作用のトークンで challenge を取り直す。
      const options = step.options ?? (await api.extensionApprovalOptions(found.approval_token));
      setStep({ ...step, options });
      const credential = await getPasskey(options);
      setStep({ ...step, options: null });
      await api.extensionApprovalApprove(found.approval_token, credential);
      setStep({ kind: "approved" });
    } catch (err) {
      if (expired(err)) restart();
      else if (!(err instanceof PasskeyCancelledError)) setError(describeAuthError(err));
    } finally {
      setBusy(false);
    }
  };
  const deny = async () => {
    setBusy(true);
    setError(null);
    try {
      await api.extensionApprovalDeny(found.approval_token);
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
        <FormTitle id={titleId}>{scopeChange ? "拡張の範囲を変更" : "拡張のログインを承認"}</FormTitle>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-body-large">
          <dt className="text-on-surface-variant">{scopeChange ? "端末名" : "端末名（申告）"}</dt>
          <dd className="min-w-0 break-words">{normalizeDeviceName(found.device_name)}</dd>
          {scopeChange && found.session_created_at !== undefined && <>
            <dt className="text-on-surface-variant">ログイン日時</dt>
            <dd>{formatTime(found.session_created_at)}</dd>
          </>}
          <dt className="text-on-surface-variant">拡張 ID（申告）</dt>
          <dd className="min-w-0 break-all font-mono">{found.extension_id}</dd>
          <dt className="text-on-surface-variant">要求日時</dt>
          <dd>{formatTime(found.created_at)}</dd>
          <dt className="text-on-surface-variant">対象 Vault</dt>
          <dd className="min-w-0"><VaultIds ids={found.vault_ids} names={vaultNames} /></dd>
          {scopeChange && found.current_vault_ids && <>
            <dt className="text-on-surface-variant">現在の範囲</dt>
            <dd className="min-w-0"><VaultIds ids={found.current_vault_ids} names={vaultNames} /></dd>
          </>}
          {found.missing_vault_ids && found.missing_vault_ids.length > 0 && <>
            <dt className="text-on-surface-variant">アカウントに無い Vault</dt>
            <dd className="flex min-w-0 flex-col gap-1">
              <span>{found.missing_vault_ids.length} 件</span>
              <VaultIds ids={found.missing_vault_ids} names={vaultNames} />
            </dd>
          </>}
        </dl>
        {error && <ErrorMessage>{error}</ErrorMessage>}
        <div className="mt-2 flex flex-col gap-3">
          <p className="text-body-medium text-on-surface-variant">この拡張は、上の Vault の暗号文を取得できます。</p>
          {namesMissing && <ErrorMessage>名前を復号できない Vault があるため承認できません。</ErrorMessage>}
          <Button className="w-full" disabled={busy || namesMissing} onClick={approve}>
            {busy ? "承認中…" : "承認"}
          </Button>
          <Button variant="outlined" className="w-full" disabled={busy} onClick={deny}>
            拒否
          </Button>
          {onClose && (
            <Button type="button" variant="text" className="w-full" onClick={onClose}>
              戻る
            </Button>
          )}
        </div>
      </div>
    </AuthLayout>
  );
}

/** Vault の ID の一覧。名前が分かる Vault は「名前（ID）」で、ID だけを等幅で出す。空なら「なし」。 */
function VaultIds({ ids, names }: { ids: readonly string[]; names?: Readonly<Record<string, string>> }) {
  if (ids.length === 0) return <span className="text-on-surface-variant">なし</span>;
  return (
    <ul className="flex flex-col gap-1">
      {ids.map((id) => {
        const name = vaultNameOf(names, id);
        return name ? (
          <li key={id} className="break-all">{name}（<span className="font-mono">{id}</span>）</li>
        ) : (
          <li key={id} className="break-all font-mono">{id}</li>
        );
      })}
    </ul>
  );
}

/**
 * Vault の ID から名前を引く。`Record` の prototype のキー（`constructor` や `__proto__` も
 * Vault の ID になりうる）を名前として拾わないよう、自分が持つキーだけを読む。
 */
function vaultNameOf(names: Readonly<Record<string, string>> | undefined, id: string): string | undefined {
  return names && Object.hasOwn(names, id) ? names[id] : undefined;
}
