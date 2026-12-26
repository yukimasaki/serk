import { useId, useMemo, useState, useSyncExternalStore, type FormEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { TextField } from "@/components/m3e/text-field";
import { ApiError, type ExtensionApprovalLookup } from "../api/client";
import { VaultDock, VaultId, VerificationCodeBand, type VaultMarkState } from "../brand";
import { normalizeDeviceName } from "../lib/deviceName";
import { formatTime } from "../lib/format";
import { PasskeyCancelledError, getPasskey, type ServerRequestOptions } from "../lib/webauthn";
import { describeAuthError, type VaultSession } from "../vault/session";
import { AuthLayout, ErrorMessage, FormTitle } from "./AuthScreen";

/** アカウントの Vault の ID から名前へ。復号できない Vault は `null`、アカウントに無い Vault は入れない。 */
type AccountVaults = ReadonlyMap<string, string | null>;

type Step =
  | { kind: "code" }
  | {
      kind: "confirm";
      lookup: ExtensionApprovalLookup;
      options: ServerRequestOptions | null;
      /** 照会のあとに同期できた（手元に無い Vault を、アカウントから削除済みとみなせる）。 */
      synced: boolean;
    }
  | { kind: "approved"; lookup: ExtensionApprovalLookup; synced: boolean }
  | { kind: "denied" };

const SOURCE = "Chrome 拡張機能";

/** スクロールさせずにフォーカスを置く。低い窓で、一覧の先頭の「追加」が隠れたまま承認されるのを防ぐ。 */
const focusInPlace = (el: HTMLElement | null) => el?.focus({ preventScroll: true });

/**
 * 拡張機能のログインと、拡張機能で使う Vault の変更を、パスキーで承認するページ（ADR 0014 の 9-4）。
 * ロックを解除したセッションを渡す（ログインしていなければ、`App` が先にログインさせる）。確認コードは、URL からも読まず、利用者に入力させる。
 *
 * 名前を復号できない Vault が 1 つでもあれば、承認させない。例外は、アカウントから削除済みだと確認できた Vault の
 * 解除だけ（名前は二度と出ず、解除は何も渡さない）。
 */
export function ExtensionApproval({
  session,
  onClose,
}: {
  session: Pick<VaultSession, "api" | "sync" | "subscribe" | "getSnapshot">;
  /** 承認ページを閉じて、Vault の画面に戻る。 */
  onClose: () => void;
}) {
  const { api } = session;
  const snapshot = useSyncExternalStore(session.subscribe, session.getSnapshot);
  const vaults: AccountVaults = useMemo(
    () => new Map(snapshot.vaults.map((v) => [v.id, v.meta?.name ?? null])),
    [snapshot.vaults],
  );
  const [code, setCode] = useState("");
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
      // 名前を最新にする。失敗しても要求は出すが、手元に無い Vault を削除済みとはみなさない
      const synced = await session.sync().then(
        () => !session.getSnapshot().syncFailed,
        () => false,
      );
      setStep({ kind: "confirm", lookup: found, options: found.options, synced });
    } catch (err) {
      setError(describeAuthError(err));
    } finally {
      setBusy(false);
    }
  };

  const close = (label: string) => (
    <Button type="button" variant="text" className="self-center" disabled={busy} onClick={onClose}>
      {label}
    </Button>
  );

  if (step.kind === "denied") {
    return (
      <AuthLayout>
        <div className="flex flex-col gap-4" role="status" aria-labelledby={titleId}>
          <FormTitle id={titleId} source={SOURCE}>
            拒否しました
          </FormTitle>
          {close("Vault に戻る")}
        </div>
      </AuthLayout>
    );
  }

  if (step.kind === "code") {
    return (
      <AuthLayout>
        <form className="flex flex-col gap-4" onSubmit={lookup} aria-labelledby={titleId}>
          <FormTitle id={titleId}>拡張機能の承認</FormTitle>
          <TextField
            label="確認コード"
            required
            autoFocus
            autoComplete="off"
            spellCheck={false}
            placeholder="XXXX-XXXX"
            className="font-mono text-[20px]"
            supportingText="自分の拡張機能に表示されたコードだけを入力してください。ほかの人から送られたコードは入力しないでください。"
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
          {error && <ErrorMessage>{error}</ErrorMessage>}
          <Button type="submit" className="mt-2 w-full" disabled={busy}>
            {busy ? "確認中…" : "次へ"}
          </Button>
          {close("キャンセル")}
        </form>
      </AuthLayout>
    );
  }

  const found = step.lookup;
  const approved = step.kind === "approved";
  const scopeChange = found.kind === "scope_change";
  const changes = vaultChanges(found, vaults);
  const namesMissing = changes.some((c) => typeof c.name !== "string" && !isDeleted(c, step.synced));
  /** 要求が切れた・消えた・承認済みになった。コードの入力に戻す。 */
  const expired = (err: unknown) =>
    err instanceof ApiError && (err.status === 404 || err.status === 410 || err.code === "login_not_pending");
  const restart = () => {
    setCode("");
    setStep({ kind: "code" });
    setError("承認の有効期限が切れました。拡張機能でもう一度やり直してください。");
  };
  const approve = async () => {
    if (step.kind !== "confirm" || namesMissing) return;
    setBusy(true);
    setError(null);
    try {
      // 前の確認に失敗していたら、同じ操作用のトークンで challenge を再取得する。
      const options = step.options ?? (await api.extensionApprovalOptions(found.approval_token));
      setStep({ ...step, options });
      const credential = await getPasskey(options);
      setStep({ ...step, options: null });
      await api.extensionApprovalApprove(found.approval_token, credential);
      setStep({ kind: "approved", lookup: found, synced: step.synced });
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

  const title = scopeChange ? "拡張機能で使う Vault の変更" : "新しい拡張機能のログイン";
  return (
    <AuthLayout>
      <div className="flex flex-col gap-4" role="group" aria-labelledby={titleId}>
        <FormTitle id={titleId} source={SOURCE}>
          {approved ? (scopeChange ? "変更しました" : "承認しました") : title}
        </FormTitle>
        <VaultChanges changes={changes} synced={step.synced} scopeChange={scopeChange} approved={approved} />
        {approved ? (
          <>
            <p role="status" className="sr-only">
              {scopeChange ? "変更しました" : "承認しました"}
            </p>
            {close("Vault に戻る")}
          </>
        ) : (
          <>
            {found.missing_vault_ids && found.missing_vault_ids.length > 0 && (
              <div className="text-[13px] text-on-surface-variant">
                <h2>アカウントに無い Vault（{found.missing_vault_ids.length} 件）</h2>
                <ul className="mt-1.5 flex flex-col items-start gap-1.5">
                  {found.missing_vault_ids.map((id) => (
                    <li key={id} className="max-w-full">
                      <VaultId vaultId={id} size="small" />
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <VerificationCodeBand code={code.trim().toUpperCase()} className="-mx-8 max-[480px]:-mx-5 max-[480px]:px-5" />
            <p className="text-[14px] font-bold">一致しない場合は拒否</p>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 border-t border-outline-variant pt-4 text-[13px] [&_dt]:text-on-surface-variant">
              <dt>デバイス名</dt>
              <dd className="flex flex-wrap items-center gap-x-2 [overflow-wrap:anywhere]">
                {normalizeDeviceName(found.device_name)}
                {!scopeChange && <Unverified />}
              </dd>
              {scopeChange && found.session_created_at !== undefined && (
                <>
                  <dt>ログイン日時</dt>
                  <dd>{formatTime(found.session_created_at)}</dd>
                </>
              )}
              <dt>要求日時</dt>
              <dd>{formatTime(found.created_at)}</dd>
              <dt>拡張機能の ID</dt>
              <dd className="flex flex-wrap items-center gap-x-2">
                <span className="font-mono text-[12px] break-all">{found.extension_id}</span>
                <Unverified />
              </dd>
            </dl>
            {namesMissing && <ErrorMessage>名前を復号できない Vault があるため、承認できません。</ErrorMessage>}
            {error && <ErrorMessage>{error}</ErrorMessage>}
            <div className="mt-1 grid grid-cols-2 gap-3">
              <Button className="w-full" disabled={busy || namesMissing} onClick={approve}>
                {busy ? "処理中…" : scopeChange ? "変更" : "承認"}
              </Button>
              <Button variant="outlined" className="w-full" ref={focusInPlace} data-first-focus disabled={busy} onClick={deny}>
                拒否
              </Button>
            </div>
            {close("キャンセル")}
          </>
        )}
      </div>
    </AuthLayout>
  );
}

/** 要求する側の申告で、確認していない値に付ける。 */
export function Unverified(): ReactNode {
  return (
    <em className="inline-block rounded-xs px-[7px] py-1 align-middle text-[12px] leading-none text-on-surface-variant not-italic shadow-[inset_0_0_0_1px_var(--brand-well)]">
      未確認
    </em>
  );
}

type Change = {
  id: string;
  change: "added" | "removed" | "kept";
  /** `null` は復号できない Vault、`undefined` はアカウントに無い Vault */
  name: string | null | undefined;
};

/** 追加・解除・変更なしの順に、全件を並べる。ログインでは、使えるようになる Vault を「追加」にする。 */
function vaultChanges(found: ExtensionApprovalLookup, vaults: AccountVaults): Change[] {
  const next = new Set(found.vault_ids);
  const current = new Set(found.current_vault_ids ?? []);
  const list = (ids: Iterable<string>, change: Change["change"]): Change[] =>
    [...ids].map((id) => ({ id, change, name: vaults.get(id) }));
  return [
    ...list([...next].filter((id) => !current.has(id)), "added"),
    ...list([...current].filter((id) => !next.has(id)), "removed"),
    ...list([...next].filter((id) => current.has(id)), "kept"),
  ];
}

/** 解除する Vault が、アカウントから削除済みだと確認できた。復号できないだけの Vault は当たらない。 */
function isDeleted({ change, name }: Change, synced: boolean): boolean {
  return change === "removed" && name === undefined && synced;
}

const CHANGE_LABEL = { added: "追加", removed: "解除", kept: "変更なし" } as const;

/** 図形の高さ：追加は溝の上、解除は溝から外れた所、変更なしは溝の中。承認すると、変更後の位置に動く。 */
function markState(change: Change["change"], approved: boolean): VaultMarkState {
  if (change === "added") return approved ? "seated" : "adding";
  if (change === "removed") return approved ? "removed" : "removing";
  return "seated";
}

function VaultChanges({
  changes,
  synced,
  scopeChange,
  approved,
}: {
  changes: Change[];
  synced: boolean;
  scopeChange: boolean;
  approved: boolean;
}) {
  return (
    <ul aria-label="Vault" className="flex flex-col">
      {changes.map((c) => (
        <li key={c.id} className="grid min-h-[72px] grid-cols-[62px_minmax(0,1fr)_auto] items-center gap-3 py-1.5">
          <VaultDock vaultId={c.id} size={52} state={markState(c.change, approved)} />
          <div className="min-w-0">
            <p className="text-[15px] leading-[1.3] font-bold [overflow-wrap:anywhere]">
              {c.name ?? (isDeleted(c, synced) ? "（削除済みの Vault）" : "（名前を確認できません）")}
            </p>
            <VaultId vaultId={c.id} size="small" className="mt-1.5" />
          </div>
          {scopeChange && (
            <span className={c.change === "kept" ? "text-[14px] text-on-surface-variant" : "text-[15px] font-bold"}>
              {CHANGE_LABEL[c.change]}
            </span>
          )}
        </li>
      ))}
    </ul>
  );
}
