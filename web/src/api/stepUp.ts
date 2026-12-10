import { getPasskey, PasskeyCancelledError, PasskeyConfigError, PasskeyUnsupportedError } from "../lib/webauthn";
import { UserError } from "../vault/kdfState";
import { ApiError, type ApiClient } from "./client";

/**
 * step-up のパスキーで確かめられなかった（キャンセルした・この端末に無い・パスキーが合わない）。
 * 画面は、復旧コードでログインし直す操作を添えて出す（ADR 0015 の 4）。
 */
export class StepUpUnavailableError extends UserError {
  constructor() {
    super("パスキーで確認できませんでした。");
    this.name = "StepUpUnavailableError";
  }
}

/**
 * パスキーで確かめられなかった失敗（通信やサーバの混雑は含めない）。サーバかブラウザの WebAuthn の設定の
 * 誤りも含める（そのあいだのログインは復旧コードで行う。ADR 0015 の 2）。
 */
function passkeyFailed(err: unknown): boolean {
  return (
    err instanceof PasskeyCancelledError ||
    err instanceof PasskeyUnsupportedError ||
    err instanceof PasskeyConfigError ||
    (err instanceof ApiError && (err.code === "second_factor_failed" || err.code === "passkey_not_configured"))
  );
}

/**
 * step-up（ADR 0015 の 4）が要る操作を行う。サーバが `step_up_required` を返したら、パスキーで
 * 確かめてから 1 回だけやり直す。パスキーで確かめられなければ [`StepUpUnavailableError`] にする。
 */
export async function withStepUp<T>(api: ApiClient, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (!(err instanceof ApiError && err.code === "step_up_required")) throw err;
  }
  try {
    const { challenge_id, options } = await api.stepUpOptions();
    const credential = await getPasskey(options);
    await api.stepUp(challenge_id, credential);
  } catch (err) {
    if (passkeyFailed(err)) throw new StepUpUnavailableError();
    throw err;
  }
  return run();
}
