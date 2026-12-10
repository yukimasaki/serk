import { getPasskey } from "../lib/webauthn";
import { ApiError, type ApiClient } from "./client";

/**
 * step-up（ADR 0015 の 4）が要る操作を行う。サーバが `step_up_required` を返したら、パスキーで
 * 確かめてから 1 回だけやり直す。
 */
export async function withStepUp<T>(api: ApiClient, run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (err) {
    if (!(err instanceof ApiError && err.code === "step_up_required")) throw err;
  }
  const { challenge_id, options } = await api.stepUpOptions();
  const credential = await getPasskey(options);
  await api.stepUp(challenge_id, credential);
  return run();
}
