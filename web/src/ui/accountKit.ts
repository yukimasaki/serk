import { UserError, type VaultSession } from "../vault/session";
import { PrintCancelledError, PrintNotOpenedError, printEmergencyKit } from "./EmergencyKit";

/** 変更のあと、前の緊急キットが古くなったことの知らせ。 */
export const KIT_OUTDATED = "前に印刷した緊急キットは古くなりました。新しく印刷し、古いものは処分してください。";

/**
 * 緊急キットを印刷する。メールアドレスは、ログインのときの値ではなく、印刷の直前に `GET /account` で
 * 取った今の値にする（ほかの端末でメールアドレスを変えてもセッションは切れないため。ADR 0016 の 4-1）。
 * 取れなければ印刷しない。`GET /account` の無い古いサーバでは、メールアドレスを変えられないので
 * ログインのときの値を使う。
 */
export async function printAccountKit(
  session: VaultSession,
  secretKey: string,
  opts: { cancelled: () => boolean; signal: AbortSignal },
): Promise<void> {
  let email = session.email;
  if (session.accountId !== null) {
    const info = await session.api.account().catch(() => null);
    if (!info || info.account_id !== session.accountId) {
      throw new UserError("メールアドレスを確認できなかったため、印刷しませんでした。もう一度お試しください。");
    }
    email = info.email;
  }
  if (opts.cancelled() || opts.signal.aborted) throw new PrintCancelledError();
  await printEmergencyKit(
    { serverUrl: window.location.origin, email, secretKey, createdAt: new Date() },
    opts,
  ).catch((err: unknown) => {
    if (err instanceof PrintCancelledError) throw err;
    if (err instanceof PrintNotOpenedError) throw new UserError("印刷の画面を開けませんでした。もう一度お試しください。");
    throw new UserError("緊急キットを印刷できませんでした。もう一度お試しください。");
  });
}
