/**
 * パスキー（WebAuthn）の呼び出しと、サーバとのあいだの形の変換（ADR 0015、ADR 0017 の 6）。
 *
 * - サーバ（`webauthn-rs`）は、要求のオプションのバイト列を base64url（パディングなし）の文字列で
 *   返す。ブラウザの `navigator.credentials` は `ArrayBuffer` を求めるので、ここで変える
 * - 登録（`create()`）では、いつも PRF の入力（ADR 0017 の 3）を `prf.eval` で渡す。Windows Hello などは、
 *   登録のときに PRF を求めないと、あとから PRF に対応しないことがある（#205）。PRF に対応しない認証器は
 *   拡張を無視するので、登録は今どおり通る
 * - サーバに送る本文は、`credentialBody` 1 つで組み立てる。`PublicKeyCredential.toJSON()` を
 *   使わず、検証に要るフィールドと、許した拡張の結果だけを手で写す。PRF の値
 *   （`getClientExtensionResults().prf`）は、どの操作でも本文に入れない
 */
import { fromBase64Url, toBase64Url } from "./encoding";

/** 利用者がパスキーの画面を閉じた・時間切れになった（`NotAllowedError`）。 */
export class PasskeyCancelledError extends Error {
  constructor() {
    super("パスキーの確認をキャンセルしました。");
    this.name = "PasskeyCancelledError";
  }
}

/** このブラウザ・端末ではパスキーを使えない。 */
export class PasskeyUnsupportedError extends Error {
  constructor() {
    super("このブラウザではパスキーを使えません。");
    this.name = "PasskeyUnsupportedError";
  }
}

/** RP ID とオリジンが合わない（`SecurityError`。サーバの `SERK_PUBLIC_URL`・`SERK_WEBAUTHN_RP_ID` の誤り）。 */
export class PasskeyConfigError extends Error {
  constructor() {
    super("このサーバのパスキーの設定が、開いている URL と合っていません。");
    this.name = "PasskeyConfigError";
  }
}

/** 登録しようとした認証器に、このアカウントのパスキーがもうある（`InvalidStateError`）。 */
export class PasskeyExistsError extends Error {
  constructor() {
    super("この認証器のパスキーは登録済みです。");
    this.name = "PasskeyExistsError";
  }
}

type Json = Record<string, unknown>;

/** サーバが返す登録のオプション（`{ publicKey: … }`）。 */
export type ServerCreationOptions = { publicKey: Json };
/** サーバが返す確かめのオプション（`{ publicKey: …, mediation? }`）。 */
export type ServerRequestOptions = { publicKey: Json; mediation?: string };

/** サーバに送るクレデンシャルの本文（`webauthn-rs` の `RegisterPublicKeyCredential` と `PublicKeyCredential`）。 */
export type CredentialBody = {
  id: string;
  rawId: string;
  type: string;
  response: Record<string, string | string[] | null>;
  extensions: Json;
};

/** サーバに写してよい拡張の結果。PRF（`prf`）は入れない（ADR 0017 の 6）。 */
const FORWARDED_EXTENSIONS = ["appid", "credProps"] as const;

function bytes(value: unknown, what: string): ArrayBuffer {
  if (typeof value !== "string") throw new Error(`${what} がありません`);
  const out = fromBase64Url(value);
  return out.buffer.slice(out.byteOffset, out.byteOffset + out.byteLength) as ArrayBuffer;
}

function descriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((d: Json) => ({
    ...(d as object),
    type: "public-key",
    id: bytes(d.id, "credential id"),
  })) as PublicKeyCredentialDescriptor[];
}

/**
 * サーバの登録のオプションを、`navigator.credentials.create` に渡す形にする。`prfInput` は PRF の入力
 * （serk-wasm の `prf_unlock_input`、ADR 0017 の 3）で、`extensions.prf.eval.first` に入れる。
 */
export function creationOptions(server: ServerCreationOptions, prfInput: Uint8Array): PublicKeyCredentialCreationOptions {
  const pk = server.publicKey;
  const user = pk.user as Json;
  const extensions = typeof pk.extensions === "object" && pk.extensions !== null ? (pk.extensions as Json) : {};
  return {
    ...(pk as object),
    challenge: bytes(pk.challenge, "challenge"),
    user: { ...(user as object), id: bytes(user.id, "user.id") },
    excludeCredentials: descriptors(pk.excludeCredentials),
    extensions: { ...extensions, prf: { eval: { first: prfInput.slice().buffer } } },
  } as PublicKeyCredentialCreationOptions;
}

/** サーバの確かめのオプションを、`navigator.credentials.get` に渡す形にする。 */
export function requestOptions(server: ServerRequestOptions): PublicKeyCredentialRequestOptions {
  const pk = server.publicKey;
  return {
    ...(pk as object),
    challenge: bytes(pk.challenge, "challenge"),
    allowCredentials: descriptors(pk.allowCredentials),
  } as PublicKeyCredentialRequestOptions;
}

function b64(buffer: ArrayBuffer | null | undefined): string | null {
  return buffer ? toBase64Url(new Uint8Array(buffer)) : null;
}

/**
 * サーバに送る本文を、検証に要るフィールドだけで組み立てる（登録・step-up・ログイン・承認で共通）。
 * `toJSON()` は使わない。拡張の結果は `FORWARDED_EXTENSIONS` だけを写し、PRF は入れない。
 */
export function credentialBody(credential: PublicKeyCredential): CredentialBody {
  const r = credential.response as AuthenticatorResponse & Partial<AuthenticatorAttestationResponse & AuthenticatorAssertionResponse>;
  const response: CredentialBody["response"] = { clientDataJSON: b64(r.clientDataJSON) ?? "" };
  if (r.attestationObject !== undefined) {
    response.attestationObject = b64(r.attestationObject) ?? "";
    if (typeof r.getTransports === "function") response.transports = r.getTransports();
  } else {
    response.authenticatorData = b64(r.authenticatorData) ?? "";
    response.signature = b64(r.signature) ?? "";
    response.userHandle = b64(r.userHandle);
  }
  const results = (credential.getClientExtensionResults?.() ?? {}) as Json;
  const extensions: Json = {};
  for (const key of FORWARDED_EXTENSIONS) {
    if (results[key] !== undefined) extensions[key] = results[key];
  }
  return {
    id: credential.id,
    rawId: toBase64Url(new Uint8Array(credential.rawId)),
    type: credential.type,
    response,
    extensions,
  };
}

function supported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && !!navigator.credentials;
}

function mapError(err: unknown): unknown {
  if (err instanceof DOMException) {
    if (err.name === "NotAllowedError" || err.name === "AbortError") return new PasskeyCancelledError();
    if (err.name === "InvalidStateError") return new PasskeyExistsError();
    if (err.name === "NotSupportedError") return new PasskeyUnsupportedError();
    if (err.name === "SecurityError") return new PasskeyConfigError();
  }
  return err;
}

/**
 * パスキーを作り、サーバに送る本文を返す。`prfInput` は PRF の入力（ADR 0017 の 3）。返ってきた PRF の値は
 * 本文に入れない（`credentialBody`）。
 */
export async function createPasskey(
  server: ServerCreationOptions,
  prfInput: Uint8Array,
  signal?: AbortSignal,
): Promise<CredentialBody> {
  if (!supported()) throw new PasskeyUnsupportedError();
  let credential: Credential | null;
  try {
    credential = await navigator.credentials.create({ publicKey: creationOptions(server, prfInput), signal });
  } catch (err) {
    throw mapError(err);
  }
  if (!credential) throw new PasskeyCancelledError();
  try {
    return credentialBody(credential as PublicKeyCredential);
  } finally {
    // 登録で PRF を求めたので、認証器が PRF の値を返すことがある。使わないので、その場で 0 で埋める（ADR 0017 の 6）。
    wipePrfResults(credential as PublicKeyCredential);
  }
}

/** 拡張の結果に入った PRF の値（`prf.results.first`・`second`）を 0 で埋める。 */
export function wipePrfResults(credential: PublicKeyCredential): void {
  const results = (credential.getClientExtensionResults?.() ?? {}) as { prf?: { results?: Record<string, unknown> } };
  for (const value of Object.values(results.prf?.results ?? {})) {
    if (value instanceof ArrayBuffer) new Uint8Array(value).fill(0);
    else if (ArrayBuffer.isView(value)) new Uint8Array(value.buffer, value.byteOffset, value.byteLength).fill(0);
  }
}

/** パスキーで確かめ、サーバに送る本文を返す。 */
export async function getPasskey(server: ServerRequestOptions, signal?: AbortSignal): Promise<CredentialBody> {
  if (!supported()) throw new PasskeyUnsupportedError();
  let credential: Credential | null;
  try {
    credential = await navigator.credentials.get({ publicKey: requestOptions(server), signal });
  } catch (err) {
    throw mapError(err);
  }
  if (!credential) throw new PasskeyCancelledError();
  return credentialBody(credential as PublicKeyCredential);
}

/** パスキーの既定の名前（ブラウザの情報から作る。秘密を書かせないため、ADR 0015 の 6）。 */
export function defaultPasskeyName(userAgent: string = navigator.userAgent): string {
  if (/Windows/.test(userAgent)) return "Windows Hello";
  if (/iPhone/.test(userAgent)) return "iPhone";
  if (/iPad/.test(userAgent)) return "iPad";
  if (/Mac OS X/.test(userAgent)) return "Mac";
  if (/Android/.test(userAgent)) return "Android";
  if (/Linux/.test(userAgent)) return "Linux";
  return "パスキー";
}
