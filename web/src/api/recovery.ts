import * as z from "zod/mini";
import { ApiError, MalformedResponseError, type ApiClient, type MasterKdf } from "./client";
import type { CredentialBody, ServerRequestOptions } from "../lib/webauthn";

const keyId = z.string().check(z.regex(/^[0-9a-f]{32}$/));
const millis = z.int().check(z.nonnegative(), z.maximum(8_640_000_000_000_000));
const cost = z.object({ memory_kib: z.int().check(z.positive()), iterations: z.int().check(z.positive()), parallelism: z.int().check(z.positive()) });
const params = z.object({
  master_key_generation: z.int().check(z.nonnegative()),
  master_kdf_target: z.nullable(cost),
  master_kdf_cost: z.nullable(cost),
});
const material = z.extend(params, {
  recovery_wrapped_account_key: z.string().check(z.minLength(1)),
  recovery_key_id: keyId,
  account_key_id: keyId,
  kdf: z.extend(cost, { salt: z.string().check(z.regex(/^[A-Za-z0-9_-]{22}$/)) }),
});
const attempt = z.object({ recovery_id: keyId, recovery_secret: z.string().check(z.minLength(1)) });
const startResult = z.discriminatedUnion("second_factor_required", [
  z.extend(attempt, { second_factor_required: z.literal(true) }),
  z.extend(attempt, { ...material.shape, second_factor_required: z.literal(false) }),
]);
const status = z.object({
  recovery_key_id: z.nullable(keyId),
  recovery_created_at: z.nullable(millis),
  recovery_used_at: z.nullable(millis),
  /** ラップの形式の番号。復旧キーがあって `null` なら作り直しが要る。古いサーバは返さない。 */
  recovery_wrap_format: z.optional(z.nullable(z.int())),
});
const completed = z.object({
  master_key_generation: z.int().check(z.positive()),
  session: z.object({
    access_token: z.string().check(z.minLength(1)),
    refresh_token: z.string().check(z.minLength(1)),
  }),
});

export type RecoveryAttempt = z.infer<typeof attempt>;
export type RecoveryMaterial = z.infer<typeof material>;
export type RecoveryKeyStatus = z.infer<typeof status>;

function parse<T>(schema: z.ZodMiniType<T>, value: unknown, path: string): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new MalformedResponseError(path);
  return parsed.data;
}

const accountPath = "/account/recovery-key";
const authPath = "/auth/recovery";
const COMPLETE_TIMEOUT_MS = 30_000;

export async function recoveryKeyStatus(api: ApiClient, signal?: AbortSignal): Promise<RecoveryKeyStatus | null> {
  try {
    return parse(status, await api.request("GET", accountPath, { signal }), accountPath);
  } catch (err) {
    if (err instanceof ApiError && err.status === 404 && err.code === "not_found") return null;
    throw err;
  }
}

/** 復旧キーのラップが古い形式で、作り直しが要るか（ADR 0018 の 3）。 */
export function recoveryKeyNeedsResetup(status: RecoveryKeyStatus | null): boolean {
  return status !== null && status.recovery_key_id !== null && status.recovery_wrap_format === null;
}

export function stageRecoveryKey(api: ApiClient, body: {
  current_auth_key: string;
  expected_recovery_key_id: string | null;
  recovery_key_id: string;
  recovery_wrapped_account_key: string;
  wrap_format: number;
  account_key_id: string;
  recovery_auth_key: string;
}, signal: AbortSignal): Promise<void> {
  return api.request("PUT", accountPath, { body, signal });
}

export function confirmRecoveryKey(api: ApiClient, id: string, signal: AbortSignal): Promise<void> {
  return api.request("POST", accountPath + "/confirm", { body: { recovery_key_id: id }, signal });
}

export function deleteRecoveryKey(api: ApiClient, authKey: string, signal: AbortSignal): Promise<void> {
  return api.request("DELETE", accountPath, { body: { current_auth_key: authKey }, signal });
}

export async function startRecovery(api: ApiClient, email: string, authKey: string, device: string, signal: AbortSignal) {
  const path = authPath + "/start";
  const value = await api.request("POST", path, {
    body: { email, recovery_auth_key: authKey, device_name: device },
    anonymous: true,
    signal,
  });
  const result = parse(startResult, value, path);
  const ref = { recovery_id: result.recovery_id, recovery_secret: result.recovery_secret };
  return result.second_factor_required
    ? { kind: "secondFactor" as const, ref }
    : { kind: "verified" as const, ref, material: parse(material, result, path) };
}

export async function recoveryOptions(api: ApiClient, ref: RecoveryAttempt, signal: AbortSignal) {
  const result = await api.request<{ options: ServerRequestOptions }>(
    "POST", authPath + "/second-factor/options", { body: ref, anonymous: true, signal },
  );
  return result.options;
}

export async function verifyRecovery(api: ApiClient, ref: RecoveryAttempt,
  proof: { credential: CredentialBody } | { recovery_code: string }, signal: AbortSignal) {
  const path = authPath + "/second-factor";
  const value = await api.request("POST", path, { body: { ...ref, ...proof }, anonymous: true, signal });
  return parse(material, value, path);
}

export async function recoveryParams(api: ApiClient, ref: RecoveryAttempt, signal: AbortSignal) {
  const path = authPath + "/params";
  return parse(params, await api.request("POST", path, { body: ref, anonymous: true, signal }), path);
}

export async function completeRecovery(api: ApiClient, body: RecoveryAttempt & {
  new_auth_key: string;
  expected_generation: number;
  master_kdf: MasterKdf;
  wrapped_account_key: string;
  account_key_id: string;
}, signal: AbortSignal) {
  const path = authPath + "/complete";
  const deadline = new AbortController();
  const requestSignal = AbortSignal.any([signal, deadline.signal]);
  const timer = setTimeout(() => deadline.abort(), COMPLETE_TIMEOUT_MS);
  try {
    const response = await api.request("POST", path, { body, anonymous: true, signal: requestSignal });
    requestSignal.throwIfAborted();
    return parse(completed, response, path);
  } finally {
    clearTimeout(timer);
  }
}
