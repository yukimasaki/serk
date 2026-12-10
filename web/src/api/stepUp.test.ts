import { afterEach, describe, expect, it, vi } from "vitest";
import { PasskeyCancelledError, PasskeyConfigError } from "../lib/webauthn";
import { ApiError, type ApiClient } from "./client";
import { StepUpUnavailableError, withStepUp } from "./stepUp";

const getPasskey = vi.hoisted(() => vi.fn());
vi.mock("../lib/webauthn", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../lib/webauthn")>()),
  getPasskey,
}));

function fakeApi() {
  return {
    stepUpOptions: vi.fn(async () => ({ challenge_id: "s1", options: {} })),
    stepUp: vi.fn(async () => undefined),
  };
}
const stepUpRequired = () => new ApiError(403, { error: "step_up_required" });

afterEach(() => getPasskey.mockReset());

describe("withStepUp", () => {
  it("step_up_required なら、パスキーで確かめてから 1 回だけやり直す", async () => {
    const api = fakeApi();
    getPasskey.mockResolvedValueOnce({ id: "c" });
    const run = vi.fn().mockRejectedValueOnce(stepUpRequired()).mockResolvedValueOnce("done");
    await expect(withStepUp(api as unknown as ApiClient, run)).resolves.toBe("done");
    expect(api.stepUp).toHaveBeenCalledTimes(1);
    expect(run).toHaveBeenCalledTimes(2);
  });

  it("パスキーで確かめられなければ StepUpUnavailableError にし、やり直さない", async () => {
    for (const failure of [
      () => getPasskey.mockRejectedValueOnce(new PasskeyCancelledError()),
      () => getPasskey.mockRejectedValueOnce(new PasskeyConfigError()),
      (api: ReturnType<typeof fakeApi>) =>
        api.stepUpOptions.mockRejectedValueOnce(new ApiError(503, { error: "passkey_not_configured" })),
      (api: ReturnType<typeof fakeApi>) => {
        getPasskey.mockResolvedValueOnce({ id: "c" });
        api.stepUp.mockRejectedValueOnce(new ApiError(403, { error: "second_factor_failed" }));
      },
    ]) {
      const api = fakeApi();
      failure(api);
      const run = vi.fn().mockRejectedValue(stepUpRequired());
      await expect(withStepUp(api as unknown as ApiClient, run)).rejects.toBeInstanceOf(StepUpUnavailableError);
      expect(run).toHaveBeenCalledTimes(1);
    }
  });

  it("通信の失敗やサーバの混雑は、そのまま返す", async () => {
    const api = fakeApi();
    api.stepUpOptions.mockRejectedValueOnce(new TypeError("fetch failed"));
    const run = vi.fn().mockRejectedValue(stepUpRequired());
    await expect(withStepUp(api as unknown as ApiClient, run)).rejects.toBeInstanceOf(TypeError);
    const busy = fakeApi();
    getPasskey.mockResolvedValueOnce({ id: "c" });
    busy.stepUp.mockRejectedValueOnce(new ApiError(429, { error: "too_many_requests" }));
    await expect(withStepUp(busy as unknown as ApiClient, run)).rejects.not.toBeInstanceOf(StepUpUnavailableError);
  });
});
