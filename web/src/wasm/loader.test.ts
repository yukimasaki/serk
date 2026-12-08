import { describe, expect, it, vi } from "vitest";
import { WasmLoadError, cachedLoader } from "./index";

describe("cachedLoader", () => {
  it("失敗したら覚えておかずに次の呼び出しで読み込み直し、成功したら使い回す", async () => {
    const load = vi.fn().mockRejectedValueOnce(new TypeError("Failed to fetch")).mockResolvedValue(undefined);
    const loadWasm = cachedLoader(load);
    await expect(loadWasm()).rejects.toBeInstanceOf(WasmLoadError);
    await expect(loadWasm()).resolves.toBeUndefined();
    await expect(loadWasm()).resolves.toBeUndefined();
    expect(load).toHaveBeenCalledTimes(2);
  });
});
