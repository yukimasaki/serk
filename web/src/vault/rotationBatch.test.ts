import { describe, expect, it } from "vitest";
import type { RotationPiece } from "../api/client";
import { RotationBatcher } from "./rotationBatch";

describe("RotationBatcher", () => {
  it("小さなかけらが多くても、JSON 本文のバイト数で上限を超えないように分ける", async () => {
    const limit = 4096;
    const bodies: string[] = [];
    const batcher = new RotationBatcher("rot_abc", async (pieces) => {
      bodies.push(JSON.stringify({ rotation_id: "rot_abc", pieces }));
    }, limit);
    // 暗号文の合計はわずかでも、ID や JSON のキーの分で本文は大きくなる。
    const pieces: RotationPiece[] = Array.from({ length: 500 }, (_, n) => ({
      id: `item-${n}-${"x".repeat(40)}`,
      version: 1_000_000 + n,
      revision_number: n,
      encrypted_payload: "v1:e",
    }));
    for (const p of pieces) await batcher.add(p);
    await batcher.flush();
    expect(pieces.reduce((sum, p) => sum + p.encrypted_payload.length, 0)).toBeLessThan(limit);
    expect(bodies.length).toBeGreaterThan(1);
    for (const body of bodies) expect(new TextEncoder().encode(body).byteLength).toBeLessThanOrEqual(limit);
    expect(bodies.flatMap((b) => (JSON.parse(b) as { pieces: RotationPiece[] }).pieces)).toEqual(pieces);
  });
});
