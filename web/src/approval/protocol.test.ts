import { parseIncoming } from "./protocol";
import fixture from "./screens.fixture.json";

describe("parseIncoming（設計書の 6-2）", () => {
  it("show・guard・armed・verifying を受け取る", () => {
    for (const prompt of Object.values(fixture)) {
      expect(parseIncoming({ type: "show", prompt })).toEqual({ type: "show", prompt });
    }
    expect(parseIncoming({ type: "guard", gen: 0 })).toEqual({ type: "guard", gen: 0 });
    expect(parseIncoming({ type: "armed", gen: 7 })).toEqual({ type: "armed", gen: 7 });
    expect(parseIncoming({ type: "verifying" })).toEqual({ type: "verifying" });
  });

  it("形の違うものは捨てる", () => {
    for (const bad of [
      null,
      "show",
      [],
      {},
      { type: "unknown" },
      { type: "choose", button: "approve", gen: 1 },
      { type: "show" },
      { type: "show", prompt: { heading: "h" } },
      { type: "show", prompt: { ...fixture.unlock, heading: 1 } },
      { type: "show", prompt: { ...fixture.unlock, items: [{ label: "a", value: 1, mono: false }] } },
      { type: "show", prompt: { ...fixture.unlock, vaults: [{}] } },
      // 知らない項目は、出さずに承認させない
      { type: "show", prompt: { ...fixture.unlock, extra: "x" } },
      { type: "guard" },
      { type: "guard", gen: -1 },
      { type: "armed", gen: 1.5 },
      { type: "armed", gen: "1" },
    ]) {
      expect(parseIncoming(bad)).toBeNull();
    }
  });

  it("余分なフィールドは表示に使わない", () => {
    expect(parseIncoming({ type: "verifying", heading: "x" })).toEqual({ type: "verifying" });
  });
});
