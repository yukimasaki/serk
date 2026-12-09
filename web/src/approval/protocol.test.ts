import { parseIncoming } from "./protocol";

describe("parseIncoming（設計書の 6-2）", () => {
  it("show・guard・armed・verifying を受け取る", () => {
    expect(
      parseIncoming({ type: "show", heading: "h", lines: ["a", ""], approve: "承認", timed: null }),
    ).toEqual({ type: "show", heading: "h", lines: ["a", ""], approve: "承認", timed: null });
    expect(parseIncoming({ type: "show", heading: "h", lines: [], approve: "a", timed: "15 分間承認" })).toMatchObject({
      timed: "15 分間承認",
    });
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
      { type: "show", heading: 1, lines: [], approve: "a", timed: null },
      { type: "show", heading: "h", lines: "a", approve: "a", timed: null },
      { type: "show", heading: "h", lines: [1], approve: "a", timed: null },
      { type: "show", heading: "h", lines: [], approve: "a" },
      { type: "show", heading: "h", lines: [], approve: "a", timed: 15 },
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
