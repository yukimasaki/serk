import { describe, expect, it } from "vitest";
import { cn } from "./cn";

describe("cn（M3E のユーティリティを知っている結合）", () => {
  it("文字の大きさ（text-label-large）と文字の色（text-on-primary）を、どちらも残す", () => {
    expect(cn("text-label-large", "text-on-primary")).toBe("text-label-large text-on-primary");
  });

  it("同じ種類のユーティリティは後ろを残す", () => {
    expect(cn("text-body-large", "text-body-small")).toBe("text-body-small");
    expect(cn("shadow-elevation-1", "shadow-elevation-2")).toBe("shadow-elevation-2");
    expect(cn("state-layer-primary", "state-layer-error")).toBe("state-layer-error");
  });

  it("state-layer と、その色の指定は別の種類として扱う", () => {
    expect(cn("state-layer", "state-layer-primary")).toBe("state-layer state-layer-primary");
  });
});
