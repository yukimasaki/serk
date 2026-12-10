import { describe, expect, it } from "vitest";
import { linkableUrl } from "./url";

describe("linkableUrl", () => {
  it("http・https だけをリンクにする", () => {
    expect(linkableUrl("https://example.com/login")).toBe("https://example.com/login");
    expect(linkableUrl("HTTP://Example.com")).toBe("http://example.com/");
  });

  it.each([
    "ms-settings:privacy",
    "javascript:alert(1)",
    "JavaScript:alert(1)",
    "data:text/html,<p>x</p>",
    "file:///etc/passwd",
    "vbscript:msgbox",
    "mailto:a@example.com",
    "example.com",
    "/relative/path",
    "",
  ])("%s はリンクにしない", (value) => {
    expect(linkableUrl(value)).toBeNull();
  });

  it("空白や制御文字を含む URL はリンクにしない", () => {
    expect(linkableUrl(" https://example.com")).toBeNull();
    expect(linkableUrl("java\tscript:alert(1)")).toBeNull();
    expect(linkableUrl("https://example.com/\n")).toBeNull();
    expect(linkableUrl("https://example.com/a\u00A0b")).toBeNull();
    expect(linkableUrl("https://example.com/a\u0085b")).toBeNull();
    expect(linkableUrl("https://example.com/\u202Egpj.exe")).toBeNull();
    expect(linkableUrl(null)).toBeNull();
  });
});
