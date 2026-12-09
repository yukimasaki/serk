import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SettingsPanel } from "./SettingsPanel";

describe("SettingsPanel", () => {
  it("第三者ライセンスの一覧へのリンクを出す（#120）", () => {
    render(<SettingsPanel onClose={() => {}} />);
    const link = screen.getByRole("link", { name: "第三者ライセンス" });
    expect(link).toHaveAttribute("href", "/THIRD-PARTY-NOTICES.txt");
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
  });
});
