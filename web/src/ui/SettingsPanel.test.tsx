import { render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clipboardGuard } from "../lib/clipboard";
import { SettingsPanel } from "./SettingsPanel";

afterEach(() => vi.restoreAllMocks());

// jsdom はレイアウトを計算しないので、描画したクラスで決まりを確かめる。
describe("設定の画面のレイアウト", () => {
  it("行は折り返し、注記は選択欄の下の行に置き、選択欄は行の幅を超えない（幅 320px でもはみ出さない）", () => {
    vi.spyOn(clipboardGuard, "getAutoClearBlocked").mockReturnValue(true);
    const { container } = render(<SettingsPanel onClose={() => {}} />);

    const rows = container.querySelectorAll('[data-slot="settings-row"]');
    expect(rows.length).toBeGreaterThanOrEqual(2);
    for (const row of rows) expect(row).toHaveClass("flex", "flex-wrap");

    const note = screen.getByText("このブラウザでは自動で消去できません");
    expect(note.parentElement).toHaveClass("basis-full");
    expect(screen.getByLabelText("クリップボードの消去")).toHaveAccessibleDescription(
      "このブラウザでは自動で消去できません",
    );

    for (const name of ["自動ロック", "クリップボードの消去"]) {
      const wrapper = screen.getByLabelText(name).closest('[data-slot="native-select-wrapper"]')!;
      expect(wrapper).toHaveClass("max-w-full");
      expect(wrapper.className).not.toMatch(/(^|\s)min-w-(?!0\b)/);
      expect(wrapper.parentElement).toHaveClass("max-w-full");
    }
  });
});

describe("第三者ライセンス（#120）", () => {
  it("一覧へのリンクを出す", () => {
    render(<SettingsPanel onClose={() => {}} />);
    const link = screen.getByRole("link", { name: "第三者ライセンス" });
    expect(link).toHaveAttribute("href", "/THIRD-PARTY-NOTICES.txt");
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
  });
});
