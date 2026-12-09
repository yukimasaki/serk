import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { AppShell } from "./AppShell";

function renderShell(onBack = vi.fn()) {
  render(
    <AppShell
      top={<button type="button">同期</button>}
      nav={
        <nav aria-label="Vault">
          <button type="button" data-nav-pick>
            個人
          </button>
          <button type="button">新規 Vault</button>
        </nav>
      }
      list={<section aria-label="アイテム" />}
      detail={<section aria-label="詳細" />}
      detailOpen
      onBack={onBack}
    />,
  );
}

describe("AppShell", () => {
  it("［メニュー］で nav を引き出すと、nav をモーダルにしてほかの部分を inert にし、最初の操作にフォーカスを移す", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "メニュー" }));
    const dialog = screen.getByRole("dialog", { name: "Vault" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(document.activeElement).toHaveTextContent("個人");
    expect(screen.getByRole("button", { name: "同期", hidden: true }).closest("header")).toHaveAttribute("inert");
  });

  it("入力欄を開くだけのボタンでは閉じず、Vault を選んだら閉じて［メニュー］にフォーカスを戻す", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "メニュー" }));
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    expect(screen.getByRole("dialog", { name: "Vault" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "個人" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "メニュー" }));
  });

  it("Esc で閉じる", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "メニュー" }));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("詳細を開いているときは［戻る］で一覧に戻る", () => {
    const onBack = vi.fn();
    renderShell(onBack);
    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    expect(onBack).toHaveBeenCalledOnce();
  });
});
