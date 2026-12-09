import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AppShell, useShellNav } from "./AppShell";

function Opener() {
  const { openNav } = useShellNav();
  return (
    <button type="button" onClick={(e) => openNav(e.currentTarget)}>
      Vault を切り替え
    </button>
  );
}

function renderShell({ detailOpen = true, onBack = vi.fn() } = {}) {
  return render(
    <AppShell
      banner={<p>通知</p>}
      nav={
        <nav aria-label="Vault">
          <button type="button" data-nav-pick>
            個人
          </button>
          <button type="button">新規 Vault</button>
        </nav>
      }
      list={
        <section aria-label="アイテム">
          <Opener />
          <button type="button" data-slot="row" tabIndex={0}>
            行
          </button>
        </section>
      }
      detail={<section aria-label="詳細" />}
      detailOpen={detailOpen}
      onBack={onBack}
    />,
  );
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("AppShell", () => {
  it("nav を引き出すと、nav をモーダルにしてほかの部分を inert にし、最初の操作にフォーカスを移す", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "Vault を切り替え" }));
    const dialog = screen.getByRole("dialog", { name: "Vault" });
    expect(dialog).toHaveAttribute("aria-modal", "true");
    expect(document.activeElement).toHaveTextContent("個人");
    expect(screen.getByText("通知").parentElement).toHaveAttribute("inert");
  });

  it("入力欄を開くだけのボタンでは閉じず、Vault を選んだら閉じて、開いたボタンにフォーカスを戻す", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "Vault を切り替え" }));
    fireEvent.click(screen.getByRole("button", { name: "新規 Vault" }));
    expect(screen.getByRole("dialog", { name: "Vault" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "個人" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Vault を切り替え" }));
  });

  it("Esc で閉じる", () => {
    renderShell();
    fireEvent.click(screen.getByRole("button", { name: "Vault を切り替え" }));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("1 ペインの幅では、詳細を開いたら［戻る］へ、閉じたら一覧の行へフォーカスを移す", () => {
    vi.stubGlobal("matchMedia", (q: string) => ({
      matches: q.includes("max-width"),
      addEventListener() {},
      removeEventListener() {},
    }));
    const onBack = vi.fn();
    const view = renderShell({ detailOpen: false, onBack });
    view.rerender(
      <AppShell
        nav={null}
        list={
          <button type="button" data-slot="row" tabIndex={0}>
            行
          </button>
        }
        detail={null}
        detailOpen
        onBack={onBack}
      />,
    );
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "戻る" }));
    fireEvent.click(screen.getByRole("button", { name: "戻る" }));
    expect(onBack).toHaveBeenCalledOnce();
    view.rerender(
      <AppShell
        nav={null}
        list={
          <button type="button" data-slot="row" tabIndex={0}>
            行
          </button>
        }
        detail={null}
        detailOpen={false}
        onBack={onBack}
      />,
    );
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "行" }));
  });
});
