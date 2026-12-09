import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { VirtualList } from "./VirtualList";

const items = Array.from({ length: 5000 }, (_, i) => `アイテム ${i}`);

function renderList() {
  return render(
    <VirtualList
      label="一覧"
      items={items}
      rowHeight={64}
      getKey={(s) => s}
      renderRow={(s) => <button type="button">{s}</button>}
    />,
  );
}

describe("VirtualList", () => {
  it("5000 件でも、見えている範囲の行だけを描く", () => {
    renderList();
    const rows = screen.getAllByRole("listitem");
    expect(rows.length).toBeLessThan(60);
    expect(screen.getByText("アイテム 0")).toBeInTheDocument();
    expect(screen.queryByText("アイテム 4999")).not.toBeInTheDocument();
    expect(rows[0]).toHaveAttribute("aria-setsize", "5000");
  });

  it("スクロールした位置の行を描き、全体の高さは件数ぶんにする", () => {
    renderList();
    const list = screen.getByRole("list", { name: "一覧" });
    list.scrollTop = 4990 * 64;
    fireEvent.scroll(list);
    expect(screen.getByText("アイテム 4999")).toBeInTheDocument();
    expect(screen.queryByText("アイテム 0")).not.toBeInTheDocument();
    const last = screen.getByText("アイテム 4999").parentElement!;
    expect(last).toHaveAttribute("aria-posinset", "5000");
    expect(last.style.transform).toBe(`translateY(${4999 * 64}px)`);
    expect((list.firstElementChild as HTMLElement).style.height).toBe(`${5000 * 64}px`);
  });
});

describe("VirtualList の pinIndex", () => {
  it("見えている範囲の外でも、pinIndex の行は描いておく（フォーカスしている行を DOM から外さない）", () => {
    render(
      <VirtualList
        label="一覧"
        items={items}
        rowHeight={64}
        getKey={(s) => s}
        pinIndex={4000}
        renderRow={(s) => <button type="button">{s}</button>}
      />,
    );
    const pinned = screen.getByText("アイテム 4000").parentElement!;
    expect(pinned).toHaveAttribute("aria-posinset", "4001");
    expect(pinned.style.transform).toBe(`translateY(${4000 * 64}px)`);
    expect(screen.getByText("アイテム 0")).toBeInTheDocument();
  });
});
