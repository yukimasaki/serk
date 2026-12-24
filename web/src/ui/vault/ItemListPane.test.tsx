import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { ItemEntry } from "../../vault/session";
import { emptyPayload } from "../../vault/types";
import { ItemListPane } from "./ItemListPane";

function entry(id: string, title: string, updated: number): ItemEntry {
  return {
    id,
    vaultId: "v1",
    index: title,
    server: {
      id,
      vault_id: "v1",
      encrypted_payload: "",
      version: 1,
      revision: 1,
      created_at: updated,
      updated_at: updated,
      deleted_at: null,
    },
    payload: {
      ...emptyPayload(),
      title,
      tags: ["db"],
      sections: [
        {
          name: "",
          fields: [
            { name: "user", value: `${id}@example.com`, type: "text", protected: false },
            { name: "password", value: `secret-${id}`, type: "hidden", protected: true },
          ],
        },
      ],
    },
  };
}

const items = [entry("a", "A", 3), entry("b", "B", 2), entry("c", "C", 1)];

function renderPane(over: Partial<Parameters<typeof ItemListPane>[0]> = {}) {
  const props = {
    title: "個人",
    items,
    vaultNames: new Map([["v1", "個人"]]),
    showVault: false,
    activeKey: null,
    query: "",
    onQuery: vi.fn(),
    tags: [["db", 3]] as [string, number][],
    tag: null,
    onTag: vi.fn(),
    inTrash: false,
    syncing: false,
    onSync: vi.fn(),
    onNew: vi.fn(),
    onOpen: vi.fn(),
    onCopy: vi.fn(),
    ...over,
  };
  render(<ItemListPane {...props} />);
  return props;
}

describe("ItemListPane の種類の見出し", () => {
  it("種類ごとに見出しを付けて決まった順に並べ、見出しは件数に数えない", () => {
    const [a, b, c] = items as [ItemEntry, ItemEntry, ItemEntry];
    const props = renderPane({
      items: [
        { ...a, payload: null },
        { ...b, payload: { ...b.payload!, kind: "ssh_key" } },
        { ...c, payload: { ...c.payload!, kind: "login" } },
      ],
    });
    const headings = screen.getAllByRole("heading", { level: 2 }).map((h) => h.textContent);
    expect(headings).toEqual(["ログイン", "SSH 鍵", "復号できないアイテム"]);
    const rows = screen.getAllByRole("listitem");
    expect(rows).toHaveLength(3);
    expect(rows[2]).toHaveAttribute("aria-posinset", "3");
    expect(rows[2]).toHaveAttribute("aria-setsize", "3");
    // 見出しをまたいで、次のアイテムへ移る
    const first = screen.getByRole("button", { name: "C" });
    first.focus();
    fireEvent.keyDown(first, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "B" }));
    fireEvent.click(document.activeElement!);
    expect(props.onOpen).toHaveBeenCalledWith(expect.objectContaining({ id: "b" }));
  });
});

describe("ItemListPane の列とタグ", () => {
  it("一覧の列を表示し、すべてのアイテムの表示では Vault 列を含む", () => {
    renderPane({ showVault: true });
    const headings = within(screen.getByRole("group", { name: "列の見出し" }));
    for (const label of ["タイトル", "Vault", "タグ", "更新日"]) {
      expect(headings.getByText(label)).toBeVisible();
    }
  });

  it("タグを別々のチップにし、長いタグは省略して全文を参照できる", () => {
    const grapheme = "👩‍💻";
    const longTag = grapheme.repeat(17);
    const item = items[0]!;
    renderPane({ items: [{ ...item, payload: { ...item.payload!, tags: ["db", longTag] } }] });
    expect(screen.getByTitle("db")).toHaveTextContent(/^db$/);
    expect(screen.getByTitle(longTag)).toHaveTextContent(`${grapheme.repeat(16)}…`);
    expect(screen.getByRole("button", { name: "A" })).toHaveAccessibleDescription(new RegExp(longTag));
  });
});

describe("ItemListPane のキーボード操作", () => {
  it("/ で検索へ、検索の ↓ で一覧へ、↑↓ で行を移り、先頭の ↑ で検索に戻る", () => {
    renderPane();
    fireEvent.keyDown(window, { key: "/" });
    const search = screen.getByRole("searchbox", { name: "アイテムを検索" });
    expect(document.activeElement).toBe(search);
    fireEvent.keyDown(search, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "A" }));
    fireEvent.keyDown(document.activeElement!, { key: "ArrowDown" });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "B" }));
    fireEvent.keyDown(document.activeElement!, { key: "ArrowUp" });
    fireEvent.keyDown(document.activeElement!, { key: "ArrowUp" });
    expect(document.activeElement).toBe(search);
  });

  it("入力中は / を横取りしない", () => {
    renderPane();
    const search = screen.getByRole("searchbox", { name: "アイテムを検索" });
    search.focus();
    const ev = new KeyboardEvent("keydown", { key: "/", cancelable: true });
    window.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(false);
  });

  it("行で Enter を押すと開き、C でコピーする（ゴミ箱ではコピーしない）", () => {
    const props = renderPane();
    const row = screen.getByRole("button", { name: "B" });
    fireEvent.click(row);
    expect(props.onOpen).toHaveBeenCalledWith(items[1]);
    fireEvent.keyDown(row, { key: "c" });
    expect(props.onCopy).toHaveBeenCalledWith(items[1]);
  });

  it("検索で Enter を押すと、起点の行を開き、Esc で検索語を消す", () => {
    const props = renderPane({ query: "x" });
    const search = screen.getByRole("searchbox", { name: "アイテムを検索" });
    fireEvent.keyDown(search, { key: "Enter" });
    expect(props.onOpen).toHaveBeenCalledWith(items[0]);
    fireEvent.keyDown(search, { key: "Escape" });
    expect(props.onQuery).toHaveBeenCalledWith("");
  });

  it("IME の変換中の Enter・↓・Esc は横取りしない", () => {
    const props = renderPane({ query: "x" });
    const search = screen.getByRole("searchbox", { name: "アイテムを検索" });
    search.focus();
    fireEvent.keyDown(search, { key: "Enter", isComposing: true });
    fireEvent.keyDown(search, { key: "ArrowDown", keyCode: 229 });
    fireEvent.keyDown(search, { key: "Escape", isComposing: true });
    expect(props.onOpen).not.toHaveBeenCalled();
    expect(props.onQuery).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(search);
  });

  it("行の名前はタイトルだけにし、補足（ユーザー名・タグ・更新日時）は説明として読ませる。秘密の値は出さない", () => {
    renderPane();
    const row = screen.getByRole("button", { name: "A" });
    expect(row).toHaveAccessibleDescription(/a@example\.com・db・更新/);
    expect(document.body.textContent).not.toContain("secret-a");
    expect(screen.getByRole("button", { name: "passwordをコピー（A）" })).toBeInTheDocument();
  });

  it("ゴミ箱では、コピーのボタンとタグのチップを出さない", () => {
    renderPane({ inTrash: true, onNew: undefined });
    expect(screen.queryByRole("button", { name: /をコピー/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("group", { name: "タグでフィルター" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "アイテムを追加" })).not.toBeInTheDocument();
  });
});

describe("ItemListPane の［インポート］", () => {
  it("アイテムがあっても上のバーに出し、押すと onImport を呼ぶ", () => {
    const props = renderPane({ onImport: vi.fn() });
    const buttons = screen.getAllByRole("button", { name: "インポート" });
    expect(buttons).toHaveLength(1);
    fireEvent.click(buttons[0]!);
    expect(props.onImport).toHaveBeenCalledTimes(1);
  });

  it("アイテムが無ければ、一覧の場所にも出す", () => {
    const props = renderPane({ items: [], onImport: vi.fn() });
    expect(screen.getByText("アイテムはありません")).toBeInTheDocument();
    const buttons = screen.getAllByRole("button", { name: "インポート" });
    expect(buttons).toHaveLength(2);
    fireEvent.click(buttons[1]!);
    expect(props.onImport).toHaveBeenCalledTimes(1);
  });

  it("検索で一致しないときは出さない", () => {
    renderPane({ items: [], query: "zzz", onImport: vi.fn() });
    expect(screen.getByText("一致するアイテムがありません")).toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: "インポート" })).toHaveLength(1);
  });
});
