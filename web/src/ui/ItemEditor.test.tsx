import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { emptyPayload, sectionsForKind, type ItemPayload } from "../vault/types";
import { ItemEditor } from "./ItemEditor";

function renderEditor(onSave: (p: ItemPayload) => Promise<void>, mode: "create" | "edit" = "create", initial = emptyPayload()) {
  render(<ItemEditor mode={mode} title="新規アイテム" initial={initial} onSave={onSave} onCancel={() => {}} />);
}

describe("ItemEditor の「ログイン」の種類", () => {
  it("選ぶと、ユーザー名・パスワード・URL のフィールドが出て、そのまま保存できる", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    renderEditor(onSave);
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "login" } });
    expect(screen.getByLabelText("フィールド 1 の名前")).toHaveValue("username");
    expect(screen.getByLabelText("フィールド 2 の名前")).toHaveValue("password");
    expect(screen.getByLabelText("フィールド 3 の名前")).toHaveValue("url");
    expect(screen.getByLabelText("フィールド 3 の種類")).toHaveValue("url");

    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "example" } });
    fireEvent.change(screen.getByLabelText("フィールド 1 の値"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("フィールド 3 の値"), { target: { value: "https://example.com" } });
    // 複数の URL は、型 URL のフィールドを足して持つ。
    fireEvent.click(screen.getByRole("button", { name: "フィールドを追加" }));
    fireEvent.change(screen.getByLabelText("フィールド 4 の名前"), { target: { value: "url-2" } });
    fireEvent.change(screen.getByLabelText("フィールド 4 の種類"), { target: { value: "url" } });
    fireEvent.change(screen.getByLabelText("フィールド 4 の値"), { target: { value: "https://example.org" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    await vi.waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    const saved = onSave.mock.calls[0]![0] as ItemPayload;
    expect(saved.kind).toBe("login");
    expect(saved.sections[0]!.fields.map((f) => [f.name, f.type, f.value])).toEqual([
      ["username", "text", "alice"],
      ["password", "hidden", ""],
      ["url", "url", "https://example.com"],
      ["url-2", "url", "https://example.org"],
    ]);
  });

  it("値を入れたあとで種類を変えても、入力済みのフィールドは消さない", () => {
    renderEditor(vi.fn());
    fireEvent.change(screen.getByLabelText("フィールド 1 の値"), { target: { value: "secret" } });
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "login" } });
    expect(screen.getByLabelText("フィールド 1 の値")).toHaveValue("secret");
    expect(screen.queryByLabelText("フィールド 2 の名前")).toBeNull();
  });

  it("フィールドの名前だけ変えたあとで種類を変えても、フィールドは消さない", () => {
    renderEditor(vi.fn());
    fireEvent.change(screen.getByLabelText("フィールド 1 の名前"), { target: { value: "token" } });
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "login" } });
    expect(screen.getByLabelText("フィールド 1 の名前")).toHaveValue("token");
    expect(screen.queryByLabelText("フィールド 2 の名前")).toBeNull();
  });

  it("編集では、既定の並びのまま空欄で保存したアイテムも、種類を変えてフィールドを消さない", () => {
    const login = { ...emptyPayload(), kind: "login", sections: sectionsForKind("login") };
    renderEditor(vi.fn(), "edit", login);
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "secret_bundle" } });
    expect(screen.getByLabelText("種類")).toHaveValue("secret_bundle");
    expect(screen.getByLabelText("フィールド 3 の名前")).toHaveValue("url");
  });
});
