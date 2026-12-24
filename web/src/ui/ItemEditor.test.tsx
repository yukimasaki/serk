import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { emptyPayload, sectionsForKind, type ItemPayload } from "../vault/types";
import { ItemEditor } from "./ItemEditor";

function renderEditor(
  onSave: (p: ItemPayload) => Promise<void>,
  mode: "create" | "edit" = "create",
  initial = emptyPayload(),
) {
  render(<ItemEditor mode={mode} title="新規アイテム" initial={initial} vaultId="v1" onSave={onSave} onCancel={() => {}} />);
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

describe("ItemEditor の URL の確認（#419）", () => {
  const MESSAGE = "自動入力に使えない URL です（例：https://example.com）";

  function renderLogin(onSave = vi.fn().mockResolvedValue(undefined)) {
    renderEditor(onSave, "edit", { ...emptyPayload(), kind: "login", title: "T", sections: sectionsForKind("login") });
    return onSave;
  }

  it.each(["", "https://example.com", "example.com", "example.com:8443/login", " example.com ", "192.0.2.10"])(
    "使える URL（%j）では何も出さない",
    (value) => {
      renderLogin();
      fireEvent.change(screen.getByLabelText("フィールド 3 の値"), { target: { value } });
      expect(screen.queryByText(MESSAGE)).toBeNull();
    },
  );

  it("https:// を省いた URL を、入力したまま保存する", async () => {
    const onSave = renderLogin();
    fireEvent.change(screen.getByLabelText("フィールド 3 の値"), { target: { value: "example.com" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    expect((onSave.mock.calls[0]![0] as ItemPayload).sections[0]!.fields.at(-1)!.value).toBe("example.com");
  });

  it.each(["none", "user@example.com", "javascript:alert(1)", "exam ple.com", "/login", "androidapp://com.example.app"])(
    "使えない値（%j）は入力した時点で知らせ、保存は止めない",
    async (value) => {
      const onSave = renderLogin();
      const input = screen.getByLabelText("フィールド 3 の値");
      fireEvent.change(input, { target: { value } });
      expect(input).toHaveAccessibleDescription(MESSAGE);
      fireEvent.click(screen.getByRole("button", { name: "保存" }));
      await vi.waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    },
  );

  it("URL 以外の種類のフィールドと、ログイン以外のアイテムでは確かめない", () => {
    renderLogin();
    fireEvent.change(screen.getByLabelText("フィールド 1 の値"), { target: { value: "none" } });
    fireEvent.change(screen.getByLabelText("フィールド 3 の値"), { target: { value: "none" } });
    expect(screen.getAllByText(MESSAGE)).toHaveLength(1);
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "api_credential" } });
    expect(screen.queryByText(MESSAGE)).toBeNull();
  });
});

describe("ItemEditor の「カード」の種類", () => {
  it("選ぶと、名義人・ブランド・番号・有効期限・セキュリティコードのフィールドが出て、番号とコードは伏せる", () => {
    renderEditor(vi.fn());
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "card" } });
    const names = Array.from({ length: 6 }, (_, i) => screen.getByLabelText(`フィールド ${i + 1} の名前`));
    expect(names.map((el) => (el as HTMLInputElement).value)).toEqual([
      "cardholder",
      "brand",
      "number",
      "exp_month",
      "exp_year",
      "security_code",
    ]);
    expect(screen.getByLabelText("フィールド 3 の種類")).toHaveValue("hidden");
    expect(screen.getByLabelText("フィールド 6 の種類")).toHaveValue("hidden");
    // 番号とセキュリティコードの値の欄は、入力中も伏せる。
    expect(screen.getByLabelText("フィールド 3 の値")).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("フィールド 6 の値")).toHaveAttribute("type", "password");
    expect(screen.getByLabelText("フィールド 1 の値")).toHaveAttribute("type", "text");
  });
});

describe("ItemEditor の必須と任意（#94）", () => {
  it("必須の欄に「必須」を出し、任意のセクション名は枠の無い小さな欄にする", () => {
    renderEditor(vi.fn());
    const title = screen.getByLabelText("タイトル");
    expect(title).toBeRequired();
    expect(title).toHaveAccessibleDescription("必須");
    const sectionName = screen.getByLabelText("セクション 1 の名前");
    expect(sectionName).not.toBeRequired();
    expect(sectionName).toHaveAttribute("placeholder", "セクション名（任意）");
  });

  it("タイトルを空のまま保存すると、保存せず、どの欄かを知らせてその欄にフォーカスを移す", async () => {
    const onSave = vi.fn();
    renderEditor(onSave);
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("未入力の必須フィールド（タイトル）");
    const title = screen.getByLabelText("タイトル");
    expect(title).toHaveAttribute("aria-invalid", "true");
    expect(title).toHaveAccessibleDescription("タイトルを入力してください");
    expect(document.activeElement).toBe(title);
    expect(onSave).not.toHaveBeenCalled();

    // 入力すれば保存できる
    fireEvent.change(title, { target: { value: "T" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
  });

  it("作成では作成先の Vault を選べ、選んだ Vault に保存する", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    render(
      <ItemEditor
        mode="create"
        title="新規アイテム"
        initial={emptyPayload()}
        vaults={[
          { id: "v1", name: "個人" },
          { id: "v2", name: "仕事" },
        ]}
        vaultId="v1"
        onSave={onSave}
        onCancel={() => {}}
      />,
    );
    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "T" } });
    fireEvent.change(screen.getByLabelText("Vault"), { target: { value: "v2" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ title: "T" }), "v2"));
  });

  it("作成中に、選んでいた Vault が同期で消えたら、別の Vault に黙って替えず、選び直すまで保存しない", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    const props = {
      mode: "create" as const,
      title: "新規アイテム",
      initial: emptyPayload(),
      vaultId: "v1",
      onSave,
      onCancel: () => {},
    };
    const { rerender } = render(
      <ItemEditor
        {...props}
        vaults={[
          { id: "v1", name: "個人" },
          { id: "v2", name: "仕事" },
        ]}
      />,
    );
    fireEvent.change(screen.getByLabelText("Vault"), { target: { value: "v2" } });
    rerender(<ItemEditor {...props} vaults={[{ id: "v1", name: "個人" }]} />);
    await vi.waitFor(() => expect(screen.getByLabelText("Vault")).toHaveValue(""));
    expect(await screen.findByText("Vault を選んでください")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "T" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(screen.getByText(/未入力の必須フィールド/)).toBeInTheDocument());
    expect(onSave).not.toHaveBeenCalled();
    // 選び直すと保存でき、エラーの表示も消える
    fireEvent.change(screen.getByLabelText("Vault"), { target: { value: "v1" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ title: "T" }), "v1"));
    expect(screen.queryByText("Vault を選んでください")).toBeNull();
  });
});

describe("ItemEditor のタグ名の上限", () => {
  it("81 文字のタグは Enter でも保存でも追加せず、80 文字なら追加できる", async () => {
    const onSave = vi.fn();
    renderEditor(onSave);
    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "T" } });
    const tag = screen.getByLabelText("タグ");
    const limit = "🔖".repeat(80);
    fireEvent.change(tag, { target: { value: `${limit}追` } });
    expect(tag).toBeInvalid();
    expect(tag).toHaveAccessibleDescription("タグは 80 文字以内で入力してください");
    fireEvent.keyDown(tag, { key: "Enter" });
    expect(screen.queryByRole("list", { name: "タグの一覧" })).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(tag).toHaveFocus());
    expect(onSave).not.toHaveBeenCalled();

    fireEvent.change(tag, { target: { value: ` ${limit} ` } });
    expect(tag).toBeValid();
    fireEvent.keyDown(tag, { key: "Enter" });
    expect(tag).toHaveValue("");
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ tags: [limit] }), "v1"));
  });

  it("保存済みの上限を超えたタグを保持して別のフィールドを編集できる", async () => {
    const onSave = vi.fn();
    const existing = "既".repeat(81);
    renderEditor(onSave, "edit", { ...emptyPayload(), title: "T", tags: [existing] });
    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "T2" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() =>
      expect(onSave).toHaveBeenCalledWith(expect.objectContaining({ title: "T2", tags: [existing] }), "v1"),
    );
  });
});

describe("ItemEditor の削除のあとのフォーカス", () => {
  it("フィールドを削除すると、隣の行の名前の欄へ、最後の 1 つなら［フィールドを追加］へフォーカスを移す", async () => {
    renderEditor(vi.fn());
    fireEvent.click(screen.getByRole("button", { name: "フィールドを追加" }));
    fireEvent.click(screen.getByRole("button", { name: "フィールドを追加" }));
    // 真ん中を消すと、後ろの行が詰まって同じ位置に来るので、その行の名前の欄へ
    fireEvent.click(screen.getByRole("button", { name: "フィールド 2 を削除" }));
    await vi.waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("フィールド 2 の名前")));
    // 末尾を消すと、1 つ前の行へ
    fireEvent.click(screen.getByRole("button", { name: "フィールド 2 を削除" }));
    await vi.waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("フィールド 1 の名前")));
    // 最後の 1 つを消すと、［フィールドを追加］へ
    fireEvent.click(screen.getByRole("button", { name: "フィールド 1 を削除" }));
    await vi.waitFor(() =>
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "フィールドを追加" })),
    );
  });

  it("セクションを削除すると、隣のセクションの名前の欄へフォーカスを移す", async () => {
    renderEditor(vi.fn());
    fireEvent.click(screen.getByRole("button", { name: "セクションを追加" }));
    fireEvent.click(screen.getAllByRole("button", { name: "セクションを削除" })[1]!);
    await vi.waitFor(() => expect(document.activeElement).toBe(screen.getByLabelText("セクション 1 の名前")));
  });
});

describe("ItemEditor の知らない欄（#143）", () => {
  it("編集して保存しても、アイテム・セクション・フィールドの知らない欄を残す", async () => {
    const onSave = vi.fn().mockResolvedValue(undefined);
    const initial = {
      ...emptyPayload(),
      title: "API",
      favorite: true,
      sections: [
        {
          name: "",
          collapsed: true,
          fields: [{ name: "token", value: "t", type: "hidden", protected: false, expires_at: "2027-01-01" }],
        },
      ],
    } as unknown as ItemPayload;
    renderEditor(onSave, "edit", initial);
    fireEvent.change(screen.getByLabelText("タイトル"), { target: { value: "API 2" } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));
    await vi.waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    const saved = onSave.mock.calls[0]![0] as unknown as Record<string, unknown> & ItemPayload;
    expect(saved.title).toBe("API 2");
    expect(saved.favorite).toBe(true);
    expect(saved.sections[0]).toMatchObject({ collapsed: true });
    expect(saved.sections[0]!.fields[0]).toMatchObject({ value: "t", expires_at: "2027-01-01" });
  });
});

describe("ItemEditor のスペルチェック（#221）", () => {
  it("文字を入れる欄（タイトル・セクション名・フィールドの名前と値・タグ・メモ）は、どれもスペルチェックを無効にする", () => {
    renderEditor(vi.fn());
    fireEvent.change(screen.getByLabelText("種類"), { target: { value: "login" } });
    // 複数行のフィールドとセクションも足し、textarea と input の両方を並べて調べる。
    fireEvent.change(screen.getByLabelText("フィールド 1 の種類"), { target: { value: "multiline" } });
    fireEvent.click(screen.getByRole("button", { name: "セクションを追加" }));
    const fields = [...document.querySelectorAll<HTMLElement>("input, textarea")].filter(
      (el) => !(el instanceof HTMLInputElement && ["checkbox", "radio", "hidden", "file"].includes(el.type)),
    );
    expect(fields.some((el) => el instanceof HTMLTextAreaElement)).toBe(true);
    expect(fields.length).toBeGreaterThanOrEqual(8);
    const missing = fields
      .filter((el) => el.getAttribute("spellcheck") !== "false")
      .map((el) => el.getAttribute("aria-label") ?? el.id);
    expect(missing).toEqual([]);
  });
});
