import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clipboardGuard } from "../lib/clipboard";
import { ImportPanel } from "./ImportPanel";
import { IMPORT_GUIDE_URL } from "./vault/importGuide";

describe("ImportPanel", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("AI エージェントへの 1 行に、サーバの URL と手順の場所を入れて出し、［コピー］で写せる", async () => {
    const writeText = vi.spyOn(clipboardGuard, "copyPlain").mockResolvedValue(undefined);
    render(
      <ImportPanel serverUrl="https://serk.example.com" email="dev@example.com" vaultId="uHDZb1UW9G1srXDbW9c5AQ" onClose={vi.fn()} />,
    );
    expect(screen.getByRole("heading", { name: "インポート" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "AI エージェントへの指示をコピー" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
    const copied = writeText.mock.calls[0]![0] as string;
    expect(copied).toContain("https://serk.example.com");
    expect(copied).toContain(IMPORT_GUIDE_URL);
    expect(copied).not.toContain("dev@example.com");
  });

  it("CLI のコマンドを並べ、手順へのリンクを出す", () => {
    render(
      <ImportPanel serverUrl="https://serk.example.com" email="dev@example.com" vaultId="uHDZb1UW9G1srXDbW9c5AQ" onClose={vi.fn()} />,
    );
    expect(screen.getByText(/serk import bitwarden '<書き出したファイル>' --vault uHDZb1UW9G1srXDbW9c5AQ/)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "手順" })).toHaveAttribute("href", IMPORT_GUIDE_URL);
  });
});
