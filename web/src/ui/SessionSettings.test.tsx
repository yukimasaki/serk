import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { SessionInfo } from "../api/client";
import { SessionSettings } from "./SessionSettings";

describe("SessionSettings", () => {
  it("CLI の承認で発行したセッションを表示し、そのセッションだけを失効する", async () => {
    const api = {
      sessions: vi.fn(async (): Promise<SessionInfo[]> => [
        { id: "current", device_name: "Browser", kind: "full", login_method: "auth_key", current: true, last_used_at: 1 },
        { id: "approved", device_name: "Remote CLI", kind: "cli_approval", login_method: "cli_approval", current: false, last_used_at: 2 },
      ]),
      revokeSession: vi.fn(async () => undefined),
    };
    const confirm = vi.spyOn(window, "confirm").mockReturnValue(true);
    try {
      render(<SessionSettings api={api} />);
      fireEvent.click(screen.getByRole("button", { name: "セッションを表示" }));
      expect(await screen.findByText("CLI の承認でログイン")).toBeInTheDocument();
      expect(screen.getByText("Browser（現在）")).toBeInTheDocument();
      expect(screen.queryByRole("button", { name: "Browser を失効" })).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole("button", { name: "Remote CLI を失効" }));
      await waitFor(() => expect(screen.queryByText("Remote CLI")).not.toBeInTheDocument());
      expect(api.revokeSession).toHaveBeenCalledWith("approved");
      expect(screen.getByText("Browser（現在）")).toBeInTheDocument();
    } finally {
      confirm.mockRestore();
    }
  });
});
