import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { clipboardGuard } from "../lib/clipboard";
import { newSecretKey, type VaultSession } from "../vault/session";
import { loadWasm } from "../wasm";
import { printer } from "./EmergencyKit";
import { SettingsPanel } from "./SettingsPanel";

/**
 * パスキーを登録していないアカウント（パスキーの節は［パスキーを追加］だけを出す）。`GET /account` は、
 * ほかの端末でメールアドレスを変えたあとの今の値を返す。
 */
const noPasskeys = {
  passkeys: async () => [],
  account: async () => ({ account_id: "acct-1", email: "now@example.com", master_key_generation: 0, passkeys: 0 }),
};

function stubSession(
  verify: (password: string, secretKey: string) => Promise<boolean> = async () => true,
  api: Record<string, unknown> = noPasskeys,
) {
  return {
    email: "user@example.com",
    accountId: "acct-1",
    locked: false,
    api,
    subscribe: () => () => {},
    verifyCredentials: vi.fn(verify),
  } as unknown as VaultSession;
}

afterEach(() => vi.restoreAllMocks());

// jsdom はレイアウトを計算しないので、描画したクラスで決まりを確かめる。
describe("設定の画面のレイアウト", () => {
  it("行は折り返し、注記は選択欄の下の行に置き、選択欄は行の幅を超えない（幅 320px でもはみ出さない）", () => {
    vi.spyOn(clipboardGuard, "getAutoClearBlocked").mockReturnValue(true);
    const { container } = render(<SettingsPanel session={stubSession()} onClose={() => {}} />);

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
    render(<SettingsPanel session={stubSession()} onClose={() => {}} />);
    const link = screen.getByRole("link", { name: "第三者ライセンス" });
    expect(link).toHaveAttribute("href", "/THIRD-PARTY-NOTICES.txt");
    expect(link).toHaveAttribute("rel", expect.stringContaining("noopener"));
  });
});

describe("緊急キット（#165）", () => {
  async function open(session: VaultSession, secretKey: string) {
    render(<SettingsPanel session={session} onClose={() => {}} />);
    fireEvent.click(screen.getByRole("button", { name: "緊急キットを印刷" }));
    fireEvent.change(screen.getByLabelText("マスターパスワード"), { target: { value: "correct horse battery" } });
    fireEvent.change(screen.getByLabelText("Secret Key"), { target: { value: secretKey } });
    fireEvent.click(screen.getByRole("button", { name: "印刷" }));
  }

  it("照合のあいだに［キャンセル］したら、照合が通っても印刷しない", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    let resolve!: (ok: boolean) => void;
    const session = stubSession(() => new Promise<boolean>((r) => (resolve = r)));
    await open(session, "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    fireEvent.click(screen.getByRole("button", { name: "キャンセル" }));
    resolve(true);
    await screen.findByRole("button", { name: "緊急キットを印刷" });
    await new Promise((r) => setTimeout(r, 0));
    expect(print).not.toHaveBeenCalled();
    // 開き直せば、もう一度入力できる。
    fireEvent.click(screen.getByRole("button", { name: "緊急キットを印刷" }));
    expect(screen.getByRole("button", { name: "印刷" })).toBeEnabled();
  });

  it("照合のあいだにロックされたら、照合が通っても印刷しない", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    let resolve!: (ok: boolean) => void;
    let notify = () => {};
    const session = {
      email: "user@example.com",
      locked: false,
      api: noPasskeys,
      subscribe: (listener: () => void) => {
        notify = listener;
        return () => {};
      },
      verifyCredentials: () => new Promise<boolean>((r) => (resolve = r)),
    };
    await open(session as unknown as VaultSession, "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    session.locked = true;
    notify();
    resolve(true);
    await new Promise((r) => setTimeout(r, 0));
    expect(print).not.toHaveBeenCalled();
  });

  it("照合のあいだにページを離れたら、戻ってきても印刷しない", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    let resolve!: (ok: boolean) => void;
    await open(stubSession(() => new Promise<boolean>((r) => (resolve = r))), "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    window.dispatchEvent(new Event("pagehide"));
    resolve(true);
    await new Promise((r) => setTimeout(r, 0));
    expect(print).not.toHaveBeenCalled();
  });

  it("印刷の画面が開かなければ知らせ、入力を閉じずにやり直せる", async () => {
    await loadWasm();
    const sk = newSecretKey();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      const print = vi.spyOn(printer, "print").mockImplementation(() => {});
      await open(stubSession(), sk);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(await screen.findByRole("alert")).toHaveTextContent("印刷の画面を開けませんでした");
      expect(screen.getByLabelText("マスターパスワード")).toHaveValue("correct horse battery");
      expect(screen.getByRole("button", { name: "印刷" })).toBeEnabled();
      print.mockImplementation((frame) => {
        frame.dispatchEvent(new Event("beforeprint"));
        frame.dispatchEvent(new Event("afterprint"));
      });
      fireEvent.click(screen.getByRole("button", { name: "印刷" }));
      await screen.findByRole("button", { name: "緊急キットを印刷" });
      expect(print).toHaveBeenCalledTimes(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("今のメールアドレスを取れなければ、印刷しない", async () => {
    await loadWasm();
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    const api = { ...noPasskeys, account: async () => Promise.reject(new TypeError("offline")) };
    await open(stubSession(async () => true, api), newSecretKey());
    expect(await screen.findByRole("alert")).toHaveTextContent("メールアドレスを確認できませんでした");
    expect(print).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "印刷" })).toBeEnabled();
  });

  it("マスターパスワードと Secret Key が合わなければ、印刷しない", async () => {
    const print = vi.spyOn(printer, "print").mockImplementation(() => {});
    await open(stubSession(async () => false), "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A");
    expect(await screen.findByRole("alert")).toHaveTextContent("正しくありません");
    expect(print).not.toHaveBeenCalled();
  });

  it("合えば、表記をそろえた Secret Key と今のメールアドレスで印刷し、入力を閉じる", async () => {
    await loadWasm();
    const sk = newSecretKey();
    let sheet = "";
    vi.spyOn(printer, "print").mockImplementation((frame) => {
      sheet = frame.document.querySelector(".serk-print-sheet")?.textContent ?? "";
      // 元のページには紙面を入れない。
      expect(document.body.textContent).not.toContain("serk 緊急キット");
      // Chrome と同じく、印刷の画面を閉じたら afterprint が来る。
      frame.dispatchEvent(new Event("afterprint"));
    });
    const session = stubSession();
    await open(session, sk.toLowerCase().replaceAll("-", ""));
    await screen.findByRole("button", { name: "緊急キットを印刷" });
    expect(session.verifyCredentials).toHaveBeenCalledWith("correct horse battery", sk.toLowerCase().replaceAll("-", ""));
    expect(sheet).toContain(sk);
    // ログインのときの値ではなく、印刷の直前に `GET /account` で取った今の値（ADR 0016 の 4-1）。
    expect(sheet).toContain("now@example.com");
    expect(sheet).not.toContain("user@example.com");
    expect(sheet).not.toContain("correct horse battery");
    expect(document.querySelector(".serk-print-sheet")).toBeNull();
    expect(screen.queryByLabelText("マスターパスワード")).not.toBeInTheDocument();
  });
});
