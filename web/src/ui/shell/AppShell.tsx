import { useEffect, useId, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";

/**
 * Vault の画面の外枠。ワイヤーフレーム（#93）の 3 ペインを、幅に合わせて組み替える。
 *
 * - 1100px 以上：Vault・タグ（nav）／一覧（list）／詳細（detail）の 3 ペイン。詳細を開いていなければ 2 ペイン
 * - 700〜1099px：一覧と詳細の 2 ペイン。nav は上部のバーの［メニュー］から引き出す
 * - 700px 未満：1 ペイン。詳細を開いたら一覧を隠し、詳細の［戻る］で一覧に戻る
 *
 * どの幅でも 3 つのペインは DOM に置き、見せ方だけを CSS で変える（テストと支援技術から同じ構造に見えるように）。
 *
 * 引き出した nav はモーダルとして扱う：開いたら nav の最初の操作にフォーカスを移し、ほかの部分を inert にする。
 * Esc・scrim・nav の中の `data-nav-pick` を持つ要素（Vault の選択など）で閉じ、フォーカスを［メニュー］に戻す。
 */
export function AppShell({
  top,
  banner,
  nav,
  list,
  detail,
  detailOpen,
  onBack,
}: {
  /** 上部のバー（ブランドのあとに並ぶ操作） */
  top: ReactNode;
  /** 上部のバーの下に出す通知 */
  banner?: ReactNode;
  nav: ReactNode;
  list: ReactNode;
  detail: ReactNode;
  /** 詳細のペインに中身がある */
  detailOpen: boolean;
  /** 1 ペインの幅で、詳細から一覧に戻る */
  onBack: () => void;
}) {
  const [navOpen, setNavOpen] = useState(false);
  const navId = useId();
  const menuRef = useRef<HTMLButtonElement>(null);
  const navRef = useRef<HTMLDivElement>(null);
  const wasOpen = useRef(false);

  useEffect(() => {
    if (!navOpen) {
      // 閉じたら、フォーカスを［メニュー］に戻す（閉じた nav の中に残さない）
      if (wasOpen.current) menuRef.current?.focus();
      wasOpen.current = false;
      return;
    }
    wasOpen.current = true;
    navRef.current?.querySelector<HTMLElement>("button, a[href], input, select, textarea")?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setNavOpen(false);
    };
    window.addEventListener("keydown", onKey);
    // nav が列に戻る幅まで広げたら、引き出した状態（と、ほかの部分の inert）を解く
    const wide = window.matchMedia?.("(min-width: 1100px)");
    const onWide = () => {
      if (!wide?.matches) return;
      // 広い幅では［メニュー］が隠れるので、フォーカスを戻さない
      wasOpen.current = false;
      setNavOpen(false);
    };
    wide?.addEventListener("change", onWide);
    return () => {
      window.removeEventListener("keydown", onKey);
      wide?.removeEventListener("change", onWide);
    };
  }, [navOpen]);

  // 引き出した nav で Vault などを選んだら閉じる（選んだ一覧が見えるように）。入力欄を開くだけのボタンでは閉じない。
  const closeOnPick = (e: MouseEvent) => {
    if ((e.target as Element).closest("[data-nav-pick]")) setNavOpen(false);
  };
  const inert = navOpen || undefined;

  return (
    <div
      data-slot="app-shell"
      data-detail-open={detailOpen || undefined}
      className="grid h-dvh grid-cols-[minmax(0,1fr)] grid-rows-[auto_auto_minmax(0,1fr)] bg-surface text-on-surface"
    >
      <header
        inert={inert}
        className="flex min-h-16 items-center gap-2 border-b border-outline-variant bg-surface-container-low px-2 min-[700px]:px-4"
      >
        <Button
          ref={menuRef}
          variant="ghost"
          size="icon"
          aria-label="メニュー"
          aria-expanded={navOpen}
          aria-controls={navId}
          className="min-[1100px]:hidden"
          onClick={() => setNavOpen((v) => !v)}
        >
          <MenuIcon />
        </Button>
        <span className="px-2 text-title-large-emphasized">serk</span>
        <div className="flex min-w-0 flex-1 flex-wrap items-center justify-end gap-2">{top}</div>
      </header>

      <div inert={inert}>{banner}</div>

      <div
        className={cn(
          "grid min-h-0 grid-cols-[minmax(0,1fr)]",
          detailOpen && "min-[700px]:grid-cols-[340px_minmax(0,1fr)]",
          "min-[1100px]:grid-cols-[220px_minmax(0,1fr)]",
          detailOpen && "min-[1100px]:grid-cols-[220px_minmax(0,1fr)_440px]",
          "min-[1601px]:grid-cols-[248px_minmax(0,1fr)]",
          detailOpen && "min-[1601px]:grid-cols-[248px_minmax(0,1fr)_560px]",
        )}
      >
        {navOpen && (
          <div
            aria-hidden="true"
            className="fixed inset-0 z-30 bg-scrim/32 min-[1100px]:hidden"
            onClick={() => setNavOpen(false)}
          />
        )}
        <div
          ref={navRef}
          id={navId}
          data-slot="app-shell-nav"
          data-open={navOpen || undefined}
          role={navOpen ? "dialog" : undefined}
          aria-modal={navOpen || undefined}
          aria-label={navOpen ? "Vault" : undefined}
          onClick={closeOnPick}
          className={cn(
            "min-h-0 overflow-y-auto bg-surface-container-low",
            // 1099px 以下：左から引き出す
            "fixed inset-y-0 left-0 z-40 w-[min(320px,85vw)] -translate-x-full shadow-elevation-1 duration-200 ease-emphasized",
            // 開くときは visibility をすぐに visible にして（フォーカスを移せるように）、閉じるときだけ動きのあとに隠す
            navOpen ? "translate-x-0 transition-[translate]" : "invisible transition-[translate,visibility]",
            "min-[1100px]:visible min-[1100px]:static min-[1100px]:z-auto min-[1100px]:w-auto min-[1100px]:translate-x-0 min-[1100px]:border-r min-[1100px]:border-outline-variant min-[1100px]:shadow-none min-[1100px]:transition-none",
          )}
        >
          {nav}
        </div>
        <div data-slot="app-shell-list" inert={inert} className={cn("min-h-0 min-w-0", detailOpen && "max-[700px]:hidden")}>
          {list}
        </div>
        <div
          data-slot="app-shell-detail"
          inert={inert}
          className={cn(
            "flex min-h-0 min-w-0 flex-col bg-surface min-[700px]:border-l min-[700px]:border-outline-variant",
            !detailOpen && "hidden",
          )}
        >
          {detailOpen && (
            <div className="px-2 pt-2 min-[700px]:hidden">
              <Button variant="ghost" size="icon" aria-label="戻る" onClick={onBack}>
                <BackIcon />
              </Button>
            </div>
          )}
          <div className="min-h-0 flex-1">{detail}</div>
        </div>
      </div>
    </div>
  );
}

function MenuIcon() {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" className="fill-none stroke-current stroke-2 [stroke-linecap:round]">
      <path d="M4 7h16M4 12h16M4 17h16" />
    </svg>
  );
}

function BackIcon() {
  return (
    <svg
      viewBox="0 0 24 24"
      aria-hidden="true"
      className="fill-none stroke-current stroke-2 [stroke-linecap:round] [stroke-linejoin:round]"
    >
      <path d="M19 12H5M11 6l-6 6 6 6" />
    </svg>
  );
}
