import {
  createContext,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type MouseEvent,
  type ReactNode,
} from "react";
import { Button } from "@/components/m3e/button";
import { cn } from "@/lib/m3e/cn";
import { BackIcon } from "../icons";

/** 1 ペインに切り替わる幅（未満）。Tailwind の `max-[700px]` と同じ境目。 */
export const ONE_PANE_QUERY = "(max-width: 699.98px)";
/** nav が列として並ぶ幅（以上）。 */
const WIDE_QUERY = "(min-width: 1100px)";

type ShellNav = {
  /** nav を引き出す（1100px 未満）。`opener` には、閉じたときにフォーカスを戻す要素を渡す。 */
  openNav: (opener?: HTMLElement | null) => void;
  /** 引き出した nav を閉じる。 */
  closeNav: () => void;
  navOpen: boolean;
  navId: string;
};

const ShellContext = createContext<ShellNav>({ openNav() {}, closeNav() {}, navOpen: false, navId: "" });

/** 外枠の nav を開け閉めする（一覧の上の Vault の切り替えのボタン、Vault を作ったあとに閉じる、など）。 */
// eslint-disable-next-line react-refresh/only-export-components
export const useShellNav = () => useContext(ShellContext);

/**
 * Vault の画面の外枠。ワイヤーフレーム（#93）の 3 ペインを、幅に合わせて組み替える。
 *
 * - 1100px 以上：Vault・タグ（nav）／一覧（list）／詳細（detail）の 3 ペイン。詳細を開いていなければ 2 ペイン
 * - 700〜1099px：一覧と詳細の 2 ペイン。nav は一覧の上の Vault の切り替えのボタンから引き出す
 * - 700px 未満：1 ペイン。詳細を開いたら一覧を隠し、詳細の［戻る］で一覧に戻る
 *
 * どの幅でも 3 つのペインは DOM に置き、見せ方だけを CSS で変える（テストと支援技術から同じ構造に見えるように）。
 *
 * 引き出した nav はモーダルとして扱う：開いたら nav の最初の操作にフォーカスを移し、ほかの部分を inert にする。
 * Esc・scrim・nav の中の `data-nav-pick` を持つ要素（Vault の選択など）で閉じ、フォーカスを開いたボタンに戻す。
 *
 * 1 ペインの幅では、詳細を開いたら［戻る］に、詳細を閉じたら一覧の起点の行（Tab で入る行）にフォーカスを
 * 移す。隠したペインにフォーカスを残さないため。
 */
export function AppShell({
  banner,
  nav,
  list,
  detail,
  detailOpen,
  detailHasBack = false,
  onBack,
}: {
  /** 一覧と詳細の上に出す通知 */
  banner?: ReactNode;
  nav: ReactNode;
  list: ReactNode;
  detail: ReactNode;
  /** 詳細のペインに中身がある */
  detailOpen: boolean;
  /** 詳細の中身が自分で［戻る］（`data-detail-back`）を持つ。持たなければ、外枠が 1 ペインの幅で出す */
  detailHasBack?: boolean;
  /** 1 ペインの幅で、詳細から一覧に戻る */
  onBack: () => void;
}) {
  const [navOpen, setNavOpen] = useState(false);
  const navId = useId();
  const navRef = useRef<HTMLDivElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const detailRef = useRef<HTMLDivElement>(null);
  const opener = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);

  useEffect(() => {
    if (!navOpen) {
      // 閉じたら、フォーカスを開いたボタンに戻す（閉じた nav の中に残さない）
      if (wasOpen.current) opener.current?.focus();
      wasOpen.current = false;
      return;
    }
    wasOpen.current = true;
    navRef.current?.querySelector<HTMLElement>("button, a[href], input, select, textarea")?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.stopPropagation();
        setNavOpen(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    // nav が列に戻る幅まで広げたら、引き出した状態（と、ほかの部分の inert）を解く
    const wide = window.matchMedia?.(WIDE_QUERY);
    const onWide = () => {
      if (!wide?.matches) return;
      // 広い幅では開いたボタンが隠れることがあるので、フォーカスを戻さない
      wasOpen.current = false;
      setNavOpen(false);
    };
    wide?.addEventListener("change", onWide);
    return () => {
      window.removeEventListener("keydown", onKey, true);
      wide?.removeEventListener("change", onWide);
    };
  }, [navOpen]);

  // 1 ペインの幅で詳細を開け閉めしたら、見えているほうのペインにフォーカスを移す。
  const detailWasOpen = useRef(detailOpen);
  useEffect(() => {
    if (detailWasOpen.current === detailOpen) return;
    detailWasOpen.current = detailOpen;
    if (!window.matchMedia?.(ONE_PANE_QUERY).matches) return;
    if (detailOpen) {
      detailRef.current?.querySelector<HTMLElement>("[data-detail-back]")?.focus();
    } else {
      const list = listRef.current;
      // 行を先に探す（検索欄は DOM で行より前にあるので、まとめて探すと検索欄を拾う）
      (
        list?.querySelector<HTMLElement>('[data-slot="row"][tabindex="0"]') ??
        list?.querySelector<HTMLElement>("input[type=search]")
      )?.focus({ preventScroll: true });
    }
  }, [detailOpen]);

  // 引き出した nav で Vault などを選んだら閉じる（選んだ一覧が見えるように）。入力欄を開くだけのボタンでは閉じない。
  const closeOnPick = (e: MouseEvent) => {
    if ((e.target as Element).closest("[data-nav-pick]")) setNavOpen(false);
  };
  const inert = navOpen || undefined;

  const shellNav = useMemo<ShellNav>(
    () => ({
      openNav: (from) => {
        opener.current = from ?? (document.activeElement as HTMLElement | null);
        setNavOpen(true);
      },
      closeNav: () => setNavOpen(false),
      navOpen,
      navId,
    }),
    [navOpen, navId],
  );

  return (
    <ShellContext.Provider value={shellNav}>
      <div
        data-slot="app-shell"
        data-detail-open={detailOpen || undefined}
        className="grid h-dvh grid-cols-[minmax(0,1fr)] grid-rows-[auto_minmax(0,1fr)] bg-surface text-on-surface"
      >
        <div inert={inert}>{banner}</div>

        <div
          className={cn(
            "grid min-h-0 grid-cols-[minmax(0,1fr)]",
            detailOpen && "min-[700px]:grid-cols-[320px_minmax(0,1fr)]",
            "min-[1100px]:grid-cols-[236px_minmax(0,1fr)]",
            detailOpen && "min-[1100px]:grid-cols-[236px_340px_minmax(0,1fr)]",
            detailOpen && "min-[1300px]:grid-cols-[236px_424px_minmax(0,1fr)]",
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
              "min-h-0 overflow-y-auto bg-surface",
              // 1099px 以下：左から引き出す
              "fixed inset-y-0 left-0 z-40 w-[min(320px,85vw)] -translate-x-full rounded-r-2xl shadow-elevation-1 duration-200 ease-emphasized",
              // 開くときは visibility をすぐに visible にして（フォーカスを移せるように）、閉じるときだけ動きのあとに隠す
              navOpen ? "translate-x-0 transition-[translate]" : "invisible transition-[translate,visibility]",
              "min-[1100px]:visible min-[1100px]:static min-[1100px]:z-auto min-[1100px]:w-auto min-[1100px]:translate-x-0 min-[1100px]:rounded-none min-[1100px]:shadow-none min-[1100px]:transition-none",
            )}
          >
            {nav}
          </div>
          <div
            ref={listRef}
            data-slot="app-shell-list"
            inert={inert}
            className={cn("min-h-0 min-w-0", detailOpen && "max-[700px]:hidden")}
          >
            {list}
          </div>
          <div
            ref={detailRef}
            data-slot="app-shell-detail"
            inert={inert}
            className={cn(
              "min-h-0 min-w-0",
              !detailOpen && "hidden",
            )}
          >
            <div className="brand-lift detail-card detail-plain max-[700px]:m-0 max-[700px]:h-full max-[700px]:rounded-none">
              {detailOpen && !detailHasBack && (
                <div className="px-2 pt-2 min-[700px]:hidden">
                  <Button variant="ghost" size="icon" aria-label="戻る" data-detail-back onClick={onBack}>
                    <BackIcon />
                  </Button>
                </div>
              )}
              <div className="min-h-0 flex-1">{detail}</div>
            </div>
          </div>
        </div>
      </div>
    </ShellContext.Provider>
  );
}
