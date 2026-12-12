import type { ReactNode } from "react";
import { flushSync } from "react-dom";
import { createRoot } from "react-dom/client";
import { EmergencyKitSheet, RecoveryKitSheet } from "./EmergencyKitSheet";

/** 緊急キットに載せるもの。マスターパスワードは載せない（手で書く欄だけを置く）。 */
export type EmergencyKitData = {
  /** WebUI を開くサーバの URL。 */
  serverUrl: string;
  email: string;
  /** 表記の形（`XXXXX-XXXXX-…`）の Secret Key。 */
  secretKey: string;
  createdAt: Date;
};

const FRAME_CLASS = "serk-print-frame";
const SHEET_CLASS = "serk-print-sheet";
/**
 * 印刷専用の iframe にだけ置く、用紙と背景の指定（ふつうの WebUI の印刷には当てない）。
 *
 * サーバの CSP（`style-src 'self'`）は `<style>` の要素を止めるので、iframe には構築したスタイルシート
 * （`adoptedStyleSheets`）で渡す。構築したスタイルシートは CSP の対象にならない。
 */
const PRINT_STYLE = "@page{size:A4;margin:0}html,body{background:#fff!important;color-scheme:light}";
/** 印刷用のスタイルと書体の読み込みを待つ上限。 */
const LOAD_TIMEOUT_MS = 15_000;

/** 印刷の画面が開かなかった（ブラウザが印刷を止めた）ときの例外。呼び出し元はやり直せる形で知らせる。 */
export class PrintNotOpenedError extends Error {
  constructor() {
    super("印刷の画面を開けませんでした");
    this.name = "PrintNotOpenedError";
  }
}

/** `print()` が戻ってから、`beforeprint` を待つ時間（戻ってから印刷の画面を出すブラウザのため）。 */
const OPEN_WAIT_MS = 1_000;

/**
 * 今ある紙面の片付けの関数。印刷を始めた画面（フォーム）とは別に持ち、ロックとログアウトで
 * `afterprint` を待たずに消す（`discardEmergencyKits`）。
 */
const active = new Set<() => void>();

/** 今ある緊急キットの紙面を、印刷の画面を閉じるのを待たずにすべて取り除く（ロック・ログアウト）。 */
export function discardEmergencyKits(): void {
  for (const cleanup of [...active]) cleanup();
}

/** 印刷をやめたときの例外（呼び出し元は利用者に何も出さない）。 */
export class PrintCancelledError extends Error {
  constructor() {
    super("印刷を取りやめました");
    this.name = "PrintCancelledError";
  }
}
/** 印刷の画面を出す処理（テストで差し替える）。 */
export const printer = { print: (frame: Window) => frame.print() };

type PrintOptions = { win?: Window; cancelled?: () => boolean; signal?: AbortSignal };

export type RecoveryKitData = Omit<EmergencyKitData, "secretKey"> & { recoveryKey: string };

export function printEmergencyKit(data: EmergencyKitData, options?: PrintOptions): Promise<void> {
  return printKit("serk 緊急キット", <EmergencyKitSheet data={data} />, options);
}

export function printRecoveryKit(data: RecoveryKitData, options?: PrintOptions): Promise<void> {
  return printKit("serk 復旧キット", <RecoveryKitSheet data={data} />, options);
}

/** キットは印刷専用の iframe に描画し、印刷後に取り除く。 */
async function printKit(title: string, sheet: ReactNode, { win = window, cancelled = () => false, signal }: PrintOptions = {}): Promise<void> {
  const doc = win.document;
  // 前の印刷で片付かずに残った紙面があれば、先に取り除く。片付けの関数を通して、リスナー・タイマー・
  // React の root も一緒に片付ける（iframe だけを消すと、それらが最長 FALLBACK_MS 残る）。
  discardEmergencyKits();
  for (const old of doc.querySelectorAll(`iframe.${FRAME_CLASS}`)) old.remove();
  const frame = doc.createElement("iframe");
  frame.className = FRAME_CLASS;
  frame.setAttribute("aria-hidden", "true");
  frame.tabIndex = -1;
  frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0;";
  doc.body.append(frame);
  const fwin = frame.contentWindow;
  const fdoc = frame.contentDocument;
  if (!fwin || !fdoc) {
    frame.remove();
    throw new Error("印刷の準備ができませんでした");
  }

  // 準備のあいだに取り消された・ページを離れたら（履歴のキャッシュから戻ったときも）、待っている
  // 読み込みを打ち切り、Secret Key を描いた紙面をその場で取り除く。
  let rejectAbort: (err: Error) => void = () => {};
  const aborted = new Promise<never>((_, reject) => {
    rejectAbort = reject;
  });
  aborted.catch(() => {});
  const abortNow = () => {
    cleanup();
    rejectAbort(new PrintCancelledError());
  };
  win.addEventListener("pagehide", abortNow);
  signal?.addEventListener("abort", abortNow);
  const stop = () => cancelled() || (signal?.aborted ?? false);
  const wait = <T,>(p: Promise<T>) => Promise.race([withTimeout(p), aborted]);
  let root: ReturnType<typeof createRoot> | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let done = false;
  // 印刷の画面を閉じたとき（`afterprint`）に片付ける。印刷が始まらなかった（ブラウザが印刷を
  // 止めた）ときは `afterprint` が来ないので、次に利用者が画面を操作したとき・ページを離れたとき、
  // 遅くとも `FALLBACK_MS` のあとに片付ける。どれが先でも 1 回だけ。
  const fallbackEvents = ["focus", "pointerdown", "keydown", "pagehide"] as const;
  const cleanup = () => {
    if (done) return;
    done = true;
    clearTimeout(timer);
    win.removeEventListener("pagehide", abortNow);
    signal?.removeEventListener("abort", abortNow);
    fwin.removeEventListener("afterprint", cleanup);
    for (const type of fallbackEvents) win.removeEventListener(type, cleanup, true);
    active.delete(cleanup);
    root?.unmount();
    frame.remove();
  };
  active.add(cleanup);

  try {
    fdoc.open();
    fdoc.write(
      '<!doctype html><html lang="ja"><head><meta charset="utf-8"></head><body></body></html>',
    );
    fdoc.close();
    fdoc.title = title;
    // 画面と同じ書体にするため、元のページのスタイルを写す。読み込みを待ってから描く（上限つき）。
    // `<link>` は要素を写し（同じ origin のファイルなので CSP に止められない）、`<style>` は中身を構築した
    // スタイルシートにして渡す（`<style>` の要素は CSP に止められる）。
    const loads: Promise<unknown>[] = [];
    // 構築したスタイルシートは、それを使う文書の `CSSStyleSheet` で作る（ほかの文書のものは渡せない）。
    const FrameSheet = (fwin as unknown as typeof globalThis).CSSStyleSheet;
    const adopted: CSSStyleSheet[] = [];
    const sheetOf = (text: string) => {
      const sheet = new FrameSheet();
      sheet.replaceSync(text);
      return sheet;
    };
    for (const node of doc.querySelectorAll('style, link[rel="stylesheet"]')) {
      if (node.tagName === "STYLE") {
        adopted.push(sheetOf(node.textContent ?? ""));
        continue;
      }
      const copy = node.cloneNode(true) as HTMLElement;
      loads.push(
        new Promise((resolve, reject) => {
          copy.addEventListener("load", resolve, { once: true });
          // スタイルが無いと、紙面が崩れる（手で書く欄の大きさなど）。印刷せずにエラーにする。
          copy.addEventListener("error", () => reject(new Error("印刷用のスタイルを読み込めませんでした")), {
            once: true,
          });
        }),
      );
      fdoc.head.append(copy);
    }
    adopted.push(sheetOf(PRINT_STYLE));
    fdoc.adoptedStyleSheets = [...fdoc.adoptedStyleSheets, ...adopted];
    if (stop()) throw new PrintCancelledError();
    await wait(Promise.all(loads));
    if (stop()) throw new PrintCancelledError();
    const container = fdoc.createElement("div");
    container.className = SHEET_CLASS;
    fdoc.body.append(container);
    const r = createRoot(container);
    root = r;
    flushSync(() => r.render(sheet));
    await wait(fdoc.fonts?.ready ?? Promise.resolve());
    if (done) return;
    if (stop()) throw new PrintCancelledError();
    fwin.addEventListener("afterprint", cleanup);
    // 印刷の画面が開いたかは `beforeprint` で見る。ブラウザが印刷を止めると、`print()` は例外を出さずに
    // 戻り、`beforeprint` も来ない。
    let opened = false;
    let markOpened = () => {};
    const openedNow = new Promise<void>((resolve) => {
      markOpened = () => {
        opened = true;
        resolve();
      };
    });
    fwin.addEventListener("beforeprint", markOpened, { once: true });
    printer.print(fwin);
    if (!opened && !done) {
      let wait: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        openedNow,
        aborted,
        new Promise((resolve) => {
          wait = setTimeout(resolve, OPEN_WAIT_MS);
        }),
      ]).finally(() => clearTimeout(wait));
    }
    fwin.removeEventListener("beforeprint", markOpened);
    if (!opened && !done) throw new PrintNotOpenedError();
  } catch (err) {
    cleanup();
    throw err;
  } finally {
    // `print()` は多くのブラウザで印刷の画面を閉じるまで戻らず、そのあいだに `afterprint` が来る。
    // 戻ったあとも片付いていなければ、代わりの合図を待つ。
    if (!done) {
      for (const type of fallbackEvents) win.addEventListener(type, cleanup, true);
      timer = setTimeout(cleanup, FALLBACK_MS);
    }
  }
}

function withTimeout<T>(p: Promise<T>): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error("印刷の準備が時間内に終わりませんでした")), LOAD_TIMEOUT_MS);
  });
  return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
}

/** `afterprint` が来ないときに、紙面を取り除くまでの上限。 */
const FALLBACK_MS = 60_000;
