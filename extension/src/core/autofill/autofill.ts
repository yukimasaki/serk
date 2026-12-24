/**
 * 候補の表示と入力（ADR 0014 の 3・4）。`chrome` に依らず、フレームの情報と content script への送信は
 * `Pages` で受け取る。
 *
 * - 候補：タブのフレームを `webNavigation` で取り、各フレームの content script に入力欄を探させる。
 *   入力欄のあるフレームについて、トップからそのフレームまでの URL の列を `match_item` に照らす。
 *   列のどれかのフレームの origin が URL の origin と食い違う（sandbox の iframe など）なら出さない
 * - 選択の結び付け：候補を出したタブ・フレーム・ドキュメントの ID と、列の各フレームのドキュメントの ID・URL を控える
 * - 入力：値を渡す直前に、フレームを取り直し、ドキュメントの ID が同じか、URL の列が照合に合うかを確かめ直す。
 *   続いて入力欄の今の送り先を求め、アイテムの URL と照合する。合わなければ渡さない。値は `documentId` を
 *   付けて、控えたドキュメントにだけ送る。content script は、送り先が照合したもののままかを確かめてから入れる
 *
 * 照合の根拠にする URL は、ブラウザの API（`webNavigation`）の値だけ。content script が答える送り先は、
 * ページの DOM のフォームの値で、照合に合うかを確かめる対象にする。
 */
import { UserError } from "@web/vault/kdfState";
import type { MatchView, PageView } from "../messages";
import {
  asciiHost,
  frameChain,
  httpOrigin,
  isInsecure,
  originsConsistent,
  type FrameInfo,
  type LoginValues,
  type MatchFn,
} from "./match";
import {
  parseDestinationResult,
  parseFillResult,
  parseScanResult,
  type ContentMessage,
  type FillResult,
  type ScanResult,
} from "./protocol";

export type Pages = {
  /** `chrome.webNavigation.getAllFrames`。タブが無ければ `null`。 */
  getAllFrames(tabId: number): Promise<FrameInfo[] | null>;
  /** `chrome.tabs.sendMessage` に `frameId` と `documentId` を付けて送る。届かなければ例外。 */
  send(tabId: number, frameId: number, documentId: string, message: ContentMessage): Promise<unknown>;
};

/** 入力の対象にできるアイテム（解錠中の、ゴミ箱に無いもの）。 */
export type FillableItem = {
  vaultId: string;
  id: string;
  title: string;
  login: LoginValues;
  hostOnly: boolean;
  fillOnly: boolean;
};

export type ItemSource = {
  /** 今の対象のアイテム。ロック中なら `null`。 */
  fillable(): FillableItem[] | null;
  /** ロック・ログアウトのたびに変わる番号。 */
  epoch(): number;
};

/** 候補を選べる時間。過ぎたら、候補を出し直してもらう。 */
export const BINDING_TTL_MS = 5 * 60 * 1000;
/** content script の応答を待つ時間。 */
const SEND_TIMEOUT_MS = 3000;

export const CANDIDATE_EXPIRED = "候補の有効期限が切れました。ポップアップを開き直してください。";
export const PAGE_CHANGED = "ページが移動したため、入力しませんでした。";
export const PAGE_MISMATCH = "このページの URL がログイン情報の URL と一致しないため、入力しませんでした。";
export const DESTINATION_MISMATCH = "送信先がログイン情報の URL と一致しないため、入力しませんでした。";
export const DESTINATION_CHANGED = "送信先が変わったため、入力しませんでした。";
export const FIELD_MISSING = "入力フィールドが見つからないため、入力しませんでした。";
export const ITEM_MISSING = "ログイン情報が見つかりません。";
export const NOT_SUBMITTED: Record<string, string> = {
  noForm: "入力しました。サイトのボタンで送信してください。",
  noAction: "入力しました。サイトのボタンで送信してください。",
  insecure: "入力しました。送信先が http のため、送信していません。",
  insecureChanged: "入力しました。送信先が http に変わったため、送信していません。",
  method: "入力しました。サイトのボタンで送信してください。",
  destinationChanged: "入力しました。送信先が変わったため、送信していません。",
  unsupported: "入力しました。サイトのボタンで送信してください。",
};

type ChainEntry = { frameId: number; documentId: string; url: string };

type Binding = {
  tabId: number;
  frameId: number;
  documentId: string;
  chain: ChainEntry[];
  token: string;
  vaultId: string;
  itemId: string;
  /** 候補を出したときの送り先が http だったか。 */
  httpDestination: boolean;
  epoch: number;
  createdAt: number;
};

export type FillOutcome = {
  /** 入れて送った、または「入れるだけ」で入れた（ポップアップを閉じてよい）。 */
  done: boolean;
  message: string | null;
};

/** トップと別の origin のフレームが列にあるか。 */
function crossOrigin(chain: FrameInfo[]): boolean {
  const top = httpOrigin(chain[0]!.url);
  return chain.some((f) => httpOrigin(f.url) !== top);
}

function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout")), ms);
    p.then(
      (v) => {
        clearTimeout(timer);
        resolve(v);
      },
      (e: unknown) => {
        clearTimeout(timer);
        reject(e instanceof Error ? e : new Error("send failed"));
      },
    );
  });
}

export class Autofill {
  private bindings = new Map<string, Binding>();
  private lastMatches: MatchView[] = [];
  private lastPage: PageView | null = null;

  constructor(
    private readonly pages: Pages,
    private readonly match: MatchFn,
    private readonly newId: () => string,
    private readonly now: () => number,
  ) {}

  /** 出している候補（ポップアップに返す）。 */
  matches(): MatchView[] {
    return this.lastMatches;
  }

  /** 候補を求めたページ（http・https でなければ `null`）。表示だけに使う。 */
  page(): PageView | null {
    return this.lastPage;
  }

  /** ロック・ログアウトで、控えた候補を捨てる。 */
  clear(): void {
    this.bindings.clear();
    this.lastMatches = [];
    this.lastPage = null;
  }

  private async sendTo(tabId: number, f: { frameId: number; documentId: string }, message: ContentMessage): Promise<unknown> {
    return withTimeout(this.pages.send(tabId, f.frameId, f.documentId, message), SEND_TIMEOUT_MS);
  }

  /** タブの候補を求め、控える。 */
  async candidates(tabId: number, source: ItemSource): Promise<MatchView[]> {
    this.clear();
    const items = source.fillable();
    if (!items) return [];
    const epoch = source.epoch();
    const frames = (await this.pages.getAllFrames(tabId)) ?? [];
    const active = frames.filter((f) => f.documentLifecycle === undefined || f.documentLifecycle === "active");
    const top = active.find((f) => f.frameId === 0);
    const scans = new Map<number, ScanResult>();
    await Promise.all(
      active
        .filter((f) => f.url.startsWith("http:") || f.url.startsWith("https:"))
        .map(async (f) => {
          try {
            const res = parseScanResult(await this.sendTo(tabId, f, { serk: "scan" }));
            if (res) scans.set(f.frameId, res);
          } catch {
            // content script がいない・応答しないフレームは、候補にしない。
          }
        }),
    );
    if (source.epoch() !== epoch) return [];
    const origins = new Map([...scans].map(([id, s]) => [id, s.origin]));
    const out: (MatchView & { rank: number })[] = [];
    for (const frame of active) {
      const field = scans.get(frame.frameId)?.field;
      if (!field) continue;
      const chain = frameChain(active, frame.frameId);
      if (!chain || !originsConsistent(chain, origins)) continue;
      const urls = chain.map((f) => f.url);
      for (const item of items) {
        const m = this.match(item.login.urls, item.hostOnly, urls);
        if (!m) continue;
        const id = this.newId();
        this.bindings.set(id, {
          tabId,
          frameId: frame.frameId,
          documentId: frame.documentId,
          chain: chain.map((f) => ({ frameId: f.frameId, documentId: f.documentId, url: f.url })),
          token: field.token,
          vaultId: item.vaultId,
          itemId: item.id,
          httpDestination: field.destination !== null && isInsecure([field.destination]),
          epoch,
          createdAt: this.now(),
        });
        // 入力欄のフレームがトップと別のホストなら、トップのホストも並べて出す。
        const topHost = asciiHost(chain[0]!.url);
        const host = asciiHost(frame.url);
        out.push({
          id,
          vaultId: item.vaultId,
          itemId: item.id,
          title: item.title,
          username: item.login.username,
          host: topHost === host ? host : `${topHost} › ${host}`,
          insecure: isInsecure([...urls, field.destination]),
          // https のページから http の送り先へは送らない（入れる直前の判定と同じ）。
          submit:
            !item.fillOnly &&
            field.destination !== null &&
            field.explicit &&
            !(isInsecure([field.destination]) && !isInsecure([chain[0]!.url])),
          rank: m === "host" ? 0 : 1,
        });
      }
    }
    out.sort((a, b) => a.rank - b.rank || a.title.localeCompare(b.title, "ja"));
    this.lastMatches = out.map((m) => ({
      id: m.id,
      vaultId: m.vaultId,
      itemId: m.itemId,
      title: m.title,
      username: m.username,
      host: m.host,
      insecure: m.insecure,
      submit: m.submit,
    }));
    if (top && httpOrigin(top.url) !== null) {
      this.lastPage = {
        host: asciiHost(top.url),
        urlMatched: items.some((i) => this.match(i.login.urls, i.hostOnly, [top.url]) !== undefined),
      };
    }
    return this.lastMatches;
  }

  /** 選んだ候補の値を入れる（アイテムの設定によって、送る）。渡さなかったときは `UserError`。 */
  async fill(id: string, source: ItemSource): Promise<FillOutcome> {
    const b = this.bindings.get(id);
    if (!b || this.now() - b.createdAt > BINDING_TTL_MS) {
      throw new UserError(CANDIDATE_EXPIRED);
    }
    // 1 つの候補は 1 回だけ使う。
    this.clear();
    const item = source.fillable()?.find((i) => i.vaultId === b.vaultId && i.id === b.itemId);
    if (!item) throw new UserError(ITEM_MISSING);

    // ブラウザの API でフレームを取り直し、候補を出したときのドキュメントのままかを確かめる。
    const frames = (await this.pages.getAllFrames(b.tabId)) ?? [];
    const chain = frameChain(frames, b.frameId);
    if (
      !chain ||
      chain.length !== b.chain.length ||
      chain.some((f, i) => f.frameId !== b.chain[i]!.frameId || f.documentId !== b.chain[i]!.documentId || f.url !== b.chain[i]!.url)
    ) {
      throw new UserError(PAGE_CHANGED);
    }
    // 照合し直す（アイテムの設定が変わっていることもある）。
    if (!this.match(item.login.urls, item.hostOnly, chain.map((f) => f.url))) throw new UserError(PAGE_MISMATCH);

    // 入力欄の今の送り先を求め、照合する。合わなければ値を渡さない。
    let dest;
    try {
      dest = parseDestinationResult(await this.sendTo(b.tabId, b, { serk: "destination", token: b.token }));
    } catch {
      throw new UserError(PAGE_CHANGED);
    }
    if (!dest || !dest.found) throw new UserError(FIELD_MISSING);
    // フォームに属さない入力欄と、送り先を別の文書として書いていないフォーム（`action` が無い・`#`・`javascript:` など）は、
    // 送り先をページ（入力欄のフレーム）の URL とみなして照合し、入れるだけにする。
    const destinationUrl = dest.destination !== null && dest.explicit ? dest.destination : chain[chain.length - 1]!.url;
    // 別 origin のフレームを挟むときは、フレームと同じく送り先もホストの完全一致で照合する。
    const hostOnly = item.hostOnly || crossOrigin(chain);
    if (!this.match(item.login.urls, hostOnly, [destinationUrl])) throw new UserError(DESTINATION_MISMATCH);
    // 候補を出してから、ここまでのあいだにロック・ログアウトがあれば渡さない。
    if (source.epoch() !== b.epoch) throw new UserError(CANDIDATE_EXPIRED);

    // 送るかどうか。http の送り先に送るのは、トップのページが http で、候補を出したときから送り先が http だった
    // ときだけ（https のページから http への送信と、候補のあとに http に変えられた送り先には送らない）。
    let notSubmitted: "noAction" | "insecure" | "insecureChanged" | "noForm" | null = null;
    if (dest.destination === null) notSubmitted = "noForm";
    else if (!dest.explicit) notSubmitted = "noAction";
    else if (isInsecure([dest.destination]) && !isInsecure([chain[0]!.url])) notSubmitted = "insecure";
    else if (isInsecure([dest.destination]) && !b.httpDestination) notSubmitted = "insecureChanged";
    const submit = !item.fillOnly && notSubmitted === null;

    let result: FillResult | null;
    try {
      result = parseFillResult(
        await this.sendTo(b.tabId, b, {
          serk: "fill",
          token: b.token,
          destination: dest.destination,
          username: item.login.username,
          password: item.login.password,
          submit,
        }),
      );
    } catch {
      // 届いたかどうか分からない（送ったあとにページが移った、など）。
      throw new UserError(PAGE_CHANGED);
    }
    if (!result) throw new UserError(PAGE_CHANGED);
    switch (result.result) {
      case "submitted":
        return { done: true, message: null };
      case "filled":
        return item.fillOnly || notSubmitted === null ? { done: true, message: null } : { done: false, message: NOT_SUBMITTED[notSubmitted]! };
      case "filledNotSubmitted":
        return { done: false, message: NOT_SUBMITTED[result.reason]! };
      case "destinationChanged":
        throw new UserError(DESTINATION_CHANGED);
      case "missing":
        throw new UserError(FIELD_MISSING);
    }
  }
}
