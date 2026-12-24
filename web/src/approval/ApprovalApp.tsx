// 承認ウィンドウの画面（#67、#414）。
//
// 表示する中身は Rust の `show` から構造データで受け取り、押したボタンの種類だけを Rust へ送る。承認するか・
// 窓を閉じるかは Rust が決める。キーの扱いは keys.ts（設計書の 7-1）。
//
// どの種類の承認も、同じ部品を同じ順で並べる：見出し → Vault → 見比べるもの → 要求元 → ボタン。
// Vault の名前には何でも書けるので、ID は必ず VaultId の枠の中に、名前と別の行で出す（ADR 0014 の 9-3）。

import { type MouseEvent, type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { VaultDock, type VaultMarkState, VaultId, VerificationCodeBand } from "../brand";
import { KeyGate } from "./keys";
import type { Peer, Prompt, PromptItem, PromptVault, VaultChange, VaultGroup } from "./prompt";
import { type Bridge, type Button, parseIncoming } from "./protocol";

/** 本人確認のあいだの読み上げ。 */
export const VERIFYING_STATUS = "Windows Hello で本人確認しています";
const UNVERIFIED = "未確認";
const VERIFIED = "確認済み";
const CHANGES: Record<VaultChange, { label: string; mark: VaultMarkState }> = {
  added: { label: "追加", mark: "adding" },
  removed: { label: "解除", mark: "removing" },
  unchanged: { label: "変更なし", mark: "seated" },
};

/** キーボードでスクロールする領域か、許可する時間の選択か（スペースを既定の動きに任せる）。 */
function keepsSpace(el: Element | null): boolean {
  return el instanceof HTMLElement && (el.dataset.scroll !== undefined || el instanceof HTMLInputElement);
}

/** ［詳細］の開閉のボタンか。 */
function isToggle(el: Element | null): boolean {
  return el instanceof HTMLElement && el.dataset.toggle === "details";
}

/** 要素の `data-button`（押したボタンの種類）。ボタンでなければ `null`。 */
function buttonOf(el: Element | null): Button | null {
  const b = el instanceof HTMLElement ? el.dataset.button : undefined;
  return b === "approve" || b === "deny" ? b : null;
}

export function ApprovalApp({ bridge }: { bridge: Bridge }) {
  const [view, setView] = useState<Prompt | null>(null);
  // show を受けるたびに増やし、［拒否］のフォーカスを置き直す
  const [shown, setShown] = useState(0);
  const [verifying, setVerifying] = useState(false);
  // ［詳細］を開いているか。show を受けるたびに閉じる
  const [open, setOpen] = useState(false);
  const onToggle = useCallback(() => setOpen((o) => !o), []);
  // ［詳細］にフォーカスがあるときに押し始めたキー（物理キー `event.code`）
  const toggleKeys = useRef(new Set<string>());
  const denyRef = useRef<HTMLButtonElement>(null);

  // show を受けるたびに、最初のフォーカスを［拒否］に置く。窓が小さくページがスクロールするときも、
  // フォーカスでページを下へずらさず、見出しを見せたままにする（ボタンの列は窓の下に貼り付けてあるので、
  // ［拒否］とフォーカスの輪も見える。approval.css）
  useLayoutEffect(() => {
    if (shown === 0) {
      return;
    }
    denyRef.current?.focus({ preventScroll: true });
    document.scrollingElement?.scrollTo({ top: 0 });
  }, [shown]);
  const gate = useRef(new KeyGate());
  // 許可する時間。`timed` はキーとクリックのハンドラーが読む
  const [long, setLong] = useState(false);
  const timed = useRef(false);
  const onDuration = useCallback((next: boolean) => {
    timed.current = next;
    setLong(next);
  }, []);
  // 一覧が欄に収まらないと分かったら、件数を出す。出したことで収まっても、次の要求まで消さない
  const deckRef = useRef<HTMLDivElement>(null);
  const [overflows, setOverflows] = useState(false);
  useLayoutEffect(() => {
    const deck = deckRef.current;
    if (deck === null) {
      return;
    }
    const measure = () => {
      if (deck.scrollHeight > deck.clientHeight + 1) {
        setOverflows(true);
      }
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [shown, open]);

  // キーとクリックのハンドラーが読む、今の表示と状態（知らせを受けたときに、state と一緒に書く）
  const current = useRef<{ view: Prompt | null; verifying: boolean }>({ view: null, verifying: false });

  // ハンドラーからだけ呼ぶ（描画のあいだには呼ばない）
  const choose = useCallback(
    (button: Button, gen: number) => {
      const { view: v, verifying: busy } = current.current;
      if (v === null || busy) {
        return;
      }
      // 許可する時間を選べるのは、Rust が提示したときだけ（Rust も捨てる）
      const chosen = button === "approve" && timed.current && v.timed !== null ? "timed" : button;
      bridge.post({ type: "choose", button: chosen, gen });
    },
    [bridge],
  );

  useEffect(() => {
    const unsubscribe = bridge.subscribe((data) => {
      const m = parseIncoming(data);
      if (m === null) {
        return;
      }
      switch (m.type) {
        case "show": {
          gate.current.show();
          current.current = { view: m.prompt, verifying: false };
          setView(m.prompt);
          // 許可する時間は、毎回［今回のみ］から選び直す
          timed.current = false;
          setLong(false);
          setOverflows(false);
          setVerifying(false);
          setOpen(false);
          toggleKeys.current.clear();
          setShown((n) => n + 1);
          break;
        }
        case "guard":
          gate.current.guard();
          break;
        case "armed":
          gate.current.armed(m.gen);
          break;
        case "verifying":
          current.current = { ...current.current, verifying: true };
          setVerifying(true);
          break;
      }
    });
    bridge.post({ type: "ready" });
    return unsubscribe;
  }, [bridge]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      // スクロールの領域でのページ送りと、許可する時間の選択を通す（承認にも拒否にも関わらない）
      if (e.key === " " && keepsSpace(document.activeElement)) {
        return;
      }
      // ［詳細］にフォーカスがあるときに押し始めたキーだけを、開閉に使う
      if ((e.key === "Enter" || e.key === " ") && !e.repeat && isToggle(document.activeElement)) {
        toggleKeys.current.add(e.code);
      }
      if (gate.current.keydown(e.key, e.code, e.repeat, buttonOf(document.activeElement))) {
        e.preventDefault();
      }
    };
    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key === " " && keepsSpace(document.activeElement)) {
        return;
      }
      const focused = buttonOf(document.activeElement);
      const action = gate.current.keyup(e.key, e.code, focused);
      if (action === null) {
        // 扱うキーは、離したときの既定の動き（スペースでのボタンの click）も止める
        if (e.key === "Enter" || e.key === " " || e.key === "Escape") {
          e.preventDefault();
        }
        // ［詳細］の開閉は、承認と拒否に関わらないので、ガードのあいだも Enter とスペースで開け閉めする
        // （押したときの既定の click は上の keydown で止めている）
        if (toggleKeys.current.delete(e.code) && isToggle(document.activeElement)) {
          setOpen((o) => !o);
        }
        return;
      }
      e.preventDefault();
      if (action.kind === "deny") {
        choose("deny", action.gen);
        return;
      }
      if (focused !== null) {
        choose(focused, action.gen);
      }
    };
    const onBlur = () => {
      gate.current.blur();
      toggleKeys.current.clear();
    };
    // 押し始めたボタンからフォーカスが外れたら、そのボタンの押下の記録を消す
    const onFocusOut = (e: FocusEvent) => {
      // ［詳細］からフォーカスが外れたら、そこで押し始めたキーの記録を消す
      if (e.target instanceof Element && isToggle(e.target)) {
        toggleKeys.current.clear();
      }
      const left = e.target instanceof Element ? buttonOf(e.target) : null;
      if (left !== null) {
        gate.current.leave(left);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("keyup", onKeyUp, true);
    window.addEventListener("blur", onBlur);
    window.addEventListener("focusout", onFocusOut, true);
    return () => {
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("keyup", onKeyUp, true);
      window.removeEventListener("blur", onBlur);
      window.removeEventListener("focusout", onFocusOut, true);
    };
  }, [choose]);

  const onClick = useCallback(
    (e: MouseEvent<HTMLButtonElement>) => {
      // スクリプトが起こした click（isTrusted が false）は捨てる。マウスと支援技術（スクリーンリーダーの
      // 既定のアクション。detail が 0 の click）は受ける。Enter とスペースはキーのハンドラーで既定の動きを
      // 止めているので、キーボードからの click は起きない（キーは keyup で扱う）
      if (!e.nativeEvent.isTrusted) {
        return;
      }
      const button = buttonOf(e.currentTarget);
      const gen = gate.current.currentGen();
      // ガードのあいだのクリックは送らない（Rust もガードと世代で捨てる）
      if (button === null || gen === null) {
        return;
      }
      choose(button, gen);
    },
    [choose],
  );

  if (view === null) {
    return <main className="brand-root approval" aria-busy="true" />;
  }
  const groups = view.vaults.filter((g) => !g.folded);
  const single = singleVault(view, groups);
  // 相手が 1 つなら、要求元の帯に 1 回だけ出す
  const shared = view.requester?.peer ?? (groups.length === 1 ? (groups[0]?.peer ?? null) : null);
  const inDeck = single === null ? view.items : [];
  const hasDeck = groups.length > 0 || inDeck.length > 0 || view.lead_items.length > 0;
  const listed = groups.reduce((n, g) => n + g.vaults.length, 0);
  const counts = single === null && listed > 0 && (listed >= MANY_VAULTS || overflows) ? countsOf(groups) : [];
  const described = [
    ...(counts.length > 0 ? ["approval-counts"] : []),
    ...(hasDeck ? ["approval-deck"] : []),
    ...(view.code !== null ? ["approval-code"] : []),
    ...(view.command !== null ? ["approval-command"] : []),
    ...(long ? ["approval-caution"] : []),
    "approval-notes",
    ...(view.requester !== null ? ["approval-requester"] : []),
  ].join(" ");
  return (
    // 見出し・確認コード・ボタンは常に見せる。収まらないときは、Vault の一覧と、その下だけをスクロールする
    <div
      role="alertdialog"
      aria-labelledby="approval-heading"
      aria-describedby={described}
      aria-busy={verifying}
      data-operation={view.operation}
      className="brand-root approval"
    >
      <h1 id="approval-heading">{view.heading}</h1>
      {counts.length > 0 && (
        <p id="approval-counts" className="approval-counts">
          {counts.map((c) => (
            <span key={c}>{c}</span>
          ))}
        </p>
      )}
      {hasDeck && (
        <div
          id="approval-deck"
          ref={deckRef}
          className="approval-deck"
          data-single={single !== null ? "" : undefined}
          tabIndex={0}
          data-scroll=""
          role="group"
          aria-label="対象"
        >
          {view.lead_items.length > 0 && <Items items={view.lead_items} />}
          {single !== null ? (
            <SingleVault vault={single} ring={view.operation === "vault_access"} long={long} />
          ) : (
            groups.map((g, i) => <Group key={i} group={g} showPeer={g.peer !== shared} />)
          )}
          {inDeck.length > 0 && <Items items={inDeck} />}
        </div>
      )}
      {view.code !== null && (
        <div id="approval-code" className="approval-code">
          <VerificationCodeBand code={view.code} />
          <p className="approval-check">一致しない場合は拒否</p>
        </div>
      )}
      <div
        className="approval-rest"
        data-declared={view.command !== null ? "" : undefined}
        tabIndex={0}
        data-scroll=""
        role="group"
        aria-label="要求"
      >
        {view.command !== null && (
          <div id="approval-command" className="approval-command">
            <div data-row="">
              <Clamp className="approval-command-line brand-mono">{view.command.command ?? "コマンド不明"}</Clamp>
              <Tag />
            </div>
            {view.command.reason !== null && (
              <div data-row="">
                <span className="approval-reason-label">理由</span>
                <Clamp className="approval-reason">{view.command.reason}</Clamp>
                <Tag />
              </div>
            )}
          </div>
        )}
        {view.timed !== null && (
          <Duration key={shown} timed={view.timed} long={long} disabled={verifying} onChange={onDuration} />
        )}
        <div id="approval-notes" className="approval-notes">
          {single !== null && view.items.length > 0 && <Items items={view.items} />}
          {view.notices.map((n) => (
            <p key={n}>{n}</p>
          ))}
        </div>
        {view.requester !== null && (
          <div id="approval-requester" className="approval-requester">
            <p data-row="">
              {view.requester.label}
              <Tag />
            </p>
            {shared !== null && <PeerLine peer={shared} />}
            {view.requester.verified_pid !== null && (
              <p data-row="">
                接続元プロセス {view.requester.verified_pid}
                <Tag verified />
              </p>
            )}
          </div>
        )}
        <Details view={view} open={open} onToggle={onToggle} />
      </div>
      <div className="approval-actions">
        <button
          type="button"
          className="approval-button approval-button-primary brand-lift"
          data-button="approve"
          disabled={verifying}
          onClick={onClick}
        >
          {view.approve_label}
        </button>
        <button
          key={shown}
          ref={denyRef}
          type="button"
          className="approval-button brand-lift"
          data-button="deny"
          disabled={verifying}
          onClick={onClick}
        >
          拒否
        </button>
        {verifying && (
          <div className="approval-hello" aria-hidden="true">
            <i />
            Windows Hello
          </div>
        )}
      </div>
      <p className="brand-sr-only" role="status">
        {verifying ? VERIFYING_STATUS : ""}
      </p>
    </div>
  );
}

/** 一覧がこの件数以上なら、収まっていても件数を出す。 */
const MANY_VAULTS = 5;

/** 一覧の件数。スクロールしない所に出し、欄の下に続きがあることに気づけるようにする。 */
function countsOf(groups: VaultGroup[]): string[] {
  const vaults = groups.flatMap((g) => g.vaults);
  if (groups.some((g) => g.label !== null)) {
    // 見出しに件数が入っている一覧（ポリシー、鍵の削除）
    return groups.flatMap((g) => (g.label !== null && g.vaults.length > 0 ? [g.label] : []));
  }
  if (vaults.every((v) => v.change === null)) {
    return [`Vault ${vaults.length} 件`];
  }
  return (Object.keys(CHANGES) as VaultChange[]).flatMap((change) => {
    const n = vaults.filter((v) => v.change === change).length;
    return n > 0 ? [`${CHANGES[change].label} ${n}`] : [];
  });
}

/** 申告の値や名前。長ければ 3 行で切り、その中でスクロールする（ほかの値を画面の外へ押し出させない）。 */
function Clamp({ className, children }: { className?: string; children: ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const [scrolls, setScrolls] = useState(false);
  useLayoutEffect(() => {
    const el = ref.current;
    if (el === null) {
      return;
    }
    // 書体を読み終えると行数が変わる
    const measure = () => setScrolls(el.scrollHeight > el.clientHeight + 1);
    measure();
    void document.fonts?.ready.then(measure);
  }, [children]);
  return (
    <div
      ref={ref}
      className={`approval-clamp ${className ?? ""}`}
      {...(scrolls && { tabIndex: 0, "data-scroll": "" })}
    >
      <bdi>{children}</bdi>
    </div>
  );
}

/** 1 つの Vault だけを扱う承認なら、その Vault（大きく出す）。 */
function singleVault(view: Prompt, groups: VaultGroup[]): PromptVault | null {
  const [group] = groups;
  const [vault] = group?.vaults ?? [];
  const plain = view.operation === "vault_access" || view.operation === "vault_key_store";
  return plain && groups.length === 1 && group?.vaults.length === 1 && vault !== undefined ? vault : null;
}

/** 値が、本物だと確認した値か。色だけで示さず、必ず文字で出す。 */
function Tag({ verified = false }: { verified?: boolean }) {
  return (
    <em className="approval-tag" data-verified={verified ? "" : undefined}>
      {verified ? VERIFIED : UNVERIFIED}
    </em>
  );
}

function SingleVault({ vault, ring, long }: { vault: PromptVault; ring: boolean; long: boolean }) {
  return (
    <div className="approval-single">
      <div className="approval-ring" data-long={long ? "" : undefined}>
        {ring && (
          <svg viewBox="0 0 164 164" aria-hidden="true">
            {Array.from({ length: 60 }, (_, i) => (
              <line key={i} x1="82" y1="3" x2="82" y2={i % 12 === 0 ? 13 : 9} transform={`rotate(${i * 6} 82 82)`} />
            ))}
          </svg>
        )}
        <VaultDock vaultId={vault.id} size={96} state="raised" />
      </div>
      <VaultText vault={vault} />
    </div>
  );
}

/** 名前と、枠の中の Vault ID。名前の中の右から左へ書く文字が、ほかの並びを変えないよう `bdi` で分ける（#397）。 */
function VaultText({ vault }: { vault: PromptVault }) {
  return (
    <div className="approval-vault-text">
      {vault.sensitive && <p className="approval-sensitive">高機密</p>}
      <div className="approval-name" data-row="" data-missing={vault.name === null ? "" : undefined}>
        <Clamp>{vault.name ?? "名前を確認できません"}</Clamp>
        {vault.name_unverified && <Tag />}
      </div>
      <VaultId vaultId={vault.id} />
      {vault.name_alert && <p className="approval-alert">名前に ID のような文字列があります</p>}
      {vault.effects.length > 0 && (
        <ul className="approval-effects">
          {vault.effects.map((e) => (
            <li key={e}>{e}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

function Group({ group, showPeer }: { group: VaultGroup; showPeer: boolean }) {
  return (
    <section className="approval-group">
      {group.label !== null && <h2>{group.label}</h2>}
      {showPeer && group.peer !== null && (
        <PeerLine peer={group.peer} />
      )}
      {group.vaults.length === 0 && group.more === 0 ? (
        <p className="approval-none">なし</p>
      ) : (
        <ul className="approval-vaults">
          {group.vaults.map((v) => (
            <li key={v.id}>
              <VaultDock vaultId={v.id} size={52} state={v.change === null ? "seated" : CHANGES[v.change].mark} />
              <VaultText vault={v} />
              {v.change !== null && (
                <b className="approval-change" data-change={v.change}>
                  {CHANGES[v.change].label}
                </b>
              )}
            </li>
          ))}
        </ul>
      )}
      {group.more > 0 && <p className="approval-none">ほか {group.more} 件</p>}
    </section>
  );
}

/** サーバとアカウント ID。似た名前のサーバを見分けられるよう、省略せずに折り返す。 */
function PeerLine({ peer }: { peer: Peer }) {
  return (
    <p className="approval-peer brand-mono" data-row="">
      {peer.origin !== null && (
        <span>
          <span className="brand-sr-only">サーバ </span>
          {peer.origin}
        </span>
      )}
      <span>
        <span className="brand-sr-only">アカウント ID </span>
        {peer.account_id}
      </span>
      <Tag />
    </p>
  );
}

function Items({ items }: { items: (PromptItem & { unverified?: boolean })[] }) {
  return (
    <dl className="approval-items">
      {items.map((i) => (
        <div key={i.label} data-row="">
          <dt>
            {i.label}
            {i.unverified && <Tag />}
          </dt>
          <dd className={i.mono ? "brand-mono" : undefined}>
            <bdi>{i.value}</bdi>
          </dd>
        </div>
      ))}
    </dl>
  );
}

/** 許可する時間。既定は［今回のみ］。 */
function Duration({
  timed,
  long,
  disabled,
  onChange,
}: {
  timed: NonNullable<Prompt["timed"]>;
  long: boolean;
  disabled: boolean;
  onChange: (long: boolean) => void;
}) {
  return (
    <div className="approval-duration">
      <div role="radiogroup" aria-label="許可する時間">
        {[
          { label: "今回のみ", value: false },
          { label: timed.label, value: true },
        ].map((o) => (
          <label key={o.label}>
            <input
              type="radio"
              name="duration"
              checked={long === o.value}
              disabled={disabled}
              onChange={() => onChange(o.value)}
            />
            <span>{o.label}</span>
          </label>
        ))}
      </div>
      <p id="approval-caution" className="approval-caution" hidden={!long}>
        {timed.caution}
      </p>
    </div>
  );
}

function Details({ view, open, onToggle }: { view: Prompt; open: boolean; onToggle: () => void }) {
  const pid = view.command?.pid ?? null;
  const folded = view.vaults.filter((g) => g.folded);
  const items: (PromptItem & { unverified?: boolean })[] = [
    ...view.details,
    ...(view.timed !== null ? [{ label: `${view.timed.label}の範囲`, value: view.timed.scope, mono: false }] : []),
    ...(pid !== null ? [{ label: "CLI のプロセス ID", value: String(pid), mono: true, unverified: true }] : []),
  ];
  if (items.length === 0 && folded.length === 0) {
    return null;
  }
  return (
    <section className="approval-details">
      <button type="button" data-toggle="details" aria-expanded={open} aria-controls="approval-details" onClick={onToggle}>
        <svg viewBox="0 0 10 10" aria-hidden="true">
          <path d="M1 0l8 5-8 5z" />
        </svg>
        詳細
      </button>
      {open && (
        <div id="approval-details">
          {items.length > 0 && <Items items={items} />}
          {folded.map((g, i) => (
            <Group key={i} group={g} showPeer />
          ))}
        </div>
      )}
    </section>
  );
}
