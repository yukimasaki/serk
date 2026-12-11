import type { ReactNode } from "react";
import type { EmergencyKitData, RecoveryKitData } from "./EmergencyKit";

function formatDate(d: Date): string {
  return `${d.getFullYear()}年${d.getMonth() + 1}月${d.getDate()}日`;
}

/** 印刷する紙面（A4 の 1 枚）。 */
export function EmergencyKitSheet({ data }: { data: EmergencyKitData }) {
  return (
    <article className="mx-auto flex max-w-[180mm] flex-col gap-8 bg-white p-[12mm] font-sans text-black">
      <header className="flex flex-col gap-1 border-b-2 border-black pb-4">
        <h1 className="text-[22pt] leading-tight font-bold">serk 緊急キット</h1>
        <p className="text-[10pt]">作成日 {formatDate(data.createdAt)}</p>
      </header>

      <dl className="flex flex-col gap-6">
        <KitField label="サーバ">
          <span className="font-mono text-[12pt] break-all">{data.serverUrl}</span>
        </KitField>
        <KitField label="メールアドレス">
          <span className="text-[12pt] break-all">{data.email}</span>
        </KitField>
        <KitField label="Secret Key">
          <span data-testid="kit-secret-key" className="font-mono text-[16pt] font-bold tracking-wide break-all">
            {data.secretKey}
          </span>
        </KitField>
        <KitField label="マスターパスワード">
          {/* スタイルが当たらなくても欄が消えないよう、大きさと枠は要素にも直接書く。 */}
          <span
            aria-label="手で書く欄"
            className="block h-[16mm] rounded-sm border border-black"
            style={{ display: "block", height: "16mm", border: "1px solid #000" }}
          />
        </KitField>
      </dl>

      <ul className="flex flex-col gap-2 border-t border-black pt-4 text-[10pt]">
        <KitNote>マスターパスワードと Secret Key がそろうと、アカウントを開けます</KitNote>
        <KitNote>パスキーを登録したアカウントは、パスキーか復旧コードも要ります</KitNote>
        <KitNote>人目に触れない場所に保管してください</KitNote>
      </ul>
    </article>
  );
}

export function RecoveryKitSheet({ data }: { data: RecoveryKitData }) {
  return (
    <article className="mx-auto flex max-w-[180mm] flex-col gap-8 bg-white p-[12mm] font-sans text-black">
      <header className="flex flex-col gap-1 border-b-2 border-black pb-4">
        <h1 className="text-[22pt] leading-tight font-bold">serk 復旧キット</h1>
        <p className="text-[10pt]">作成日 {formatDate(data.createdAt)}</p>
      </header>
      <dl className="flex flex-col gap-6">
        <KitField label="サーバ"><span className="break-all font-mono text-[12pt]">{data.serverUrl}</span></KitField>
        <KitField label="メールアドレス"><span className="break-all text-[12pt]">{data.email}</span></KitField>
        <KitField label="復旧キー">
          <span className="break-all font-mono text-[16pt] font-bold tracking-wide">{data.recoveryKey}</span>
        </KitField>
      </dl>
      <ul className="border-t border-black pt-4 text-[10pt]">
        <KitNote>緊急キットとは別の場所に保管してください</KitNote>
      </ul>
    </article>
  );
}

function KitField({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-2">
      <dt className="text-[10pt] font-bold">{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function KitNote({ children }: { children: ReactNode }) {
  return (
    <li className="flex items-start gap-2">
      <svg viewBox="0 0 24 24" aria-hidden="true" className="mt-[1pt] size-[11pt] shrink-0 fill-none stroke-black stroke-2">
        <path d="M12 3 2 21h20L12 3Z" strokeLinejoin="round" />
        <path d="M12 10v5M12 18v.01" strokeLinecap="round" />
      </svg>
      <span>{children}</span>
    </li>
  );
}
