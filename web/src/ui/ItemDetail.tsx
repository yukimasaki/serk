import { useState } from "react";
import type { ItemEntry } from "../vault/session";
import { FIELD_TYPES, isSecretField, kindLabel, type Field, type ItemPayload } from "../vault/types";
import { formatTime } from "../lib/format";
import { CopyButton } from "./CopyButton";

const MASK = "••••••••";

export function ItemDetail({
  item,
  vaultName,
  onEdit,
  onHistory,
  onTrash,
  onRestore,
  onPurge,
}: {
  item: ItemEntry;
  vaultName: string;
  onEdit: () => void;
  onHistory: () => void;
  onTrash: () => void;
  onRestore: () => void;
  onPurge: () => void;
}) {
  const deleted = item.server.deleted_at !== null;
  const payload = item.payload;
  // 復号できないアイテムも、削除・復元・完全削除は ID と版で行えるので、操作は出す。
  return (
    <article className="item-detail" aria-labelledby="item-title">
      <header className="detail-header">
        <div>
          <h2 id="item-title">{payload ? payload.title || "（タイトルなし）" : "（復号できません）"}</h2>
          <p className="muted">
            {payload ? `${kindLabel(payload.kind)} · ` : ""}
            {vaultName}
          </p>
        </div>
        <div className="row">
          {deleted ? (
            <>
              <button type="button" className="primary" onClick={onRestore}>
                復元
              </button>
              <button type="button" className="danger" onClick={onPurge}>
                完全に削除
              </button>
            </>
          ) : (
            <>
              {payload && (
                <>
                  <button type="button" className="primary" onClick={onEdit}>
                    編集
                  </button>
                  <button type="button" onClick={onHistory}>
                    履歴
                  </button>
                </>
              )}
              <button type="button" className="danger" onClick={onTrash}>
                削除
              </button>
            </>
          )}
        </div>
      </header>
      {deleted && item.server.deleted_at !== null && (
        <p className="notice notice-info">ゴミ箱 · {formatTime(item.server.deleted_at)}</p>
      )}
      {/* アイテムや版が変わったら作り直し、表示中の秘密の値を伏せ字に戻す */}
      {payload ? (
        <PayloadView key={`${item.vaultId}/${item.id}/${item.server.version}`} payload={payload} />
      ) : (
        <p role="alert" className="notice notice-error">
          このアイテムは復号できません。
        </p>
      )}
      <p className="muted meta">更新日時 {formatTime(item.server.updated_at)}</p>
    </article>
  );
}

export function PayloadView({ payload }: { payload: ItemPayload }) {
  return (
    <>
      {payload.sections.map((section, si) => (
        <section key={si} className="field-section" aria-label={section.name || undefined}>
          {section.name && <h3>{section.name}</h3>}
          <dl className="fields">
            {section.fields.map((field, fi) => (
              <FieldRow key={fi} field={field} />
            ))}
          </dl>
        </section>
      ))}
      {payload.tags.length > 0 && (
        <ul className="tags" aria-label="タグ">
          {payload.tags.map((tag) => (
            <li key={tag} className="tag">
              {tag}
            </li>
          ))}
        </ul>
      )}
      {payload.notes && (
        <section className="field-section">
          <h3>メモ</h3>
          <p className="notes">{payload.notes}</p>
        </section>
      )}
    </>
  );
}

function typeLabel(field: Field): string {
  return FIELD_TYPES.find((t) => t.value === field.type)?.label ?? field.type;
}

export function FieldRow({ field }: { field: Field }) {
  const secret = isSecretField(field);
  const [revealed, setRevealed] = useState(false);
  const shown = secret && !revealed ? MASK : field.value;
  const name = field.name || typeLabel(field);
  return (
    <div className="field-row">
      <dt>{name}</dt>
      <dd>
        <span className={field.type === "multiline" || field.type === "ssh_key" ? "value pre" : "value"}>
          {field.type === "url" && !secret && field.value !== "" ? (
            <a href={field.value} target="_blank" rel="noreferrer noopener">
              {field.value}
            </a>
          ) : (
            shown
          )}
        </span>
        <span className="field-actions">
          {secret && (
            <button
              type="button"
              className="small"
              aria-pressed={revealed}
              aria-label={revealed ? `${name}を非表示` : `${name}を表示`}
              onClick={() => setRevealed((r) => !r)}
            >
              {revealed ? "非表示" : "表示"}
            </button>
          )}
          <CopyButton value={field.value} label={`${name}をコピー`} />
        </span>
      </dd>
    </div>
  );
}
