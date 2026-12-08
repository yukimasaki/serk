import { useId, useState, type FormEvent } from "react";
import { FIELD_TYPES, ITEM_KINDS, type Field, type ItemPayload, type Section } from "../vault/types";

function clone(payload: ItemPayload): ItemPayload {
  return structuredClone(payload);
}

function newField(): Field {
  return { name: "", value: "", type: "text", protected: false };
}

export function ItemEditor({
  title,
  initial,
  onSave,
  onCancel,
}: {
  title: string;
  initial: ItemPayload;
  onSave: (payload: ItemPayload) => Promise<void>;
  onCancel: () => void;
}) {
  const [draft, setDraft] = useState<ItemPayload>(() => clone(initial));
  const [tags, setTags] = useState(initial.tags.join(", "));
  const [busy, setBusy] = useState(false);
  const titleId = useId();
  const kindId = useId();
  const tagsId = useId();
  const notesId = useId();

  const kinds = ITEM_KINDS.some((k) => k.value === draft.kind)
    ? ITEM_KINDS
    : [...ITEM_KINDS, { value: draft.kind, label: draft.kind }];

  const updateSection = (index: number, change: (s: Section) => Section) =>
    setDraft((d) => ({ ...d, sections: d.sections.map((s, i) => (i === index ? change(s) : s)) }));

  const updateField = (si: number, fi: number, change: Partial<Field>) =>
    updateSection(si, (s) => ({ ...s, fields: s.fields.map((f, i) => (i === fi ? { ...f, ...change } : f)) }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const payload: ItemPayload = {
      ...draft,
      title: draft.title.trim(),
      tags: [...new Set(tags.split(/[,、]/).map((t) => t.trim()).filter(Boolean))],
      sections: draft.sections
        .map((s) => ({ ...s, fields: s.fields.filter((f) => f.name.trim() !== "" || f.value !== "") }))
        .filter((s) => s.name.trim() !== "" || s.fields.length > 0),
    };
    try {
      await onSave(payload);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="item-editor" onSubmit={submit} aria-labelledby={`${titleId}-heading`}>
      <h2 id={`${titleId}-heading`}>{title}</h2>
      <div className="form-row">
        <label htmlFor={titleId}>タイトル</label>
        <input
          id={titleId}
          required
          value={draft.title}
          onChange={(e) => setDraft((d) => ({ ...d, title: e.target.value }))}
        />
      </div>
      <div className="form-row">
        <label htmlFor={kindId}>種類</label>
        <select id={kindId} value={draft.kind} onChange={(e) => setDraft((d) => ({ ...d, kind: e.target.value }))}>
          {kinds.map((k) => (
            <option key={k.value} value={k.value}>
              {k.label}
            </option>
          ))}
        </select>
      </div>

      {draft.sections.map((section, si) => (
        <fieldset key={si} className="section-editor">
          <legend className="sr-only">セクション {si + 1}</legend>
          <input
            aria-label={`セクション ${si + 1} の名前`}
            placeholder="セクション名"
            className="section-name"
            value={section.name}
            onChange={(e) => updateSection(si, (s) => ({ ...s, name: e.target.value }))}
          />
          {section.fields.map((field, fi) => (
            <div key={fi} className="field-editor">
              <input
                aria-label={`フィールド ${fi + 1} の名前`}
                placeholder="フィールド名"
                value={field.name}
                onChange={(e) => updateField(si, fi, { name: e.target.value })}
              />
              <select
                aria-label={`フィールド ${fi + 1} の種類`}
                value={field.type}
                onChange={(e) => updateField(si, fi, { type: e.target.value })}
              >
                {FIELD_TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
                {!FIELD_TYPES.some((t) => t.value === field.type) && <option value={field.type}>{field.type}</option>}
              </select>
              {field.type === "multiline" || field.type === "ssh_key" ? (
                <textarea
                  aria-label={`フィールド ${fi + 1} の値`}
                  placeholder="値"
                  rows={4}
                  spellCheck={false}
                  value={field.value}
                  onChange={(e) => updateField(si, fi, { value: e.target.value })}
                />
              ) : (
                <input
                  aria-label={`フィールド ${fi + 1} の値`}
                  placeholder="値"
                  type={field.type === "hidden" || field.type === "totp" ? "password" : "text"}
                  autoComplete="off"
                  spellCheck={false}
                  value={field.value}
                  onChange={(e) => updateField(si, fi, { value: e.target.value })}
                />
              )}
              <button
                type="button"
                className="small"
                aria-label={`フィールド ${fi + 1} を削除`}
                onClick={() => updateSection(si, (s) => ({ ...s, fields: s.fields.filter((_, i) => i !== fi) }))}
              >
                削除
              </button>
            </div>
          ))}
          <div className="row">
            <button
              type="button"
              className="small"
              onClick={() => updateSection(si, (s) => ({ ...s, fields: [...s.fields, newField()] }))}
            >
              フィールドを追加
            </button>
            {draft.sections.length > 1 && (
              <button
                type="button"
                className="small"
                onClick={() => setDraft((d) => ({ ...d, sections: d.sections.filter((_, i) => i !== si) }))}
              >
                セクションを削除
              </button>
            )}
          </div>
        </fieldset>
      ))}
      <button
        type="button"
        className="small"
        onClick={() => setDraft((d) => ({ ...d, sections: [...d.sections, { name: "", fields: [newField()] }] }))}
      >
        セクションを追加
      </button>

      <div className="form-row">
        <label htmlFor={tagsId}>タグ</label>
        <input id={tagsId} placeholder="カンマ区切り" value={tags} onChange={(e) => setTags(e.target.value)} />
      </div>
      <div className="form-row">
        <label htmlFor={notesId}>メモ</label>
        <textarea
          id={notesId}
          rows={4}
          value={draft.notes}
          onChange={(e) => setDraft((d) => ({ ...d, notes: e.target.value }))}
        />
      </div>
      <div className="row">
        <button type="submit" className="primary" disabled={busy}>
          {busy ? "保存中…" : "保存"}
        </button>
        <button type="button" onClick={onCancel} disabled={busy}>
          キャンセル
        </button>
      </div>
    </form>
  );
}
