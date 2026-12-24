import { cloneElement, useEffect, useId, useRef, useState, type ReactElement } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import {
  useFieldArray,
  useForm,
  useWatch,
  type Control,
  type UseFormRegister,
  type UseFormSetFocus,
} from "react-hook-form";
import * as z from "zod/mini";
import { Alert } from "@/components/m3e/alert";
import { Button } from "@/components/m3e/button";
import { NativeSelect, NativeSelectOption } from "@/components/m3e/native-select";
import { TextField } from "@/components/m3e/text-field";
import { isUnusableItemUrl } from "../lib/itemUrl";
import { FIELD_TYPES, ITEM_KINDS, isUntouched, sectionsForKind, type Field, type ItemPayload } from "../vault/types";
import { CloseIcon, PlusIcon, TrashIcon } from "./icons";

// CLI のインポート（MAX_TAG_LENGTH）と同じく、Unicode のコードポイントで数える。
const MAX_TAG_LENGTH = 80;

/** 入力中のタグを足す（空や重複は足さない）。 */
function withTag(tags: string[], input: string): string[] {
  const tag = input.trim();
  return tag === "" || tags.includes(tag) ? tags : [...tags, tag];
}

function newField(): Field {
  return { name: "", value: "", type: "text", protected: false };
}

/**
 * フォームの値の決まり（zod）。必須はタイトルと、作るときの Vault だけ。フィールドとセクション名は任意。
 * 秘密の値は検査のメッセージに入れない（メッセージは欄の名前だけを言う）。
 *
 * 検査は形を確かめるだけにし、検査を通した値（zod が知らない欄を捨てたもの）ではなく、フォームの値を
 * そのまま使う（`raw`）。セクションとフィールドの、このクライアントが知らない欄（新しい版が足した欄）を
 * 保存するときにそのまま戻すため（#143）。
 */
const schema = z.object({
  vaultId: z.string().check(z.minLength(1, "Vault を選んでください")),
  kind: z.string(),
  title: z.string().check(z.refine((v) => v.trim() !== "", "タイトルを入力してください")),
  notes: z.string(),
  tags: z.array(z.string()),
  sections: z.array(
    z.object({
      name: z.string(),
      fields: z.array(z.object({ name: z.string(), value: z.string(), type: z.string(), protected: z.boolean() })),
    }),
  ),
});
type FormValues = z.infer<typeof schema>;

/** アイテムの、このクライアントが知っている欄（ほかの欄は知らない欄として引き継ぐ。#143） */
const KNOWN_ITEM_KEYS = new Set(["schema_version", "kind", "title", "notes", "tags", "sections"]);

/** 必須の欄の名前（保存できなかったときに、どの欄かを並べて知らせる） */
const REQUIRED_LABELS: Record<"title" | "vaultId", string> = { title: "タイトル", vaultId: "Vault" };

export function ItemEditor({
  mode,
  title,
  initial,
  vaults,
  vaultId,
  onSave,
  onCancel,
}: {
  /** 新規作成のときだけ、種類を変えるとフィールドを既定の並びに差し替える。編集では保存済みのフィールドを残す。 */
  mode: "create" | "edit";
  title: string;
  initial: ItemPayload;
  /** 作成先に選べる Vault（作成のときだけ使う） */
  vaults?: { id: string; name: string }[];
  /** 作成先の Vault の初めの値（編集では、そのアイテムの Vault） */
  vaultId: string;
  onSave: (payload: ItemPayload, vaultId: string) => Promise<void>;
  onCancel: () => void;
}) {
  const {
    register,
    control,
    handleSubmit,
    getValues,
    setValue,
    setFocus,
    formState: { errors, isSubmitting, submitCount },
  } = useForm<FormValues>({
    resolver: zodResolver(schema, undefined, { raw: true }),
    defaultValues: { ...structuredClone(initial), vaultId },
    shouldFocusError: true,
  });
  const sections = useFieldArray({ control, name: "sections" });
  // タグは 1 つずつ扱う（区切り文字で分割しないので、カンマを含むタグもそのまま残る）。
  const [tagInput, setTagInput] = useState("");
  const tagTooLong = [...tagInput.trim()].length > MAX_TAG_LENGTH;
  const tagInputRef = useRef<HTMLInputElement>(null);
  const headingId = useId();
  const tagsId = useId();
  const tags = useWatch({ control, name: "tags" });
  const kind = useWatch({ control, name: "kind" });
  const selectedVault = useWatch({ control, name: "vaultId" });

  // 作成中に、選んでいた作成先の Vault が同期で消えたら、選択を空にして選び直してもらう。
  // 黙って別の Vault に替えると、利用者が気づかずに意図と違う（共有の）Vault へ秘密の値を保存してしまう
  const vaultMissing = mode === "create" && !!vaults && selectedVault !== "" && !vaults.some((v) => v.id === selectedVault);
  useEffect(() => {
    if (vaultMissing) setValue("vaultId", "", { shouldValidate: true });
  }, [vaultMissing, setValue]);

  // セクションを削除したら、描画のあとで隣のセクションの名前の欄へフォーカスを移す
  // （［セクションを削除］は 2 つ以上あるときだけ出すので、隣は必ずある）
  const focusSection = useRef<number | null>(null);
  useEffect(() => {
    const index = focusSection.current;
    if (index === null) return;
    focusSection.current = null;
    setFocus(`sections.${index}.name`);
  }, [sections.fields, setFocus]);

  const kinds = ITEM_KINDS.some((k) => k.value === kind) ? ITEM_KINDS : [...ITEM_KINDS, { value: kind, label: kind }];
  const missing = (Object.keys(REQUIRED_LABELS) as (keyof typeof REQUIRED_LABELS)[]).filter((k) => errors[k]);

  const submit = handleSubmit(async (values) => {
    // 知らない欄（#143）は元のアイテムから引き継ぐ。知っている欄はフォームの値で上書きする
    const unknown = Object.fromEntries(Object.entries(initial).filter(([k]) => !KNOWN_ITEM_KEYS.has(k)));
    const payload: ItemPayload = {
      ...unknown,
      schema_version: initial.schema_version,
      kind: values.kind,
      title: values.title.trim(),
      notes: values.notes,
      tags: withTag(values.tags, tagInput),
      sections: values.sections
        .map((s) => ({ ...s, fields: s.fields.filter((f) => f.name.trim() !== "" || f.value !== "") }))
        .filter((s) => s.name.trim() !== "" || s.fields.length > 0),
    };
    await onSave(payload, values.vaultId);
  });

  return (
    <form
      className="@container flex min-h-full flex-col"
      onSubmit={(e) => {
        if (tagTooLong) {
          e.preventDefault();
          tagInputRef.current?.focus();
          return;
        }
        void submit(e);
      }}
      noValidate
      aria-labelledby={headingId}
    >
      <div className="sticky top-0 z-10 flex h-16 shrink-0 items-center gap-2 bg-surface px-3">
        <h2 id={headingId} className="min-w-0 flex-1 truncate px-1 text-[20px] font-bold">
          {title}
        </h2>
        <Button type="button" variant="text" data-detail-back onClick={onCancel} disabled={isSubmitting}>
          キャンセル
        </Button>
        <Button type="submit" disabled={isSubmitting}>
          {isSubmitting ? "保存中…" : "保存"}
        </Button>
      </div>

      {/* 保存中は編集できないようにする（送ったあとの入力が保存されずに消えるのを防ぐ） */}
      <fieldset className="flex min-w-0 flex-col gap-4 px-4 pt-2 pb-8 @min-[480px]:px-6" disabled={isSubmitting}>
        {missing.length > 0 && submitCount > 0 && (
          <Alert variant="destructive" className="py-3">
            未入力の必須フィールド（{missing.map((k) => REQUIRED_LABELS[k]).join("、")}）
          </Alert>
        )}

        <TextField
          label="タイトル"
          required
          autoComplete="off"
          spellCheck={false}
          supportingText="必須"
          error={!!errors.title}
          errorText={errors.title?.message}
          {...register("title")}
        />

        <div className="grid grid-cols-1 gap-4 @min-[480px]:grid-cols-2">
          {mode === "create" && vaults && (
            <LabeledSelect label="Vault" required error={errors.vaultId?.message}>
              <NativeSelect aria-invalid={!!errors.vaultId || undefined} className="w-full" {...register("vaultId")}>
                {/* 選んでいた Vault が消えたときの空の選択。値を空にする前から置いておく（無いと select が先頭を選ぶ） */}
                <NativeSelectOption value="" disabled hidden>
                  選択してください
                </NativeSelectOption>
                {vaults.map((v) => (
                  <NativeSelectOption key={v.id} value={v.id}>
                    {v.name}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </LabeledSelect>
          )}
          <LabeledSelect label="種類">
            <NativeSelect
              className="w-full"
              {...register("kind", {
                onChange: (e: { target: { value: string } }) => {
                  // フィールドを何も変えていなければ、新しい種類の既定のフィールドの並びに差し替える。
                  // `kind` は、この描画の時点の（変える前の）種類
                  if (mode === "create" && isUntouched(getValues("sections"), kind)) {
                    sections.replace(sectionsForKind(e.target.value));
                  }
                },
              })}
            >
              {kinds.map((k) => (
                <NativeSelectOption key={k.value} value={k.value}>
                  {k.label}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </LabeledSelect>
        </div>

        {sections.fields.map((section, si) => (
          <fieldset key={section.id} className="flex min-w-0 flex-col gap-2 rounded-lg bg-surface-container-low p-3">
            <legend className="sr-only">セクション {si + 1}</legend>
            <div className="flex items-center gap-2">
              {/* セクション名は任意。枠を付けず、小さな文字にして、必須の欄より目立たせない */}
              <input
                aria-label={`セクション ${si + 1} の名前`}
                placeholder="セクション名（任意）"
                data-slot="section-name"
                autoComplete="off"
                spellCheck={false}
                className="min-w-0 flex-1 border-b border-transparent bg-transparent px-1 py-1 text-title-small text-on-surface-variant outline-none placeholder:text-on-surface-variant/70 hover:border-outline-variant focus-visible:border-b-2 focus-visible:border-primary"
                {...register(`sections.${si}.name`)}
              />
              {sections.fields.length > 1 && (
                <Button
                  type="button"
                  variant="text"
                  size="sm"
                  onClick={() => {
                    sections.remove(si);
                    focusSection.current = Math.min(si, sections.fields.length - 2);
                  }}
                >
                  セクションを削除
                </Button>
              )}
            </div>
            <FieldsEditor
              control={control}
              register={register}
              setFocus={setFocus}
              sectionIndex={si}
              login={kind === "login"}
            />
          </fieldset>
        ))}
        <Button
          type="button"
          variant="text"
          size="sm"
          className="self-start"
          onClick={() => sections.append({ name: "", fields: [newField()] })}
        >
          <PlusIcon data-icon="inline-start" />
          セクションを追加
        </Button>

        <div className="flex flex-col gap-2">
          {tags.length > 0 && (
            <ul className="flex flex-wrap gap-1" aria-label="タグの一覧">
              {tags.map((tag) => (
                <li
                  key={tag}
                  className="flex h-8 max-w-full items-center gap-1 rounded-sm bg-secondary-container pr-1 pl-3 text-label-large text-on-secondary-container"
                >
                  <span className="truncate" title={tag}>
                    {tag}
                  </span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    aria-label={`タグ ${tag} を削除`}
                    onClick={() =>
                      setValue(
                        "tags",
                        tags.filter((t) => t !== tag),
                      )
                    }
                  >
                    <CloseIcon />
                  </Button>
                </li>
              ))}
            </ul>
          )}
          <TextField
            ref={tagInputRef}
            id={tagsId}
            label="タグ"
            placeholder="Enter で追加"
            error={tagTooLong}
            errorText={`タグは ${MAX_TAG_LENGTH} 文字以内で入力してください`}
            autoComplete="off"
            spellCheck={false}
            value={tagInput}
            onChange={(e) => setTagInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key !== "Enter" || e.nativeEvent.isComposing || e.keyCode === 229) return;
              e.preventDefault();
              if (tagTooLong) return;
              setValue("tags", withTag(getValues("tags"), tagInput));
              setTagInput("");
            }}
          />
        </div>

        <TextField label="メモ" multiline rows={4} spellCheck={false} {...register("notes")} />
      </fieldset>
    </form>
  );
}

function LabeledSelect({
  label,
  required = false,
  error,
  children,
}: {
  label: string;
  required?: boolean;
  error?: string;
  children: ReactElement<{ id?: string; required?: boolean; "aria-describedby"?: string }>;
}) {
  const id = useId();
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <label htmlFor={id} className="px-1 text-body-small text-on-surface-variant">
        {label}
      </label>
      {/* select に id・必須・説明（「必須」とエラー）を渡し、label の htmlFor と合わせる */}
      <SelectId id={id} required={required} describedBy={required || error ? `${id}-support` : undefined}>
        {children}
      </SelectId>
      {(required || error) && (
        <p
          id={`${id}-support`}
          className={error ? "px-4 text-body-small text-error" : "px-4 text-body-small text-on-surface-variant"}
        >
          {error ?? "必須"}
        </p>
      )}
    </div>
  );
}

function SelectId({
  id,
  required,
  describedBy,
  children,
}: {
  id: string;
  required: boolean;
  describedBy?: string;
  children: ReactElement<{ id?: string; required?: boolean; "aria-describedby"?: string }>;
}) {
  return cloneElement(children, { id, required: required || undefined, "aria-describedby": describedBy });
}

/** 1 つのセクションのフィールド（名前・種類・値・削除）。 */
function FieldsEditor({
  control,
  register,
  setFocus,
  sectionIndex: si,
  login,
}: {
  control: Control<FormValues>;
  register: UseFormRegister<FormValues>;
  setFocus: UseFormSetFocus<FormValues>;
  sectionIndex: number;
  /** ログインの種類か（URL を自動入力の照合に使うのは、この種類だけ） */
  login: boolean;
}) {
  const fields = useFieldArray({ control, name: `sections.${si}.fields` });
  // フィールドを削除したら、描画のあとで隣の行の名前の欄（無ければ［フィールドを追加］）へフォーカスを移す
  const addRef = useRef<HTMLButtonElement>(null);
  const focusField = useRef<number | null>(null);
  useEffect(() => {
    const index = focusField.current;
    if (index === null) return;
    focusField.current = null;
    if (index >= 0) setFocus(`sections.${si}.fields.${index}.name`);
    else addRef.current?.focus();
  }, [fields.fields, setFocus, si]);
  const values = useWatchFields(control, si);
  return (
    <div className="flex flex-col gap-3">
      {fields.fields.map((field, fi) => {
        const type = values[fi]?.type ?? field.type;
        const secret = type === "hidden" || type === "totp";
        const multiline = type === "multiline" || type === "ssh_key";
        // 保存は止めない。取り込んだアプリの URL などを持つアイテムも、ほかのフィールドを編集して保存できるようにする
        const unusableUrl = login && type === "url" && isUnusableItemUrl(values[fi]?.value ?? field.value);
        return (
          <div
            key={field.id}
            className="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-2 rounded-md bg-surface p-3 @min-[480px]:grid-cols-[minmax(0,1fr)_10rem_auto]"
          >
            <TextField
              label="フィールド名"
              aria-label={`フィールド ${fi + 1} の名前`}
              autoComplete="off"
              spellCheck={false}
              containerClassName="col-span-1"
              {...register(`sections.${si}.fields.${fi}.name`)}
            />
            <NativeSelect
              aria-label={`フィールド ${fi + 1} の種類`}
              className="order-3 col-span-2 w-full @min-[480px]:order-none @min-[480px]:col-span-1"
              {...register(`sections.${si}.fields.${fi}.type`)}
            >
              {FIELD_TYPES.map((t) => (
                <NativeSelectOption key={t.value} value={t.value}>
                  {t.label}
                </NativeSelectOption>
              ))}
              {!FIELD_TYPES.some((t) => t.value === field.type) && (
                <NativeSelectOption value={field.type}>{field.type}</NativeSelectOption>
              )}
            </NativeSelect>
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="mb-1"
              aria-label={`フィールド ${fi + 1} を削除`}
              onClick={() => {
                fields.remove(fi);
                focusField.current = Math.min(fi, fields.fields.length - 2);
              }}
            >
              <TrashIcon />
            </Button>
            <TextField
              key={multiline ? "multi" : "single"}
              label="値"
              aria-label={`フィールド ${fi + 1} の値`}
              type={secret && !multiline ? "password" : "text"}
              autoComplete="off"
              spellCheck={false}
              multiline={multiline}
              rows={4}
              className="font-mono"
              containerClassName="order-4 col-span-full"
              error={unusableUrl}
              errorText="自動入力に使えない URL です（例：https://example.com）"
              {...register(`sections.${si}.fields.${fi}.value`)}
            />
          </div>
        );
      })}
      <Button
        type="button"
        variant="text"
        size="sm"
        className="self-start"
        ref={addRef}
        onClick={() => fields.append(newField())}
      >
        <PlusIcon data-icon="inline-start" />
        フィールドを追加
      </Button>
    </div>
  );
}

function useWatchFields(control: Control<FormValues>, si: number) {
  return useWatch({ control, name: `sections.${si}.fields` }) ?? [];
}
