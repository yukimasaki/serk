-- 拡張用のセッション（ADR 0014 の 2、#109）。
--
-- `kind` が `extension` のセッションは、発行のときに選んだ Vault の読み取りと、第 2 段の鍵導出の
-- パラメータの読み取りと、自分のリフレッシュ・ログアウトだけに使える。通す route は
-- `api::scope` の一覧で決める（一覧に無い route は断る）。既存のセッションは `full` のまま動く。
ALTER TABLE sessions ADD COLUMN kind TEXT NOT NULL DEFAULT 'full'
    CHECK (kind IN ('full', 'extension'));

-- 拡張用のセッションの範囲（Vault の ID と、発行したときの Vault の `generation`）。
-- 発行のときに記録し、リフレッシュでは変えない（範囲は `sessions` の行に結び付いている）。
-- `generation` は、範囲の Vault を消して同じ ID で作り直した Vault（別の Vault Key）を
-- 範囲に入れないために持つ。
CREATE TABLE session_vault_scopes (
    session_id TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    vault_id   TEXT NOT NULL,
    generation INTEGER NOT NULL,
    PRIMARY KEY (session_id, vault_id)
);

-- 全件の取り直しの継続トークンを、取り直しを始めたときの Vault の絞り（`vault_ids` を並べ替えて
-- `,` でつないだもの）に結び付ける。NULL は絞らない取り直し。別の絞りの続きには使えない。
ALTER TABLE sync_continuations ADD COLUMN vault_filter TEXT;

-- Vault で絞った差分同期の境目を、Vault ごとに索引だけで決めるための索引。
CREATE INDEX tombstones_user_vault_change ON tombstones (user_id, vault_id, change_seq);
