-- ADR 0020 段取り 4b。サーバは公開鍵一覧とクライアントの MAC だけを持つ。
CREATE TABLE creator_registries (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    account_key_id TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version > 0),
    registry_json TEXT NOT NULL
);
