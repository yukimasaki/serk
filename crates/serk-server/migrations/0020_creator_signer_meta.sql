-- ADR 0020。署名鍵の表示用の情報（端末の名前・登録日時・失効日時）。
-- 署名鍵一覧（creator_registries の registry_json）はクライアントが MAC で認証する形式のまま変えず、
-- ここは一覧を更新したときにサーバが記録する、表示だけの情報。MAC の対象には入らない。
CREATE TABLE creator_signer_meta (
    user_id       INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    signer_id     TEXT NOT NULL,
    -- 一覧を更新したセッションの端末の名前（sessions.device_name。登録時に正規化済み）。
    device_name   TEXT NOT NULL DEFAULT '',
    -- 一覧に現れた時刻と、失効した時刻（UNIX エポックからのミリ秒）。
    registered_at INTEGER NOT NULL,
    revoked_at    INTEGER,
    PRIMARY KEY (user_id, signer_id)
);
