-- 公開鍵ラップのあるアカウントを作り直す場合は、新しい受取先と署名鍵一覧を確定時に要求する。
ALTER TABLE users ADD COLUMN pending_public_wrap_rotation INTEGER NOT NULL DEFAULT 0
    CHECK (pending_public_wrap_rotation IN (0, 1));
