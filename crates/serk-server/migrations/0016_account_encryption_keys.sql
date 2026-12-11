-- ADR 0020。Account Key を作り直しても公開鍵の世代を巻き戻さない。
ALTER TABLE users ADD COLUMN account_encryption_generation INTEGER NOT NULL DEFAULT 0
    CHECK (account_encryption_generation >= 0);

CREATE TABLE account_encryption_keys (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    account_key_id TEXT NOT NULL,
    key_id TEXT NOT NULL CHECK (length(key_id) = 32 AND key_id NOT GLOB '*[^0-9a-f]*'),
    generation INTEGER NOT NULL CHECK (generation > 0),
    public_key TEXT NOT NULL,
    wrapped_private_key TEXT NOT NULL,
    public_key_mac TEXT NOT NULL
);

-- 既存の Vault は従来の対称ラップとして扱う。公開鍵ラップは受取先を同じ書き込みで記録する。
ALTER TABLE vaults ADD COLUMN key_wrap_kind TEXT NOT NULL DEFAULT 'symmetric';
ALTER TABLE vaults ADD COLUMN recipient_key_id TEXT;
ALTER TABLE vaults ADD COLUMN recipient_key_generation INTEGER CHECK (
    (key_wrap_kind = 'symmetric' AND recipient_key_id IS NULL AND recipient_key_generation IS NULL)
    OR
    (key_wrap_kind = 'hpke' AND account_key_id IS NOT NULL
        AND recipient_key_id IS NOT NULL AND length(recipient_key_id) = 32
        AND recipient_key_id NOT GLOB '*[^0-9a-f]*'
        AND recipient_key_generation IS NOT NULL AND recipient_key_generation > 0)
);
