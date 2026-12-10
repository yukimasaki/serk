-- Account Key の作り直し（ADR 0019、#168）。
--
-- - `vaults.account_key_id`：その Vault の Vault Key をラップした Account Key の ID。版 1 のアカウントでは
--   NULL。この migration の前からある版 2 のアカウントの Vault には、その時点の `users.account_key_id` を
--   入れる（版 2 への切り替えは、全 Vault を今の Account Key でラップし直してから版を書くため）
-- - `users.pending_account_key_id`・`users.pending_wrapped_account_key`：作り直しの保留の Account Key の
--   ID と、今の Master Key で包んだもの。作り直しの途中でなければ NULL
-- - `users.pending_account_key_generation`：保留のラップを包んだ Master Key の世代（ADR 0019 の 2 の 3）
--
-- 最後に足す列に、表の行の制約を `CHECK` で書く（ADR 0019 の 6。まだ足していない列は参照できない）。
-- - 版 2 なら `account_key_id` と `wrapped_account_key` がある
-- - 保留の 3 つの列は、そろって NULL か、そろって値がある
-- - 保留の列に値があるのは版 2 だけ
-- SQLite は `ADD COLUMN` の `CHECK` を既存の行にも当てて確かめる（満たさない行があれば、この migration が
-- 失敗する）。サーバのコードは列を同じ書き込みで書くので、制約は実装の誤りを止める保険である。

ALTER TABLE vaults ADD COLUMN account_key_id TEXT;
UPDATE vaults
SET account_key_id = (
    SELECT u.account_key_id FROM users u WHERE u.id = vaults.user_id AND u.key_hierarchy = 2
);

ALTER TABLE users ADD COLUMN pending_account_key_id TEXT;
ALTER TABLE users ADD COLUMN pending_wrapped_account_key TEXT;
ALTER TABLE users ADD COLUMN pending_account_key_generation INTEGER
    CHECK (
        (key_hierarchy <> 2 OR (account_key_id IS NOT NULL AND wrapped_account_key IS NOT NULL))
        AND (
            (pending_account_key_id IS NULL AND pending_wrapped_account_key IS NULL
             AND pending_account_key_generation IS NULL)
            OR (pending_account_key_id IS NOT NULL AND pending_wrapped_account_key IS NOT NULL
                AND pending_account_key_generation IS NOT NULL AND key_hierarchy = 2)
        )
    );
