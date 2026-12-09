-- 鍵導出の第 2 段と、検証子の層（ADR 0012）。0005（Vault Key のローテーション、ADR 0013）のあとに当てる。
--
-- 既存の行は v1（第 2 段なし、世代 0）のまま動く。暗号文・ラップ・検証子は書き換えない。

-- 第 2 段のコスト。NULL なら v1（第 2 段なし）。4 つの列は、そろって NULL か、そろって値を持つ。
ALTER TABLE users ADD COLUMN master_kdf_memory_kib INTEGER;
ALTER TABLE users ADD COLUMN master_kdf_iterations INTEGER;
ALTER TABLE users ADD COLUMN master_kdf_parallelism INTEGER;
-- 第 2 段のソルト（16 バイト、クライアントが作る）。
ALTER TABLE users ADD COLUMN master_kdf_salt BLOB;
-- Master Key の世代。0 は v1（第 2 段なし）のときだけで、第 2 段を持つアカウントは 1 以上。
-- 第 2 段を作り直すたびに 1 増やす。
ALTER TABLE users ADD COLUMN master_key_generation INTEGER NOT NULL DEFAULT 0;
-- 検証子に重ねた層の数（1 層目の `verifier` の上に重ねた数。0 なら 1 層目だけ）。
-- 全アカウントが同じ値になってから要求を受け付ける。層のコストの並びは `server_settings` にある。
ALTER TABLE users ADD COLUMN verifier_layers INTEGER NOT NULL DEFAULT 0;

-- 第 2 段の切り替えで送るラップを、何回かに分けて預ける場所（ADR 0012 の 5 節）。全 Vault のラップが
-- 1 つの要求の本文に収まらないアカウントのため。確定（`POST /account/master-kdf`）で、本文のラップと
-- あわせて全 Vault と照らし、同じトランザクションで消す。`master_kdf_*` は預けたときの新しい
-- 第 2 段のパラメータで、確定のパラメータ（ソルトとコスト）と同じものだけを使う（違う Master Key の
-- ラップを混ぜない）。
-- 預けたあとに Vault を消したら、そのラップも消す（残ると、全 Vault との照合が合わなくなる）。
CREATE TABLE master_kdf_staged_vaults (
    user_id         INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    vault_id        TEXT NOT NULL,
    master_kdf_salt BLOB NOT NULL,
    master_kdf_memory_kib  INTEGER NOT NULL,
    master_kdf_iterations  INTEGER NOT NULL,
    master_kdf_parallelism INTEGER NOT NULL,
    -- 預けたラップの AAD に入れた Vault の鍵の世代（`vaults.key_epoch`）。確定のときに今の値と照らす
    key_epoch       INTEGER NOT NULL,
    generation      INTEGER NOT NULL,
    version         INTEGER NOT NULL,
    wrapped_key     TEXT NOT NULL,
    created_at      INTEGER NOT NULL,
    PRIMARY KEY (user_id, vault_id),
    FOREIGN KEY (user_id, vault_id) REFERENCES vaults (user_id, id) ON DELETE CASCADE
);
CREATE INDEX master_kdf_staged_vaults_created_at ON master_kdf_staged_vaults (created_at);

-- 保留中の Vault Key のローテーション（ADR 0013）を始めたときの Master Key の世代。新しい Vault Key は
-- そのときの Master Key でラップしてあるので、確定のときに今の世代と違えば断る（第 2 段の切り替えを
-- またいで、旧い Master Key のラップを入れない）。既存の行は、始めたときの世代を知らないので 0。
ALTER TABLE vault_rotations ADD COLUMN master_key_generation INTEGER NOT NULL DEFAULT 0;
