-- 鍵導出の第 2 段と、検証子の層（ADR 0012）。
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
