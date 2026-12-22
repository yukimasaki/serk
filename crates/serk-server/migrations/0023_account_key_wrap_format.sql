-- PRF と復旧キーのラップの形式の番号（ADR 0017 の 1、ADR 0018 の 3）。
--
-- 2 は、AAD に Account Key の ID を入れた形式。NULL は、番号を送らないクライアントが作ったラップ（AAD に
-- ID の無い v1）か、ラップが無い。WebUI が設定し直しを案内するかを決めるのに使う。クライアントの申告
-- なので、鍵を開く判断には使わない。
--
-- 受け付ける値は API で絞る。CHECK で固定すると、次の形式を足すときにテーブルの作り直しが要る。
ALTER TABLE webauthn_credentials ADD COLUMN prf_wrap_format INTEGER;
ALTER TABLE users ADD COLUMN recovery_wrap_format INTEGER;
ALTER TABLE users ADD COLUMN recovery_pending_wrap_format INTEGER;
