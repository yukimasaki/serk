/**
 * テスト用：読まなくなった古い形式（AAD に Account Key の ID が無い v1）の PRF と復旧キーのラップ。
 *
 * WASM は v1 を作れないので、`serk-core` の golden vector（`account_key_vectors`）をそのまま使う。
 * Secret Key・PRF の値・復旧キーも、golden vector の組に合わせる。
 */
import type { MasterKdf } from "../api/client";
import { fromBase64Url, utf8 } from "../lib/encoding";
import { KdfFirstStage, Keyring, parse_secret_key } from "../wasm";
import type { FakeServer } from "./fakeServer";

export const LEGACY = {
  secretKey: "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4",
  accountKeyId: "00112233445566778899aabbccddeeff",
  prfOutput: Uint8Array.from({ length: 32 }, (_, i) => i + 1),
  credentialId: Uint8Array.from([0xc0, 0xff, 0xee, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc]),
  prfWrap:
    "v1:xchacha20poly1305:0NHS09TV1tfY2drb3N3e3-Dh4uPk5ebn:uuXrXuHjQWqF_hIl3uDdnKo3U1vCsxBGgUIDU1S6hHqlosHfXhkIpZgZJu1OyXYR",
  /** 同じ PRF の値と Secret Key で、同じ Account Key を包んだ v2。 */
  prfWrapV2:
    "v1:xchacha20poly1305:EBESExQVFhcYGRobHB0eHyAhIiMkJSYn:jejs05d7q6Gr242tksT6-lwNZhb_C0aA95rS9DiWFSSK2UBUFgQRs4JL_LLEgW3K",
  recoveryKey: "RK-6DQ5F-Q5UUW-LIO6D-JLJFT-YLI6B-4",
  recoveryKeyId: "ffeeddccbbaa99887766554433221100",
  recoveryWrap:
    "v1:xchacha20poly1305:4OHi4-Tl5ufo6err7O3u7_Dx8vP09fb3:IOKESz7wjz87xa9JbfBSUZJBsN_hpmdM5xBBBAzmbt3CamG3ehmBK_inU59ehMxc",
} as const;

/** 登録しただけのアカウント（Vault なし）を、golden vector の Account Key を持つ版 2 にする。 */
export function installLegacyAccountKey(server: FakeServer, email: string, password: string): void {
  const user = server.user(email);
  const master: MasterKdf | null = user.masterKdf;
  if (master === null) throw new Error("第 2 段のあるアカウントで呼ぶ");
  const secret = () => parse_secret_key(LEGACY.secretKey)!;
  const { memory_kib, iterations, parallelism, salt } = user.kdf;
  const stage = KdfFirstStage.derive(utf8(password), secret(), memory_kib, iterations, parallelism, fromBase64Url(salt));
  const target = stage.keyring_v2(master.memory_kib, master.iterations, master.parallelism, fromBase64Url(master.salt));
  const opener = Keyring.empty();
  try {
    opener.unlock_account_key_with_prf(
      LEGACY.prfOutput, secret(), LEGACY.credentialId, LEGACY.accountKeyId, LEGACY.prfWrapV2,
    );
    user.keyHierarchy = 2;
    user.accountKeyId = LEGACY.accountKeyId;
    user.wrappedAccountKey = opener.wrap_account_key_for(target);
    user.masterGeneration += 1;
  } finally {
    opener.free();
    target.free();
    stage.free();
  }
}
