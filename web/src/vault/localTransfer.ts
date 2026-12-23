/** 公開鍵ラップの Vault の鍵の預託（ADR 0020）。 */
export type CreatedVaultKeySubject = {
  purpose: "created_vault_key"; vault_id: string; generation: number; key_epoch: number;
  recipient_key_id: string; recipient_generation: number; signer_id: string; wrapped_key_sha256: string;
  /** 預けた鍵をブラウザ拡張に出せるか。サービスが、自分の署名の鍵と照らして答えた値。 */
  extension: boolean;
};

/** ローカルサービスへの登録で使う、公開の要求と用途。 */
export type LocalTransferSubject =
  | { purpose: "vault_key"; vault_id: string; generation: number; key_epoch: number }
  | CreatedVaultKeySubject
  | { purpose: "creator_checkpoint" }
  | {
    purpose: "creator_registration"; account_tag: string; signer_id: string; service_id: string;
    public_key: string; initialize: boolean;
  };

export type LocalTransferScope = {
  origin: string;
  account_id: string;
  account_key_id: string;
  subject: LocalTransferSubject;
};

export type LocalTransferOffer = {
  request: {
    request_id: string;
    scope: LocalTransferScope;
    service_id: string;
    expires_at_ms: number;
    recipient: string;
  };
  authentication: string;
};

function pairingStorageKey(accountId: string, accountKeyId: string): string {
  return `serk.webPairing.v2.${accountId}.${accountKeyId}`;
}

function legacyStorageKey(accountId: string, draft: boolean): string {
  return "serk.webPairing." + accountId + (draft ? ".draft" : "");
}

export function legacyLocalPairing(accountId: string, draft = false): string | null {
  return localStorage.getItem(legacyStorageKey(accountId, draft));
}

export function clearLegacyLocalPairing(accountId: string, draft = false): void {
  localStorage.removeItem(legacyStorageKey(accountId, draft));
}

export function readLocalPairing(accountId: string, accountKeyId: string): string | null {
  return localStorage.getItem(pairingStorageKey(accountId, accountKeyId));
}

export function saveLocalPairing(accountId: string, accountKeyId: string, sealed: string): void {
  const key = pairingStorageKey(accountId, accountKeyId);
  localStorage.setItem(key, sealed);
  localStorage.removeItem(key + ".draft");
  localStorage.removeItem(key + ".replacement");
}

export function readLocalPairingDraft(accountId: string, accountKeyId: string): string | null {
  return localStorage.getItem(pairingStorageKey(accountId, accountKeyId) + ".draft");
}

export function saveLocalPairingDraft(accountId: string, accountKeyId: string, sealed: string): void {
  localStorage.setItem(pairingStorageKey(accountId, accountKeyId) + ".draft", sealed);
}

export function readLocalPairingReplacement(accountId: string, accountKeyId: string): string | null {
  return localStorage.getItem(pairingStorageKey(accountId, accountKeyId) + ".replacement");
}

export function saveLocalPairingReplacement(accountId: string, accountKeyId: string, sealed: string): void {
  localStorage.setItem(pairingStorageKey(accountId, accountKeyId) + ".replacement", sealed);
}
