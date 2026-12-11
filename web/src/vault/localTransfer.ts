/** ローカルサービスへの登録で使う、公開の要求と用途。 */
export type LocalTransferSubject =
  | { purpose: "vault_key"; vault_id: string; generation: number; key_epoch: number }
  | { purpose: "creator_checkpoint" };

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

export function pairingStorageKey(accountId: string): string {
  return "serk.webPairing." + accountId;
}

export function readLocalPairing(accountId: string): string | null {
  return localStorage.getItem(pairingStorageKey(accountId));
}

export function saveLocalPairing(accountId: string, sealed: string): void {
  localStorage.setItem(pairingStorageKey(accountId), sealed);
  clearLocalPairingDraft(accountId);
}


export function readLocalPairingDraft(accountId: string): string | null {
  return localStorage.getItem(pairingStorageKey(accountId) + ".draft");
}

export function saveLocalPairingDraft(accountId: string, sealed: string): void {
  localStorage.setItem(pairingStorageKey(accountId) + ".draft", sealed);
}

export function clearLocalPairingDraft(accountId: string): void {
  localStorage.removeItem(pairingStorageKey(accountId) + ".draft");
}
