import { describe, expect, it } from "vitest";
import { toBase64Url } from "./encoding";
import { creationOptions, credentialBody, defaultPasskeyName, requestOptions } from "./webauthn";

function buf(...values: number[]): ArrayBuffer {
  return new Uint8Array(values).buffer;
}

const prfResults = { prf: { enabled: true, results: { first: buf(9, 9, 9), second: buf(8, 8) } } };

describe("credentialBody", () => {
  it("登録の本文に PRF の結果を入れない", () => {
    const credential = {
      id: "AQI",
      rawId: buf(1, 2),
      type: "public-key",
      response: {
        clientDataJSON: buf(3),
        attestationObject: buf(4),
        getTransports: () => ["internal"],
      },
      getClientExtensionResults: () => ({ ...prfResults, credProps: { rk: true } }),
      toJSON: () => {
        throw new Error("toJSON は使わない");
      },
    } as unknown as PublicKeyCredential;
    const body = credentialBody(credential);
    expect(body).toEqual({
      id: "AQI",
      rawId: toBase64Url(new Uint8Array([1, 2])),
      type: "public-key",
      response: {
        clientDataJSON: toBase64Url(new Uint8Array([3])),
        attestationObject: toBase64Url(new Uint8Array([4])),
        transports: ["internal"],
      },
      extensions: { credProps: { rk: true } },
    });
    expect(JSON.stringify(body)).not.toContain("prf");
  });

  it("確かめの本文に PRF の結果を入れない", () => {
    const credential = {
      id: "AQI",
      rawId: buf(1, 2),
      type: "public-key",
      response: {
        clientDataJSON: buf(3),
        authenticatorData: buf(5),
        signature: buf(6),
        userHandle: null,
      },
      getClientExtensionResults: () => prfResults,
    } as unknown as PublicKeyCredential;
    const body = credentialBody(credential);
    expect(body.response).toEqual({
      clientDataJSON: toBase64Url(new Uint8Array([3])),
      authenticatorData: toBase64Url(new Uint8Array([5])),
      signature: toBase64Url(new Uint8Array([6])),
      userHandle: null,
    });
    expect(body.extensions).toEqual({});
    expect(JSON.stringify(body)).not.toContain("prf");
  });
});

describe("オプションの変換", () => {
  it("base64url の文字列をバイト列にする", () => {
    const create = creationOptions({
      publicKey: {
        rp: { id: "localhost", name: "serk" },
        user: { id: "AQID", name: "a@example.com", displayName: "a@example.com" },
        challenge: "BAUG",
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ type: "public-key", id: "Bwg" }],
      },
    });
    expect(new Uint8Array(create.challenge as ArrayBuffer)).toEqual(new Uint8Array([4, 5, 6]));
    expect(new Uint8Array(create.user.id as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
    expect(new Uint8Array(create.excludeCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([7, 8]));

    const get = requestOptions({
      publicKey: { challenge: "BAUG", rpId: "localhost", allowCredentials: [{ type: "public-key", id: "Bwg" }] },
    });
    expect(get.rpId).toBe("localhost");
    expect(new Uint8Array(get.allowCredentials?.[0]?.id as ArrayBuffer)).toEqual(new Uint8Array([7, 8]));
  });
});

describe("defaultPasskeyName", () => {
  it("端末の種類から名前を作る", () => {
    expect(defaultPasskeyName("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).toBe("Windows Hello");
    expect(defaultPasskeyName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)")).toBe("iPhone");
    expect(defaultPasskeyName("unknown")).toBe("パスキー");
  });
});
