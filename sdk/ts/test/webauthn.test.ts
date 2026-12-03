import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  AuthApiError,
  type CredentialsLike,
  encodeBase64Url,
  PasskeyClient,
  prepareCreationOptions,
  prepareRequestOptions,
  serializeAuthenticationCredential,
  serializeRegistrationCredential,
} from "../src/index.ts";

function fakeArrayBuffer(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

describe("WebAuthn base64url conversion helpers", () => {
  it("decodes CreationChallengeResponse fields into binary buffers", () => {
    const opts = prepareCreationOptions({
      publicKey: {
        rp: { name: "rs-auth", id: "auth.example.com" },
        user: {
          id: encodeBase64Url(new Uint8Array([10, 20, 30])),
          name: "alice",
          displayName: "alice",
        },
        challenge: encodeBase64Url(new Uint8Array([1, 2, 3, 4])),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [
          {
            type: "public-key",
            id: encodeBase64Url(new Uint8Array([9, 8, 7])),
            transports: ["internal"],
          },
        ],
      },
    });

    assert.deepEqual(
      new Uint8Array(opts.publicKey!.challenge as Uint8Array),
      new Uint8Array([1, 2, 3, 4]),
    );
    assert.deepEqual(
      new Uint8Array(opts.publicKey!.user.id as Uint8Array),
      new Uint8Array([10, 20, 30]),
    );
    assert.equal(opts.publicKey!.excludeCredentials!.length, 1);
    assert.deepEqual(
      new Uint8Array(opts.publicKey!.excludeCredentials![0]!.id as Uint8Array),
      new Uint8Array([9, 8, 7]),
    );
  });

  it("decodes RequestChallengeResponse fields into binary buffers", () => {
    const opts = prepareRequestOptions({
      publicKey: {
        challenge: encodeBase64Url(new Uint8Array([5, 6, 7])),
        rpId: "auth.example.com",
        allowCredentials: [
          {
            type: "public-key",
            id: encodeBase64Url(new Uint8Array([11, 12])),
          },
        ],
      },
    });

    assert.deepEqual(
      new Uint8Array(opts.publicKey!.challenge as Uint8Array),
      new Uint8Array([5, 6, 7]),
    );
    assert.deepEqual(
      new Uint8Array(opts.publicKey!.allowCredentials![0]!.id as Uint8Array),
      new Uint8Array([11, 12]),
    );
  });

  it("serializes registration and authentication credentials to unpadded base64url", () => {
    const regCred = {
      id: "AQID",
      rawId: fakeArrayBuffer([1, 2, 3]),
      type: "public-key",
      response: {
        attestationObject: fakeArrayBuffer([4, 5, 6]),
        clientDataJSON: fakeArrayBuffer([7, 8, 9]),
        getTransports: () => ["internal"],
      },
      getClientExtensionResults: () => ({}),
    } as unknown as PublicKeyCredential;

    assert.deepEqual(serializeRegistrationCredential(regCred), {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      response: {
        attestationObject: "BAUG",
        clientDataJSON: "BwgJ",
        transports: ["internal"],
      },
    });

    const authCred = {
      id: "AQID",
      rawId: fakeArrayBuffer([1, 2, 3]),
      type: "public-key",
      response: {
        authenticatorData: fakeArrayBuffer([10, 11]),
        clientDataJSON: fakeArrayBuffer([12, 13]),
        signature: fakeArrayBuffer([14, 15, 16]),
        userHandle: fakeArrayBuffer([17, 18]),
      },
      getClientExtensionResults: () => ({}),
    } as unknown as PublicKeyCredential;

    assert.deepEqual(serializeAuthenticationCredential(authCred), {
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      response: {
        authenticatorData: "Cgs",
        clientDataJSON: "DA0",
        signature: "Dg8Q",
        userHandle: "ERI",
      },
    });

    const emptyUserHandleCred = {
      ...authCred,
      response: {
        ...(authCred.response as AuthenticatorAssertionResponse),
        userHandle: new ArrayBuffer(0),
      },
    } as unknown as PublicKeyCredential;
    assert.equal(serializeAuthenticationCredential(emptyUserHandleCred).response.userHandle, null);
  });
});

describe("PasskeyClient /v1/auth/* ceremonies", () => {
  function makeFixtures() {
    const requests: Array<{
      method: string;
      url: string;
      auth: string | null;
      credentials: RequestCredentials | undefined;
      body: unknown;
    }> = [];

    const credentials: CredentialsLike = {
      create() {
        return Promise.resolve({
          id: "AQID",
          rawId: fakeArrayBuffer([1, 2, 3]),
          type: "public-key",
          response: {
            attestationObject: fakeArrayBuffer([4, 5]),
            clientDataJSON: fakeArrayBuffer([6, 7]),
            getTransports: () => ["internal"],
          },
          getClientExtensionResults: () => ({}),
        } as unknown as Credential);
      },
      get() {
        return Promise.resolve({
          id: "AQID",
          rawId: fakeArrayBuffer([1, 2, 3]),
          type: "public-key",
          response: {
            authenticatorData: fakeArrayBuffer([8, 9]),
            clientDataJSON: fakeArrayBuffer([10, 11]),
            signature: fakeArrayBuffer([12, 13]),
            userHandle: null,
          },
          getClientExtensionResults: () => ({}),
        } as unknown as Credential);
      },
    };

    const mockFetch: typeof fetch = (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const headers = new Headers(init?.headers);
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      requests.push({
        method: init?.method ?? "GET",
        url,
        auth: headers.get("Authorization"),
        credentials: init?.credentials,
        body,
      });

      if (
        url.endsWith("/register/begin") ||
        url.endsWith("/credentials/begin") ||
        url.endsWith("/recovery/begin")
      ) {
        return Promise.resolve(
          Response.json({
            session_id: "sess-1",
            options: {
              publicKey: {
                rp: { name: "rs-auth", id: "auth.example.com" },
                user: { id: "AQID", name: "alice", displayName: "alice" },
                challenge: "BAUG",
                pubKeyCredParams: [{ type: "public-key", alg: -7 }],
              },
            },
          }),
        );
      }
      if (url.endsWith("/login/begin")) {
        return Promise.resolve(
          Response.json({
            session_id: "sess-login",
            options: { publicKey: { challenge: "BAUG" } },
          }),
        );
      }
      if (url.endsWith("/login/finish") || url.endsWith("/v1/auth/refresh")) {
        return Promise.resolve(Response.json({ message: "ok", access_token: "sso-at-1" }));
      }
      if (url.endsWith("/v1/auth/credentials") && init?.method === "GET") {
        return Promise.resolve(
          Response.json([{ id: "AQID", name: "Laptop", created_at: "2026-01-01T00:00:00Z" }]),
        );
      }
      if (url.endsWith("/recovery/generate") || url.endsWith("/recovery/rotate")) {
        return Promise.resolve(Response.json({ codes: ["7WkP2s9fB4qXcD6e"] }));
      }
      if (url.includes("/v1/auth/credentials/bad-id")) {
        return Promise.resolve(Response.json({ message: "Credential not found" }, { status: 404 }));
      }
      return Promise.resolve(Response.json({ message: "ok" }));
    };

    const client = new PasskeyClient({
      baseUrl: "https://auth.example.com",
      fetch: mockFetch,
      credentials,
    });
    return { client, requests };
  }

  it("formats register, login, add/list/remove credential, and recovery payloads accurately", async () => {
    const { client, requests } = makeFixtures();

    await client.register("alice", { name: "MacBook" });
    assert.equal(requests[0]!.url, "https://auth.example.com/v1/auth/register/begin");
    assert.deepEqual(requests[0]!.body, { username: "alice" });
    assert.equal(requests[1]!.url, "https://auth.example.com/v1/auth/register/finish");
    assert.equal(requests[1]!.credentials, "include");
    assert.equal((requests[1]!.body as Record<string, unknown>).name, "MacBook");
    assert.equal((requests[1]!.body as Record<string, unknown>).session_id, "sess-1");

    const loginRes = await client.login("alice");
    assert.equal(loginRes.access_token, "sso-at-1");
    assert.equal(requests[3]!.url, "https://auth.example.com/v1/auth/login/finish");
    assert.equal(requests[3]!.credentials, "include");

    await client.addCredential("sso-at-1", { name: "Phone" });
    assert.equal(requests[4]!.auth, "Bearer sso-at-1");
    assert.equal(requests[5]!.url, "https://auth.example.com/v1/auth/credentials/finish");
    assert.equal(
      "username" in (requests[5]!.body as Record<string, unknown>),
      false,
      "FinishCredentialRequest denies unknown fields, so username must not be sent",
    );
    assert.equal((requests[5]!.body as Record<string, unknown>).name, "Phone");

    const creds = await client.listCredentials("sso-at-1");
    assert.equal(creds.length, 1);
    assert.equal(creds[0]!.id, "AQID");

    await client.removeCredential("sso-at-1", "AQID");
    assert.equal(requests[7]!.method, "DELETE");
    assert.equal(requests[7]!.url, "https://auth.example.com/v1/auth/credentials/AQID");

    const batch = await client.generateRecoveryCodes("sso-at-1");
    assert.equal(batch.codes.length, 1);

    await client.recover("alice", "7WkP2s9fB4qXcD6e", { name: "New Key" });
    assert.equal(requests[9]!.url, "https://auth.example.com/v1/auth/recovery/begin");
    assert.deepEqual(requests[9]!.body, {
      username: "alice",
      recovery_code: "7WkP2s9fB4qXcD6e",
    });
    assert.equal(requests[10]!.url, "https://auth.example.com/v1/auth/recovery/finish");

    await assert.rejects(
      () => client.removeCredential("sso-at-1", "bad-id"),
      (err: unknown) => err instanceof AuthApiError && err.status === 404,
    );
  });
});
