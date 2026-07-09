import { beforeEach, describe, expect, it, vi } from "vitest";
import { xai } from "./xai";

const CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828";
const REDIRECT_URI = "http://localhost:11254/v1/apps/xai/callback";
const SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
  "grok-cli:access",
  "api:access",
];

const getDeviceMethod = () => {
  const method = xai.additionalMethods?.find((m) => m.type === "device_code");
  if (!method || method.type !== "device_code") {
    throw new Error("xAI must expose a device-code method");
  }
  return method;
};

describe("xAI OAuth app", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("builds an auth-code + PKCE authorize URL for the Hermes public client", () => {
    if (xai.connectionMethod.type !== "oauth") {
      throw new Error("xAI must use OAuth");
    }

    const authUrl = xai.connectionMethod.buildAuthUrl({
      appCredentials: { clientId: CLIENT_ID },
      redirectUri: REDIRECT_URI,
      scopes: SCOPES,
      state: "signed-state",
      codeChallenge: "pkce-challenge",
      nonce: "nonce-1",
    });

    const url = new URL(authUrl);
    expect(url.origin + url.pathname).toBe(
      "https://auth.x.ai/oauth2/authorize",
    );
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
    expect(url.searchParams.get("scope")).toBe(SCOPES.join(" "));
    expect(url.searchParams.get("state")).toBe("signed-state");
    expect(url.searchParams.get("code_challenge")).toBe("pkce-challenge");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("nonce")).toBe("nonce-1");
    expect(url.searchParams.get("plan")).toBe("generic");
    expect(url.searchParams.get("referrer")).toBe("onecli");
  });

  it("exchanges a code as a public PKCE client and reads userinfo", async () => {
    if (xai.connectionMethod.type !== "oauth") {
      throw new Error("xAI must use OAuth");
    }

    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: "xai-access",
            refresh_token: "xai-refresh",
            id_token: "xai-id",
            token_type: "Bearer",
            expires_in: 3600,
            scope: SCOPES.join(" "),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            sub: "user-1",
            email: "robby@example.com",
            name: "Robby",
            picture: "https://example.com/avatar.png",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const result = await xai.connectionMethod.exchangeCode({
      appCredentials: { clientId: CLIENT_ID },
      callbackParams: { code: "auth-code" },
      redirectUri: REDIRECT_URI,
      codeVerifier: "pkce-verifier",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "https://auth.x.ai/oauth2/token",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }),
    );
    const tokenBody = fetchMock.mock.calls[0]?.[1] as { body: URLSearchParams };
    expect(Object.fromEntries(tokenBody.body.entries())).toEqual({
      grant_type: "authorization_code",
      client_id: CLIENT_ID,
      code: "auth-code",
      redirect_uri: REDIRECT_URI,
      code_verifier: "pkce-verifier",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "https://auth.x.ai/oauth2/userinfo",
      { headers: { Authorization: "Bearer xai-access" } },
    );
    expect(result.scopes).toEqual(SCOPES);
    expect(result.credentials).toMatchObject({
      access_token: "xai-access",
      refresh_token: "xai-refresh",
      id_token: "xai-id",
      token_type: "Bearer",
    });
    expect(typeof result.credentials.expires_at).toBe("number");
    expect(result.metadata).toEqual({
      subject: "user-1",
      email: "robby@example.com",
      name: "Robby",
      avatarUrl: "https://example.com/avatar.png",
    });
  });

  it("starts RFC 8628 device-code auth with the Hermes public client", async () => {
    const method = getDeviceMethod();
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          device_code: "device-123",
          user_code: "ABCD-EFGH",
          verification_uri: "https://auth.x.ai/activate",
          verification_uri_complete:
            "https://auth.x.ai/activate?user_code=ABCD-EFGH",
          expires_in: 900,
          interval: 5,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const result = await method.startDeviceAuthorization({
      appCredentials: {},
      scopes: SCOPES,
    });

    expect(fetchMock).toHaveBeenCalledWith(
      "https://auth.x.ai/oauth2/device/code",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }),
    );
    const body = fetchMock.mock.calls[0]?.[1] as { body: URLSearchParams };
    expect(Object.fromEntries(body.body.entries())).toEqual({
      client_id: CLIENT_ID,
      scope: SCOPES.join(" "),
    });
    expect(result).toEqual({
      device_code: "device-123",
      user_code: "ABCD-EFGH",
      verification_uri: "https://auth.x.ai/activate",
      verification_uri_complete:
        "https://auth.x.ai/activate?user_code=ABCD-EFGH",
      expires_in: 900,
      interval: 5,
      message: undefined,
    });
  });

  it("surfaces RFC 8628 pending poll responses", async () => {
    const method = getDeviceMethod();
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "authorization_pending" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      }),
    );

    await expect(
      method.exchangeDeviceCode({
        appCredentials: {},
        deviceCode: "device-123",
      }),
    ).rejects.toThrow("authorization_pending");
  });

  it("exchanges a device code as a public client and reads userinfo", async () => {
    const method = getDeviceMethod();
    const fetchMock = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            access_token: "xai-device-access",
            refresh_token: "xai-device-refresh",
            id_token: "xai-device-id",
            token_type: "Bearer",
            expires_in: 3600,
            scope: SCOPES.join(" "),
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            sub: "user-device",
            email: "device@example.com",
            name: "Device User",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const result = await method.exchangeDeviceCode({
      appCredentials: {},
      deviceCode: "device-123",
    });

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      "https://auth.x.ai/oauth2/token",
      expect.objectContaining({
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
      }),
    );
    const tokenBody = fetchMock.mock.calls[0]?.[1] as { body: URLSearchParams };
    expect(Object.fromEntries(tokenBody.body.entries())).toEqual({
      grant_type: "urn:ietf:params:oauth:grant-type:device_code",
      client_id: CLIENT_ID,
      device_code: "device-123",
    });
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      "https://auth.x.ai/oauth2/userinfo",
      { headers: { Authorization: "Bearer xai-device-access" } },
    );
    expect(result.scopes).toEqual(SCOPES);
    expect(result.credentials).toMatchObject({
      access_token: "xai-device-access",
      refresh_token: "xai-device-refresh",
      id_token: "xai-device-id",
      token_type: "Bearer",
    });
    expect(typeof result.credentials.expires_at).toBe("number");
    expect(result.metadata).toEqual({
      subject: "user-device",
      email: "device@example.com",
      name: "Device User",
      avatarUrl: undefined,
    });
  });
});
