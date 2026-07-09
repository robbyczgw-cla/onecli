import type {
  AppDefinition,
  OAuthExchangeResult,
  OAuthPermission,
} from "./types";

const XAI_AUTH_URL = "https://auth.x.ai/oauth2/authorize";
const XAI_DEVICE_CODE_URL = "https://auth.x.ai/oauth2/device/code";
const XAI_TOKEN_URL = "https://auth.x.ai/oauth2/token";
const XAI_USERINFO_URL = "https://auth.x.ai/oauth2/userinfo";
const XAI_PUBLIC_CLIENT_ID = "b1a00492-073a-47ea-816f-4c329264a828";

const XAI_SCOPES = [
  "openid",
  "profile",
  "email",
  "offline_access",
  "grok-cli:access",
  "api:access",
];

const parseScope = (scope?: string): string[] =>
  scope?.split(/\s+/).filter(Boolean) ?? XAI_SCOPES;

const xaiPermissions: OAuthPermission[] = [
  {
    scope: "api:access",
    name: "xAI API",
    description: "Call xAI API endpoints",
    access: "write",
  },
  {
    scope: "grok-cli:access",
    name: "Grok CLI",
    description: "Use Grok CLI-compatible access",
    access: "write",
  },
  {
    scope: "openid profile email",
    name: "Profile",
    description: "Read your xAI account identity",
    access: "read",
  },
];

const resolveClientId = (appCredentials: Record<string, string>) =>
  appCredentials.clientId || XAI_PUBLIC_CLIENT_ID;

const readXaiUserInfo = async (
  accessToken: string,
): Promise<Record<string, unknown> | undefined> => {
  const userRes = await fetch(XAI_USERINFO_URL, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  if (!userRes.ok) return undefined;

  const user = (await userRes.json()) as {
    sub?: string;
    email?: string;
    name?: string;
    picture?: string;
  };
  return {
    subject: user.sub,
    email: user.email,
    name: user.name,
    avatarUrl: user.picture,
  };
};

const buildExchangeResult = async (tokenData: {
  access_token: string;
  refresh_token?: string;
  id_token?: string;
  token_type?: string;
  expires_in?: number;
  scope?: string;
}): Promise<OAuthExchangeResult> => {
  const expiresAt = tokenData.expires_in
    ? Math.floor(Date.now() / 1000) + tokenData.expires_in
    : undefined;

  const credentials: Record<string, unknown> = {
    access_token: tokenData.access_token,
    refresh_token: tokenData.refresh_token,
    id_token: tokenData.id_token,
    token_type: tokenData.token_type ?? "Bearer",
    expires_at: expiresAt,
  };

  return {
    credentials,
    scopes: parseScope(tokenData.scope),
    metadata: await readXaiUserInfo(tokenData.access_token),
  };
};

export const xai: AppDefinition = {
  id: "xai",
  name: "xAI / Grok",
  icon: "/icons/xai.svg",
  description: "Access Grok models through the xAI API.",
  connectionMethod: {
    type: "oauth",
    pkce: true,
    defaultScopes: XAI_SCOPES,
    permissions: xaiPermissions,
    buildAuthUrl: ({
      appCredentials,
      redirectUri,
      scopes,
      state,
      codeChallenge,
      nonce,
    }) => {
      if (!codeChallenge) {
        throw new Error("xAI OAuth requires PKCE");
      }

      const url = new URL(XAI_AUTH_URL);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", resolveClientId(appCredentials));
      url.searchParams.set("redirect_uri", redirectUri);
      url.searchParams.set("scope", scopes.join(" "));
      url.searchParams.set("state", state);
      url.searchParams.set("code_challenge", codeChallenge);
      url.searchParams.set("code_challenge_method", "S256");
      if (nonce) url.searchParams.set("nonce", nonce);
      url.searchParams.set("plan", "generic");
      url.searchParams.set("referrer", "onecli");
      return url.toString();
    },
    exchangeCode: async ({
      appCredentials,
      callbackParams,
      redirectUri,
      codeVerifier,
    }) => {
      if (!callbackParams.code) {
        throw new Error("Missing authorization code");
      }
      if (!codeVerifier) {
        throw new Error("Missing PKCE verifier");
      }

      const tokenRes = await fetch(XAI_TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          client_id: resolveClientId(appCredentials),
          code: callbackParams.code,
          redirect_uri: redirectUri,
          code_verifier: codeVerifier,
        }),
      });

      const tokenData = (await tokenRes.json().catch(() => ({}))) as {
        access_token?: string;
        refresh_token?: string;
        id_token?: string;
        token_type?: string;
        expires_in?: number;
        scope?: string;
        error?: string;
        error_description?: string;
      };

      if (!tokenRes.ok || tokenData.error || !tokenData.access_token) {
        throw new Error(
          tokenData.error_description ??
            tokenData.error ??
            `xAI token exchange failed: ${tokenRes.status}`,
        );
      }

      return buildExchangeResult({
        access_token: tokenData.access_token,
        refresh_token: tokenData.refresh_token,
        id_token: tokenData.id_token,
        token_type: tokenData.token_type,
        expires_in: tokenData.expires_in,
        scope: tokenData.scope,
      });
    },
  },
  additionalMethods: [
    {
      type: "device_code",
      defaultScopes: XAI_SCOPES,
      permissions: xaiPermissions,
      startDeviceAuthorization: async ({ appCredentials, scopes }) => {
        const deviceRes = await fetch(XAI_DEVICE_CODE_URL, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            client_id: resolveClientId(appCredentials),
            scope: scopes.join(" "),
          }),
        });

        const deviceData = (await deviceRes.json().catch(() => ({}))) as {
          device_code?: string;
          user_code?: string;
          verification_uri?: string;
          verification_url?: string;
          verification_uri_complete?: string;
          expires_in?: number;
          interval?: number;
          message?: string;
          error?: string;
          error_description?: string;
        };

        if (
          !deviceRes.ok ||
          deviceData.error ||
          !deviceData.device_code ||
          !deviceData.user_code ||
          !(deviceData.verification_uri || deviceData.verification_url)
        ) {
          throw new Error(
            deviceData.error_description ??
              deviceData.error ??
              `xAI device-code start failed: ${deviceRes.status}`,
          );
        }

        return {
          device_code: deviceData.device_code,
          user_code: deviceData.user_code,
          verification_uri:
            deviceData.verification_uri ?? deviceData.verification_url!,
          verification_uri_complete: deviceData.verification_uri_complete,
          expires_in: deviceData.expires_in ?? 900,
          interval: deviceData.interval ?? 5,
          message: deviceData.message,
        };
      },
      exchangeDeviceCode: async ({ appCredentials, deviceCode }) => {
        const tokenRes = await fetch(XAI_TOKEN_URL, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            client_id: resolveClientId(appCredentials),
            device_code: deviceCode,
          }),
        });

        const tokenData = (await tokenRes.json().catch(() => ({}))) as {
          access_token?: string;
          refresh_token?: string;
          id_token?: string;
          token_type?: string;
          expires_in?: number;
          scope?: string;
          error?: string;
          error_description?: string;
        };

        if (!tokenRes.ok || tokenData.error || !tokenData.access_token) {
          const error =
            tokenData.error_description ??
            tokenData.error ??
            `xAI device-code exchange failed: ${tokenRes.status}`;
          throw new Error(error);
        }

        return buildExchangeResult({
          access_token: tokenData.access_token,
          refresh_token: tokenData.refresh_token,
          id_token: tokenData.id_token,
          token_type: tokenData.token_type,
          expires_in: tokenData.expires_in,
          scope: tokenData.scope,
        });
      },
    },
  ],
  available: true,
  configurable: {
    hint: "Use an xAI public OAuth client ID.",
    fields: [
      {
        name: "clientId",
        label: "Client ID",
        placeholder: "xai-...",
      },
    ],
    envDefaults: {
      clientId: "XAI_CLIENT_ID",
    },
  },
};
