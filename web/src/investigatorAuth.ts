import { AwsClient } from "aws4fetch";
import { hostedRuntime, type HostedRuntimeConfig } from "./config";
import {
  investigationPath,
  parseInvestigationSearch,
  parseRememberedInvestigationPath,
} from "./investigationLocation";

const VERIFIER_KEY = "vautyn.investigator.pkce";
const TOKEN_KEY = "vautyn.investigator.tokens";
const CREDENTIAL_KEY = "vautyn.investigator.temp";
const RETURN_SELECTION_KEY = "vautyn.investigator.return-selection";

type TokenSet = {
  idToken: string;
  accessToken: string;
  refreshToken?: string;
};

type TemporaryCredentials = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken: string;
  expiration: string;
};

function randomVerifier(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function challenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(verifier),
  );
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

function readJson<T>(key: string): T | null {
  const raw = sessionStorage.getItem(key);
  if (!raw) {
    return null;
  }
  try {
    return JSON.parse(raw) as T;
  } catch {
    sessionStorage.removeItem(key);
    return null;
  }
}

export function investigatorSignedIn(): boolean {
  return readJson<TokenSet>(TOKEN_KEY) !== null;
}

export async function investigatorAuthorizeRedirect(): Promise<void> {
  const config = hostedRuntime();
  if (!config) {
    return;
  }
  const verifier = randomVerifier();
  sessionStorage.setItem(VERIFIER_KEY, verifier);
  const current = parseInvestigationSearch(window.location.search);
  if (!current.error && current.selection) {
    sessionStorage.setItem(
      RETURN_SELECTION_KEY,
      investigationPath(current.selection),
    );
  } else {
    sessionStorage.removeItem(RETURN_SELECTION_KEY);
  }
  const url =
    `${config.userPoolDomain}/oauth2/authorize?` +
    new URLSearchParams({
      client_id: config.userPoolClientId,
      response_type: "code",
      scope: "openid",
      redirect_uri: `${window.location.origin}/`,
      code_challenge_method: "S256",
      code_challenge: await challenge(verifier),
    }).toString();
  window.location.assign(url);
}

export function investigatorLogoutRedirect(): void {
  const config = hostedRuntime();
  sessionStorage.removeItem(VERIFIER_KEY);
  sessionStorage.removeItem(TOKEN_KEY);
  sessionStorage.removeItem(CREDENTIAL_KEY);
  sessionStorage.removeItem(RETURN_SELECTION_KEY);
  if (!config) {
    return;
  }
  const url =
    `${config.userPoolDomain}/logout?` +
    new URLSearchParams({
      client_id: config.userPoolClientId,
      logout_uri: `${window.location.origin}/`,
    }).toString();
  window.location.assign(url);
}

async function exchangeCode(config: HostedRuntimeConfig, code: string): Promise<void> {
  const verifier = sessionStorage.getItem(VERIFIER_KEY);
  if (!verifier) {
    throw new Error("Investigator sign-in challenge is missing.");
  }
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    client_id: config.userPoolClientId,
    code,
    redirect_uri: `${window.location.origin}/`,
    code_verifier: verifier,
  });
  const response = await fetch(`${config.userPoolDomain}/oauth2/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  });
  if (!response.ok) {
    throw new Error("Investigator sign-in failed.");
  }
  const payload = (await response.json()) as {
    id_token?: string;
    access_token?: string;
    refresh_token?: string;
  };
  if (!payload.id_token || !payload.access_token) {
    throw new Error("Investigator sign-in failed.");
  }
  sessionStorage.setItem(
    TOKEN_KEY,
    JSON.stringify({
      idToken: payload.id_token,
      accessToken: payload.access_token,
      refreshToken: payload.refresh_token,
    } satisfies TokenSet),
  );
  sessionStorage.removeItem(VERIFIER_KEY);
}

async function cognitoIdentity(
  config: HostedRuntimeConfig,
  target: string,
  body: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  const response = await fetch(
    `https://cognito-identity.${config.region}.amazonaws.com/`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": target,
      },
      body: JSON.stringify(body),
    },
  );
  if (!response.ok) {
    throw new Error("Investigator identity exchange failed.");
  }
  return (await response.json()) as Record<string, unknown>;
}

async function temporaryCredentials(
  config: HostedRuntimeConfig,
): Promise<TemporaryCredentials> {
  const cached = readJson<TemporaryCredentials>(CREDENTIAL_KEY);
  if (cached && Date.parse(cached.expiration) - Date.now() > 60_000) {
    return cached;
  }
  const tokens = readJson<TokenSet>(TOKEN_KEY);
  if (!tokens) {
    throw new Error("Investigator authentication failed.");
  }
  const provider = `cognito-idp.${config.region}.amazonaws.com/${config.userPoolId}`;
  const logins = { [provider]: tokens.idToken };
  const identity = await cognitoIdentity(config, "AWSCognitoIdentityService.GetId", {
    IdentityPoolId: config.identityPoolId,
    Logins: logins,
  });
  const identityId = identity.IdentityId;
  if (typeof identityId !== "string") {
    throw new Error("Investigator identity exchange failed.");
  }
  const issued = await cognitoIdentity(
    config,
    "AWSCognitoIdentityService.GetCredentialsForIdentity",
    { IdentityId: identityId, Logins: logins },
  );
  const creds = issued.Credentials;
  if (!creds || typeof creds !== "object") {
    throw new Error("Investigator identity exchange failed.");
  }
  const record = creds as Record<string, unknown>;
  const accessKeyId = record.AccessKeyId;
  const secretAccessKey = record.SecretKey;
  const sessionToken = record.SessionToken;
  const expiration = record.Expiration;
  if (
    typeof accessKeyId !== "string" ||
    typeof secretAccessKey !== "string" ||
    typeof sessionToken !== "string"
  ) {
    throw new Error("Investigator identity exchange failed.");
  }
  const resolved: TemporaryCredentials = {
    accessKeyId,
    secretAccessKey,
    sessionToken,
    expiration:
      typeof expiration === "number"
        ? new Date(expiration * 1000).toISOString()
        : typeof expiration === "string"
          ? expiration
          : new Date(Date.now() + 50 * 60_000).toISOString(),
  };
  sessionStorage.setItem(CREDENTIAL_KEY, JSON.stringify(resolved));
  return resolved;
}

export async function completeInvestigatorSignIn(): Promise<boolean> {
  const config = hostedRuntime();
  if (!config) {
    return true;
  }
  const params = new URLSearchParams(window.location.search);
  const code = params.get("code");
  if (code) {
    await exchangeCode(config, code);
    const current = parseInvestigationSearch(params.toString());
    const remembered = parseRememberedInvestigationPath(
      sessionStorage.getItem(RETURN_SELECTION_KEY),
    );
    const selection = !current.error && current.selection ? current.selection : remembered;
    sessionStorage.removeItem(RETURN_SELECTION_KEY);
    const next = investigationPath(selection);
    window.history.replaceState({}, "", next);
  }
  return investigatorSignedIn();
}

export async function signedInvestigatorFetch(
  url: string,
  signal?: AbortSignal,
): Promise<Response> {
  const config = hostedRuntime();
  if (!config) {
    return fetch(url, { signal });
  }
  const credentials = await temporaryCredentials(config);
  const client = new AwsClient({
    accessKeyId: credentials.accessKeyId,
    secretAccessKey: credentials.secretAccessKey,
    sessionToken: credentials.sessionToken,
    service: "execute-api",
    region: config.region,
  });
  return client.fetch(url, { signal });
}
