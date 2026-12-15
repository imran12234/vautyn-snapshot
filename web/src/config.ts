export type HostedRuntimeConfig = {
  mode: "hosted";
  region: string;
  userPoolId: string;
  userPoolClientId: string;
  userPoolDomain: string;
  identityPoolId: string;
  investigatorApiUrl: string;
};

declare global {
  interface Window {
    __VAUTYN_RUNTIME__?: HostedRuntimeConfig;
  }
}

export function hostedRuntime(): HostedRuntimeConfig | null {
  const runtime = window.__VAUTYN_RUNTIME__;
  if (!runtime || runtime.mode !== "hosted") {
    return null;
  }
  if (
    !runtime.region ||
    !runtime.userPoolId ||
    !runtime.userPoolClientId ||
    !runtime.userPoolDomain ||
    !runtime.identityPoolId ||
    !runtime.investigatorApiUrl
  ) {
    return null;
  }
  return runtime;
}
