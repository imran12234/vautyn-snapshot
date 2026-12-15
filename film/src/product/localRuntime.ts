export function hostedRuntime() {
  return null;
}
export async function completeInvestigatorSignIn() {
  return false;
}
export function investigatorSignedIn() {
  return false;
}
export function investigatorAuthorizeRedirect() {
  throw new Error("Sign-in is unavailable in the local film.");
}
export function investigatorLogoutRedirect() {
  throw new Error("Sign-out is unavailable in the local film.");
}
