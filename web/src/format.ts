export function shortResourceName(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }
  const parts = trimmed.split("/");
  return parts[parts.length - 1] || trimmed;
}

export function formatAttributionScore(raw: string | null | undefined): {
  display: string | null;
  exact: string | null;
} {
  if (raw == null || raw === "") {
    return { display: null, exact: null };
  }
  const exact = raw;
  const numeric = Number(raw);
  if (!Number.isFinite(numeric)) {
    return { display: raw, exact };
  }
  return { display: numeric.toFixed(2), exact };
}

export function errorCodeLabel(errorCode: string | null | undefined): string {
  if (errorCode == null || errorCode === "") {
    return "No error code recorded.";
  }
  return errorCode;
}

export async function copyText(value: string): Promise<boolean> {
  if (!navigator.clipboard?.writeText) {
    return false;
  }
  try {
    await navigator.clipboard.writeText(value);
    return true;
  } catch {
    return false;
  }
}
