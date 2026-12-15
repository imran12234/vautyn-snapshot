/** Shared Vautyn mark; preserve the original public-site geometry. */
export function BrandMark({ small = false }: { small?: boolean }) {
  return <svg width={small ? 22 : 30} height={small ? 22 : 30} viewBox="0 0 32 32" fill="none" aria-hidden="true"><path d="m3 5 10 22h6L9 5H3ZM17 5l6 14 6-14H17Z" fill="currentColor" /></svg>;
}
