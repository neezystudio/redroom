/** Server status as a coloured dot + label. */
export function Pill({ status, isolated }: { status: string; isolated?: boolean }) {
  const s = isolated ? 'isolated' : status;
  return <span className={`pill s-${s}`}>{s}</span>;
}
