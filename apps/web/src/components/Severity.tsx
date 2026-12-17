import type { Severity as Sev } from '@redroom/shared';

export function Severity({ value }: { value: Sev }) {
  return <span className={`sev ${value}`}>{value}</span>;
}
