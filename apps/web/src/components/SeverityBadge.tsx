interface Props {
  severity: string;
}

export function SeverityBadge({ severity }: Props) {
  return <span className={`badge sev-${severity}`}>{severity}</span>;
}
