interface Props {
  error: unknown;
}

function messageFor(error: unknown): string {
  if (!error) return 'Unknown error.';
  if (error instanceof Error) return error.message;
  return String(error);
}

export function ErrorBanner({ error }: Props) {
  if (!error) return null;
  return <div className="error">{messageFor(error)}</div>;
}
