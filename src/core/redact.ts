export function redact(value: string): string {
  return `${Array.from(value).slice(0, 6).join('')}…[redacted]`;
}
