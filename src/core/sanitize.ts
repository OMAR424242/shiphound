// C0 controls (incl. ESC, CR, LF, TAB), DEL and C1 controls.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g;

export function sanitize(value: string, max = 200): string {
  const clean = value.replace(CONTROL, '');
  if (clean.length <= max) return clean;
  let end = max - 1;
  const last = clean.charCodeAt(end - 1);
  // do not split a surrogate pair: drop a dangling high surrogate
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${clean.slice(0, end)}…`;
}
