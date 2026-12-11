// C0 controls (incl. ESC, CR, LF, TAB), DEL and C1 controls, plus zero-width characters,
// bidi marks/overrides/isolates, line/paragraph separators, invisible operators and BOM.
const CONTROL =
  /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g;

export function sanitize(value: string, max = 200): string {
  const clean = value.replace(CONTROL, '');
  if (clean.length <= max) return clean;
  let end = max - 1;
  const last = clean.charCodeAt(end - 1);
  // do not split a surrogate pair: drop a dangling high surrogate
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${clean.slice(0, end)}…`;
}
