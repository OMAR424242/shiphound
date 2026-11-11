// Native TypeScript type stripping is on by default from Node 22.18 (and in 23+).
export function supportsTypeStripping(version) {
  const [major = 0, minor = 0] = version.split('.').map(Number);
  return major > 22 || (major === 22 && minor >= 18);
}
