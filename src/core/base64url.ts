export function base64UrlEncode(input: Uint8Array | ArrayBuffer): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]!);
  const b64 =
    typeof btoa === 'function'
      ? btoa(binary)
      : // eslint-disable-next-line @typescript-eslint/no-explicit-any
        (globalThis as any).Buffer.from(bytes).toString('base64');
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlDecode(input: string): Uint8Array {
  if (typeof input !== 'string') throw new TypeError('base64url value must be a string');
  const paddingAt = input.indexOf('=');
  const unpadded = paddingAt < 0 ? input : input.slice(0, paddingAt);
  const padding = paddingAt < 0 ? '' : input.slice(paddingAt);
  if (!/^[A-Za-z0-9_-]*$/.test(unpadded) || unpadded.length % 4 === 1) {
    throw new Error('invalid base64url value');
  }
  const requiredPadding = (4 - (unpadded.length % 4)) % 4;
  if (paddingAt >= 0 && (requiredPadding === 0 || padding.length !== requiredPadding || input.length % 4 !== 0)) {
    throw new Error('invalid base64url padding');
  }
  const normalized = unpadded + '='.repeat(requiredPadding);
  let bytes: Uint8Array;
  if (typeof atob === 'function') {
    const binary = atob(normalized);
    bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  } else {
    // The alphabet and canonical re-encoding checks below make Node's lenient
    // base64 decoder safe for this API as well.
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    bytes = new Uint8Array((globalThis as any).Buffer.from(normalized, 'base64'));
  }
  if (base64UrlEncode(bytes) !== unpadded) throw new Error('non-canonical base64url value');
  return bytes;
}
