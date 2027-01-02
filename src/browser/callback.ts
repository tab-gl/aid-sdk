import { AIDCallbackError } from '../core/errors.js';

export interface CallbackParams {
  code?: string;
  state?: string;
  error?: string;
  errorDescription?: string;
}

/**
 * Ace ID returns OAuth callback parameters in the query string.
 * We do not read the fragment here; that is a deliberate contract decision.
 */
/** Convert an application/x-www-form-urlencoded form_post body to a callback URL. */
export function callbackUrlFromFormPost(
  body: string | URLSearchParams | FormData | Record<string, string>,
  redirectUri: string,
): string {
  if (typeof body === 'string' && new TextEncoder().encode(body).byteLength > 16 * 1024) {
    throw new AIDCallbackError('form_post callback body exceeds the accepted size limit');
  }
  let params: URLSearchParams;
  if (typeof body === 'string') params = new URLSearchParams(body);
  else if (body instanceof URLSearchParams) params = new URLSearchParams(body);
  else if (typeof FormData !== 'undefined' && body instanceof FormData) {
    params = new URLSearchParams();
    for (const [key, value] of body.entries()) {
      if (typeof value !== 'string') throw new AIDCallbackError('form_post fields must be strings');
      params.append(key, value);
    }
  } else if (body && typeof body === 'object') {
    params = new URLSearchParams();
    for (const [key, value] of Object.entries(body)) {
      if (typeof value !== 'string') throw new AIDCallbackError('form_post fields must be strings');
      params.append(key, value);
    }
  } else {
    throw new AIDCallbackError('form_post callback body must be form-encoded data');
  }
  if (new TextEncoder().encode(params.toString()).byteLength > 16 * 1024 || [...params.keys()].length > 100) {
    throw new AIDCallbackError('form_post callback body exceeds the accepted size or field limit');
  }
  for (const key of new Set(params.keys())) {
    if (params.getAll(key).length !== 1) {
      throw new AIDCallbackError(`Duplicate form_post parameter: ${key}`);
    }
    // A callback must never be able to replace the registered redirect URI.
    if (key.toLowerCase() === 'redirect_uri') {
      throw new AIDCallbackError('form_post must not contain a redirect_uri parameter');
    }
  }
  const url = new URL(redirectUri);
  for (const [key, value] of params) {
    if (url.searchParams.has(key)) {
      throw new AIDCallbackError(`form_post parameter collides with the redirect URI: ${key}`);
    }
    url.searchParams.append(key, value);
  }
  return url.toString();
}

export function parseCallback(url: string): CallbackParams {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch (err) {
    throw new AIDCallbackError(`Callback URL is not a valid URL: ${url}`, err);
  }
  const q = parsed.searchParams;
  return {
    code: q.get('code') ?? undefined,
    state: q.get('state') ?? undefined,
    error: q.get('error') ?? undefined,
    errorDescription: q.get('error_description') ?? undefined,
  };
}