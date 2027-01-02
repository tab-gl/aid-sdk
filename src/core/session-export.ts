import { AIDSessionError } from './errors.js';
import type { AIDSession } from './types.js';

export const SESSION_EXPORT_FORMAT = 'ace-id-session';
export const SESSION_EXPORT_VERSION = 1;

export interface AIDSessionExport {
  format: typeof SESSION_EXPORT_FORMAT;
  version: typeof SESSION_EXPORT_VERSION;
  session: AIDSession;
}

/** Reject an envelope stamped for a different issuer or OAuth client. */
export function assertSessionExportTenant(
  session: AIDSession,
  issuer: string,
  clientId: string,
): void {
  if (session.issuer !== issuer || session.clientId !== clientId) {
    throw new AIDSessionError('Exported session belongs to a different issuer or client');
  }
}

/** Serialize a session for explicit, secure hand-off to another client. */
export function serializeSessionExport(session: AIDSession): string {
  const value: AIDSessionExport = {
    format: SESSION_EXPORT_FORMAT,
    version: SESSION_EXPORT_VERSION,
    session: {
      ...session,
      user: { ...session.user },
      tokens: { ...session.tokens },
    },
  };
  return JSON.stringify(value);
}

/** Parse and authenticate the envelope shape; the client still verifies the ID token. */
export function parseSessionExport(raw: string): AIDSession {
  if (typeof raw !== 'string' || new TextEncoder().encode(raw).byteLength > 1024 * 1024) {
    throw new AIDSessionError('Exported session is empty or exceeds the accepted size limit');
  }
  let value: unknown;
  try { value = JSON.parse(raw); }
  catch (err) { throw new AIDSessionError('Exported session is not valid JSON', err); }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AIDSessionError('Exported session must be a JSON object');
  }
  const envelope = value as Record<string, unknown>;
  if (envelope.format !== SESSION_EXPORT_FORMAT || envelope.version !== SESSION_EXPORT_VERSION) {
    throw new AIDSessionError('Exported session has an unsupported format or version');
  }
  if (!envelope.session || typeof envelope.session !== 'object' || Array.isArray(envelope.session)) {
    throw new AIDSessionError('Exported session is missing its session payload');
  }
  const session = envelope.session as Record<string, unknown>;
  if (!session.user || typeof session.user !== 'object' || Array.isArray(session.user) ||
      typeof (session.user as Record<string, unknown>).sub !== 'string' ||
      !(session.user as Record<string, unknown>).sub) {
    throw new AIDSessionError('Exported session has an invalid user payload');
  }
  if (!session.tokens || typeof session.tokens !== 'object' || Array.isArray(session.tokens)) {
    throw new AIDSessionError('Exported session has an invalid tokens payload');
  }
  const tokens = session.tokens as Record<string, unknown>;
  if (typeof tokens.accessToken !== 'string' || !tokens.accessToken ||
      typeof tokens.tokenType !== 'string' || !tokens.tokenType) {
    throw new AIDSessionError('Exported session is missing required token fields');
  }
  for (const field of ['issuer', 'clientId', 'nonce', 'sid'] as const) {
    const fieldValue = session[field];
    if (fieldValue !== undefined && (typeof fieldValue !== 'string' || !fieldValue)) {
      throw new AIDSessionError(`Exported session ${field} must be a non-empty string`);
    }
  }
  return session as unknown as AIDSession;
}
