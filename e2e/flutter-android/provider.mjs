/**
 * A minimal OpenID provider for the Android test. It signs with a key made at
 * startup, accepts each code once and checks PKCE, as a real provider does.
 */
import { createHash, randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

export async function startProvider(port) {
  const issuer = `http://localhost:${port}`;
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'e2e', alg: 'RS256', use: 'sig' };
  /** Paths of the requests received. */
  const requests = [];
  const grants = new Map();

  const server = createServer(async (request, response) => {
    const url = new URL(request.url, issuer);
    const json = (body, status = 200) => {
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(JSON.stringify(body));
    };
    if (url.pathname !== '/favicon.ico') requests.push(url.pathname);

    switch (url.pathname) {
      case '/.well-known/openid-configuration':
        return json({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
          response_types_supported: ['code'],
          subject_types_supported: ['public'],
          id_token_signing_alg_values_supported: ['RS256'],
          code_challenge_methods_supported: ['S256'],
        });
      case '/jwks':
        return json({ keys: [jwk] });
      case '/authorize': {
        const query = url.searchParams;
        const code = randomUUID();
        grants.set(code, {
          challenge: query.get('code_challenge'),
          nonce: query.get('nonce'),
          clientId: query.get('client_id'),
          redirectUri: query.get('redirect_uri'),
        });
        const callback = `${query.get('redirect_uri')}?code=${code}&state=${encodeURIComponent(query.get('state'))}`;
        response.writeHead(200, { 'content-type': 'text/html' });
        // The link fills the page, so that a tap anywhere follows it. Following
        // a link to an application needs a tap, as on a real sign-in page.
        return response.end(
          `<!doctype html><meta name="viewport" content="width=device-width"><title>Sign in</title>` +
            `<a href="${callback}" style="position:fixed;inset:0;font-size:40px">Continue</a>`,
        );
      }
      case '/token': {
        let body = '';
        for await (const chunk of request) body += chunk;
        const form = new URLSearchParams(body);
        const grant = grants.get(form.get('code'));
        grants.delete(form.get('code'));
        const challenge = createHash('sha256')
          .update(form.get('code_verifier') ?? '')
          .digest('base64url');
        if (!grant || grant.challenge !== challenge || grant.redirectUri !== form.get('redirect_uri')) {
          return json({ error: 'invalid_grant' }, 400);
        }
        const idToken = await new SignJWT({ nonce: grant.nonce, email: 'ada@example.com' })
          .setProtectedHeader({ alg: 'RS256', kid: 'e2e' })
          .setIssuer(issuer)
          .setAudience(grant.clientId)
          .setSubject('user-1')
          .setIssuedAt()
          .setExpirationTime('1h')
          .sign(privateKey);
        return json({ access_token: randomUUID(), token_type: 'Bearer', expires_in: 3600, id_token: idToken });
      }
      default:
        return json({ error: 'not_found' }, 404);
    }
  });
  await new Promise((resolve) => server.listen(port, resolve));
  return { issuer, requests, stop: () => server.close() };
}
