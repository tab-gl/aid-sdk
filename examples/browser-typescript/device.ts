/**
 * Device sign-in (RFC 8628) — for screens without a convenient browser, or to
 * let the person approve on their phone (the signed-in Ace ID app confirms
 * with a number match). The full HTTP exchange and polling state machine are
 * documented in `docs/DEVICE-FLOW.md`.
 *
 * Run it like `index.ts` (any bundler/static server) and open the page; the
 * code below drives a TV-style screen from the same client the popup flow uses.
 */
import { AID, LocalStorage } from 'ace-id';

const aid = new AID({
  issuer: 'https://id.ace-base.cc',
  clientId: 'your-public-client-id',
  redirectUri: `${window.location.origin}/callback.html`,
  // The device session is stored exactly like a code-flow session, so it
  // survives a restart and the popup/redirect flows read the same user.
  storage: new LocalStorage(),
  autoRefresh: true,
});

const codeEl = document.getElementById('device-code')!;
const statusEl = document.getElementById('device-status')!;
const cancelEl = document.getElementById('device-cancel') as HTMLButtonElement;

async function signInWithDevice(): Promise<void> {
  // 1. Request a code; show the grouped code the person must type.
  const device = await aid.requestDeviceAuthorization();
  codeEl.textContent = device.formattedUserCode;

  const link = document.createElement('a');
  link.href = device.verificationUriComplete;
  link.textContent = 'Open verification page';
  codeEl.after(link);

  cancelEl.hidden = false;
  cancelEl.onclick = () => {
    // Stops the in-flight poll and leaves no timer behind.
    aid.cancelDeviceAuthorization();
  };

  statusEl.textContent = 'Waiting for approval…';

  try {
    // 2. Poll. `Pending` also covers mobile number-match approval: on the wire
    // both are `authorization_pending`, so this is the same poll either way.
    const session = await aid.pollDeviceToken(device, {
      onPoll: (update) => {
        statusEl.textContent =
          update.status === 'SlowDown'
            ? 'Waiting… (provider asked us to slow down)'
            : update.status === 'ApprovedOnPhone'
              ? 'Approved ✓'
              : 'Waiting for approval…';
      },
    });
    statusEl.textContent = `Signed in as ${session.user.email ?? session.user.sub}`;
  } catch (error) {
    // `access_denied` (the person said no) and `expired_token` (the code
    // lapsed) arrive as typed token errors — offer a fresh code for both.
    statusEl.textContent = 'Sign-in did not complete. Please try again.';
    console.error('Device sign-in failed', error);
  } finally {
    cancelEl.hidden = true;
  }
}

void signInWithDevice();
