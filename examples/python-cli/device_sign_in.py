"""Device sign-in CLI example (RFC 8628).

Usage:
    python device_sign_in.py

Prints the grouped code for the person to type at the verification URI, then
polls until approval. The resulting session is stored with FileStorage, so
later runs reuse it. See docs/DEVICE-FLOW.md for the full exchange.
"""

from ace_id import AID, AIDConfig, AIDTokenError, FileStorage

client = AID(
    AIDConfig(
        issuer="https://identity.ace-base.cc",
        client_id="your-public-client-id",
        redirect_uri="http://127.0.0.1:8080/callback",
        storage=FileStorage("~/.config/myapp/ace-id.json"),
    )
)

session = client.get_session()
if session is None:
    device = client.request_device_authorization()
    print(f"Type this code at {device.verification_uri}: {device.formatted_user_code}")
    print(f"Or open: {device.verification_uri_complete}")
    try:
        session = client.poll_device_token(
            device,
            on_poll=lambda u: print(f"[{u.status}] waiting…"),
        )
    except AIDTokenError as exc:
        # access_denied (person said no) / expired_token (code lapsed):
        # both are typed — offer a fresh code by re-running.
        raise SystemExit(f"Device sign-in did not complete: {exc.error or exc}")

print(f"Signed in as {session.user.email or session.user.sub}")
