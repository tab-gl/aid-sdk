package tab.aid.sdk;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

public class AceIDJavaApiTest {
    @Test
    public void javaCanUsePublicFacade() {
        AceID client = new AceID(
            "https://identity.example.com",
            "client-id",
            "com.example.app:/oauth/callback"
        );

        OidcConfiguration configuration = new OidcConfiguration(
            "https://identity.example.com",
            "https://identity.example.com/authorize",
            "https://identity.example.com/token",
            null,
            "https://identity.example.com/jwks",
            null,
            null,
            java.util.Collections.singletonList("S256"),
            java.util.Collections.singletonList("code"),
            java.util.Collections.singletonList("authorization_code")
        );

        AuthorizationRequest request = new AuthorizationRequest(
            "https://identity.example.com/authorize?response_type=code",
            "state",
            "nonce",
            "code-verifier",
            "com.example.app:/oauth/callback"
        );

        assertTrue(client.getIssuer().equals("https://identity.example.com"));
        assertTrue(client.getClientId().equals("client-id"));
        assertTrue(client.getRedirectUri().equals("com.example.app:/oauth/callback"));
        assertTrue(request.getUrl().contains("response_type=code"));
        assertTrue(request.getCodeVerifier().equals("code-verifier"));
    }

    @Test
    public void javaCanConfigureNetworkPolicy() {
        AceID client = new AceID(
            "https://identity.example.com",
            "client-id",
            "com.example.app:/oauth/callback",
            "openid profile email",
            6L * 60L * 60L * 1000L,
            30_000L,
            60L,
            AidNetworkPolicy.standard()
        );

        assertEquals(2, client.getNetworkPolicy().getMaxRetries());
        assertEquals(10_000, client.getNetworkPolicy().getConnectTimeoutMs());
        assertTrue(client.getNetworkPolicy().isRetryableStatus(503));
        assertFalse(client.getNetworkPolicy().isRetryableStatus(401));
    }

    @Test
    public void javaCanUseDeviceAndDpopValues() throws Exception {
        AidDeviceAuthorization authorization = new AidDeviceAuthorization(
            "device-code",
            "ABCD1234",
            "ABCD-1234",
            "https://identity.example.com/device",
            "https://identity.example.com/device?user_code=ABCD-1234",
            600L,
            1700000000L,
            5L
        );
        assertEquals("ABCD-1234", authorization.getFormattedUserCode());
        assertEquals(600L, authorization.getExpiresInSeconds());
        assertEquals(1700000000L, authorization.getExpiresAt());

        AidDevicePollUpdate update = new AidDevicePollUpdate(
            AidDevicePollStatus.SLOW_DOWN,
            10.0,
            1700000000L
        );
        assertEquals(AidDevicePollStatus.SLOW_DOWN, update.getStatus());
        assertEquals(10.0, update.getIntervalSeconds(), 0.0);

        AidPushedAuthorization pushed = new AidPushedAuthorization("urn:example:par-1", 90L);
        assertEquals("urn:example:par-1", pushed.getRequestUri());
        assertEquals(90L, pushed.getExpiresInSeconds());

        // A poll callback is a plain Java lambda.
        AidDevicePollCallback callback = poll -> { };
        callback.onPoll(update);

        AceID client = new AceID.Builder(
            "https://identity.example.com",
            "client-id",
            "com.example.app:/oauth/callback"
        )
            .dpop(true)
            .refreshAheadSeconds(45L)
            .build();
        assertTrue(client.getDpop());
        assertEquals(45L, client.getRefreshAheadSeconds());
        assertFalse(client.getLastSignOutRevoked());
        assertFalse(client.cancelDeviceAuthorization());
    }

    @Test
    public void javaCanBuildABiometricOptionsValue() {
        AidBiometricOptions options = new AidBiometricOptions(
            "Unlock Ace ID",
            "Confirm it is you",
            "Your session is stored on this device",
            "Use password",
            false
        );

        assertEquals("Unlock Ace ID", options.getTitle());
        assertTrue(AidBiometricResult.Succeeded.INSTANCE.isSuccess());
    }
}
