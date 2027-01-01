package tab.aid.sdk

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * The authorize URL after a pushed authorization request (RFC 9126 §4).
 *
 * oidc-provider checks `client_id` before it resolves the pushed request, so a URL with
 * only `request_uri` is answered with invalid_request. The provider's message names
 * PKCE, which points the reader at the wrong thing; this test pins the parameter that
 * was actually missing.
 */
class ParAuthorizationUrlTest {

    @Test
    fun theAuthorizeUrlCarriesClientIdAndRequestUri() {
        assertEquals(
            "https://identity.ace-base.cc/auth?client_id=aid-app" +
                "&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc",
            parAuthorizationUrl(
                "https://identity.ace-base.cc/auth",
                "aid-app",
                "urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc",
            ),
        )
    }

    @Test
    fun anEndpointThatAlreadyHasAQueryGetsAnAmpersand() {
        assertEquals(
            "https://identity.ace-base.cc/auth?tenant=1&client_id=aid-app&request_uri=urn%3Ax",
            parAuthorizationUrl("https://identity.ace-base.cc/auth?tenant=1", "aid-app", "urn%3Ax"),
        )
    }
}
