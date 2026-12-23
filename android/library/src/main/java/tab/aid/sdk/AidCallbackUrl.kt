package tab.aid.sdk

import java.net.URI
import java.net.URLDecoder

/**
 * Checks a callback URL that arrives as text before any stored transaction is read.
 *
 * Android delivers the redirect through an intent filter, but a `String` can come
 * from anywhere (a push payload, a pasted link, a WebView bridge), so its target
 * must match the registered redirect URI. Free of Android types so it can be
 * tested on the JVM.
 */
internal object AidCallbackUrl {
    private val SINGLE_VALUED = setOf("code", "state", "error", "error_description", "iss")

    fun requireMatches(callbackUrl: String, redirectUri: String) {
        if (callbackUrl.isBlank() || callbackUrl.any { it.isISOControl() }) {
            throw AidException("Authorization callback is not a valid URL")
        }
        if (targetOf(callbackUrl) != targetOf(redirectUri)) {
            throw AidException("Authorization callback does not match the registered redirect URI")
        }
        val query = callbackUrl.substringBefore('#').substringAfter('?', "")
        val names = query.split('&').filter { it.isNotEmpty() }.map { decode(it.substringBefore('=')) }
        // Repeated parameters are ambiguous: the first and last values can differ.
        val duplicate = SINGLE_VALUED.firstOrNull { name -> names.count { it == name } > 1 }
        if (duplicate != null) {
            throw AidException("Authorization callback contains duplicate \"$duplicate\" parameters")
        }
    }

    private data class Target(val scheme: String?, val authority: String?, val path: String)

    private fun targetOf(value: String): Target {
        val uri = try {
            // Only the target is compared, so an unusual but harmless query
            // cannot make java.net.URI reject the callback.
            URI(value.substringBefore('#').substringBefore('?'))
        } catch (e: Exception) {
            throw AidException("Authorization callback is not a valid URL")
        }
        val path = (uri.rawPath ?: uri.rawSchemeSpecificPart).orEmpty().trimEnd('/')
        return Target(uri.scheme?.lowercase(), uri.rawAuthority?.lowercase(), path)
    }

    private fun decode(value: String): String =
        try {
            URLDecoder.decode(value, "UTF-8")
        } catch (e: IllegalArgumentException) {
            throw AidException("Authorization callback is not a valid URL")
        }
}
