package cc.acebase.aceid

/** Parsed absolute URL. Host is stored without IPv6 brackets and query/fragment remain raw. */
data class AceIDUrl(
    val scheme: String,
    val host: String,
    val port: Int?,
    val path: String,
    val query: String?,
    val fragment: String?,
    val userInfo: String? = null,
) {
    val authority: String get() = (if (host.contains(":")) "[$host]" else host) +
        (port?.let { if (!defaultPort(scheme, it)) ":$it" else "" } ?: "")
    val origin: String get() = "$scheme://$authority"
    fun withQuery(query: String): String = render(query, fragment)
    fun render(query: String? = this.query, fragment: String? = this.fragment): String =
        "$scheme://$authority$path" + (if (query.isNullOrEmpty()) "" else "?$query") +
            (fragment?.let { "#$it" } ?: "")

    companion object {
        private val scheme = Regex("^([A-Za-z][A-Za-z0-9+.-]*)://")
        private val control = Regex("[\\x00-\\x1f\\x7f]")

        fun parse(raw: String): AceIDUrl {
            if (raw.isBlank() || raw.contains('\\') || control.containsMatchIn(raw) || raw.any { it.isWhitespace() }) invalid()
            val schemeMatch = scheme.find(raw) ?: invalid()
            val schemeValue = schemeMatch.groupValues[1].lowercase()
            val remainder = raw.substring(schemeMatch.range.last + 1)
            val authorityEnd = remainder.indexOfFirst { it == '/' || it == '?' || it == '#' }.let { if (it < 0) remainder.length else it }
            val authority = remainder.substring(0, authorityEnd)
            if (authority.isEmpty()) invalid()
            val tail = remainder.substring(authorityEnd)
            val at = authority.lastIndexOf('@')
            val userInfo = if (at >= 0) authority.substring(0, at) else null
            val hostPort = if (at >= 0) authority.substring(at + 1) else authority
            if (hostPort.isEmpty()) invalid()

            var host: String
            var portText: String? = null
            if (hostPort.startsWith("[")) {
                val close = hostPort.indexOf(']')
                if (close < 0) invalid()
                host = hostPort.substring(1, close)
                if (!host.contains(":")) invalid()
                val rest = hostPort.substring(close + 1)
                if (rest.isNotEmpty()) {
                    if (!rest.startsWith(":")) invalid()
                    portText = rest.substring(1)
                }
            } else {
                if (hostPort.count { it == ':' } > 1) invalid()
                val colon = hostPort.lastIndexOf(':')
                if (colon >= 0) {
                    host = hostPort.substring(0, colon)
                    portText = hostPort.substring(colon + 1)
                } else host = hostPort
            }
            if (host.isEmpty() || host.any { it == '[' || it == ']' || it == '@' || it == '/' || it == '?' || it == '#' }) invalid()
            val port = if (portText == null) {
                if (schemeValue == "https") 443 else if (schemeValue == "http") 80 else null
            } else {
                if (portText.isEmpty() || portText.any { !it.isDigit() }) invalid()
                portText.toIntOrNull()?.takeIf { it in 1..65535 } ?: invalid()
            }
            host = host.lowercase()
            if (host.isEmpty() || !host.contains(":") && !validDnsHost(host)) invalid()

            val hash = tail.indexOf('#')
            val fragment = if (hash >= 0) tail.substring(hash + 1).ifEmpty { null } else null
            val beforeFragment = if (hash >= 0) tail.substring(0, hash) else tail
            val question = beforeFragment.indexOf('?')
            val path = if (question >= 0) beforeFragment.substring(0, question) else beforeFragment
            val query = if (question >= 0) beforeFragment.substring(question + 1).ifEmpty { null } else null
            return AceIDUrl(schemeValue, host, port, path.ifEmpty { "/" }, query, fragment, userInfo)
        }

        private fun validDnsHost(host: String): Boolean {
            val value = if (host.endsWith(".")) host.dropLast(1) else host
            if (value.isEmpty() || value.contains("..")) return false
            return value.split('.').all { label ->
                label.length in 1..63 && label.all { char ->
                    char in 'a'..'z' || char in '0'..'9' || char == '-'
                } && label.first() != '-' && label.last() != '-'
            }
        }

        fun defaultPort(scheme: String, port: Int): Boolean = scheme == "https" && port == 443 || scheme == "http" && port == 80
        private fun invalid(): Nothing = throw AceIDError.configuration("Invalid URL")
    }
}

/** Common URL/callback validation and pure-Kotlin IP literal checks. */
object AceIDRedirect {
    private val control = Regex("[\\x00-\\x1f\\x7f]")
    private val unicodeDots = Regex("[\\u3002\\uff0e\\uff61]")
    private val numericIpv4Part = Regex("^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
    private val canonicalOctet = Regex("^(?:0|[1-9]\\d{0,2})$")
    private val rawAuthority = Regex("^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]+)")
    private val absoluteScheme = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")
    private val metadataHosts = setOf("metadata.google.internal", "metadata.internal", "instance-data")

    private fun parse(raw: String): AceIDUrl = AceIDUrl.parse(raw)

    fun normalizeIssuer(issuer: String): String {
        if (issuer.isBlank()) throw AceIDError.configuration("issuer is required")
        if (control.containsMatchIn(issuer) || hasObfuscatedHostSyntax(issuer)) throw AceIDError.configuration("issuer host is invalid")
        val uri = parse(issuer)
        if (uri.userInfo != null || uri.fragment != null || uri.query != null) throw AceIDError.configuration("issuer must not contain credentials, query or fragment")
        if (uri.scheme != "https" && !(uri.scheme == "http" && isLoopback(uri.host))) throw AceIDError.configuration("issuer must use HTTPS")
        if (prohibitedInternalHost(uri.host)) throw AceIDError.configuration("issuer host is prohibited")
        return "${uri.scheme}://${uri.authority}${uri.path.trimEnd('/')}"
    }

    fun isLoopback(host: String): Boolean {
        val value = canonicalHost(host)
        if (value.isEmpty()) return false
        if (value == "localhost" || value == "127.0.0.1" || value == "::1") return true
        val ipv4 = parseIpv4(value)
        if (ipv4 != null) return ipv4[0].toInt() and 255 == 127
        val ipv6 = parseIpv6(value) ?: return false
        return ipv6.copyOfRange(0, 15).all { it == 0.toByte() } && ipv6[15] == 1.toByte()
    }

    fun prohibitedInternalHost(host: String): Boolean {
        if (host.isBlank()) return true
        val value = canonicalHost(host)
        if (value.isEmpty() || value.contains("%") || unicodeDots.containsMatchIn(value)) return true
        if (value in metadataHosts) return true
        if (!value.contains(":") && hasObfuscatedHostSyntax("https://$value")) return true
        val ipv4 = if (!value.contains(":")) parseIpv4(value) else null
        if (ipv4 != null) return prohibitedIpv4(ipv4, allowLoopback = true)
        if (value.contains(":")) {
            val ipv6 = parseIpv6(value) ?: return true
            return prohibitedIpv6(ipv6)
        }
        return value.matches(Regex("(?i)[0-9a-fx.]+"))
    }

    fun validateResolvedHostAddresses(hostname: String, addresses: List<String>) {
        if (addresses.isEmpty()) throw AceIDError.configuration("DNS resolution returned no addresses")
        val local = isLoopback(hostname)
        for (address in addresses) {
            val value = canonicalHost(address)
            val ipv4 = if (!value.contains(":")) parseIpv4(value) else null
            val ipv6 = if (value.contains(":")) parseIpv6(value) else null
            val validIp = ipv4 != null || ipv6 != null
            if (!validIp || prohibitedInternalHost(value) || !local && isLoopback(value)) {
                throw AceIDError.configuration("Resolved address is prohibited: $address")
            }
        }
    }

    fun hasObfuscatedHostSyntax(rawUrl: String): Boolean {
        val match = rawAuthority.find(rawUrl) ?: return false
        var authority = match.groupValues[1]
        val at = authority.lastIndexOf('@')
        if (at >= 0) authority = authority.substring(at + 1)
        val rawHost = if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close < 0) authority else authority.substring(0, close + 1)
        } else authority.substringBefore(':')
        if (unicodeDots.containsMatchIn(rawHost) || rawHost.contains("%")) return true
        if (rawHost.startsWith("[")) {
            val inner = rawHost.removePrefix("[").removeSuffix("]")
            if (inner.contains(".")) return parseIpv4(inner.substringAfterLast(':')) == null
            return false
        }
        val value = rawHost.trimEnd('.')
        if (value.isEmpty()) return true
        val parts = value.split('.')
        if (!numericIpv4Part.matches(parts.last())) return false
        if (parts.size != 4) return true
        return parts.any { !canonicalOctet.matches(it) || it.toIntOrNull()?.let { n -> n > 255 } != false }
    }

    fun normalizeReturnTo(returnTo: String?, redirectUri: String, additionalOrigins: List<String>): String? {
        if (returnTo == null) return null
        if (returnTo.isBlank() || control.containsMatchIn(returnTo) || returnTo.startsWith("//") || hasObfuscatedHostSyntax(returnTo)) {
            throw AceIDError.configuration("returnTo is invalid")
        }
        val base = parse(redirectUri)
        val target = try { resolve(base, returnTo) } catch (e: AceIDError) { throw e } catch (_: Exception) { throw AceIDError.configuration("returnTo is invalid") }
        if (target.userInfo != null || target.scheme != "https" && !(target.scheme == "http" && isLoopback(target.host)) || prohibitedInternalHost(target.host)) {
            throw AceIDError.configuration("returnTo must use HTTPS or loopback HTTP without credentials")
        }
        val allowed = additionalOrigins.any { parse(it).origin == target.origin }
        if (target.origin != base.origin && !allowed) throw AceIDError.configuration("returnTo origin is not allowed")
        return target.render()
    }

    fun assertCallbackUrl(callback: String, redirectUri: String, additionalOrigins: List<String>) {
        if (callback.isBlank() || control.containsMatchIn(callback) || hasObfuscatedHostSyntax(callback)) throw AceIDError.callback("Callback is invalid")
        val uri = try { parse(callback) } catch (e: AceIDError) { throw AceIDError.callback("Callback is invalid") }
        val registered = parse(redirectUri)
        if (uri.userInfo != null || uri.fragment != null || uri.scheme != "https" && !(uri.scheme == "http" && isLoopback(uri.host))) {
            throw AceIDError.callback("Callback must use HTTPS or loopback HTTP without credentials")
        }
        if (prohibitedInternalHost(uri.host)) throw AceIDError.callback("Callback host is prohibited")
        val allowed = additionalOrigins.any { parse(it).origin == uri.origin }
        if (uri.origin != registered.origin && !allowed) throw AceIDError.callback("Callback origin mismatch")
        if (normalizedPath(uri) != normalizedPath(registered)) throw AceIDError.callback("Callback path mismatch")
        val fields = parseQuery(uri.query)
        if (fields.values.any { it.size > 1 }) throw AceIDError.callback("Duplicate callback parameter")
        if (fields.keys.any { it.equals("redirect_uri", true) }) throw AceIDError.callback("Injected redirect_uri")
    }

    fun parseCallback(callback: String): Map<String, String> = parseQuery(parse(callback).query).mapValues { it.value.first() }

    fun callbackUrlFromFormPost(body: String, redirectUri: String): String {
        if (body.encodeToByteArray().size > 16 * 1024 || control.containsMatchIn(body)) throw AceIDError.callback("form_post body is too large or invalid")
        val incoming = parsePairs(body)
        if (incoming.size > 100) throw AceIDError.callback("too many form_post fields")
        if (incoming.map { it.first }.toSet().size != incoming.size) throw AceIDError.callback("Duplicate form_post parameter")
        if (incoming.any { it.first.equals("redirect_uri", true) }) throw AceIDError.callback("Unsafe form_post parameter")
        val registered = parse(redirectUri)
        val existing = parsePairs(registered.query)
        if (existing.map { it.first }.intersect(incoming.map { it.first }.toSet()).isNotEmpty()) throw AceIDError.callback("form_post parameter collision")
        return registered.withQuery(encodeQuery(existing + incoming))
    }

    fun appendQuery(endpoint: String, parameters: Map<String, String>): String {
        val uri = parse(endpoint)
        val fields = parsePairs(uri.query).filterNot { parameters.containsKey(it.first) }.toMutableList()
        parameters.forEach { (key, value) -> fields.add(key to value) }
        return uri.withQuery(encodeQuery(fields))
    }

    fun formEncode(parameters: Map<String, String>): String = encodeQuery(parameters.map { it.key to it.value })

    private fun resolve(base: AceIDUrl, reference: String): AceIDUrl {
        if (absoluteScheme.containsMatchIn(reference)) return parse(reference)
        if (reference.startsWith("//")) throw AceIDError.configuration("returnTo must not be protocol-relative")
        val hash = reference.indexOf('#')
        val fragment = if (hash >= 0) reference.substring(hash + 1) else null
        val beforeFragment = if (hash >= 0) reference.substring(0, hash) else reference
        val question = beforeFragment.indexOf('?')
        val referencePath = if (question >= 0) beforeFragment.substring(0, question) else beforeFragment
        val query = if (question >= 0) beforeFragment.substring(question + 1).ifEmpty { null } else null
        val path = when {
            referencePath.startsWith("/") -> normalizePath(referencePath)
            referencePath.isEmpty() -> base.path
            else -> normalizePath(base.path.substring(0, base.path.lastIndexOf('/') + 1) + referencePath)
        }
        return AceIDUrl(base.scheme, base.host, base.port, path, query, fragment, base.userInfo)
    }

    private fun normalizePath(path: String): String {
        val absolute = path.startsWith('/')
        val trailing = path.endsWith('/')
        val output = mutableListOf<String>()
        for (part in path.split('/')) {
            when (part) {
                "", "." -> Unit
                ".." -> if (output.isNotEmpty()) output.removeAt(output.lastIndex)
                else -> output.add(part)
            }
        }
        var result = (if (absolute) "/" else "") + output.joinToString("/")
        if (trailing && !result.endsWith("/")) result += "/"
        return result.ifEmpty { "/" }
    }

    private fun normalizedPath(uri: AceIDUrl): String = uri.path.trimEnd('/').ifEmpty { "/" }

    private fun parseQuery(raw: String?): Map<String, List<String>> {
        if (raw.isNullOrEmpty()) return emptyMap()
        return parsePairs(raw).groupBy({ it.first }, { it.second })
    }

    private fun parsePairs(raw: String?): List<Pair<String, String>> {
        if (raw.isNullOrEmpty()) return emptyList()
        return raw.split('&').map { part ->
            val pieces = part.split('=', limit = 2)
            decode(pieces[0]) to decode(if (pieces.size == 2) pieces[1] else "")
        }
    }

    private fun encodeQuery(fields: List<Pair<String, String>>): String = fields.joinToString("&") { "${encode(it.first)}=${encode(it.second)}" }

    private fun encode(value: String): String {
        val out = StringBuilder()
        for (byte in value.encodeToByteArray()) {
            val c = byte.toInt() and 255
            if (c in 48..57 || c in 65..90 || c in 97..122 || c in intArrayOf(45, 46, 95, 126)) out.append(c.toChar())
            else out.append('%').append(c.toString(16).uppercase().padStart(2, '0'))
        }
        return out.toString()
    }

    private fun decode(value: String): String {
        val bytes = ArrayList<Byte>()
        var index = 0
        while (index < value.length) {
            when {
                value[index] == '+' -> { bytes.add(32); index++ }
                value[index] == '%' -> {
                    if (index + 2 >= value.length) throw AceIDError.callback("Invalid form encoding")
                    val hex = value.substring(index + 1, index + 3)
                    if (hex.any { it.digitToIntOrNull(16) == null }) throw AceIDError.callback("Invalid form encoding")
                    bytes.add(hex.toInt(16).toByte()); index += 3
                }
                else -> {
                    val char = value[index]
                    if (char.isHighSurrogate() && index + 1 < value.length && value[index + 1].isLowSurrogate()) {
                        val pair = String(charArrayOf(char, value[index + 1]))
                        pair.encodeToByteArray().forEach { bytes.add(it) }; index += 2
                    } else {
                        char.toString().encodeToByteArray().forEach { bytes.add(it) }; index++
                    }
                }
            }
        }
        return bytes.toByteArray().decodeToString()
    }

    private fun canonicalHost(host: String): String = host.removePrefix("[").removeSuffix("]").lowercase().trimEnd('.')

    private fun parseIpv4(host: String): ByteArray? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        val result = ByteArray(4)
        for (index in 0 until 4) {
            if (!canonicalOctet.matches(parts[index])) return null
            val value = parts[index].toIntOrNull() ?: return null
            if (value > 255) return null
            result[index] = value.toByte()
        }
        return result
    }

    private fun parseIpv6(raw: String): ByteArray? {
        if (!raw.contains(":") || raw.contains("%")) return null
        val halves = raw.split("::", limit = 3)
        if (halves.size > 2) return null
        val left = parseIpv6Side(halves[0]) ?: return null
        val right = if (halves.size == 2) parseIpv6Side(halves[1]) ?: return null else emptyList()
        if (halves.size == 1 && left.size != 8 || halves.size == 2 && left.size + right.size >= 8) return null
        val words = left.toMutableList()
        if (halves.size == 2) repeat(8 - left.size - right.size) { words.add(0) }
        words.addAll(right)
        if (words.size != 8) return null
        val result = ByteArray(16)
        for (index in 0 until 8) {
            result[index * 2] = (words[index] ushr 8).toByte()
            result[index * 2 + 1] = words[index].toByte()
        }
        return result
    }

    private fun parseIpv6Side(side: String): List<Int>? {
        if (side.isEmpty()) return emptyList()
        val tokens = side.split(':')
        if (tokens.any { it.isEmpty() }) return null
        val result = mutableListOf<Int>()
        for (index in tokens.indices) {
            val token = tokens[index]
            if (token.contains(".")) {
                if (index != tokens.lastIndex) return null
                val ipv4 = parseIpv4(token) ?: return null
                result.add((ipv4[0].toInt() and 255) shl 8 or (ipv4[1].toInt() and 255))
                result.add((ipv4[2].toInt() and 255) shl 8 or (ipv4[3].toInt() and 255))
            } else {
                if (!Regex("[0-9a-fA-F]{1,4}").matches(token)) return null
                result.add(token.toInt(16))
            }
        }
        return result
    }

    private fun prohibitedIpv4(ip: ByteArray, allowLoopback: Boolean): Boolean {
        val a = ip[0].toInt() and 255; val b = ip[1].toInt() and 255; val c = ip[2].toInt() and 255
        if (!allowLoopback && a == 127) return true
        if (a == 0 || a == 10 || a >= 224) return true
        if (a == 169 && b == 254 || a == 100 && b in 64..127) return true
        if (a == 172 && b in 16..31 || a == 192 && b == 168) return true
        if (a == 192 && b == 0 && (c == 0 || c == 2) || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)) return true
        return a == 203 && b == 0 && c == 113
    }

    private fun prohibitedIpv6(ip: ByteArray): Boolean {
        if (ip.copyOfRange(0, 15).all { it == 0.toByte() } && ip[15] == 1.toByte()) return false
        if (ip.all { it == 0.toByte() }) return true
        val mapped = ipv4Mapped(ip)
        if (mapped != null) return prohibitedIpv4(mapped, allowLoopback = false)
        if (isNat64(ip)) return prohibitedIpv4(ip.copyOfRange(12, 16), allowLoopback = false)
        val compatible = ip.copyOfRange(0, 12).all { it == 0.toByte() }
        if (compatible) return prohibitedIpv4(ip.copyOfRange(12, 16), allowLoopback = false)
        val first = (ip[0].toInt() and 255) shl 8 or (ip[1].toInt() and 255)
        return first and 0xfe00 == 0xfc00 || first and 0xffc0 == 0xfe80 || first and 0xffc0 == 0xfec0 || first and 0xff00 == 0xff00
    }

    private fun ipv4Mapped(ip: ByteArray): ByteArray? {
        if (!ip.copyOfRange(0, 10).all { it == 0.toByte() }) return null
        return if ((ip[10].toInt() and 255) == 255 && (ip[11].toInt() and 255) == 255) ip.copyOfRange(12, 16) else null
    }

    private fun isNat64(ip: ByteArray): Boolean =
        (ip[0].toInt() and 255) == 0 && (ip[1].toInt() and 255) == 0x64 &&
            (ip[2].toInt() and 255) == 0xff && (ip[3].toInt() and 255) == 0x9b && ip.copyOfRange(4, 12).all { it == 0.toByte() }
}
