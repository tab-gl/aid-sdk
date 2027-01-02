package cc.acebase.aceid

/** OIDC Core at_hash/c_hash verification using the ID token's signing algorithm. */
object AceIDTokenHashes {
    fun verify(
        claims: Map<String, Any?>,
        header: Map<String, Any?>,
        accessToken: String?,
        authorizationCode: String?,
        require: Boolean,
        platform: AceIDPlatform = defaultPlatform(),
    ) {
        val algorithm = header["alg"] as? String
            ?: throw AceIDError.token("Verified ID token is missing its signing algorithm")
        val hash = when (algorithm) {
            "RS256", "PS256", "ES256" -> "SHA-256"
            "RS384", "PS384", "ES384" -> "SHA-384"
            "RS512", "PS512", "ES512", "EdDSA" -> "SHA-512"
            else -> throw AceIDError.token("Unsupported token hash algorithm")
        }
        verifyOne("at_hash", claims["at_hash"], accessToken, hash, require, platform)
        verifyOne("c_hash", claims["c_hash"], authorizationCode, hash, require, platform)
    }

    private fun verifyOne(
        name: String,
        claim: Any?,
        value: String?,
        hash: String,
        required: Boolean,
        platform: AceIDPlatform,
    ) {
        val length = if (hash == "SHA-256") 22 else if (hash == "SHA-384") 32 else 43
        if (claim == null) {
            if (required && value != null) throw AceIDError.token("ID token is missing required $name")
            return
        }
        if (claim !is String || claim.length != length || !claim.all {
            it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_'
        }) {
            throw AceIDError.token("Invalid $name claim encoding")
        }
        if (value == null) return
        val digest = platform.digest(value.encodeToByteArray(), hash)
        val expected = AceIDPkce.base64Url(digest.copyOf(digest.size / 2))
        if (!secureEqual(claim, expected)) throw AceIDError.token("$name does not match its token")
    }

    private fun secureEqual(left: String, right: String): Boolean {
        if (left.length != right.length) return false
        var difference = 0
        for (index in left.indices) difference = difference or (left[index].code xor right[index].code)
        return difference == 0
    }
}
