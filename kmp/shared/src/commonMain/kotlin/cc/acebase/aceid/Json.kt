package cc.acebase.aceid

/** Small dependency-free JSON codec for OAuth and storage payloads. */
object AceIDJson {
    fun parseObject(text: String): Map<String, Any?> {
        val value = Parser(text).parse()
        @Suppress("UNCHECKED_CAST") return value as? Map<String, Any?> ?: throw AceIDError.token("JSON value must be an object")
    }
    fun parse(text: String): Any? = Parser(text).parse()
    fun stringify(value: Any?): String {
        val out = StringBuilder(); write(value, out, 0); return out.toString()
    }
    private fun write(value: Any?, out: StringBuilder, depth: Int) {
        require(depth <= 128) { "JSON nesting is too deep" }
        when (value) {
            null -> out.append("null"); is String -> quote(value, out); is Boolean -> out.append(value); is Number -> {
                if (value is Double && !value.isFinite() || value is Float && !value.isFinite()) throw AceIDError.configuration("JSON numbers must be finite")
                out.append(value.toString())
            }
            is Map<*, *> -> {
                out.append('{'); var first = true
                for ((key, item) in value) { require(key is String) { "JSON keys must be strings" }; if (!first) out.append(','); first = false; quote(key, out); out.append(':'); write(item, out, depth + 1) }
                out.append('}')
            }
            is Iterable<*> -> { out.append('['); var first = true; for (item in value) { if (!first) out.append(','); first = false; write(item, out, depth + 1) }; out.append(']') }
            is ByteArray -> quote(base64Url(value), out)
            else -> throw AceIDError.configuration("Unsupported JSON value: ${value::class}")
        }
    }
    private fun base64Url(value: ByteArray) = AceIDPkce.base64Url(value)
    private fun quote(value: String, out: StringBuilder) {
        out.append('"'); for (char in value) when (char) {
            '"' -> out.append("\\\""); '\\' -> out.append("\\\\"); '\b' -> out.append("\\b"); '\u000c' -> out.append("\\f"); '\n' -> out.append("\\n"); '\r' -> out.append("\\r"); '\t' -> out.append("\\t")
            else -> if (char.code < 32) out.append("\\u").append(char.code.toString(16).padStart(4, '0')) else out.append(char)
        }; out.append('"')
    }
    private class Parser(private val text: String) {
        private var index = 0
        fun parse(): Any? { val value = value(0); space(); require(index == text.length) { "Invalid JSON trailing content" }; return value }
        private fun space() { while (index < text.length && text[index].isWhitespace()) index++ }
        private fun take(): Char { require(index < text.length) { "Unexpected end of JSON" }; return text[index++] }
        private fun expect(char: Char) { space(); require(take() == char) { "Invalid JSON punctuation" } }
        private fun value(depth: Int): Any? {
            require(depth <= 128) { "JSON nesting is too deep" }; space(); require(index < text.length) { "Unexpected end of JSON" }
            return when (text[index]) {
                '{' -> objectValue(depth + 1); '[' -> arrayValue(depth + 1); '"' -> stringValue(); 't' -> literal("true", true); 'f' -> literal("false", false); 'n' -> literal("null", null); else -> numberValue()
            }
        }
        private fun <T> literal(raw: String, value: T): T { require(text.regionMatches(index, raw, 0, raw.length)) { "Invalid JSON literal" }; index += raw.length; return value }
        private fun objectValue(depth: Int): Map<String, Any?> {
            expect('{'); val result = linkedMapOf<String, Any?>(); space(); if (index < text.length && text[index] == '}') { index++; return result }
            while (true) { space(); require(index < text.length && text[index] == '"') { "JSON key must be a string" }; val key = stringValue(); space(); expect(':'); require(!result.containsKey(key)) { "Duplicate JSON key" }; result[key] = value(depth); space(); when (take()) { '}' -> return result; ',' -> Unit; else -> throw AceIDError.token("Invalid JSON object") } }
        }
        private fun arrayValue(depth: Int): List<Any?> {
            expect('['); val result = mutableListOf<Any?>(); space(); if (index < text.length && text[index] == ']') { index++; return result }
            while (true) { result.add(value(depth)); space(); when (take()) { ']' -> return result; ',' -> Unit; else -> throw AceIDError.token("Invalid JSON array") } }
        }
        private fun stringValue(): String {
            expect('"'); val result = StringBuilder()
            while (index < text.length) { val char = take(); if (char == '"') return result.toString(); if (char == '\\') { when (val escaped = take()) { '"' -> result.append('"'); '\\' -> result.append('\\'); '/' -> result.append('/'); 'b' -> result.append('\b'); 'f' -> result.append('\u000c'); 'n' -> result.append('\n'); 'r' -> result.append('\r'); 't' -> result.append('\t'); 'u' -> { require(index + 4 <= text.length) { "Invalid unicode escape" }; result.append(text.substring(index, index + 4).toInt(16).toChar()); index += 4 }; else -> throw AceIDError.token("Invalid JSON escape") } } else { require(char.code >= 32) { "Control character in JSON" }; result.append(char) } }
            throw AceIDError.token("Unterminated JSON string")
        }
        private fun numberValue(): Number {
            val start = index; if (index < text.length && text[index] == '-') index++; while (index < text.length && text[index].isDigit()) index++; var decimal = false
            if (index < text.length && text[index] == '.') { decimal = true; index++; while (index < text.length && text[index].isDigit()) index++ }
            if (index < text.length && (text[index] == 'e' || text[index] == 'E')) { decimal = true; index++; if (index < text.length && (text[index] == '+' || text[index] == '-')) index++; while (index < text.length && text[index].isDigit()) index++ }
            val raw = text.substring(start, index); return try { if (decimal) raw.toDouble() else raw.toLong() } catch (e: NumberFormatException) { throw AceIDError.token("Invalid JSON number") }
        }
    }
}
