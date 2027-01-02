package cc.acebase.aceid

data class AceIDHttpRequest(
    val method: String,
    val url: String,
    val headers: Map<String, String> = emptyMap(),
    val body: ByteArray = ByteArray(0),
    val timeoutMs: Long = 10_000,
)
data class AceIDHttpResponse(val status: Int, val headers: Map<String, String> = emptyMap(), val body: ByteArray = ByteArray(0)) {
    fun text(): String = body.decodeToString()
    fun header(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, true) }?.value
    @Suppress("UNCHECKED_CAST")
    fun json(): Map<String, Any?> = AceIDJson.parseObject(text())
}
fun interface HttpTransport { fun execute(request: AceIDHttpRequest): AceIDHttpResponse }
expect fun defaultHttpTransport(): HttpTransport

interface AceIDStorage {
    fun get(key: String): String?
    fun set(key: String, value: String)
    fun remove(key: String)
}
class MemoryStorage : AceIDStorage {
    private val values = mutableMapOf<String, String>()
    override fun get(key: String): String? = values[key]
    override fun set(key: String, value: String) { values[key] = value }
    override fun remove(key: String) { values.remove(key) }
}
expect fun fileStorage(path: String): AceIDStorage

class AceIDEventBus {
    private val listeners = mutableMapOf<String, MutableList<(Map<String, Any?>) -> Unit>>()
    fun on(event: String, listener: (Map<String, Any?>) -> Unit): () -> Unit {
        listeners.getOrPut(event) { mutableListOf() }.add(listener)
        return { listeners[event]?.remove(listener) }
    }
    fun emit(event: String, payload: Map<String, Any?> = emptyMap()) {
        listeners[event]?.toList()?.forEach { listener -> try { listener(payload) } catch (_: Exception) { } }
    }
}
class AceIDCancellation {
    private var cancelled = false
    fun cancel() { cancelled = true }
    fun isCancelled(): Boolean = cancelled
    fun throwIfCancelled() { if (cancelled) throw AceIDError.network("Operation cancelled") }
}
