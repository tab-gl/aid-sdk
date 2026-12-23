package tab.aid.sdk

import androidx.annotation.RequiresApi
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import java.io.Closeable
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Receives the outcome of one asynchronous SDK operation.
 *
 * Exactly one of the two methods is called, exactly once, on the client's
 * callback executor: the main thread unless [AceID.Builder.callbackExecutor]
 * says otherwise. Both methods are abstract on purpose, so that a caller cannot
 * drop failures by accident.
 */
interface AidResultCallback<in T> {
    /** The operation succeeded. [result] is null only where the operation documents it. */
    fun onSuccess(result: T)

    /** The operation failed, usually with an [AidException] subclass. */
    fun onError(error: Throwable)
}

/**
 * Work that needs a valid access token.
 *
 * Runs on a background thread, so blocking HTTP calls are allowed.
 */
fun interface AidTokenFunction<out T> {
    @Throws(Exception::class)
    fun apply(accessToken: String): T
}

/**
 * Observes authentication state without `StateFlow`.
 *
 * Methods run on the client's callback executor. The current value is delivered
 * first, then every change. Rapid changes may be conflated to the latest one.
 */
fun interface AidSessionObserver {
    fun onState(state: AidSessionState)

    /** The current account, or null when nobody is signed in. */
    fun onAccount(account: AidUser?) {}
}

/** Observes only the signed-in account. Same delivery rules as [AidSessionObserver]. */
fun interface AidAccountObserver {
    /** The current account, or null when nobody is signed in. */
    fun onAccount(account: AidUser?)
}

/**
 * Receives SDK diagnostics.
 *
 * Events carry an operation name and an exception class name, never a message,
 * URL, token or claim, so a sink can forward them to a log service unfiltered.
 * May be called from any thread.
 */
fun interface AidEventLogger {
    fun onEvent(event: String, errorType: String?)
}

/**
 * Bridges suspend functions and flows to callbacks, futures and observers.
 *
 * The SDK owns [scope]; it is never handed to a caller.
 */
internal class AidJavaBridge(
    private val scope: CoroutineScope,
    private val executor: () -> Executor,
    private val logger: () -> AidEventLogger?,
) {
    fun <T> callback(operation: String, callback: AidResultCallback<T>, block: suspend () -> T) {
        scope.launch {
            val outcome = runCatching { block() }
            outcome.exceptionOrNull()?.let { log("$operation.failed", it) }
            // The callback is invoked outside runCatching: an exception thrown by
            // onSuccess belongs to the application and must not trigger onError.
            dispatch(operation) { outcome.fold(callback::onSuccess, callback::onError) }
        }
    }

    @RequiresApi(24)
    fun <T> future(operation: String, block: suspend () -> T): CompletableFuture<T> {
        val future = CompletableFuture<T>()
        val job = scope.launch {
            try {
                future.complete(block())
            } catch (error: Throwable) {
                log("$operation.failed", error)
                future.completeExceptionally(error)
            }
        }
        future.whenComplete { _, _ -> if (future.isCancelled) job.cancel() }
        return future
    }

    fun observe(vararg sources: Source<*>): Closeable {
        val closed = AtomicBoolean(false)
        val jobs: List<Job> = sources.map { source -> source.start(this, closed) }
        return Closeable {
            closed.set(true)
            jobs.forEach(Job::cancel)
        }
    }

    /** One flow and the observer method that receives its values. */
    class Source<T>(private val flow: Flow<T>, private val deliver: (T) -> Unit) {
        fun start(bridge: AidJavaBridge, closed: AtomicBoolean): Job = bridge.scope.launch {
            flow.collect { value ->
                // Re-check on the executor: close() may run between posting and delivery.
                bridge.dispatch("observe") { if (!closed.get()) deliver(value) }
            }
        }
    }

    fun dispatch(operation: String, block: () -> Unit) {
        try {
            executor().execute(block)
        } catch (error: RejectedExecutionException) {
            // The application shut its executor down. There is nowhere left to
            // deliver the result, and rethrowing would crash the process.
            log("$operation.undeliverable", error)
        }
    }

    fun log(event: String, error: Throwable?) {
        logger()?.onEvent(event, error?.javaClass?.simpleName)
    }
}
