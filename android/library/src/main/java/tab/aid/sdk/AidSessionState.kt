package tab.aid.sdk

/**
 * Observable authentication state.
 *
 * `Unauthenticated` means "no session"; `Expired` means "a session exists but its
 * access token is stale"; `RefreshFailed` means "a session exists, the SDK tried
 * to extend it, and the attempt failed". Applications usually answer the first
 * three differently — a login screen, a silent refresh, and a "please sign in
 * again" prompt — so they are distinct states rather than one nullable session.
 */
sealed interface AidSessionState {
    /** Discriminator for callers that cannot use `when`, such as a Java `switch`. */
    val status: AidSessionStatus
        get() = when (this) {
            is Unauthenticated -> AidSessionStatus.UNAUTHENTICATED
            is Authenticated -> AidSessionStatus.AUTHENTICATED
            is Expired -> AidSessionStatus.EXPIRED
            is RefreshFailed -> AidSessionStatus.REFRESH_FAILED
        }

    /** Whether this state carries a usable session. */
    val isAuthenticated: Boolean get() = this is Authenticated

    /** The account, or null unless the state is [Authenticated]. */
    val accountOrNull: AidUser? get() = (this as? Authenticated)?.account

    /** The refresh failure, or null unless the state is [RefreshFailed]. */
    val errorOrNull: Throwable? get() = (this as? RefreshFailed)?.error

    /** No session is stored. */
    data object Unauthenticated : AidSessionState

    /** A session exists and its access token is usable. */
    data class Authenticated(val account: AidUser) : AidSessionState

    /** A session exists but its access token is expired; refresh is required. */
    data object Expired : AidSessionState

    /**
     * A refresh was attempted and failed.
     *
     * The stored session is not discarded unless the provider rejected the
     * refresh token (`invalid_grant`), in which case the SDK moves to
     * [Unauthenticated] instead.
     */
    data class RefreshFailed(val error: Throwable) : AidSessionState

    /** Factories, mainly for Java tests and previews. */
    companion object {
        @JvmStatic
        fun unauthenticated(): AidSessionState = Unauthenticated

        @JvmStatic
        fun authenticated(account: AidUser): AidSessionState = Authenticated(account)

        @JvmStatic
        fun expired(): AidSessionState = Expired

        @JvmStatic
        fun refreshFailed(error: Throwable): AidSessionState = RefreshFailed(error)
    }
}

/** The kind of an [AidSessionState]. */
enum class AidSessionStatus {
    UNAUTHENTICATED,
    AUTHENTICATED,
    EXPIRED,
    REFRESH_FAILED,
}
