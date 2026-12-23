package tab.aid.sdk

/** Lets the Java tests publish a state that would otherwise need a full sign-in. */
object AceIDTestHooks {
    @JvmStatic
    fun publish(client: AceID, state: AidSessionState) = client.publishState(state, state.accountOrNull)
}
