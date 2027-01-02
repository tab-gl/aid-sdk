package cc.acebase.aceid;

/** Successful callback result; navigation remains the host application's responsibility. */
public record AceIdCallbackResult(AceIdSession session, String returnTo) {
  public AceIdUser user() { return session.user(); }
  public AceIdTokens tokens() { return session.tokens(); }
}
