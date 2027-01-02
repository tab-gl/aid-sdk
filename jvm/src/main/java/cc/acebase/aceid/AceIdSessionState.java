package cc.acebase.aceid;

/** Observable session lifecycle state. */
public record AceIdSessionState(String status, AceIdSession session, Throwable error) {
  public AceIdSessionState(String status) { this(status, null, null); }
}
