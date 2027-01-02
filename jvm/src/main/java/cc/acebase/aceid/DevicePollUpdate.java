package cc.acebase.aceid;

/** A device-polling state transition. */
public record DevicePollUpdate(String status, double intervalSeconds, long expiresAt) {
  public static final String PENDING = "Pending", SLOW_DOWN = "SlowDown", APPROVED = "ApprovedOnPhone";
}
