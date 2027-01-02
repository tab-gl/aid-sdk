package cc.acebase.aceid;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.regex.Pattern;

/** Shared retryable-status and RFC 7231 Retry-After parsing rules. */
public final class HttpPolicy {
  private static final Pattern DELTA_SECONDS = Pattern.compile("\\d+(?:\\.\\d+)?");
  private HttpPolicy() {}

  public static boolean isRetryableStatus(int status) {
    return status == 408 || status == 425 || status == 429 ||
        status >= 500 && status <= 599 && status != 501 && status != 505;
  }

  /** Returns milliseconds, or null for a missing, negative or malformed value. */
  public static Long parseRetryAfterMs(String raw, long nowMs) {
    if (raw == null) return null;
    String value = raw.trim();
    if (value.isEmpty()) return null;
    if (DELTA_SECONDS.matcher(value).matches()) {
      try {
        return new BigDecimal(value).multiply(BigDecimal.valueOf(1000)).setScale(0, RoundingMode.HALF_UP).longValueExact();
      } catch (ArithmeticException | NumberFormatException ignored) { return null; }
    }
    if (!value.matches(".*[A-Za-z].*")) return null;
    try {
      long dateMs = ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
      if (dateMs <= nowMs) return 0L;
      return Math.subtractExact(dateMs, nowMs);
    } catch (RuntimeException ignored) { return null; }
  }
}
