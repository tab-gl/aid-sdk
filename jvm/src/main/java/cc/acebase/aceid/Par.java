package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

/** RFC 9126 pushed authorization requests with bounded, hinted retries. */
public final class Par {
  private static final long MAX_RETRY_DELAY_MS = 2_000;
  private Par() {}

  @FunctionalInterface public interface FormSender {
    HttpTransport.HttpResponse send(String endpoint, Map<String, String> form) throws Exception;
  }
  @FunctionalInterface public interface Sleeper { void sleep(long milliseconds) throws Exception; }

  /** Standalone entry point; the client overload below retains its own DPoP key state. */
  public static String request(AceIdConfig config, String endpoint, String authorizationEndpoint, Map<String, String> parameters) {
    AceIdClient client = new AceIdClient(config);
    return request(config, endpoint, authorizationEndpoint, parameters, client::postFormResponse, Par::sleep);
  }

  public static String request(
      AceIdConfig config, String endpoint, String authorizationEndpoint, Map<String, String> parameters,
      FormSender sender, Sleeper sleeper
  ) {
    try {
      Map<String, String> form = new LinkedHashMap<>(parameters);
      form.put("client_id", config.clientId);
      HttpTransport.HttpResponse response = sender.send(endpoint, form);
      int retries = 0;
      while ((response.status() == 429 || response.status() == 503) && retries < config.maxRetries) {
        Long retryAfter = HttpPolicy.parseRetryAfterMs(response.header("Retry-After"), System.currentTimeMillis());
        if (retryAfter == null) break;
        sleeper.sleep(delayMs(retryAfter));
        response = sender.send(endpoint, form);
        retries++;
      }
      if (response.status() < 200 || response.status() >= 300) {
        throw AceIdException.token("Pushed authorization request failed: HTTP " + response.status());
      }
      Map<String, Object> payload;
      try { payload = response.json(); }
      catch (Exception e) { throw AceIdException.token("Invalid PAR response", e); }
      String requestUri = ModelSupport.string(payload, "request_uri");
      if (requestUri == null) throw AceIdException.token("PAR response is missing request_uri");
      return Redirect.appendQuery(authorizationEndpoint, Map.of("client_id", config.clientId, "request_uri", requestUri));
    } catch (AceIdException e) { throw e; }
    catch (Exception e) { throw AceIdException.network("Pushed authorization request failed", e); }
  }

  private static long delayMs(long retryAfterMs) {
    long capped = Math.min(retryAfterMs, MAX_RETRY_DELAY_MS);
    if (capped == 0) return 0;
    double jitter = 0.5 + ThreadLocalRandom.current().nextDouble() * 0.5;
    return Math.max(1, Math.round(capped * jitter));
  }

  public static void sleep(long milliseconds) throws Exception {
    if (milliseconds <= 0) return;
    try { Thread.sleep(milliseconds); }
    catch (InterruptedException e) { Thread.currentThread().interrupt(); throw e; }
  }
}
