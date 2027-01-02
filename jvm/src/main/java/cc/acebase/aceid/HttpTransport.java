package cc.acebase.aceid;

import java.net.URI;
import java.time.Duration;
import java.util.Map;

/** Injectable HTTP boundary used by every Ace ID client and test transport. */
@FunctionalInterface
public interface HttpTransport {
  HttpResponse execute(HttpRequest request) throws Exception;

  record HttpRequest(String method, URI uri, Map<String, String> headers, byte[] body, Duration timeout) {
    public HttpRequest {
      if (method == null || uri == null || timeout == null) throw new NullPointerException("method, uri and timeout are required");
      headers = Map.copyOf(headers == null ? Map.of() : headers);
      body = body == null ? new byte[0] : body.clone();
    }
    public String header(String name) {
      for (var entry : headers.entrySet()) if (entry.getKey().equalsIgnoreCase(name)) return entry.getValue();
      return null;
    }
  }

  record HttpResponse(int status, Map<String, String> headers, byte[] body) {
    public HttpResponse {
      headers = Map.copyOf(headers == null ? Map.of() : headers);
      body = body == null ? new byte[0] : body.clone();
    }
    public String text() { return new String(body, java.nio.charset.StandardCharsets.UTF_8); }
    public String header(String name) {
      for (var entry : headers.entrySet()) if (entry.getKey().equalsIgnoreCase(name)) return entry.getValue();
      return null;
    }
    @SuppressWarnings("unchecked")
    public Map<String, Object> json() {
      Object value = Json.parse(text());
      if (!(value instanceof Map)) throw AceIdException.token("HTTP response must be a JSON object");
      return (Map<String, Object>) value;
    }
  }
}
