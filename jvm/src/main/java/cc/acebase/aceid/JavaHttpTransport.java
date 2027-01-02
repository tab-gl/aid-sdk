package cc.acebase.aceid;

import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** JDK HttpClient transport; redirects are deliberately disabled for OIDC endpoints. */
public final class JavaHttpTransport implements HttpTransport {
  private final HttpClient client;
  private final int maxResponseBytes;

  public JavaHttpTransport() { this(1024 * 1024); }
  public JavaHttpTransport(int maxResponseBytes) {
    if (maxResponseBytes < 1) throw AceIdException.configuration("maxResponseBytes must be positive");
    this.maxResponseBytes = maxResponseBytes;
    this.client = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();
  }

  @Override
  public HttpResponse execute(HttpTransport.HttpRequest request) throws Exception {
    var builder = java.net.http.HttpRequest.newBuilder(request.uri())
        .timeout(request.timeout())
        .header("Cache-Control", "no-store");
    request.headers().forEach(builder::header);
    byte[] body = request.body();
    builder.method(request.method(), body.length == 0 ? BodyPublishers.noBody() : BodyPublishers.ofByteArray(body));
    var response = client.send(builder.build(), BodyHandlers.ofByteArray());
    if (response.body().length > maxResponseBytes) throw new java.io.IOException("Response body exceeds the " + maxResponseBytes + "-byte limit");
    Map<String, String> headers = new LinkedHashMap<>();
    response.headers().map().forEach((key, values) -> headers.put(key, String.join(", ", values)));
    return new HttpResponse(response.statusCode(), headers, response.body());
  }
}
