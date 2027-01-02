package cc.acebase.aceid;

import java.util.LinkedHashMap;
import java.util.Map;

/** Decorates requests with Bearer or DPoP authorization and a fresh DPoP proof. */
public final class AuthorizedHttpTransport implements HttpTransport {
  private final HttpTransport delegate; private final Dpop.KeySupplier keys; private final Dpop.NonceCache nonces;
  public AuthorizedHttpTransport(HttpTransport delegate, Dpop.KeySupplier keys, Dpop.NonceCache nonces) { this.delegate = delegate; this.keys = keys; this.nonces = nonces; }
  @Override public HttpResponse execute(HttpRequest request) throws Exception {
    String authorization = request.header("Authorization"); if (authorization == null) throw AceIdException.configuration("Authorization header is required");
    String[] parts = authorization.split(" ", 2); if (parts.length != 2) throw AceIdException.configuration("Invalid Authorization header");
    Map<String, String> headers = new LinkedHashMap<>(request.headers());
    if (parts[0].equalsIgnoreCase("DPoP")) headers.put("DPoP", Dpop.proof(keys.get(), request.method(), request.uri().toString(), nonces.get(request.uri().toString())));
    return delegate.execute(new HttpRequest(request.method(), request.uri(), headers, request.body(), request.timeout()));
  }
}
