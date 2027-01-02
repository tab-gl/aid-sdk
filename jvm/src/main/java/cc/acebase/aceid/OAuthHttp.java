package cc.acebase.aceid;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

final class OAuthHttp {
  private OAuthHttp() {}
  static HttpTransport.HttpResponse request(AceIdConfig config, String method, String endpoint, Map<String, String> headers, byte[] body) {
    try {
      var response = config.httpTransport.execute(new HttpTransport.HttpRequest(method, URI.create(endpoint), headers, body, Duration.ofMillis(config.requestTimeoutMs)));
      if (response.body().length > 1024 * 1024) throw AceIdException.network("Response exceeds byte limit", null);
      return response;
    } catch (AceIdException e) { throw e; }
    catch (Exception e) { throw AceIdException.network("HTTP request failed", e); }
  }
  static Map<String, Object> jsonResponse(HttpTransport.HttpResponse response, String operation) {
    if (response.status() < 200 || response.status() >= 300) {
      String message;
      try {
        Map<String, Object> error = response.json(); Object description = error.get("error_description"); Object code = error.get("error");
        message = (description instanceof String s ? s : code instanceof String s ? s : "HTTP " + response.status());
      } catch (RuntimeException e) { message = "HTTP " + response.status(); }
      throw new AceIdException("REQUEST_ERROR: " + message, message);
    }
    try { return response.json(); } catch (RuntimeException e) { throw AceIdException.token(operation + " returned an invalid JSON object"); }
  }
  static byte[] form(Map<String, String> parameters) {
    List<String> fields = new ArrayList<>();
    parameters.forEach((key, value) -> fields.add(java.net.URLEncoder.encode(key, StandardCharsets.UTF_8) + "=" + java.net.URLEncoder.encode(value == null ? "" : value, StandardCharsets.UTF_8)));
    return String.join("&", fields).getBytes(StandardCharsets.UTF_8);
  }
  static Map<String, String> oauthHeaders(AceIdConfig config, String proof) {
    Map<String, String> headers = new LinkedHashMap<>(); headers.put("Accept", "application/json"); headers.put("Cache-Control", "no-store");
    if (proof != null) headers.put("DPoP", proof); return headers;
  }
  static final class DiscoveryCache {
    private final AceIdConfig config; private final Map<String, Entry> entries = new ConcurrentHashMap<>();
    DiscoveryCache(AceIdConfig config) { this.config = config; }
    DiscoveryDocument get(String issuer) {
      issuer = Redirect.normalizeIssuer(issuer); long now = System.currentTimeMillis(); Entry entry = entries.get(issuer);
      if (entry != null && entry.expiresAt > now && !entry.loading) return entry.document;
      synchronized (entry == null ? this : entry) {
        entry = entries.get(issuer); if (entry != null && entry.expiresAt > now) return entry.document;
        if (entry != null && entry.loading) {
          try { while (entry.loading) entry.wait(100); } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw AceIdException.network("Interrupted", e); }
          entry = entries.get(issuer); if (entry != null && entry.expiresAt > now) return entry.document;
        }
        Entry loading = new Entry(); loading.loading = true; entries.put(issuer, loading);
        try {
          HttpTransport.HttpResponse response = request(config, "GET", issuer + "/.well-known/openid-configuration", Map.of("Accept", "application/json"), new byte[0]);
          Map<String, Object> document = jsonResponse(response, "discovery"); DiscoveryDocument parsed = DiscoveryDocument.parse(document, issuer);
          long ttl = cacheMaxAge(response.header("Cache-Control")); if (ttl < 0) ttl = 300; if (response.header("Cache-Control") != null && response.header("Cache-Control").toLowerCase().contains("no-store")) ttl = 0;
          loading.document = parsed; loading.loading = false; loading.expiresAt = System.currentTimeMillis() + ttl * 1000; entries.put(issuer, loading); return parsed;
        } catch (RuntimeException e) { entries.remove(issuer, loading); loading.loading = false; throw e; }
        finally { synchronized (loading) { loading.notifyAll(); } }
      }
    }
    public void clear() { entries.clear(); }
    private static long cacheMaxAge(String header) {
      if (header == null) return 300;
      for (String part : header.split(",")) { String value = part.trim(); if (value.startsWith("max-age=")) { try { return Long.parseLong(value.substring(8)); } catch (NumberFormatException ignored) {} } }
      return 300;
    }
    private static final class Entry { volatile DiscoveryDocument document; volatile long expiresAt; volatile boolean loading; }
  }
}
