package cc.acebase.aceid;

import java.net.IDN;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Issuer, callback, return-target and resolved-address SSRF hardening. */
public final class Redirect {
  private static final Pattern CONTROL_CHARACTERS = Pattern.compile("[\\x00-\\x1f\\x7f]");
  private static final Pattern UNICODE_DOTS = Pattern.compile("[\\u3002\\uff0e\\uff61]");
  private static final Pattern NUMERIC_IPV4_PART = Pattern.compile("^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$");
  private static final Pattern CANONICAL_OCTET = Pattern.compile("^(?:0|[1-9]\\d{0,2})$");
  private static final Pattern RAW_AUTHORITY = Pattern.compile("^[A-Za-z][A-Za-z0-9+.-]*://([^/?#]+)");

  private Redirect() {}

  public static boolean isLoopbackHost(String host) {
    String value = canonicalHost(host);
    if (value.isEmpty()) return false;
    if (value.equals("localhost") || value.equals("127.0.0.1") || value.equals("::1")) return true;
    IpLiteral ip = parseIp(value);
    if (ip == null) return false;
    if (!ip.ipv6) return (ip.bytes[0] & 0xff) == 127;
    return isIpv6Loopback(ip.bytes);
  }

  /**
   * Reject private, link-local, metadata, multicast and mapped addresses. A
   * direct loopback literal remains available for the explicit development
   * exception; DNS validation separately rejects loopback for public names.
   */
  public static boolean isProhibitedInternalHost(String host) {
    if (host == null || host.isBlank()) return true;
    String value = canonicalHost(host);
    if (value.isEmpty() || value.contains("%") || UNICODE_DOTS.matcher(value).find()) return true;
    if (value.equals("metadata.google.internal") || value.equals("metadata.internal") || value.equals("instance-data")) return true;
    if (!value.contains(":") && hasObfuscatedHostSyntax("https://" + value)) return true;
    IpLiteral ip = parseIp(value);
    if (ip == null) {
      // Fail closed for malformed IP-looking literals, but do not perform DNS
      // resolution while validating configuration or discovery metadata.
      return value.contains(":") || value.matches("(?i)[0-9a-fx.]+");
    }
    if (!ip.ipv6) return isProhibitedIpv4(ip.bytes, true);
    return isProhibitedIpv6(ip.bytes);
  }

  public static void validateResolvedHostAddresses(String hostname, List<String> addresses) {
    if (addresses == null || addresses.isEmpty()) throw AceIdException.configuration("DNS resolution returned no addresses");
    boolean local = isLoopbackHost(hostname);
    for (String address : addresses) {
      if (address == null || address.isBlank()) throw AceIdException.configuration("DNS resolution returned an invalid address");
      IpLiteral ip = parseIp(canonicalHost(address));
      if (ip == null || isProhibitedInternalHost(address) || (!local && isLoopbackHost(address))) {
        throw AceIdException.configuration("Resolved address is prohibited: " + address);
      }
    }
  }

  /** Reject non-canonical IPv4 forms before a URL parser can reinterpret them. */
  public static boolean hasObfuscatedHostSyntax(String rawUrl) {
    String rawHost = rawAuthorityHost(rawUrl);
    if (rawHost == null) return false;
    if (UNICODE_DOTS.matcher(rawHost).find() || rawHost.contains("%")) return true;
    if (rawHost.startsWith("[")) {
      String inner = rawHost.substring(1, rawHost.endsWith("]") ? rawHost.length() - 1 : rawHost.length());
      if (inner.contains("%") || UNICODE_DOTS.matcher(inner).find()) return true;
      if (inner.contains(".")) {
        String embedded = inner.substring(inner.lastIndexOf(':') + 1);
        return parseIpv4(embedded) == null;
      }
      return false;
    }
    String value = rawHost.endsWith(".") ? rawHost.substring(0, rawHost.length() - 1) : rawHost;
    if (value.isEmpty()) return true;
    String[] parts = value.split("\\.", -1);
    if (!NUMERIC_IPV4_PART.matcher(parts[parts.length - 1]).matches()) return false;
    if (parts.length != 4) return true;
    for (String part : parts) {
      if (!CANONICAL_OCTET.matcher(part).matches()) return true;
      try { if (Integer.parseInt(part) > 255) return true; }
      catch (NumberFormatException e) { return true; }
    }
    return false;
  }

  public static String normalizeIssuer(String issuer) {
    if (issuer == null || issuer.isBlank()) throw AceIdException.configuration("issuer is required");
    if (CONTROL_CHARACTERS.matcher(issuer).find()) throw AceIdException.configuration("issuer contains control characters");
    if (hasObfuscatedHostSyntax(issuer)) throw AceIdException.configuration("issuer host is obfuscated");
    try {
      URI uri = URI.create(issuer);
      String host = uri.getHost();
      if (host == null || !uri.isAbsolute() || uri.getUserInfo() != null || uri.getRawQuery() != null || uri.getRawFragment() != null) {
        throw AceIdException.configuration("issuer must be an absolute URL without credentials, query or fragment");
      }
      if (!uri.getScheme().equalsIgnoreCase("https") && !(uri.getScheme().equalsIgnoreCase("http") && isLoopbackHost(host))) {
        throw AceIdException.configuration("issuer must use HTTPS");
      }
      if (isProhibitedInternalHost(host)) throw AceIdException.configuration("issuer host is prohibited");
      String scheme = uri.getScheme().toLowerCase();
      String normalizedHost = IDN.toASCII(stripBrackets(host)).toLowerCase();
      String authority = normalizedHost.contains(":") ? "[" + normalizedHost + "]" : normalizedHost;
      int port = uri.getPort();
      if (port >= 0 && !((scheme.equals("https") && port == 443) || (scheme.equals("http") && port == 80))) authority += ":" + port;
      String path = uri.getRawPath() == null ? "" : uri.getRawPath().replaceAll("/+$", "");
      return scheme + "://" + authority + path;
    } catch (AceIdException e) { throw e; }
    catch (IllegalArgumentException e) { throw AceIdException.configuration("issuer is not a valid URL", e); }
  }

  public static String normalizeReturnTo(String returnTo, String redirectUri, List<String> additionalOrigins) {
    if (returnTo == null) return null;
    if (returnTo.isBlank() || CONTROL_CHARACTERS.matcher(returnTo).find()) throw AceIdException.configuration("returnTo must be a non-empty URL without control characters");
    if (returnTo.startsWith("//") || hasObfuscatedHostSyntax(returnTo)) throw AceIdException.configuration("returnTo is invalid");
    try {
      URI base = URI.create(redirectUri);
      URI target = base.resolve(returnTo);
      String host = target.getHost();
      if (host == null || !target.isAbsolute() || target.getUserInfo() != null || !secureUrl(target) || isProhibitedInternalHost(host)) {
        throw AceIdException.configuration("returnTo must be a secure absolute URL without credentials");
      }
      if (!origin(base).equals(origin(target)) && (additionalOrigins == null || additionalOrigins.stream().noneMatch(item -> origin(URI.create(item)).equals(origin(target))))) {
        throw AceIdException.configuration("returnTo origin is not allowed");
      }
      return target.toString();
    } catch (AceIdException e) { throw e; }
    catch (IllegalArgumentException e) { throw AceIdException.configuration("returnTo is invalid", e); }
  }

  public static void assertCallbackUrl(String callback, String redirectUri, List<String> additionalOrigins) {
    if (callback == null || callback.isBlank() || CONTROL_CHARACTERS.matcher(callback).find() || hasObfuscatedHostSyntax(callback)) {
      throw AceIdException.callback("Callback is not a valid URL");
    }
    try {
      URI uri = URI.create(callback);
      URI registered = URI.create(redirectUri);
      String host = uri.getHost();
      if (host == null || !uri.isAbsolute() || uri.getUserInfo() != null || uri.getRawFragment() != null || !secureUrl(uri)) {
        throw AceIdException.callback("Callback must use HTTPS or loopback HTTP without credentials");
      }
      if (isProhibitedInternalHost(host)) throw AceIdException.callback("Callback host is prohibited");
      if (!origin(uri).equals(origin(registered)) && (additionalOrigins == null || additionalOrigins.stream().noneMatch(item -> origin(URI.create(item)).equals(origin(uri))))) {
        throw AceIdException.callback("Callback origin does not match redirect URI");
      }
      if (!path(uri).equals(path(registered))) throw AceIdException.callback("Callback path does not match redirect URI");
      Map<String, List<String>> query = query(uri.getRawQuery());
      for (String key : List.of("code", "state", "error", "error_description", "iss")) {
        if (query.getOrDefault(key, List.of()).size() > 1) throw AceIdException.callback("Unsafe callback parameter: " + key);
      }
      if (query.keySet().stream().anyMatch(key -> key.equalsIgnoreCase("redirect_uri"))) throw AceIdException.callback("Unsafe callback parameter: redirect_uri");
    } catch (AceIdException e) { throw e; }
    catch (IllegalArgumentException e) { throw AceIdException.callback("Callback is not a valid URL", e); }
  }

  public static Map<String, String> parseCallback(String callback) {
    try {
      Map<String, List<String>> query = query(URI.create(callback).getRawQuery());
      Map<String, String> result = new LinkedHashMap<>();
      for (String key : List.of("code", "state", "error", "error_description", "iss")) {
        var values = query.get(key);
        if (values != null && !values.isEmpty()) result.put(key, values.get(0));
      }
      return result;
    } catch (IllegalArgumentException e) { throw AceIdException.callback("Callback is not a valid URL", e); }
  }

  public static String callbackUrlFromFormPost(String body, String redirectUri) {
    if (body == null || body.getBytes(StandardCharsets.UTF_8).length > 16 * 1024 || CONTROL_CHARACTERS.matcher(body).find()) {
      throw AceIdException.callback("form_post body is too large or contains control characters");
    }
    try {
      List<String[]> incoming = pairs(body);
      if (incoming.size() > 100) throw AceIdException.callback("too many form_post fields");
      for (int i = 0; i < incoming.size(); i++) {
        for (int j = i + 1; j < incoming.size(); j++) {
          if (incoming.get(i)[0].equals(incoming.get(j)[0])) throw AceIdException.callback("Duplicate form_post parameter");
        }
      }
      for (String[] field : incoming) if (field[0].equalsIgnoreCase("redirect_uri")) throw AceIdException.callback("Unsafe form_post parameter");
      URI registered = URI.create(redirectUri);
      List<String[]> existing = pairs(registered.getRawQuery());
      for (String[] field : incoming) {
        for (String[] old : existing) if (old[0].equals(field[0])) throw AceIdException.callback("form_post parameter collides with redirect URI");
      }
      List<String[]> all = new ArrayList<>(existing); all.addAll(incoming);
      StringBuilder query = new StringBuilder();
      for (String[] field : all) {
        if (query.length() > 0) query.append('&');
        query.append(encode(field[0])).append('=').append(encode(field[1]));
      }
      return withRawQuery(registered, query.toString()).toString();
    } catch (AceIdException e) { throw e; }
    catch (IllegalArgumentException e) { throw AceIdException.callback("invalid form_post callback", e); }
  }

  /** Append or replace form fields while preserving the endpoint's raw authority and path. */
  public static String appendQuery(String endpoint, Map<String, String> parameters) {
    try {
      URI uri = URI.create(endpoint);
      if (!uri.isAbsolute() || uri.getRawAuthority() == null) throw AceIdException.configuration("Invalid endpoint URL");
      List<String[]> fields = new ArrayList<>(pairs(uri.getRawQuery()));
      fields.removeIf(field -> parameters.containsKey(field[0]));
      parameters.forEach((key, value) -> fields.add(new String[] { key, value == null ? "" : value }));
      StringBuilder query = new StringBuilder();
      for (String[] field : fields) {
        if (query.length() > 0) query.append('&');
        query.append(encode(field[0])).append('=').append(encode(field[1]));
      }
      return withRawQuery(uri, query.toString()).toString();
    } catch (AceIdException e) { throw e; }
    catch (IllegalArgumentException e) { throw AceIdException.configuration("Invalid endpoint URL", e); }
  }

  private static boolean secureUrl(URI uri) {
    return uri.getScheme() != null && (uri.getScheme().equalsIgnoreCase("https") || uri.getScheme().equalsIgnoreCase("http") && isLoopbackHost(uri.getHost()));
  }

  private static String origin(URI uri) {
    String scheme = uri.getScheme().toLowerCase();
    String host = stripBrackets(uri.getHost()).toLowerCase();
    if (host.contains(":")) host = "[" + host + "]";
    int port = uri.getPort();
    boolean defaultPort = scheme.equals("https") && port == 443 || scheme.equals("http") && port == 80;
    return scheme + "://" + host + (port >= 0 && !defaultPort ? ":" + port : "");
  }

  private static String path(URI uri) {
    String value = uri.getRawPath();
    if (value == null || value.isEmpty()) return "/";
    value = value.replaceAll("/+$", "");
    return value.isEmpty() ? "/" : value;
  }

  private static URI withRawQuery(URI uri, String query) {
    StringBuilder value = new StringBuilder(uri.getScheme()).append("://").append(uri.getRawAuthority())
        .append(uri.getRawPath() == null ? "" : uri.getRawPath());
    if (!query.isEmpty()) value.append('?').append(query);
    if (uri.getRawFragment() != null) value.append('#').append(uri.getRawFragment());
    return URI.create(value.toString());
  }

  private static Map<String, List<String>> query(String raw) {
    Map<String, List<String>> result = new LinkedHashMap<>();
    for (String[] pair : pairs(raw)) result.computeIfAbsent(pair[0], ignored -> new ArrayList<>()).add(pair[1]);
    return result;
  }

  private static List<String[]> pairs(String raw) {
    List<String[]> result = new ArrayList<>();
    if (raw == null || raw.isEmpty()) return result;
    for (String part : raw.split("&", -1)) {
      String[] pieces = part.split("=", 2);
      result.add(new String[] { decode(pieces[0]), pieces.length == 2 ? decode(pieces[1]) : "" });
    }
    return result;
  }

  private static String decode(String value) { return URLDecoder.decode(value, StandardCharsets.UTF_8); }
  private static String encode(String value) { return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20"); }

  private static String rawAuthorityHost(String rawUrl) {
    if (rawUrl == null) return null;
    var matcher = RAW_AUTHORITY.matcher(rawUrl);
    if (!matcher.find()) return null;
    String authority = matcher.group(1);
    int at = authority.lastIndexOf('@');
    if (at >= 0) authority = authority.substring(at + 1);
    if (authority.startsWith("[")) {
      int close = authority.indexOf(']');
      return close >= 0 ? authority.substring(0, close + 1) : authority;
    }
    int colon = authority.indexOf(':');
    return colon >= 0 ? authority.substring(0, colon) : authority;
  }

  private static String canonicalHost(String host) {
    if (host == null) return "";
    String value = stripBrackets(host).toLowerCase();
    while (value.endsWith(".")) value = value.substring(0, value.length() - 1);
    return value;
  }

  private static String stripBrackets(String host) {
    if (host == null) return "";
    return host.startsWith("[") && host.endsWith("]") ? host.substring(1, host.length() - 1) : host;
  }

  private static IpLiteral parseIp(String host) {
    String value = canonicalHost(host);
    if (value.contains(":")) {
      byte[] bytes = parseIpv6(value);
      return bytes == null ? null : new IpLiteral(bytes, true);
    }
    byte[] bytes = parseIpv4(value);
    return bytes == null ? null : new IpLiteral(bytes, false);
  }

  private static byte[] parseIpv4(String host) {
    String[] parts = host.split("\\.", -1);
    if (parts.length != 4) return null;
    byte[] result = new byte[4];
    for (int i = 0; i < 4; i++) {
      if (!CANONICAL_OCTET.matcher(parts[i]).matches()) return null;
      try {
        int value = Integer.parseInt(parts[i]);
        if (value > 255) return null;
        result[i] = (byte) value;
      } catch (NumberFormatException e) { return null; }
    }
    return result;
  }

  private static byte[] parseIpv6(String raw) {
    if (!raw.contains(":") || raw.contains("%")) return null;
    String[] halves = raw.split("::", -1);
    if (halves.length > 2) return null;
    List<Integer> left = parseIpv6Side(halves[0]);
    if (left == null) return null;
    List<Integer> right = halves.length == 2 ? parseIpv6Side(halves[1]) : List.of();
    if (right == null) return null;
    if (halves.length == 1 && left.size() != 8 || halves.length == 2 && left.size() + right.size() >= 8) return null;
    List<Integer> words = new ArrayList<>(left);
    if (halves.length == 2) for (int i = left.size() + right.size(); i < 8; i++) words.add(0);
    words.addAll(right);
    if (words.size() != 8) return null;
    byte[] result = new byte[16];
    for (int i = 0; i < 8; i++) {
      int word = words.get(i);
      result[i * 2] = (byte) (word >>> 8); result[i * 2 + 1] = (byte) word;
    }
    return result;
  }

  private static List<Integer> parseIpv6Side(String side) {
    if (side.isEmpty()) return new ArrayList<>();
    String[] tokens = side.split(":", -1);
    List<Integer> result = new ArrayList<>();
    for (int i = 0; i < tokens.length; i++) {
      String token = tokens[i];
      if (token.contains(".")) {
        if (i != tokens.length - 1) return null;
        byte[] ipv4 = parseIpv4(token);
        if (ipv4 == null) return null;
        result.add((ipv4[0] & 0xff) << 8 | ipv4[1] & 0xff);
        result.add((ipv4[2] & 0xff) << 8 | ipv4[3] & 0xff);
      } else {
        if (!token.matches("[0-9a-fA-F]{1,4}")) return null;
        result.add(Integer.parseInt(token, 16));
      }
    }
    return result;
  }

  private static boolean isProhibitedIpv4(byte[] ip, boolean allowLoopback) {
    int a = ip[0] & 0xff, b = ip[1] & 0xff, c = ip[2] & 0xff;
    if (!allowLoopback && a == 127) return true;
    if (a == 0 || a == 10 || a >= 224) return true;
    if (a == 169 && b == 254 || a == 100 && b >= 64 && b <= 127) return true;
    if (a == 172 && b >= 16 && b <= 31 || a == 192 && b == 168) return true;
    if (a == 192 && b == 0 && (c == 0 || c == 2) || a == 198 && (b == 18 || b == 19 || b == 51 && c == 100)) return true;
    return a == 203 && b == 0 && c == 113;
  }

  private static boolean isProhibitedIpv6(byte[] ip) {
    if (isIpv6Loopback(ip)) return false;
    boolean unspecified = true;
    for (byte value : ip) if (value != 0) { unspecified = false; break; }
    if (unspecified) return true;
    if (ipv4Mapped(ip) != null) return isProhibitedIpv4(ipv4Mapped(ip), false);
    if (isNat64(ip)) return isProhibitedIpv4(lastIpv4(ip), false);
    // Also reject deprecated IPv4-compatible forms with a private/loopback tail.
    boolean compatible = true;
    for (int i = 0; i < 12; i++) if (ip[i] != 0) { compatible = false; break; }
    if (compatible) return isProhibitedIpv4(lastIpv4(ip), false);
    int first = (ip[0] & 0xff) << 8 | ip[1] & 0xff;
    if ((first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80 || (first & 0xffc0) == 0xfec0 || (first & 0xff00) == 0xff00) return true;
    return false;
  }

  private static boolean isIpv6Loopback(byte[] ip) {
    for (int i = 0; i < 15; i++) if (ip[i] != 0) return false;
    return ip[15] == 1;
  }

  private static boolean isNat64(byte[] ip) {
    return (ip[0] & 0xff) == 0 && (ip[1] & 0xff) == 0x64 && (ip[2] & 0xff) == 0xff && (ip[3] & 0xff) == 0x9b &&
        java.util.Arrays.equals(java.util.Arrays.copyOfRange(ip, 4, 12), new byte[8]);
  }

  private static byte[] ipv4Mapped(byte[] ip) {
    for (int i = 0; i < 10; i++) if (ip[i] != 0) return null;
    return (ip[10] & 0xff) == 0xff && (ip[11] & 0xff) == 0xff ? lastIpv4(ip) : null;
  }

  private static byte[] lastIpv4(byte[] ip) { return java.util.Arrays.copyOfRange(ip, 12, 16); }

  private record IpLiteral(byte[] bytes, boolean ipv6) {}
}
