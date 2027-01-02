package cc.acebase.aceid;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * HTTP transport that validates every resolved address and connects to that
 * exact address while retaining the original TLS SNI and HTTP Host header.
 * This avoids the discovery check-then-connect DNS rebinding window.
 */
public final class PinnedHttpTransport implements HttpTransport {
  private final int maxResponseBytes;
  public PinnedHttpTransport() { this(1024 * 1024); }
  public PinnedHttpTransport(int maxResponseBytes) { if (maxResponseBytes < 1024) throw AceIdException.configuration("maxResponseBytes must be at least 1024"); this.maxResponseBytes = maxResponseBytes; }

  @Override public HttpResponse execute(HttpRequest request) throws Exception {
    URI uri = request.uri(); String scheme = uri.getScheme(); if (!scheme.equalsIgnoreCase("https") && !scheme.equalsIgnoreCase("http")) throw AceIdException.configuration("Pinned transport supports HTTP and HTTPS");
    String host = uri.getHost(); if (host == null) throw AceIdException.configuration("URL host is required"); int port = uri.getPort() >= 0 ? uri.getPort() : scheme.equalsIgnoreCase("https") ? 443 : 80;
    List<InetAddress> addresses = List.of(InetAddress.getAllByName(host)); List<String> textual = new ArrayList<>(); for (InetAddress address : addresses) textual.add(address.getHostAddress()); Redirect.validateResolvedHostAddresses(host, textual);
    try (Socket socket = openSocket(scheme, host, port, addresses.get(0))) {
      socket.setSoTimeout(request.timeout().toMillis() >= Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) request.timeout().toMillis());
      String path = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath(); if (uri.getRawQuery() != null) path += "?" + uri.getRawQuery();
      String hostHeader = host.contains(":") ? "[" + host + "]" : host; if (!((scheme.equalsIgnoreCase("https") && port == 443) || (scheme.equalsIgnoreCase("http") && port == 80))) hostHeader += ":" + port;
      StringBuilder head = new StringBuilder(request.method()).append(' ').append(path).append(" HTTP/1.1\r\nHost: ").append(hostHeader).append("\r\nConnection: close\r\n");
      if (request.body().length > 0 && request.header("Content-Length") == null) head.append("Content-Length: ").append(request.body().length).append("\r\n");
      request.headers().forEach((key, value) -> { if (!key.equalsIgnoreCase("Host") && !key.equalsIgnoreCase("Connection")) head.append(key).append(": ").append(value).append("\r\n"); });
      head.append("\r\n"); OutputStream output = socket.getOutputStream(); output.write(head.toString().getBytes(StandardCharsets.ISO_8859_1)); output.write(request.body()); output.flush();
      byte[] response = readBounded(socket.getInputStream(), maxResponseBytes); return parseResponse(response);
    }
  }
  private Socket openSocket(String scheme, String host, int port, InetAddress address) throws IOException {
    Socket plain = new Socket(); plain.connect(new InetSocketAddress(address, port), 10_000);
    if (scheme.equalsIgnoreCase("http")) return plain;
    try {
      SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(plain, host, port, true);
      SSLParameters parameters = ssl.getSSLParameters(); parameters.setEndpointIdentificationAlgorithm("HTTPS"); if (!isIpAddress(host)) parameters.setServerNames(List.of(new SNIHostName(host))); ssl.setSSLParameters(parameters); ssl.startHandshake(); return ssl;
    } catch (IOException | RuntimeException e) { try { plain.close(); } catch (IOException ignored) {} throw e; }
  }
  private static boolean isIpAddress(String host) { return host.matches("[0-9.]+") || host.contains(":"); }
  private static byte[] readBounded(InputStream input, int limit) throws IOException {
    ByteArrayOutputStream output = new ByteArrayOutputStream(); byte[] buffer = new byte[8192]; int total = 0; int count;
    while ((count = input.read(buffer)) >= 0) { total += count; if (total > limit) throw new IOException("Response body exceeds the " + limit + "-byte limit"); output.write(buffer, 0, count); }
    return output.toByteArray();
  }
  private static HttpResponse parseResponse(byte[] raw) throws IOException {
    int headerEnd = indexOf(raw, "\r\n\r\n".getBytes(StandardCharsets.ISO_8859_1)); if (headerEnd < 0) throw new IOException("Invalid HTTP response");
    String head = new String(raw, 0, headerEnd, StandardCharsets.ISO_8859_1); String[] lines = head.split("\\r\\n"); String[] status = lines[0].split(" ", 3); if (status.length < 2) throw new IOException("Invalid HTTP status"); int code; try { code = Integer.parseInt(status[1]); } catch (NumberFormatException e) { throw new IOException("Invalid HTTP status"); }
    Map<String, String> headers = new LinkedHashMap<>(); for (int i = 1; i < lines.length; i++) { int colon = lines[i].indexOf(':'); if (colon > 0) headers.put(lines[i].substring(0, colon).trim(), lines[i].substring(colon + 1).trim()); }
    byte[] body = java.util.Arrays.copyOfRange(raw, headerEnd + 4, raw.length); if (headers.entrySet().stream().anyMatch(entry -> entry.getKey().equalsIgnoreCase("Transfer-Encoding") && entry.getValue().toLowerCase().contains("chunked"))) body = decodeChunks(body);
    return new HttpResponse(code, headers, body);
  }
  private static int indexOf(byte[] source, byte[] target) { outer: for (int i = 0; i <= source.length - target.length; i++) { for (int j = 0; j < target.length; j++) if (source[i + j] != target[j]) continue outer; return i; } return -1; }
  private static byte[] decodeChunks(byte[] input) throws IOException {
    ByteArrayOutputStream output = new ByteArrayOutputStream(); int offset = 0;
    while (true) { int end = indexOf(java.util.Arrays.copyOfRange(input, offset, input.length), "\r\n".getBytes(StandardCharsets.ISO_8859_1)); if (end < 0) throw new IOException("Invalid chunked response"); String sizeText = new String(input, offset, end, StandardCharsets.US_ASCII).split(";", 2)[0]; int size; try { size = Integer.parseInt(sizeText.trim(), 16); } catch (NumberFormatException e) { throw new IOException("Invalid chunk size"); } offset += end + 2; if (size == 0) return output.toByteArray(); if (offset + size + 2 > input.length) throw new IOException("Truncated chunk"); output.write(input, offset, size); offset += size + 2; }
  }
}
