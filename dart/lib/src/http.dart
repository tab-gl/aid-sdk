/// Bounded HTTP with safe retries, and the default pinned transport.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io' hide HttpResponse;
import 'dart:math';
import 'dart:typed_data';

import 'errors.dart';
import 'internal/encoding.dart';
import 'internal/host_policy.dart';
import 'internal/url.dart';
import 'redirect.dart';

const defaultMaxResponseBytes = 512 * 1024;
const maxTokenResponseBytes = 1024 * 1024;

/// The SDK configures durations in seconds, as every Ace ID SDK does.
Duration secondsToDuration(num seconds) =>
    Duration(milliseconds: (seconds * 1000).round());

final _deltaSeconds = RegExp(r'^\d+(?:\.\d+)?$');
final _imfFixdate = RegExp(
    r'^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$');

final class HttpResponse {
  HttpResponse(this.status,
      {Map<String, String> headers = const {}, List<int> body = const []})
      : headers = {
          for (final MapEntry(:key, :value) in headers.entries)
            key.toLowerCase(): value
        },
        body = Uint8List.fromList(body);

  final int status;

  /// Keyed by lower-case name.
  final Map<String, String> headers;
  final Uint8List body;

  bool get isSuccess => status >= 200 && status < 300;

  String? header(String name) => headers[name.toLowerCase()];

  String get text => utf8.decode(body, allowMalformed: true);

  /// The body as a JSON object. Throws [FormatException] on anything else.
  Map<String, Object?> jsonObject() {
    try {
      return decodeJsonObject(utf8.decode(body));
    } on FormatException {
      // The parser error quotes the body, which may contain tokens.
      throw const FormatException('Response body is not a JSON object');
    }
  }
}

final class AidHttpRequest {
  const AidHttpRequest(
    this.method,
    this.url, {
    this.headers = const {},
    this.body,
    this.timeout = const Duration(seconds: 10),
    this.maxBytes = defaultMaxResponseBytes,
  });

  final String method;
  final String url;
  final Map<String, String> headers;
  final String? body;

  /// Covers the whole exchange, including name resolution and the body.
  final Duration timeout;
  final int maxBytes;
}

/// Sends one HTTP request.
///
/// An implementation must return 3xx responses instead of following them, stop
/// reading after `maxBytes` with a [ResponseSizeException], and check the
/// resolved addresses with `validateResolvedHostAddresses`.
abstract interface class AidHttpTransport {
  Future<HttpResponse> send(AidHttpRequest request);
}

final class ResponseSizeException implements Exception {
  const ResponseSizeException(this.maxBytes);

  final int maxBytes;

  @override
  String toString() => 'Response body exceeds the $maxBytes-byte limit';
}

final class RedirectNotAllowedException implements Exception {
  const RedirectNotAllowedException(this.status);

  final int status;

  @override
  String toString() =>
      'Unexpected HTTP redirect ($status); redirects are disabled for SSRF protection';
}

final class RetryPolicy {
  const RetryPolicy({
    this.maxRetries = 2,
    this.baseDelayMs = 200,
    this.maxDelayMs = 2000,
    this.jitter = true,
  });

  static const none = RetryPolicy(maxRetries: 0);
  static final _random = Random();

  final int maxRetries;
  final int baseDelayMs;
  final int maxDelayMs;
  final bool jitter;

  /// Delay before the retry that follows attempt number [attempt] (0-based).
  int backoffMs(int attempt) {
    final delay = min(baseDelayMs * pow(2, attempt), maxDelayMs);
    return (jitter ? delay * (0.5 + _random.nextDouble() / 2) : delay).toInt();
  }
}

bool isRetryableStatus(int status) =>
    status == 408 ||
    status == 425 ||
    status == 429 ||
    (status >= 500 && status <= 599 && status != 501 && status != 505);

/// Parse a Retry-After header: delta-seconds or an HTTP date.
///
/// Returns milliseconds, or null when the header is absent or malformed.
/// [nowMs] is epoch milliseconds, the current time by default.
int? parseRetryAfterMs(String? raw, {int? nowMs}) {
  final value = raw?.trim() ?? '';
  if (_deltaSeconds.hasMatch(value)) {
    final ms = double.parse(value) * 1000;
    // Larger values are not exact integers on every platform, nor plausible.
    return ms <= 9007199254740991 ? ms.round() : null;
  }
  // HttpDate also accepts obsolete formats, which RFC 9110 servers never send.
  if (!_imfFixdate.hasMatch(value)) {
    return null;
  }
  try {
    final date = HttpDate.parse(value);
    if (HttpDate.format(date) != value) {
      return null; // An impossible date, such as 31 February.
    }
    return max(
        0,
        date.millisecondsSinceEpoch -
            (nowMs ?? DateTime.now().millisecondsSinceEpoch));
  } on HttpException {
    return null;
  }
}

/// Send a request, retrying transient failures as the policy allows.
Future<HttpResponse> requestWithRetry(
  AidHttpTransport transport,
  AidHttpRequest request, {
  RetryPolicy retry = RetryPolicy.none,
}) async {
  final prepared = AidHttpRequest(
    request.method,
    request.url,
    headers: {'Cache-Control': 'no-store', ...request.headers},
    body: request.body,
    timeout: request.timeout,
    maxBytes: request.maxBytes,
  );
  for (var attempt = 0;; attempt++) {
    final isLast = attempt >= retry.maxRetries;
    int delay;
    try {
      final response = await transport.send(prepared);
      if (response.status >= 300 && response.status <= 399) {
        throw RedirectNotAllowedException(response.status);
      }
      if (isLast || !isRetryableStatus(response.status)) {
        return response;
      }
      final hinted = parseRetryAfterMs(response.header('retry-after'));
      delay = hinted == null
          ? retry.backoffMs(attempt)
          : min(hinted, retry.maxDelayMs);
    } on ResponseSizeException {
      rethrow;
    } on RedirectNotAllowedException {
      rethrow;
    } on Exception catch (error) {
      if (isLast || (error is AidError && !error.retryable)) {
        rethrow;
      }
      delay = retry.backoffMs(attempt);
    }
    if (delay > 0) {
      await Future<void>.delayed(Duration(milliseconds: delay));
    }
  }
}

/// Resolves a host name to its addresses.
typedef AidAddressResolver = Future<List<InternetAddress>> Function(
    String host);

/// Default transport, built on `dart:io`.
///
/// It resolves the host once, checks every address, and connects to an address
/// it checked, so a second DNS answer cannot redirect the request (DNS
/// rebinding). Proxy settings from the environment are ignored because a proxy
/// would resolve the host again. Inject an [AidHttpTransport] to use one.
final class IoHttpTransport implements AidHttpTransport {
  /// [resolver] must return addresses whose `host` is the name it was given, as
  /// `InternetAddress.lookup` does: TLS checks the certificate against it.
  IoHttpTransport({
    AidAddressResolver? resolver,
    SecurityContext? securityContext,
  })  : _resolver = resolver ?? InternetAddress.lookup,
        _securityContext = securityContext;

  final AidAddressResolver _resolver;
  final SecurityContext? _securityContext;

  @override
  Future<HttpResponse> send(AidHttpRequest request) async {
    final uri = _parse(request.url);
    final connection = _PinnedConnection(_securityContext);
    final client = HttpClient(context: _securityContext)
      ..findProxy = ((_) => 'DIRECT')
      // The size limit applies to the bytes as received.
      ..autoUncompress = false
      ..userAgent = 'ace-id-dart';

    Future<HttpResponse> exchange() async {
      final addresses = await _resolver(uri.host);
      if (addresses.isEmpty) {
        throw AidNetworkError('Failed to resolve host "${uri.host}"');
      }
      validateResolvedHostAddresses(
          uri.host, addresses.map((address) => address.address));
      client.connectionFactory =
          (_, __, ___) => connection.open(uri, addresses);

      final outgoing = await client.openUrl(request.method, uri)
        ..followRedirects = false
        ..persistentConnection = false;
      request.headers.forEach(outgoing.headers.set);
      final body = request.body;
      if (body != null) {
        final bytes = utf8.encode(body);
        outgoing
          ..contentLength = bytes.length
          ..add(bytes);
      }
      return _read(await outgoing.close(), request.maxBytes);
    }

    try {
      return await exchange().timeout(request.timeout);
    } on TimeoutException catch (error) {
      throw AidNetworkError('HTTP request timed out', cause: error);
    } on FormatException {
      // Raised for a header value with a line break; its text quotes the value.
      throw AidNetworkError('Request header is invalid', retryable: false);
    } on TlsException catch (error) {
      throw AidNetworkError('TLS handshake failed',
          cause: error, retryable: false);
    } on IOException catch (error) {
      // The text of these errors can repeat the URL, so it stays in the cause.
      throw AidNetworkError('HTTP request failed', cause: error);
    } finally {
      connection.abandon();
      client.close(force: true);
    }
  }

  static Uri _parse(String url) {
    final target = AidUrl.parse(url);
    final uri = Uri.tryParse(url);
    if (target == null ||
        uri == null ||
        hasObfuscatedHost(url) ||
        (target.scheme != 'https' && target.scheme != 'http') ||
        // HttpClient uses its own parser. Both must agree on the destination.
        uri.scheme != target.scheme ||
        uri.host != target.host.replaceAll(RegExp(r'[\[\]]'), '') ||
        uri.port != target.effectivePort) {
      throw AidNetworkError(
          'Request URL is invalid or contains a non-canonical host',
          retryable: false);
    }
    return uri;
  }

  static Future<HttpResponse> _read(
      HttpClientResponse incoming, int maxBytes) async {
    if (incoming.contentLength > maxBytes) {
      throw ResponseSizeException(maxBytes);
    }
    final body = BytesBuilder(copy: false);
    await for (final chunk in incoming) {
      if (body.length + chunk.length > maxBytes) {
        throw ResponseSizeException(maxBytes);
      }
      body.add(chunk);
    }
    final headers = <String, String>{};
    incoming.headers.forEach((name, values) {
      headers[name] = values.join(', ');
    });
    return HttpResponse(incoming.statusCode,
        headers: headers, body: body.takeBytes());
  }
}

/// Opens one connection to the first checked address that answers.
final class _PinnedConnection {
  _PinnedConnection(this._securityContext);

  final SecurityContext? _securityContext;
  ConnectionTask<Socket>? _pending;
  bool _abandoned = false;

  Future<ConnectionTask<Socket>> open(
      Uri uri, List<InternetAddress> addresses) async {
    for (final (index, address) in addresses.indexed) {
      // Given an InternetAddress, dart:io connects to exactly that address and
      // takes the TLS server name from its `host`, so there is no second lookup.
      final ConnectionTask<Socket> task = uri.isScheme('https')
          ? await SecureSocket.startConnect(address, uri.port,
              context: _securityContext)
          : await Socket.startConnect(address, uri.port);
      _pending = task;
      if (_abandoned) {
        task.cancel();
      }
      try {
        await task.socket;
        _pending = null;
        return task;
      } on SocketException {
        // Often an IPv6 address without a route. Nothing was sent yet.
        if (_abandoned || index == addresses.length - 1) {
          rethrow;
        }
      }
    }
    throw const SocketException('No address to connect to');
  }

  void abandon() {
    _abandoned = true;
    _pending?.cancel();
  }
}
