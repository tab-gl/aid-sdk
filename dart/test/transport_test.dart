import 'dart:async';
import 'dart:convert';
import 'dart:io' hide HttpResponse;

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

Matcher throwsNetworkError({required bool retryable}) =>
    throwsA(isA<AidNetworkError>()
        .having((error) => error.retryable, 'retryable', retryable));

/// The default transport against a server on the loopback interface.
void main() {
  late HttpServer server;
  late IoHttpTransport transport;
  late List<String> resolved;
  late void Function(HttpRequest request) handler;

  setUp(() async {
    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.listen((request) => handler(request));
    resolved = [];
    transport = IoHttpTransport(resolver: (host) async {
      resolved.add(host);
      return [InternetAddress('127.0.0.1')];
    });
  });

  tearDown(() => server.close(force: true));

  AidHttpRequest request(
    String path, {
    String method = 'GET',
    Map<String, String> headers = const {},
    String? body,
    Duration timeout = const Duration(seconds: 5),
    int maxBytes = 1024,
  }) =>
      AidHttpRequest(method, 'http://localhost:${server.port}$path',
          headers: headers, body: body, timeout: timeout, maxBytes: maxBytes);

  test('sends the request and resolves the host once', () async {
    handler = (incoming) async {
      final body = await utf8.decodeStream(incoming);
      incoming.response
        ..statusCode = 201
        ..headers.set('X-Answer', 'yes')
        ..write('${incoming.method} ${incoming.uri} '
            '${incoming.headers.value('x-test')} $body');
      await incoming.response.close();
    };
    final response = await transport.send(request('/token?a=b',
        method: 'POST', headers: {'X-Test': 'value'}, body: 'name=é'));
    expect(response.status, 201);
    expect(response.header('X-ANSWER'), 'yes');
    expect(response.text, 'POST /token?a=b value name=é');
    expect(resolved, ['localhost']);
  });

  test('returns a redirect instead of following it', () async {
    var requests = 0;
    handler = (incoming) {
      requests++;
      unawaited(incoming.response
          .redirect(Uri.parse('http://169.254.169.254/latest/meta-data')));
    };
    expect((await transport.send(request('/'))).status, 302);
    expect(requests, 1);
  });

  test('stops at the size limit, announced or not', () async {
    handler = (incoming) {
      final bytes = List.filled(2048, 65);
      if (incoming.uri.path == '/announced') {
        incoming.response.contentLength = bytes.length;
      }
      incoming.response.add(bytes);
      incoming.response.close().ignore();
    };
    for (final path in ['/announced', '/chunked']) {
      await expectLater(
          transport.send(request(path)), throwsA(isA<ResponseSizeException>()));
      expect((await transport.send(request(path, maxBytes: 2048))).body,
          hasLength(2048));
    }
  });

  test('the timeout covers the body', () async {
    handler = (incoming) {
      incoming.response
        ..contentLength = 100
        ..write('partial');
      incoming.response.flush().ignore();
    };
    final watch = Stopwatch()..start();
    await expectLater(
        transport
            .send(request('/', timeout: const Duration(milliseconds: 300))),
        throwsNetworkError(retryable: true));
    expect(watch.elapsedMilliseconds, lessThan(4000));
  });

  test('the timeout covers name resolution', () async {
    final hanging = IoHttpTransport(
        resolver: (_) => Completer<List<InternetAddress>>().future);
    await expectLater(
        hanging.send(request('/', timeout: const Duration(milliseconds: 100))),
        throwsNetworkError(retryable: true));
  });

  test('reports a refused connection as retryable', () async {
    final port = server.port;
    await server.close(force: true);
    await expectLater(
        transport.send(AidHttpRequest('GET', 'http://localhost:$port/')),
        throwsNetworkError(retryable: true));
  });

  test('rejects a header with a line break', () async {
    handler = (_) => fail('the request must not be sent');
    await expectLater(
        transport.send(request('/', headers: {'X-Test': 'a\r\nHost: evil'})),
        throwsNetworkError(retryable: false));
  });

  test('rejects an ambiguous address before resolving it', () async {
    for (final url in [
      'http://2130706433/',
      'http://0x7f.1/',
      r'http://localhost\@evil.example/',
      'ftp://localhost/',
      'not a url',
    ]) {
      await expectLater(transport.send(AidHttpRequest('GET', url)),
          throwsNetworkError(retryable: false));
    }
    expect(resolved, isEmpty);
  });

  group('refuses to connect when any resolved address is', () {
    for (final address in [
      '169.254.169.254',
      '10.0.0.1',
      '127.0.0.1',
      '::1',
      '::ffff:169.254.169.254',
      '64:ff9b::a9fe:a9fe',
      'fe80::1',
    ]) {
      test(address, () async {
        final rebinding = IoHttpTransport(
            resolver: (_) async =>
                [InternetAddress('93.184.216.34'), InternetAddress(address)]);
        await expectLater(
            rebinding.send(
                const AidHttpRequest('GET', 'https://rebind.example.com/')),
            throwsA(isA<AidDiscoveryError>().having((error) => error.message,
                'message', contains('rebind.example.com'))));
      });
    }
  });
}
