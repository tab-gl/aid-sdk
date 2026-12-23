/// Structured logging that removes credentials before anything is emitted.
library;

import 'dart:convert';
import 'dart:developer' as developer;

import 'errors.dart';
import 'internal/url.dart';

final _sensitiveKey = RegExp(
  r'(?:^|[_.-])(?:access_?token|refresh_?token|id_?token|token|secret|password|passwd|'
  r'authorization|auth_?code|code_?verifier|code_?challenge|assertion|assertion_?jwt|'
  r'client_?secret|nonce|cookie|set-?cookie|session_?id|private_?key|api_?key|jwt|state)'
  r'(?:$|[_.-])',
  caseSensitive: false,
);
final _jwtShaped =
    RegExp(r'^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$');
final _embeddedJwt =
    RegExp(r'\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b');
final _bearerOrBasic =
    RegExp(r'\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}', caseSensitive: false);
final _sensitiveQueryParameter = RegExp(
  r'([?&](?:code|state|nonce|id_token|access_token|refresh_token|'
  r'client_secret|code_verifier|token|assertion)=)[^&\s#]+',
  caseSensitive: false,
);

const _maxDepth = 4;
const _maxItems = 20;
const _maxString = 512;

/// Remove JWTs, Bearer/Basic credentials and sensitive query parameters.
String sanitizeMessage(String text) {
  if (_jwtShaped.hasMatch(text)) {
    return '[redacted-token]';
  }
  final cleaned = text
      .replaceAll(_embeddedJwt, '[redacted-token]')
      .replaceAllMapped(_bearerOrBasic, (m) => '${m[1]} [redacted]')
      .replaceAllMapped(_sensitiveQueryParameter, (m) => '${m[1]}[redacted]');
  if (cleaned.runes.length <= _maxString) {
    return cleaned;
  }
  // Cut between code points: half a surrogate pair is not valid UTF-8.
  return '${String.fromCharCodes(cleaned.runes.take(_maxString))}…';
}

/// Copy a value with sensitive keys, JWTs and embedded secrets redacted.
Object? redact(Object? value) => _redact(value, 0);

/// [redact] for a map, keeping its type.
Map<String, Object?> redactMap(Map<Object?, Object?> value) =>
    _redactMap(value, 0);

Object? _redact(Object? value, int depth) {
  if (value == null || value is bool || value is num) {
    return value;
  }
  if (depth >= _maxDepth) {
    return '[truncated]';
  }
  return switch (value) {
    final String text => sanitizeMessage(text),
    final Map<Object?, Object?> map => _redactMap(map, depth),
    final Iterable<Object?> items => [
        for (final item in items.take(_maxItems)) _redact(item, depth + 1)
      ],
    final AidError error => {
        'name': '${error.runtimeType}',
        'code': error.code.value,
        'message': error.message,
      },
    Exception() || Error() => {
        'name': '${value.runtimeType}',
        'message': sanitizeMessage(value.toString()),
      },
    _ => '[object]',
  };
}

Map<String, Object?> _redactMap(Map<Object?, Object?> map, int depth) => {
      for (final MapEntry(:key, :value) in map.entries)
        '$key': _sensitiveKey.hasMatch('$key')
            ? '[redacted]'
            : _redact(value, depth + 1),
    };

/// Keep the origin, path and parameter names of a URL; drop every value.
String redactUrl(String rawUrl) {
  final url = AidUrl.parse(rawUrl);
  if (url == null) {
    return '[unparseable-url]';
  }
  final query = [
    for (final (name, _) in url.queryPairs) (name, '[redacted]'),
  ];
  return '${url.scheme}://'
      '${url.userInfo == null ? '' : '[redacted]@'}'
      '${url.host}${url.port == null ? '' : ':${url.port}'}${url.path}'
      '${query.isEmpty ? '' : '?${AidUrl.encodePairs(query)}'}'
      '${url.fragment == null ? '' : '#[redacted]'}';
}

enum AidLogLevel { debug, info, warn, error }

/// One redacted log record.
final class AidLogEntry {
  const AidLogEntry({
    required this.level,
    required this.event,
    required this.message,
    required this.timestamp,
    this.context,
  });

  final AidLogLevel level;
  final String event;
  final String message;

  /// Epoch milliseconds.
  final int timestamp;
  final Map<String, Object?>? context;

  Map<String, Object?> toJson() => {
        'level': level.name,
        'event': event,
        'message': message,
        'timestamp': timestamp,
        if (context != null) 'context': context,
      };
}

typedef AidLogSink = void Function(AidLogEntry entry);

/// Structured logger that redacts its context before the sink sees it.
final class AidLogger {
  const AidLogger({bool debug = false, AidLogSink? sink})
      : _debug = debug,
        _sink = sink;

  final bool _debug;
  final AidLogSink? _sink;

  bool get enabled => _sink != null;

  void debug(String event, String message, [Map<String, Object?>? context]) {
    if (_debug) {
      _emit(AidLogLevel.debug, event, message, context);
    }
  }

  void info(String event, String message, [Map<String, Object?>? context]) =>
      _emit(AidLogLevel.info, event, message, context);

  void warn(String event, String message, [Map<String, Object?>? context]) =>
      _emit(AidLogLevel.warn, event, message, context);

  void error(String event, String message, [Map<String, Object?>? context]) =>
      _emit(AidLogLevel.error, event, message, context);

  void _emit(AidLogLevel level, String event, String message,
      Map<String, Object?>? context) {
    final sink = _sink;
    if (sink == null) {
      return;
    }
    try {
      sink(AidLogEntry(
        level: level,
        event: event,
        message: sanitizeMessage(message),
        timestamp: DateTime.now().millisecondsSinceEpoch,
        context: context == null ? null : redactMap(context),
      ));
    } catch (_) {
      // A broken log sink must not break sign-in.
    }
  }
}

/// Create a logger. Without a sink, debug mode writes to `dart:developer` and
/// any other mode is silent.
AidLogger createLogger({bool debug = false, AidLogSink? logger}) => AidLogger(
      debug: debug,
      sink: logger ?? (debug ? _developerSink : null),
    );

void _developerSink(AidLogEntry entry) => developer.log(
      '${entry.event}: ${entry.message}'
      '${entry.context == null ? '' : ' ${jsonEncode(entry.context)}'}',
      name: 'ace_id',
    );
