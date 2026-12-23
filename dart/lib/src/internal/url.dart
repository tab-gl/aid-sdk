import 'dart:convert';

import 'host_policy.dart';

/// Strict absolute-URL parser.
///
/// `Uri.parse` repairs input: it accepts backslashes, encodes spaces and
/// removes dot segments. A URL that two parsers read differently defeats an
/// origin check, so anything ambiguous is rejected instead.
final class AidUrl {
  AidUrl._(this.scheme, this.userInfo, this.host, this.port, this.path,
      this.query, this.fragment);

  static final _forbidden = RegExp(r'[\x00-\x20\x7f\\]');
  static final _pattern = RegExp(
    r'^([a-z][a-z0-9+.-]*)://(?:([^/?#@]*)@)?(\[[0-9a-f:.%]+\]|[a-z0-9._%-]+)(?::([0-9]*))?'
    r'(/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?$',
    caseSensitive: false,
  );
  static final _scheme = RegExp(r'^[a-z][a-z0-9+.-]*:', caseSensitive: false);

  final String scheme;
  final String? userInfo;

  /// Lower case, with brackets around an IPv6 address.
  final String host;
  final int? port;
  final String path;
  final String? query;
  final String? fragment;

  static AidUrl? parse(String value) {
    if (_forbidden.hasMatch(value)) {
      return null;
    }
    final match = _pattern.firstMatch(value);
    if (match == null) {
      return null;
    }
    final rawPort = match[4] ?? '';
    final port = rawPort.isEmpty ? null : int.tryParse(rawPort);
    if (rawPort.isNotEmpty && (port == null || port < 1 || port > 65535)) {
      return null;
    }
    return AidUrl._(match[1]!.toLowerCase(), match[2], match[3]!.toLowerCase(),
        port, match[5] ?? '', match[6], match[7]);
  }

  /// Resolve an RFC 3986 reference against this URL.
  AidUrl? resolve(String reference) {
    if (_scheme.hasMatch(reference)) {
      return parse(reference);
    }
    if (reference.startsWith('//')) {
      return parse('$scheme:$reference');
    }
    final split = reference.indexOf(RegExp('[?#]'));
    var target = split < 0 ? reference : reference.substring(0, split);
    var suffix = split < 0 ? '' : reference.substring(split);
    if (target.isEmpty) {
      target = path;
      if (!suffix.startsWith('?') && query != null) {
        suffix = '?$query$suffix';
      }
    } else if (!target.startsWith('/')) {
      final slash = path.lastIndexOf('/');
      target = '${slash < 0 ? '/' : path.substring(0, slash + 1)}$target';
    }
    return parse('$_authority${_removeDotSegments(target)}$suffix');
  }

  static String _removeDotSegments(String path) {
    final out = <String>[];
    final segments = path.split('/');
    for (final (index, segment) in segments.indexed) {
      if (segment != '.' && segment != '..') {
        out.add(segment);
        continue;
      }
      if (segment == '..' && out.length > 1) {
        out.removeLast();
      }
      if (index == segments.length - 1) {
        out.add('');
      }
    }
    return out.join('/');
  }

  String get _authority => '$scheme://${userInfo == null ? '' : '$userInfo@'}'
      '$host${port == null ? '' : ':$port'}';

  int get effectivePort => port ?? (scheme == 'https' ? 443 : 80);

  /// Scheme, host and any non-default port.
  String get origin {
    final isDefault =
        (scheme == 'https' && port == 443) || (scheme == 'http' && port == 80);
    return '$scheme://$host${port == null || isDefault ? '' : ':$port'}';
  }

  /// HTTPS, or HTTP on a loopback host.
  bool get isSecure =>
      scheme == 'https' || (scheme == 'http' && isLocalHost(host));

  /// Decoded query parameters in order, duplicates included.
  List<(String, String)> get queryPairs => decodeQuery(query ?? '');

  /// Decode a query string, keeping duplicates so that callers can reject them.
  static List<(String, String)> decodeQuery(String query) => [
        for (final part in query.split('&'))
          if (part.isNotEmpty)
            switch (part.indexOf('=')) {
              < 0 => (_decode(part), ''),
              final at => (
                  _decode(part.substring(0, at)),
                  _decode(part.substring(at + 1))
                ),
            },
      ];

  static String _decode(String value) {
    try {
      return Uri.decodeQueryComponent(value,
          encoding: const Utf8Codec(allowMalformed: true));
    } on ArgumentError {
      // A stray "%" is not an escape. The text as sent matches no parameter.
      return value;
    }
  }

  /// This URL with the parameters set and any fragment dropped.
  String withQuery(Map<String, String> parameters) {
    final merged = {
      for (final (name, value) in queryPairs) name: value,
      ...parameters,
    };
    final encoded =
        encodePairs([for (final e in merged.entries) (e.key, e.value)]);
    return '$_authority$path${encoded.isEmpty ? '' : '?$encoded'}';
  }

  static String encodePairs(Iterable<(String, String)> pairs) => pairs
      .map((pair) => '${Uri.encodeQueryComponent(pair.$1)}='
          '${Uri.encodeQueryComponent(pair.$2)}')
      .join('&');

  @override
  String toString() => '$_authority$path${query == null ? '' : '?$query'}'
      '${fragment == null ? '' : '#$fragment'}';
}
