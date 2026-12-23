import 'dart:convert';
import 'dart:typed_data';

final _base64Url = RegExp(r'^[A-Za-z0-9_-]*$');

String base64UrlEncode(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

/// Decode unpadded base64url. Throws [FormatException] on anything else.
Uint8List base64UrlDecode(String value) {
  // The dart:convert decoder also accepts the "+" and "/" of plain base64.
  if (!_base64Url.hasMatch(value)) {
    throw const FormatException('Invalid base64url');
  }
  return base64Url.decode(base64Url.normalize(value));
}

/// Decode a JSON object. Throws [FormatException] on any other JSON value.
Map<String, Object?> decodeJsonObject(String text) {
  final value = jsonDecode(text);
  if (value is! Map<String, Object?>) {
    throw const FormatException('Expected a JSON object');
  }
  return value;
}

/// Compare without revealing the position of the first difference.
bool constantTimeEquals(String a, String b) {
  if (a.length != b.length) {
    return false;
  }
  var difference = 0;
  for (var i = 0; i < a.length; i++) {
    difference |= a.codeUnitAt(i) ^ b.codeUnitAt(i);
  }
  return difference == 0;
}
