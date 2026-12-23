/// Decides which hosts the SDK may contact.
library;

const _metadataHosts = {
  'metadata.google.internal',
  'metadata.internal',
  'instance-data'
};

/// An address range: network bytes and prefix length.
typedef _Range = (List<int>, int);

const List<_Range> _prohibitedV4 = [
  ([0, 0, 0, 0], 8), // unspecified
  ([10, 0, 0, 0], 8), // private
  ([100, 64, 0, 0], 10), // carrier-grade NAT
  ([127, 0, 0, 0], 8), // loopback; isLocalHost() exempts literal loopback hosts
  ([169, 254, 0, 0], 16), // link-local and cloud metadata
  ([172, 16, 0, 0], 12), // private
  ([192, 0, 0, 0], 24), // protocol assignments
  ([192, 0, 2, 0], 24), // documentation
  ([192, 168, 0, 0], 16), // private
  ([198, 18, 0, 0], 15), // benchmarking
  ([198, 51, 100, 0], 24), // documentation
  ([203, 0, 113, 0], 24), // documentation
  ([224, 0, 0, 0], 3), // multicast and reserved
];

final _Range _globalV6 = _v6('2000::', 3);

/// Both prefixes embed an IPv4 address, which is the address contacted.
final _embeddedV4 = [_v6('::ffff:0:0', 96), _v6('64:ff9b::', 96)];

/// Parts of 2000::/3 that are not global unicast, or that embed an IPv4 address.
final _prohibitedV6 = [
  _v6('2001::', 23), // protocol assignments, including Teredo
  _v6('2001:db8::', 32), // documentation
  _v6('2002::', 16), // 6to4
  _v6('3fff::', 20), // documentation
];

final _rawAuthority =
    RegExp(r'^[a-z][a-z0-9+.-]*://([^/?#]+)', caseSensitive: false);
final _numericLabel = RegExp(r'^(?:0x[0-9a-f]+|[0-9]+)$', caseSensitive: false);
final _canonicalOctet = RegExp(r'^(?:0|[1-9][0-9]{0,2})$');
final _unusualCharacter = RegExp(r'[^\x21-\x7e]|%');

_Range _v6(String network, int bits) => (Uri.parseIPv6Address(network), bits);

bool _inRange(List<int> address, _Range range) {
  final (network, bits) = range;
  for (var i = 0; i * 8 < bits; i++) {
    final left = bits - i * 8;
    final shift = left >= 8 ? 0 : 8 - left;
    if (address[i] >> shift != network[i] >> shift) {
      return false;
    }
  }
  return true;
}

String _bareName(String host) {
  final name = host.toLowerCase().replaceAll(RegExp(r'^\[+|\]+$'), '');
  return name.replaceAll(RegExp(r'\.+$'), '');
}

/// The address bytes of an IP literal, or null for a name.
List<int>? _parseAddress(String name) {
  if (name.contains(':')) {
    try {
      return Uri.parseIPv6Address(name);
    } on FormatException {
      return null;
    }
  }
  final parts = name.split('.');
  if (parts.length != 4 || !parts.every(_canonicalOctet.hasMatch)) {
    return null;
  }
  final octets = parts.map(int.parse).toList();
  return octets.any((octet) => octet > 255) ? null : octets;
}

/// Whether a URL hides an IP address behind a non-canonical spelling: octal,
/// hexadecimal, a single integer, fewer than four parts, an IPv6 zone or
/// Unicode full stops.
bool hasObfuscatedHost(String rawUrl) {
  final match = _rawAuthority.firstMatch(rawUrl);
  if (match == null) {
    return false;
  }
  final authority = match[1]!.substring(match[1]!.lastIndexOf('@') + 1);
  if (_unusualCharacter.hasMatch(authority)) {
    return true;
  }
  if (authority.startsWith('[')) {
    return false;
  }
  final host = authority.split(':').first.replaceAll(RegExp(r'\.+$'), '');
  if (host.isEmpty) {
    return true;
  }
  if (!_numericLabel.hasMatch(host.split('.').last)) {
    return false;
  }
  return _parseAddress(host) == null;
}

/// Whether the host is `localhost` or a loopback address.
bool isLocalHost(String host) {
  final name = _bareName(host);
  if (name == 'localhost') {
    return true;
  }
  final address = _parseAddress(name);
  if (address == null) {
    return false;
  }
  return address.length == 4
      ? address.first == 127
      : address.last == 1 && address.take(15).every((byte) => byte == 0);
}

/// Private, link-local, CGNAT, NAT64, multicast, reserved and metadata hosts.
bool isProhibitedHost(String host) {
  final name = _bareName(host);
  if (name.isEmpty ||
      _unusualCharacter.hasMatch(name) ||
      _metadataHosts.contains(name)) {
    return true;
  }
  final address = _parseAddress(name);
  if (address == null) {
    // A name. Its addresses are checked after resolution.
    return name.contains(':');
  }
  if (isLocalHost(name)) {
    return false;
  }
  if (address.length == 4) {
    return _prohibitedV4.any((range) => _inRange(address, range));
  }
  if (_embeddedV4.any((range) => _inRange(address, range))) {
    final embedded = address.sublist(12);
    return _prohibitedV4.any((range) => _inRange(embedded, range));
  }
  // Everything outside 2000::/3 is unspecified, local, multicast or unassigned.
  return !_inRange(address, _globalV6) ||
      _prohibitedV6.any((range) => _inRange(address, range));
}
