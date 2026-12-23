import 'package:ace_id/ace_id.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Keeps values in the iOS Keychain, or encrypted with a key from the Android
/// Keystore.
final class SecureStorage implements AidStorage {
  const SecureStorage([this._storage = _default]);

  // Without this option a device backup can carry the tokens to another device.
  static const _default = FlutterSecureStorage(
    iOptions: IOSOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
    ),
  );

  final FlutterSecureStorage _storage;

  @override
  Future<String?> get(String key) => _storage.read(key: key);

  @override
  Future<void> set(String key, String value) =>
      _storage.write(key: key, value: value);

  @override
  Future<void> remove(String key) => _storage.delete(key: key);
}
