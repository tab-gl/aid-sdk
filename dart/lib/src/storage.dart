/// Storage adapters for sessions and pending sign-ins.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'errors.dart';
import 'internal/encoding.dart';
import 'internal/mutex.dart';
import 'pkce.dart';

/// A key-value store. The values contain credentials.
abstract interface class AidStorage {
  FutureOr<String?> get(String key);
  FutureOr<void> set(String key, String value);
  FutureOr<void> remove(String key);
}

/// Keeps values in memory, until the process ends.
final class MemoryStorage implements AidStorage {
  final Map<String, String> _values = {};

  @override
  String? get(String key) => _values[key];

  @override
  void set(String key, String value) => _values[key] = value;

  @override
  void remove(String key) => _values.remove(key);
}

/// Stores every key of another storage under `<prefix>:`.
final class PrefixedStorage implements AidStorage {
  PrefixedStorage(this._backing, String prefix)
      : _prefix = '${prefix.trim().replaceAll(RegExp(r':+$'), '')}:' {
    if (_prefix == ':') {
      throw AidConfigurationError(
          'PrefixedStorage requires a non-empty prefix');
    }
  }

  final AidStorage _backing;
  final String _prefix;

  @override
  FutureOr<String?> get(String key) => _backing.get('$_prefix$key');

  @override
  FutureOr<void> set(String key, String value) =>
      _backing.set('$_prefix$key', value);

  @override
  FutureOr<void> remove(String key) => _backing.remove('$_prefix$key');
}

/// JSON file storage for command-line and desktop applications.
///
/// The file is replaced atomically, so a reader never sees a partial write. On
/// Linux and macOS only its owner can read it (0600). On Windows it inherits
/// the access list of its directory, so keep it in the user's profile. Use one
/// instance per file: writes from two instances can overwrite each other.
final class FileStorage implements AidStorage {
  FileStorage(this.path);

  final String path;
  final Mutex _writes = Mutex();

  @override
  Future<String?> get(String key) async => (await _readAll())[key];

  @override
  Future<void> set(String key, String value) =>
      _writes.run(() async => _writeAll({...await _readAll(), key: value}));

  @override
  Future<void> remove(String key) => _writes.run(() async {
        final entries = await _readAll();
        if (entries.remove(key) != null) {
          await _writeAll(entries);
        }
      });

  Future<Map<String, String>> _readAll() async {
    final String raw;
    try {
      final file = File(path);
      if (!await file.exists()) {
        return {};
      }
      raw = await file.readAsString();
    } on FileSystemException catch (error) {
      throw AidStorageError('Failed to read storage file $path', cause: error);
    }
    if (raw.trim().isEmpty) {
      return {};
    }
    try {
      return {
        for (final MapEntry(:key, :value) in decodeJsonObject(raw).entries)
          if (value is String) key: value,
      };
    } on FormatException {
      // The parser error quotes the file, which contains tokens.
      throw AidStorageError('Storage file $path is not a valid JSON object');
    }
  }

  Future<void> _writeAll(Map<String, String> entries) async {
    final target = File(path);
    final temporary = File('$path.${randomString(16)}.tmp');
    try {
      if (!await target.parent.exists()) {
        await target.parent.create(recursive: true);
        await _restrict(target.parent.path, '700');
      }
      // dart:io cannot create a file with a mode, so the mode is set while the
      // file is still empty.
      await temporary.create(exclusive: true);
      await _restrict(temporary.path, '600');
      await temporary.writeAsString(jsonEncode(entries), flush: true);
      await temporary.rename(path);
    } on IOException catch (error) {
      throw AidStorageError('Failed to write storage file $path', cause: error);
    } finally {
      if (await temporary.exists()) {
        await temporary.delete();
      }
    }
  }

  static Future<void> _restrict(String path, String mode) async {
    // Mobile apps have a private sandbox and cannot start processes.
    if (!Platform.isLinux && !Platform.isMacOS) {
      return;
    }
    final result = await Process.run('chmod', [mode, path]);
    if (result.exitCode != 0) {
      throw AidStorageError('Failed to restrict access to $path');
    }
  }
}
