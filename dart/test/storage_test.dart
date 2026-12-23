import 'dart:io';

import 'package:ace_id/ace_id.dart';
import 'package:test/test.dart';

void main() {
  late Directory directory;

  setUp(() async {
    directory = await Directory.systemTemp.createTemp('ace-id-');
  });

  tearDown(() => directory.delete(recursive: true));

  test('file storage is persistent and leaves no temporary file', () async {
    final path = '${directory.path}/nested/session.json';
    final storage = FileStorage(path);
    expect(await storage.get('a'), isNull);
    await storage.set('a', '1');
    await storage.set('b', 'é');
    await storage.remove('a');
    await storage.remove('missing');

    final reopened = FileStorage(path);
    expect(await reopened.get('a'), isNull);
    expect(await reopened.get('b'), 'é');
    expect(await Directory('${directory.path}/nested').list().length, 1);
  });

  test('file storage is readable by its owner only', () async {
    final storage = FileStorage('${directory.path}/nested/session.json');
    await storage.set('a', '1');
    int permissions(FileStat stat) => stat.mode & 0x1ff;
    expect(permissions(await File(storage.path).stat()), 0x180);
    expect(
        permissions(await Directory('${directory.path}/nested').stat()), 0x1c0);
  }, skip: Platform.isWindows ? 'Windows has no POSIX modes' : null);

  test('concurrent writes of one instance are all kept', () async {
    final storage = FileStorage('${directory.path}/session.json');
    await Future.wait([
      for (var i = 0; i < 20; i++) storage.set('key-$i', '$i'),
    ]);
    for (var i = 0; i < 20; i++) {
      expect(await storage.get('key-$i'), '$i');
    }
  });

  test('a corrupt file is reported without its content', () async {
    final file = File('${directory.path}/session.json');
    await file.writeAsString('secret-token but not JSON');
    final storage = FileStorage(file.path);
    final reportsNoContent = throwsA(isA<AidStorageError>().having(
        (error) => '$error ${error.cause}',
        'text',
        isNot(contains('secret-token'))));
    await expectLater(storage.get('a'), reportsNoContent);
    await expectLater(storage.set('a', '1'), reportsNoContent);
    expect(await file.readAsString(), 'secret-token but not JSON');
  });

  test('prefixed storage separates its keys', () async {
    final backing = MemoryStorage();
    final first = PrefixedStorage(backing, 'one:');
    final second = PrefixedStorage(backing, 'two');
    await first.set('k', '1');
    await second.set('k', '2');
    expect(await first.get('k'), '1');
    expect(backing.get('one:k'), '1');
    await first.remove('k');
    expect(await first.get('k'), isNull);
    expect(await second.get('k'), '2');
    expect(() => PrefixedStorage(backing, ' : '),
        throwsA(isA<AidConfigurationError>()));
  });
}
