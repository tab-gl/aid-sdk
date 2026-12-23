import 'dart:async';

/// Runs asynchronous sections one at a time, in call order.
///
/// Not reentrant: a section that waits for another one deadlocks.
final class Mutex {
  Future<void> _last = Future.value();

  Future<T> run<T>(FutureOr<T> Function() section) {
    final result = _last.then((_) => section());
    // The next section must run whether or not this one fails.
    _last = result.then<void>((_) {}, onError: (_) {});
    return result;
  }
}
