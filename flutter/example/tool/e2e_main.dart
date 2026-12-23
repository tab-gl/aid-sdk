import 'package:ace_id_flutter_example/main.dart' as example;
import 'package:flutter/widgets.dart';

/// The example application for `e2e/flutter-android`, with the lifecycle in the
/// log for the case that the test fails.
void main() {
  WidgetsFlutterBinding.ensureInitialized();
  AppLifecycleListener(
      onStateChange: (state) => debugPrint('lifecycle: ${state.name}'));
  example.main();
}
