import 'package:ace_id_flutter_example/main.dart' as example;
import 'package:flutter/widgets.dart';

/// The example application for `e2e/flutter-android`.
///
/// The test reads the screen through the accessibility tree, which Flutter
/// otherwise builds only while an accessibility service is active.
void main() {
  WidgetsFlutterBinding.ensureInitialized().ensureSemantics();
  example.main();
}
