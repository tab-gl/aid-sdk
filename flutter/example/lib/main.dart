import 'dart:async';

import 'package:ace_id_flutter/ace_id_flutter.dart';
// Its successor, material_ui, needs a newer Flutter than this example supports.
// ignore: deprecated_member_use
import 'package:flutter/material.dart';

void main() {
  runApp(ExampleApp(
    aceId: AceIdFlutter(const AidConfig(
      issuer: String.fromEnvironment('AID_ISSUER',
          defaultValue: 'https://identity.ace-base.cc'),
      clientId: String.fromEnvironment('AID_CLIENT_ID',
          defaultValue: 'your-public-client-id'),
      redirectUri: 'com.example.aceidexample:/callback',
    )),
  ));
}

class ExampleApp extends StatelessWidget {
  const ExampleApp({required this.aceId, super.key});

  final AceIdFlutter aceId;

  @override
  Widget build(BuildContext context) => MaterialApp(
        title: 'Ace ID example',
        home: HomePage(aceId: aceId),
      );
}

class HomePage extends StatefulWidget {
  const HomePage({required this.aceId, super.key});

  final AceIdFlutter aceId;

  @override
  State<HomePage> createState() => _HomePageState();
}

class _HomePageState extends State<HomePage> {
  /// Restoring the session at startup counts as work, so a returning user does
  /// not see the sign-in button first.
  bool _busy = true;
  String? _problem;

  @override
  void initState() {
    super.initState();
    unawaited(_run(widget.aceId.restoreSession));
  }

  Future<void> _run(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _problem = null;
    });
    String? problem;
    try {
      await action();
    } on AidSignInCancelledError {
      // The user chose this, so there is nothing to report.
    } on AidError catch (error) {
      problem = error.message;
    }
    if (mounted) {
      setState(() {
        _busy = false;
        _problem = problem;
      });
    }
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Ace ID example')),
        body: Center(
          child: ValueListenableBuilder(
            valueListenable: widget.aceId.state,
            builder: (context, state, _) => Column(
              mainAxisSize: MainAxisSize.min,
              children: _content(state.session),
            ),
          ),
        ),
      );

  List<Widget> _content(AidSession? session) => [
        if (_busy)
          const CircularProgressIndicator()
        else if (session == null)
          FilledButton(
            onPressed: () => _run(widget.aceId.signIn),
            child: const Text('Sign in with Ace ID'),
          )
        else ...[
          Text('Signed in as ${session.user.email ?? session.user.sub}'),
          const SizedBox(height: 16),
          OutlinedButton(
            onPressed: () => _run(widget.aceId.signOut),
            child: const Text('Sign out'),
          ),
        ],
        if (_problem case final problem?)
          Padding(padding: const EdgeInsets.all(16), child: Text(problem)),
      ];
}
