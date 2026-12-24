/// idpass Flutter örnek uygulaması giriş noktası.
///
/// Çalıştırmak için yalıtılmış deneme Keycloak ayarlarını verin:
/// `flutter run --dart-define=IDPASS_ISSUER=https://... --dart-define=IDPASS_CLIENT_ID=... --dart-define=IDPASS_REDIRECT_URL=...`
library;

import 'package:flutter/material.dart';
import 'package:idpass_flutter/appauth_adapter.dart';

import 'example_app.dart';

void main() {
  runApp(IdpassExampleApp.fromEnvironment());
}

class IdpassExampleApp extends StatefulWidget {
  const IdpassExampleApp({super.key, this.config, this.controller});

  factory IdpassExampleApp.fromEnvironment({Key? key}) => IdpassExampleApp(
    key: key,
    config: IdpassExampleConfig.tryFromEnvironment(),
  );

  final IdpassExampleConfig? config;
  final IdpassExampleController? controller;

  @override
  State<IdpassExampleApp> createState() => _IdpassExampleAppState();
}

class _IdpassExampleAppState extends State<IdpassExampleApp> {
  IdpassExampleController? _ownedController;
  IdpassExampleController? get _controller =>
      widget.controller ?? _ownedController;

  @override
  void initState() {
    super.initState();
    _attach();
  }

  @override
  void didUpdateWidget(covariant IdpassExampleApp oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller ||
        oldWidget.config != widget.config) {
      oldWidget.controller?.removeListener(_onStateChanged);
      _ownedController?.dispose();
      _ownedController = null;
      _attach();
    }
  }

  void _attach() {
    if (widget.controller != null) {
      widget.controller!.addListener(_onStateChanged);
      return;
    }
    final config = widget.config;
    if (config != null) {
      final verifier = JoseIdTokenVerifier(config.jwksUri);
      _ownedController = IdpassExampleController(
        config: config,
        browser: const AppAuthBrowser(),
        verifier: verifier,
        onDispose: verifier.close,
      )..addListener(_onStateChanged);
    }
  }

  void _onStateChanged(IdpassExampleState _) {
    if (mounted) setState(() {});
  }

  @override
  void dispose() {
    widget.controller?.removeListener(_onStateChanged);
    _ownedController?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final controller = _controller;
    return MaterialApp(
      title: 'idpass Flutter Örneği',
      home: Scaffold(
        appBar: AppBar(title: const Text('idpass Flutter Örneği')),
        body: Padding(
          padding: const EdgeInsets.all(24),
          child: controller == null
              ? const Text(
                  'Geçerli IDPASS_ISSUER, IDPASS_CLIENT_ID ve IDPASS_REDIRECT_URL tanımlayın.',
                  key: Key('config-error'),
                )
              : _buildBody(controller),
        ),
      ),
    );
  }

  Widget _buildBody(IdpassExampleController controller) {
    final current = controller.state;
    final session = current.session;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisSize: MainAxisSize.min,
      children: [
        if (current.status == IdpassExampleStatus.authenticated &&
            session != null) ...[
          const Text('Oturum açıldı'),
          const SizedBox(height: 8),
          Text(
            'Kullanıcı: ${session.subject}',
            key: const Key('session-subject'),
          ),
          if (session.email != null)
            Text('E-posta: ${session.email}', key: const Key('session-email')),
          const SizedBox(height: 16),
          ElevatedButton(
            key: const Key('sign-out-button'),
            onPressed: controller.signOut,
            child: const Text('Çıkış yap'),
          ),
        ] else ...[
          const Text('Oturum açık değil'),
          if (current.status == IdpassExampleStatus.rejected) ...[
            const SizedBox(height: 8),
            Text(
              'Giriş reddedildi: ${current.errorReason}',
              key: const Key('login-rejected'),
            ),
          ],
          const SizedBox(height: 16),
          ElevatedButton(
            key: const Key('sign-in-button'),
            onPressed: current.status == IdpassExampleStatus.signingIn
                ? null
                : () => controller.signIn(),
            child: Text(
              current.status == IdpassExampleStatus.signingIn
                  ? 'Doğrulanıyor...'
                  : 'idpass ile giriş yap',
            ),
          ),
        ],
      ],
    );
  }
}
