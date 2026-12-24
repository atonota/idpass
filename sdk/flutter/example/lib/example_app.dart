/// idpass Flutter örnek uygulamasının durum ve yapılandırma katmanı.
///
/// Bu dosya yalnız `dart:` kitaplıklarını ve `package:idpass_flutter/login.dart`
/// çekirdeğini kullanır; hem Flutter arayüzünde (`lib/main.dart`) hem de
/// Flutter kurulu olmayan ortamlarda `dart` ile doğrulanabilir.
library;

import 'package:idpass_flutter/login.dart';

/// Örnek uygulamanın doğrulanmış Keycloak bağlantı ayarları.
class IdpassExampleConfig {
  IdpassExampleConfig({
    required this.issuer,
    required this.clientId,
    required this.redirectUrl,
    List<String> scopes = const ['openid', 'profile', 'email'],
  }) : scopes = List.unmodifiable(scopes) {
    if (clientId.trim().isEmpty ||
        clientId.trim() != clientId ||
        RegExp(r'\s').hasMatch(clientId)) {
      throw ArgumentError.value(clientId, 'clientId');
    }
    final redirectUri = Uri.tryParse(redirectUrl);
    if (redirectUri == null ||
        !redirectUri.path.startsWith('/') ||
        redirectUri.path.length <= 1) {
      throw ArgumentError.value(redirectUrl, 'redirectUrl');
    }
    // Çekirdeğin tüm HTTPS sağlayıcı, dönüş adresi ve kapsam kurallarını uygula.
    IdpassFlutterLogin(
      issuer: issuer,
      clientId: clientId,
      redirectUrl: redirectUrl,
      scopes: this.scopes,
      browser: const _ValidationOnlyBrowser(),
      verifier: const _ValidationOnlyVerifier(),
    );
  }

  final String issuer;
  final String clientId;
  final String redirectUrl;
  final List<String> scopes;

  Uri get jwksUri => idpassKeySetUri(issuer);

  /// `--dart-define` ile verilen ayarları okur. Eksik veya geçersizse `null` döner.
  static IdpassExampleConfig? tryFromEnvironment() {
    const issuer = String.fromEnvironment('IDPASS_ISSUER');
    const clientId = String.fromEnvironment('IDPASS_CLIENT_ID');
    const redirectUrl = String.fromEnvironment('IDPASS_REDIRECT_URL');
    if (issuer.isEmpty || clientId.isEmpty || redirectUrl.isEmpty) {
      return null;
    }
    try {
      return IdpassExampleConfig(
        issuer: issuer,
        clientId: clientId,
        redirectUrl: redirectUrl,
      );
    } on ArgumentError {
      return null;
    }
  }
}

enum IdpassExampleStatus { signedOut, signingIn, authenticated, rejected }

/// Örnek ekranında gösterilen güvenli oturum durumu.
/// Ham belirteç, yetki kodu, PKCE doğrulayıcısı veya parola tutmaz.
class IdpassExampleState {
  const IdpassExampleState({
    required this.status,
    this.session,
    this.errorReason,
  });

  final IdpassExampleStatus status;
  final IdpassSession? session;
  final String? errorReason;

  String get statusName => switch (status) {
    IdpassExampleStatus.signedOut => 'signed_out',
    IdpassExampleStatus.signingIn => 'signing_in',
    IdpassExampleStatus.authenticated => 'authenticated',
    IdpassExampleStatus.rejected => 'rejected',
  };
}

/// Örnek uygulamanın giriş ve çıkış akışını yönetir.
class IdpassExampleController {
  IdpassExampleController({
    required this.config,
    required IdpassBrowser browser,
    required IdTokenVerifier verifier,
    void Function()? onDispose,
  }) : _browser = browser,
       _verifier = verifier,
       _onDispose = onDispose {
    _login = _buildLogin();
  }

  final IdpassExampleConfig config;
  final IdpassBrowser _browser;
  final IdTokenVerifier _verifier;
  final void Function()? _onDispose;
  final List<void Function(IdpassExampleState)> _listeners = [];

  late IdpassFlutterLogin _login;
  IdpassExampleState _state = const IdpassExampleState(
    status: IdpassExampleStatus.signedOut,
  );
  bool _inFlight = false;
  bool _disposed = false;

  IdpassExampleState get state => _state;
  IdpassSession? get currentSession => _login.currentSession;

  void addListener(void Function(IdpassExampleState) listener) {
    if (!_disposed) _listeners.add(listener);
  }

  void removeListener(void Function(IdpassExampleState) listener) {
    _listeners.remove(listener);
  }

  Future<IdpassExampleState> signIn() async {
    if (_disposed) throw StateError('Controller kapatıldı');
    if (_inFlight) {
      try {
        await _login.signIn();
      } on IdpassLoginRejected catch (error) {
        return IdpassExampleState(
          status: IdpassExampleStatus.rejected,
          errorReason: error.reason,
        );
      }
      return const IdpassExampleState(
        status: IdpassExampleStatus.rejected,
        errorReason: 'busy',
      );
    }

    _inFlight = true;
    _login = _buildLogin();
    _emit(const IdpassExampleState(status: IdpassExampleStatus.signingIn));
    try {
      final session = await _login.signIn();
      return _emit(
        IdpassExampleState(
          status: IdpassExampleStatus.authenticated,
          session: session,
        ),
      );
    } on IdpassLoginRejected catch (error) {
      return _emit(
        IdpassExampleState(
          status: IdpassExampleStatus.rejected,
          errorReason: error.reason,
        ),
      );
    } catch (_) {
      return _emit(
        const IdpassExampleState(
          status: IdpassExampleStatus.rejected,
          errorReason: 'unexpected_error',
        ),
      );
    } finally {
      _inFlight = false;
    }
  }

  IdpassExampleState signOut() {
    if (_disposed) throw StateError('Controller kapatıldı');
    if (_inFlight) throw const IdpassLoginRejected('busy');
    _login = _buildLogin();
    return _emit(
      const IdpassExampleState(status: IdpassExampleStatus.signedOut),
    );
  }

  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _listeners.clear();
    _onDispose?.call();
  }

  IdpassFlutterLogin _buildLogin() => IdpassFlutterLogin(
    issuer: config.issuer,
    clientId: config.clientId,
    redirectUrl: config.redirectUrl,
    scopes: config.scopes,
    browser: _browser,
    verifier: _verifier,
  );

  IdpassExampleState _emit(IdpassExampleState next) {
    _state = next;
    for (final listener in List.of(_listeners)) {
      listener(next);
    }
    return next;
  }
}

class _ValidationOnlyBrowser implements IdpassBrowser {
  const _ValidationOnlyBrowser();

  @override
  Future<AuthorizationResult> authorize(AuthorizationParams params) =>
      Future.error(UnsupportedError('validation_only'));

  @override
  Future<String> exchangeCode(
    AuthorizationParams params,
    AuthorizationResult result,
  ) => Future.error(UnsupportedError('validation_only'));
}

class _ValidationOnlyVerifier implements IdTokenVerifier {
  const _ValidationOnlyVerifier();

  @override
  Future<Map<String, Object?>> verify(
    String idToken, {
    required String issuer,
    required String clientId,
  }) => Future.error(UnsupportedError('validation_only'));
}
