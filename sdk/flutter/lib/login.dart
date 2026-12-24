/// idpass Flutter girişi için ortak çekirdek.
///
/// Bu dosya yalnız `dart:` kitaplıklarını kullanır. Flutter olmadan da derlenir.
/// Sistem tarayıcısı ve imza doğrulaması dışarıdan verilir.
/// Gerçek bağdaştırıcılar `appauth_adapter.dart` dosyasındadır.
library;

import 'dart:convert';
import 'dart:math';

/// Sistem tarayıcısına giden yetki isteğinin değerleri.
class AuthorizationParams {
  const AuthorizationParams({
    required this.issuer,
    required this.clientId,
    required this.redirectUrl,
    required this.scopes,
    required this.state,
    required this.nonce,
  });

  final String issuer;
  final String clientId;
  final String redirectUrl;
  final List<String> scopes;
  final String state;
  final String nonce;

  /// Kod akışı yalnız S256 PKCE korumasıyla çalışır.
  String get codeChallengeMethod => 'S256';
}

/// Sistem tarayıcısından dönen yetki yanıtı.
class AuthorizationResult {
  const AuthorizationResult({
    required this.code,
    required String state,
    required this.codeVerifier,
  }) : state = state,
       _nativeRequest = null;

  /// AppAuth kendi state değerini denetler ve Dart tarafına göndermez.
  const AuthorizationResult.appAuth({
    required this.code,
    required this.codeVerifier,
    required AuthorizationParams request,
  }) : state = null,
       _nativeRequest = request;

  final String code;
  final String? state;
  final AuthorizationParams? _nativeRequest;
  final String codeVerifier;
}

/// Sistem tarayıcısıyla yetki kodu alan ve kodu belirteçle değiştiren istemci.
abstract interface class IdpassBrowser {
  Future<AuthorizationResult> authorize(AuthorizationParams params);

  /// Kodu değiştirir. Yalnız kimlik belirtecini döndürür.
  Future<String> exchangeCode(
    AuthorizationParams params,
    AuthorizationResult result,
  );
}

/// Kimlik belirtecinin imzasını, sağlayıcısını, hedefini ve süresini doğrular.
/// Doğrulama hazır bir JOSE kitaplığıyla yapılır.
abstract interface class IdTokenVerifier {
  Future<Map<String, Object?>> verify(
    String idToken, {
    required String issuer,
    required String clientId,
  });
}

/// Doğrulanmış kullanıcının bellekteki yerel oturumu.
/// Belirteç veya parola tutmaz.
class IdpassSession {
  const IdpassSession({required this.subject, this.email, this.name});

  final String subject;
  final String? email;
  final String? name;
}

/// Giriş reddedildi. `reason` güvenli bir koddur.
class IdpassLoginRejected implements Exception {
  const IdpassLoginRejected(this.reason);

  final String reason;

  @override
  String toString() => 'idpass girişi reddedildi: $reason';
}

/// idpass ile Flutter uygulamasında oturum açar.
class IdpassFlutterLogin {
  IdpassFlutterLogin({
    required String issuer,
    required this.clientId,
    required this.redirectUrl,
    required IdpassBrowser browser,
    required IdTokenVerifier verifier,
    List<String> scopes = const ['openid', 'profile', 'email'],
  }) : issuer = _checkIssuer(issuer),
       scopes = List.unmodifiable(scopes),
       _browser = browser,
       _verifier = verifier {
    if (clientId.trim().isEmpty) throw ArgumentError('clientId');
    _checkRedirect(redirectUrl);
    if (!this.scopes.contains('openid'))
      throw ArgumentError.value(scopes, 'scopes');
  }

  final String issuer;
  final String clientId;
  final String redirectUrl;
  final List<String> scopes;
  final IdpassBrowser _browser;
  final IdTokenVerifier _verifier;
  final Random _random = Random.secure();

  AuthorizationParams? _pending;
  IdpassSession? _session;

  IdpassSession? get currentSession => _session;

  /// Sistem tarayıcısını açar ve doğrulanmış kullanıcıyı döndürür.
  Future<IdpassSession> signIn() async {
    // Aynı anda yalnız bir giriş beklenir. Her dönüş bir kez işlenir.
    if (_pending != null) throw const IdpassLoginRejected('busy');
    final params = AuthorizationParams(
      issuer: issuer,
      clientId: clientId,
      redirectUrl: redirectUrl,
      scopes: scopes,
      state: _randomValue(),
      nonce: _randomValue(),
    );
    _pending = params;
    try {
      final AuthorizationResult result;
      try {
        result = await _browser.authorize(params);
      } catch (_) {
        throw const IdpassLoginRejected('authorize_failed');
      }
      _checkResponse(params, result);

      final String idToken;
      try {
        idToken = await _browser.exchangeCode(params, result);
      } catch (_) {
        throw const IdpassLoginRejected('token_failed');
      }

      final Map<String, Object?> claims;
      try {
        claims = await _verifier.verify(
          idToken,
          issuer: issuer,
          clientId: clientId,
        );
      } catch (_) {
        throw const IdpassLoginRejected('id_token_invalid');
      }
      validateIdpassClaims(claims, issuer: issuer, clientId: clientId);
      if (claims['nonce'] != params.nonce) {
        throw const IdpassLoginRejected('nonce_mismatch');
      }
      final subject = claims['sub'];
      if (subject is! String || subject.isEmpty) {
        throw const IdpassLoginRejected('id_token_invalid');
      }
      final email = claims['email_verified'] == true ? claims['email'] : null;
      final name = claims['name'];
      return _session = IdpassSession(
        subject: subject,
        email: email is String ? email : null,
        name: name is String ? name : null,
      );
    } finally {
      _pending = null;
    }
  }

  void _checkResponse(AuthorizationParams params, AuthorizationResult result) {
    if (result.state != params.state &&
        !identical(result._nativeRequest, params)) {
      throw const IdpassLoginRejected('state_mismatch');
    }
    if (result.code.isEmpty ||
        !_verifierPattern.hasMatch(result.codeVerifier)) {
      throw const IdpassLoginRejected('pkce_missing');
    }
  }

  String _randomValue() {
    final bytes = List<int>.generate(32, (_) => _random.nextInt(256));
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  static final _verifierPattern = RegExp(r'^[A-Za-z0-9\-._~]{43,128}$');

  static void _checkRedirect(String redirect) {
    final uri = Uri.tryParse(redirect);
    if (uri == null || !_plainUri(uri, redirect))
      throw ArgumentError('redirectUrl');
    final https = uri.scheme == 'https' && uri.host.isNotEmpty;
    final appScheme =
        RegExp(r'^[a-z][a-z0-9-]*(\.[a-z0-9][a-z0-9-]*)+$')
            .hasMatch(uri.scheme) &&
        !uri.hasAuthority &&
        uri.path.startsWith('/') &&
        uri.path.length > 1;
    if (!https && !appScheme) throw ArgumentError('redirectUrl');
  }

  static String _checkIssuer(String issuer) {
    idpassKeySetUri(issuer);
    return issuer;
  }
}

bool _plainUri(Uri uri, String raw) =>
    !uri.hasQuery &&
    !uri.hasFragment &&
    uri.userInfo.isEmpty &&
    !raw.contains('@') &&
    !raw.contains(r'\') &&
    !RegExp(r'\s').hasMatch(raw);

/// Anahtar adresini yalnız sunucunun kayıtlı HTTPS adresinden üretin.
Uri idpassKeySetUri(String issuer) {
  final uri = Uri.tryParse(issuer);
  if (uri == null ||
      uri.scheme != 'https' ||
      uri.host.isEmpty ||
      !_plainUri(uri, issuer) ||
      issuer.endsWith('/') ||
      uri.toString() != issuer) {
    throw ArgumentError('issuer');
  }
  return Uri.parse('$issuer/protocol/openid-connect/certs');
}

void validateIdpassClaims(
  Map<String, Object?> claims, {
  required String issuer,
  required String clientId,
}) {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  final exp = claims['exp'];
  final iat = claims['iat'];
  final aud = claims['aud'];
  final audiences = aud is List ? aud : [aud];
  if (claims['iss'] != issuer ||
      !audiences.contains(clientId) ||
      !audiences.every((value) => value is String && value.isNotEmpty) ||
      ((audiences.length > 1 || claims.containsKey('azp')) &&
          claims['azp'] != clientId) ||
      exp is! int ||
      exp <= now ||
      iat is! int ||
      iat > now ||
      iat <= 0) {
    throw const IdpassLoginRejected('id_token_invalid');
  }
}
