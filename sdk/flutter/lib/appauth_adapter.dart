/// Flutter uygulamasında kullanılan gerçek bağdaştırıcılar.
///
/// `flutter_appauth` sistem tarayıcısını açar ve PKCE S256 değerini üretir.
/// `jose` kimlik belirtecinin imzasını sağlayıcının anahtarlarıyla doğrular.
library;

import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:http/http.dart' as http;
import 'package:jose/jose.dart';

import 'login.dart';

export 'login.dart';

/// Sistem tarayıcısına giden standart AppAuth istemcisi.
class AppAuthBrowser implements IdpassBrowser {
  const AppAuthBrowser([this._appAuth = const FlutterAppAuth()]);

  final FlutterAppAuth _appAuth;

  @override
  Future<AuthorizationResult> authorize(AuthorizationParams params) async {
    // AppAuth tarayıcı dönüşünde kendi state değerini yerelde karşılaştırır.
    // Değer farklıysa AppAuth hata verir ve çekirdek girişi reddeder.
    final response = await _appAuth.authorize(
      AuthorizationRequest(
        params.clientId,
        params.redirectUrl,
        issuer: params.issuer,
        scopes: params.scopes,
        nonce: params.nonce,
      ),
    );
    if (response.nonce != params.nonce) throw StateError('nonce');
    return AuthorizationResult.appAuth(
      request: params,
      code: response.authorizationCode ?? '',
      codeVerifier: response.codeVerifier ?? '',
    );
  }

  @override
  Future<String> exchangeCode(
    AuthorizationParams params,
    AuthorizationResult result,
  ) async {
    final tokens = await _appAuth.token(
      TokenRequest(
        params.clientId,
        params.redirectUrl,
        issuer: params.issuer,
        scopes: params.scopes,
        authorizationCode: result.code,
        codeVerifier: result.codeVerifier,
        nonce: params.nonce,
      ),
    );
    final idToken = tokens.idToken;
    if (idToken == null || idToken.isEmpty) throw StateError('id_token yok');
    return idToken;
  }
}

/// Kimlik belirtecini `jose` kitaplığıyla doğrular.
///
/// Keycloak anahtar adresi `<issuer>/protocol/openid-connect/certs` biçimindedir.
class JoseIdTokenVerifier implements IdTokenVerifier {
  JoseIdTokenVerifier(this.jwksUri, {http.Client? client})
    : _client = _KeyClient(client ?? http.Client());

  final Uri jwksUri;
  final _KeyClient _client;
  // JOSE applies this deadline to HTTP get(), including the full response body.
  late final _loader = DefaultJsonWebKeySetLoader(
    httpClient: _client,
    timeout: const Duration(seconds: 5),
  );

  void close() => _client.close();

  @override
  Future<Map<String, Object?>> verify(
    String idToken, {
    required String issuer,
    required String clientId,
  }) async {
    if (jwksUri != idpassKeySetUri(issuer)) {
      throw ArgumentError('jwksUri');
    }
    final keys = JsonWebKeyStore()..addKeySetUrl(jwksUri);
    final jwt = await JsonWebKeySetLoader.runZoned(
      () => JsonWebToken.decodeAndVerify(
        idToken,
        keys,
        allowedArguments: const ['RS256'],
      ),
      loader: _loader,
    );
    final errors = jwt.claims.validate(
      issuer: Uri.parse(issuer),
      clientId: clientId,
    );
    if (errors.isNotEmpty) throw errors.first;
    final claims = Map<String, Object?>.from(jwt.claims.toJson());
    validateIdpassClaims(claims, issuer: issuer, clientId: clientId);
    return claims;
  }
}

class _KeyClient extends http.BaseClient {
  _KeyClient(this.client);
  final http.Client client;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    request.followRedirects = false;
    return client.send(request);
  }

  @override
  void close() => client.close();
}
