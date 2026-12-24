import 'dart:async';
import 'dart:convert';

import 'package:flutter_appauth/flutter_appauth.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:idpass_flutter/appauth_adapter.dart';
import 'package:jose/jose.dart';

const issuer = 'https://id.example/realms/demo';
const client = 'flutter-demo';
const redirect = 'com.example.app:/return';

String signed(
  JsonWebKey key,
  String nonce, [
  Map<String, Object> changes = const {},
]) {
  final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
  return (JsonWebSignatureBuilder()
        ..content = {
          'iss': issuer,
          'aud': client,
          'iat': now,
          'exp': now + 120,
          'sub': 'demo',
          'nonce': nonce,
          ...changes,
        }
        ..addRecipient(key, algorithm: 'RS256'))
      .build()
      .toCompactSerialization();
}

// Only replace the device boundary. AppAuth owns native state validation.
class Device extends FlutterAppAuth {
  Device(this.key, {this.stateError = false});
  final JsonWebKey key;
  final bool stateError;
  int exchanges = 0;

  @override
  Future<AuthorizationResponse> authorize(AuthorizationRequest request) async {
    expect(request.redirectUrl, redirect);
    expect(request.issuer, issuer);
    expect(request.scopes, contains('openid'));
    if (stateError) throw StateError('state');
    return AuthorizationResponse(
      authorizationCode: 'code',
      codeVerifier: 'v' * 43,
      nonce: request.nonce,
    );
  }

  @override
  Future<TokenResponse> token(TokenRequest request) async {
    exchanges++;
    expect(request.codeVerifier, 'v' * 43);
    expect(request.authorizationCode, 'code');
    return TokenResponse(
      null,
      null,
      null,
      signed(key, request.nonce!),
      null,
      null,
      null,
    );
  }
}

void main() {
  final key = JsonWebKey.generate('RS256', keyBitLength: 2048);
  final public = Map.of(key.toJson())
    ..removeWhere(
      (field, _) => !['kty', 'n', 'e', 'kid', 'alg'].contains(field),
    );

  JoseIdTokenVerifier verifier({Uri? url}) {
    final result = JoseIdTokenVerifier(
      url ?? idpassKeySetUri(issuer),
      client: MockClient((request) async {
        expect(request.url.toString(), '$issuer/protocol/openid-connect/certs');
        expect(request.followRedirects, isFalse);
        return http.Response(
          jsonEncode({
            'keys': [public],
          }),
          200,
        );
      }),
    );
    addTearDown(result.close);
    return result;
  }

  IdpassFlutterLogin login(Device device) => IdpassFlutterLogin(
    issuer: issuer,
    clientId: client,
    redirectUrl: redirect,
    browser: AppAuthBrowser(device),
    verifier: verifier(),
  );

  test('AppAuth code and nonce lead to a signed identity', () async {
    final device = Device(key);
    expect((await login(device).signIn()).subject, 'demo');
    expect(device.exchanges, 1);
  });

  test(
    'a slow key response times out during the body and permits retry',
    () async {
      var bodyStarted = false;
      final stalled = StreamController<List<int>>(
        onListen: () => bodyStarted = true,
      );
      var attempts = 0;
      final keys = JoseIdTokenVerifier(
        idpassKeySetUri(issuer),
        client: MockClient.streaming((request, body) async {
          if (++attempts == 1) {
            await Future<void>.delayed(const Duration(seconds: 3));
            return http.StreamedResponse(stalled.stream, 200);
          }
          final jwks = jsonEncode({
            'keys': [public],
          });
          return http.StreamedResponse(Stream.value(utf8.encode(jwks)), 200);
        }),
      );
      addTearDown(keys.close);
      final flow = IdpassFlutterLogin(
        issuer: issuer,
        clientId: client,
        redirectUrl: redirect,
        browser: AppAuthBrowser(Device(key)),
        verifier: keys,
      );
      await expectLater(
        flow.signIn().timeout(const Duration(seconds: 6)),
        throwsA(
          isA<IdpassLoginRejected>().having(
            (e) => e.reason,
            'reason',
            'id_token_invalid',
          ),
        ),
      );
      expect(bodyStarted, isTrue);
      expect(flow.currentSession, isNull);
      await stalled.close();
      expect((await flow.signIn()).subject, 'demo');
      expect(attempts, 2);
    },
  );

  test('a native state error stops code exchange', () async {
    final device = Device(key, stateError: true);
    final flow = login(device);
    await expectLater(flow.signIn(), throwsA(isA<IdpassLoginRejected>()));
    expect(flow.currentSession, isNull);
    expect(device.exchanges, 0);
  });

  test('reject wrong key, client, issue time, and a foreign key set', () async {
    final check = verifier();
    for (final token in [
      signed(JsonWebKey.generate('RS256', keyBitLength: 2048), 'n'),
      signed(key, 'n', {'azp': 'other'}),
      signed(key, 'n', {'iat': 9999999999}),
    ]) {
      await expectLater(
        check.verify(token, issuer: issuer, clientId: client),
        throwsA(isA<Exception>()),
      );
    }
    final other = verifier(url: Uri.parse('https://other.example/keys'));
    await expectLater(
      other.verify(signed(key, 'n'), issuer: issuer, clientId: client),
      throwsArgumentError,
    );
  });
}
