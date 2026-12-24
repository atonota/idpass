import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:idpass_flutter/login.dart';
import 'package:idpass_flutter_example/example_app.dart';
import 'package:idpass_flutter_example/main.dart';

class _FakeBrowser implements IdpassBrowser {
  _FakeBrowser({this.foreignState = false});

  final bool foreignState;
  AuthorizationParams? lastParams;
  int exchanges = 0;

  @override
  Future<AuthorizationResult> authorize(AuthorizationParams params) async {
    lastParams = params;
    return AuthorizationResult(
      code: 'trial-code',
      state: foreignState ? '${params.state}-baska' : params.state,
      codeVerifier: 'v' * 43,
    );
  }

  @override
  Future<String> exchangeCode(
    AuthorizationParams params,
    AuthorizationResult result,
  ) async {
    exchanges++;
    return 'signed-trial-id-token';
  }
}

class _FakeVerifier implements IdTokenVerifier {
  _FakeVerifier(this.browser, {this.foreignNonce});

  final _FakeBrowser browser;
  final String? foreignNonce;

  @override
  Future<Map<String, Object?>> verify(
    String idToken, {
    required String issuer,
    required String clientId,
  }) async {
    final now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return {
      'iss': issuer,
      'aud': clientId,
      'iat': now,
      'exp': now + 120,
      'sub': 'deneme-kullanici',
      'email': 'deneme@idpass.test',
      'email_verified': true,
      'nonce': foreignNonce ?? browser.lastParams!.nonce,
    };
  }
}

final _config = IdpassExampleConfig(
  issuer: 'https://id.idpass.test/realms/trial',
  clientId: 'idpass-flutter-trial',
  redirectUrl: 'https://telefon.idpass.test/giris/donus',
);

void main() {
  testWidgets('doğrulanmış sağlayıcı yanıtı oturum açar', (tester) async {
    final browser = _FakeBrowser();
    final controller = IdpassExampleController(
      config: _config,
      browser: browser,
      verifier: _FakeVerifier(browser),
    );
    addTearDown(controller.dispose);

    await tester.pumpWidget(IdpassExampleApp(controller: controller));
    expect(find.text('Oturum açık değil'), findsOneWidget);

    await tester.tap(find.byKey(const Key('sign-in-button')));
    await tester.pumpAndSettle();

    expect(find.text('Oturum açıldı'), findsOneWidget);
    expect(find.text('Kullanıcı: deneme-kullanici'), findsOneWidget);
    expect(find.text('E-posta: deneme@idpass.test'), findsOneWidget);
    expect(browser.exchanges, 1);

    await tester.tap(find.byKey(const Key('sign-out-button')));
    await tester.pumpAndSettle();
    expect(find.text('Oturum açık değil'), findsOneWidget);
    expect(controller.currentSession, isNull);
  });

  testWidgets('başka isteğin yanıtı reddedilir ve oturum açmaz', (
    tester,
  ) async {
    final browser = _FakeBrowser(foreignState: true);
    final controller = IdpassExampleController(
      config: _config,
      browser: browser,
      verifier: _FakeVerifier(browser),
    );
    addTearDown(controller.dispose);

    await tester.pumpWidget(IdpassExampleApp(controller: controller));
    await tester.tap(find.byKey(const Key('sign-in-button')));
    await tester.pumpAndSettle();

    expect(find.text('Oturum açıldı'), findsNothing);
    expect(find.text('Giriş reddedildi: state_mismatch'), findsOneWidget);
    expect(browser.exchanges, 0);
    expect(controller.currentSession, isNull);
  });

  testWidgets('başka isteğin nonce değeri ve eksik ayar oturum açmaz', (
    tester,
  ) async {
    final browser = _FakeBrowser();
    final controller = IdpassExampleController(
      config: _config,
      browser: browser,
      verifier: _FakeVerifier(browser, foreignNonce: 'baska-nonce'),
    );
    addTearDown(controller.dispose);

    await tester.pumpWidget(IdpassExampleApp(controller: controller));
    await tester.tap(find.byKey(const Key('sign-in-button')));
    await tester.pumpAndSettle();

    expect(find.text('Oturum açıldı'), findsNothing);
    expect(find.text('Giriş reddedildi: nonce_mismatch'), findsOneWidget);
    expect(controller.currentSession, isNull);

    await tester.pumpWidget(const IdpassExampleApp());
    await tester.pumpAndSettle();
    expect(find.byKey(const Key('config-error')), findsOneWidget);
  });
}
