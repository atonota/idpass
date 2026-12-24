import assert from 'node:assert/strict'
import test from 'node:test'
import {spawnSync} from 'node:child_process'
import {mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'

// Flutter çekirdeği saf Dart'tır. Test onu standart dart CLI ile derleyip çalıştırır.
const core = new URL('../sdk/flutter/login.dart', import.meta.url).href

const harness = `
import 'dart:async';
import 'dart:convert';
import '${core}';

class FakeBrowser implements IdpassBrowser {
  FakeBrowser({this.changeState = false, this.idToken = 'demo-id-token'});
  final bool changeState;
  final String idToken;
  final calls = <String>[];
  final enteredExchange = Completer<void>();
  Completer<void>? resume;
  AuthorizationParams? seen;

  @override
  Future<AuthorizationResult> authorize(AuthorizationParams params) async {
    seen = params;
    calls.add('authorize');
    await Future<void>.delayed(const Duration(milliseconds: 5));
    return AuthorizationResult(
      code: 'demo-code',
      state: changeState ? params.state + '-baska' : params.state,
      codeVerifier: 'v' * 43,
    );
  }

  @override
  Future<String> exchangeCode(AuthorizationParams params, AuthorizationResult result) async {
    calls.add('exchange');
    if (!enteredExchange.isCompleted) enteredExchange.complete();
    await resume?.future;
    return idToken;
  }
}

class FakeVerifier implements IdTokenVerifier {
  FakeVerifier(this.browser, {this.nonce});
  final FakeBrowser browser;
  final String? nonce;
  Map<String, Object?> changes = {};

  @override
  Future<Map<String, Object?>> verify(String idToken, {required String issuer, required String clientId}) async {
    if (idToken != 'demo-id-token') throw StateError('imza geçersiz');
    return {
      'iss': issuer,
      'aud': clientId,
      'exp': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 60,
      'iat': DateTime.now().millisecondsSinceEpoch ~/ 1000,
      'sub': 'demo-kullanici',
      'email': 'demo@idpass.test',
      'email_verified': true,
      'nonce': nonce ?? browser.seen!.nonce,
      ...changes,
    };
  }
}

IdpassFlutterLogin build(FakeBrowser browser, {String? nonce}) => IdpassFlutterLogin(
      issuer: 'https://id.idpass.test/realms/idpass',
      clientId: 'idpass-flutter',
      redirectUrl: 'com.atonota.idpass:/oauth2redirect',
      browser: browser,
      verifier: FakeVerifier(browser, nonce: nonce),
    );

Future<Map<String, Object?>> attempt(IdpassFlutterLogin login) async {
  try {
    final session = await login.signIn();
    return {'ok': true, 'subject': session.subject, 'email': session.email};
  } on IdpassLoginRejected catch (error) {
    return {'ok': false, 'reason': error.reason};
  }
}

void report(Map<String, Object?> result, FakeBrowser browser, IdpassFlutterLogin login) {
  print(jsonEncode({
    ...result,
    'calls': browser.calls,
    'session': login.currentSession?.subject,
    'method': browser.seen?.codeChallengeMethod,
    'stateLength': browser.seen?.state.length,
    'nonceLength': browser.seen?.nonce.length,
    'stateIsNotNonce': browser.seen?.state != browser.seen?.nonce,
  }));
}
`

function runDart(body) {
  const dir = mkdtempSync(join(tmpdir(), 'id-192-'))
  try {
    const file = join(dir, 'main.dart')
    writeFileSync(file, `${harness}\nFuture<void> main() async {\n${body}\n}\n`)
    const run = spawnSync('dart', ['run', file], {cwd: dir, encoding: 'utf8', timeout: 120_000})
    assert.ifError(run.error)
    assert.equal(run.status, 0, run.stderr || run.stdout)
    const lines = run.stdout.trim().split('\n')
    return JSON.parse(lines.at(-1))
  } finally {
    rmSync(dir, {recursive: true, force: true})
  }
}

test('ID-192-A Flutter tek girişle doğrulanmış demo hesabını tanır', () => {
  const out = runDart(`
  final browser = FakeBrowser();
  final login = build(browser);
  report(await attempt(login), browser, login);
  `)
  assert.equal(out.ok, true)
  assert.equal(out.subject, 'demo-kullanici')
  assert.equal(out.email, 'demo@idpass.test')
  assert.equal(out.session, 'demo-kullanici')
  assert.deepEqual(out.calls, ['authorize', 'exchange'])
  assert.equal(out.method, 'S256')
  assert.ok(out.stateLength >= 43)
  assert.ok(out.nonceLength >= 43)
  assert.equal(out.stateIsNotNonce, true)
})

test('ID-192-B farklı state değeri reddedilir, yerel oturum oluşmaz', () => {
  const out = runDart(`
  final browser = FakeBrowser(changeState: true);
  final login = build(browser);
  report(await attempt(login), browser, login);
  `)
  assert.equal(out.ok, false)
  assert.equal(out.reason, 'state_mismatch')
  assert.deepEqual(out.calls, ['authorize'])
  assert.equal(out.session, null)
})

test('ID-192 başka girişe ait nonce reddedilir', () => {
  const out = runDart(`
  final browser = FakeBrowser();
  final login = build(browser, nonce: 'baska-girisin-nonce-degeri');
  report(await attempt(login), browser, login);
  `)
  assert.equal(out.ok, false)
  assert.equal(out.reason, 'nonce_mismatch')
  assert.equal(out.session, null)
})

test('ID-192 imzası doğrulanmayan kimlik belirteci reddedilir', () => {
  const out = runDart(`
  final browser = FakeBrowser(idToken: 'imzasiz-belirtec');
  final login = build(browser);
  report(await attempt(login), browser, login);
  `)
  assert.equal(out.ok, false)
  assert.equal(out.reason, 'id_token_invalid')
  assert.equal(out.session, null)
})

test('ID-192 dönüş yalnız bir kez işlenir, ikinci eşzamanlı giriş reddedilir', () => {
  const out = runDart(`
  final browser = FakeBrowser();
  final login = build(browser);
  final first = attempt(login);
  final second = await attempt(login);
  final firstResult = await first;
  report({'ok': firstResult['ok'], 'second': second['reason']}, browser, login);
  `)
  assert.equal(out.ok, true)
  assert.equal(out.second, 'busy')
  assert.deepEqual(out.calls, ['authorize', 'exchange'])
  assert.equal(out.session, 'demo-kullanici')
})

test('ID-192 kod değişimi bitmeden başka oturum başlayamaz', () => {
  const out = runDart(`
  final browser = FakeBrowser()..resume = Completer<void>();
  final login = build(browser);
  final first = attempt(login);
  await browser.enteredExchange.future;
  final second = attempt(login);
  browser.resume!.complete();
  final result = await first;
  report({'ok': result['ok'], 'second': (await second)['reason']}, browser, login);
  `)
  assert.equal(out.second, 'busy')
  assert.equal(out.ok, true)
  assert.deepEqual(out.calls, ['authorize', 'exchange'])
})

test('ID-192 güvenli olmayan dönüş adresleri ve kimlik sağlayıcıları reddedilir', () => {
  const out = runDart(`
  final browser = FakeBrowser();
  bool valid(String url, {String issuer = 'https://id.example/realms/demo'}) {
    try {
      IdpassFlutterLogin(issuer: issuer, clientId: 'demo', redirectUrl: url,
          browser: browser, verifier: FakeVerifier(browser));
      return true;
    } on ArgumentError {
      return false;
    }
  }
  print(jsonEncode({
    'valid': valid('https://app.example/login') && valid('com.example.app:/login'),
    'bad': ['http://app.example/login', 'myapp:/login', 'javascript:alert(1)',
      'com.example:/login?code=old', 'https://app.example/login#fragment',
      'https://user:pass@app.example/login', 'com.example://user@app.example/login']
      .where((url) => valid(url)).toList(),
    'issuer': valid('com.example:/login', issuer: 'https://user:pass@id.example/realms/demo'),
  }));
  `)
  assert.equal(out.valid, true)
  assert.deepEqual(out.bad, [])
  assert.equal(out.issuer, false)
})

test('ID-192 imzalı kullanıcı bilgilerinde hedef, sağlayıcı ve süre denetlenir', () => {
  const out = runDart(`
  final accepted = <String>[];
  for (final change in <Map<String, Object?>>[
    {'iss': 'https://other.example'}, {'aud': 'another'}, {'exp': null},
    {'exp': 1}, {'iat': null}, {'iat': 9999999999}, {'azp': 'another'},
    {'aud': ['idpass-flutter', 'other']},
  ]) {
    final browser = FakeBrowser();
    final verifier = FakeVerifier(browser)..changes = change;
    final login = IdpassFlutterLogin(issuer: 'https://id.example', clientId: 'idpass-flutter',
      redirectUrl: 'com.example:/login', browser: browser, verifier: verifier);
    if ((await attempt(login))['ok'] == true) accepted.add(change.keys.first);
  }
  print(jsonEncode(accepted));
  `)
  assert.deepEqual(out, [])
})
