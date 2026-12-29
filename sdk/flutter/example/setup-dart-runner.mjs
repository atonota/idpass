// Dart program that runs the positive and negative HTTPS OIDC flows
// against the clean project. Written to disk by setup-verify.mjs.

export const DART_VERIFY_RUNNER = String.raw`
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:idpass_flutter/login.dart';
import 'package:idpass_flutter_example/example_app.dart';

const List<int> _sha256K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

int _rotr(int x, int n) => ((x & 0xffffffff) >>> n) | ((x << (32 - n)) & 0xffffffff);
int _shr(int x, int n) => (x & 0xffffffff) >>> n;

Uint8List sha256Bytes(List<int> input) {
  final bitLen = input.length * 8;
  final padZeroes = (56 - ((input.length + 1) % 64) + 64) % 64;
  final total = input.length + 1 + padZeroes + 8;
  final data = Uint8List(total);
  data.setRange(0, input.length, input);
  data[input.length] = 0x80;
  final bd = ByteData.sublistView(data);
  bd.setUint32(total - 8, (bitLen >>> 32) & 0xffffffff, Endian.big);
  bd.setUint32(total - 4, bitLen & 0xffffffff, Endian.big);

  var h0 = 0x6a09e667;
  var h1 = 0xbb67ae85;
  var h2 = 0x3c6ef372;
  var h3 = 0xa54ff53a;
  var h4 = 0x510e527f;
  var h5 = 0x9b05688c;
  var h6 = 0x1f83d9ab;
  var h7 = 0x5be0cd19;

  final w = List<int>.filled(64, 0);
  for (var offset = 0; offset < total; offset += 64) {
    for (var i = 0; i < 16; i++) {
      w[i] = bd.getUint32(offset + i * 4, Endian.big);
    }
    for (var i = 16; i < 64; i++) {
      final s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ _shr(w[i - 15], 3);
      final s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ _shr(w[i - 2], 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff;
    }
    var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (var i = 0; i < 64; i++) {
      final S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25);
      final ch = (e & f) ^ ((~e & 0xffffffff) & g);
      final temp1 = (h + S1 + ch + _sha256K[i] + w[i]) & 0xffffffff;
      final S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22);
      final maj = (a & b) ^ (a & c) ^ (b & c);
      final temp2 = (S0 + maj) & 0xffffffff;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & 0xffffffff;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & 0xffffffff;
    }
    h0 = (h0 + a) & 0xffffffff;
    h1 = (h1 + b) & 0xffffffff;
    h2 = (h2 + c) & 0xffffffff;
    h3 = (h3 + d) & 0xffffffff;
    h4 = (h4 + e) & 0xffffffff;
    h5 = (h5 + f) & 0xffffffff;
    h6 = (h6 + g) & 0xffffffff;
    h7 = (h7 + h) & 0xffffffff;
  }

  final out = Uint8List(32);
  final outBd = ByteData.sublistView(out);
  final words = [h0, h1, h2, h3, h4, h5, h6, h7];
  for (var i = 0; i < 8; i++) {
    outBd.setUint32(i * 4, words[i], Endian.big);
  }
  return out;
}

BigInt _bytesToBigInt(List<int> bytes) {
  var result = BigInt.zero;
  for (final byte in bytes) {
    result = (result << 8) | BigInt.from(byte & 0xff);
  }
  return result;
}

Uint8List _bigIntToFixedBytes(BigInt value, int length) {
  final out = Uint8List(length);
  var cur = value;
  for (var i = length - 1; i >= 0; i--) {
    out[i] = (cur & BigInt.from(0xff)).toInt();
    cur = cur >> 8;
  }
  return out;
}

const List<int> _sha256DigestInfoPrefix = [
  0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
  0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
];

class HttpsOidcBrowser implements IdpassBrowser {
  HttpsOidcBrowser(this.client, {this.overrideCallbackLocation, this.holdExchange});

  final HttpClient client;
  final String? overrideCallbackLocation;
  final Completer<void>? holdExchange;
  final Random _random = Random.secure();
  final enteredExchange = Completer<void>();
  String? lastChallengeMethod;

  String _makeVerifier() {
    final bytes = List<int>.generate(32, (_) => _random.nextInt(256));
    return base64Url.encode(bytes).replaceAll('=', '');
  }

  @override
  Future<AuthorizationResult> authorize(AuthorizationParams params) async {
    lastChallengeMethod = params.codeChallengeMethod;
    final verifier = _makeVerifier();
    final challenge = base64Url.encode(sha256Bytes(ascii.encode(verifier))).replaceAll('=', '');

    final String location;
    if (overrideCallbackLocation != null) {
      location = overrideCallbackLocation!;
    } else {
      final authUri = Uri.parse(params.issuer + '/protocol/openid-connect/auth').replace(
        queryParameters: {
          'client_id': params.clientId,
          'redirect_uri': params.redirectUrl,
          'response_type': 'code',
          'scope': params.scopes.join(' '),
          'state': params.state,
          'nonce': params.nonce,
          'code_challenge': challenge,
          'code_challenge_method': params.codeChallengeMethod,
        },
      );
      final req = await client.getUrl(authUri);
      req.followRedirects = false;
      final res = await req.close();
      await res.drain<void>();
      if (res.statusCode != 302) {
        throw StateError('Yetkilendirme yönlendirmesi alınamadı: ' + res.statusCode.toString());
      }
      location = res.headers.value(HttpHeaders.locationHeader) ?? '';
    }

    if (location.split('?').first != params.redirectUrl) {
      throw StateError('Kayıtlı olmayan dönüş adresi');
    }
    final query = Uri.splitQueryString(location.contains('?') ? location.split('?').sublist(1).join('?') : '');
    return AuthorizationResult(
      code: query['code'] ?? '',
      state: query['state'] ?? '',
      codeVerifier: verifier,
    );
  }

  @override
  Future<String> exchangeCode(AuthorizationParams params, AuthorizationResult result) async {
    if (!enteredExchange.isCompleted) enteredExchange.complete();
    if (holdExchange != null) await holdExchange!.future;

    final tokenUri = Uri.parse(params.issuer + '/protocol/openid-connect/token');
    final req = await client.postUrl(tokenUri);
    req.followRedirects = false;
    req.headers.contentType = ContentType('application', 'x-www-form-urlencoded', charset: 'utf-8');
    final body = Uri(
      queryParameters: {
        'grant_type': 'authorization_code',
        'client_id': params.clientId,
        'redirect_uri': params.redirectUrl,
        'code': result.code,
        'code_verifier': result.codeVerifier,
      },
    ).query;
    req.write(body);
    final res = await req.close();
    final text = await utf8.decoder.bind(res).join();
    if (res.statusCode != 200) {
      throw StateError('Kod takası başarısız: ' + res.statusCode.toString());
    }
    final data = jsonDecode(text) as Map<String, Object?>;
    final idToken = data['id_token'];
    if (idToken is! String || idToken.isEmpty) throw StateError('id_token yok');
    return idToken;
  }
}

class HttpsJwksVerifier implements IdTokenVerifier {
  HttpsJwksVerifier(this.jwksUri, this.client);

  final Uri jwksUri;
  final HttpClient client;

  @override
  Future<Map<String, Object?>> verify(
    String idToken, {
    required String issuer,
    required String clientId,
  }) async {
    if (jwksUri != idpassKeySetUri(issuer)) {
      throw ArgumentError('jwksUri');
    }
    final parts = idToken.split('.');
    if (parts.length != 3) throw StateError('Geçersiz JWT biçimi');
    final header = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[0])))) as Map<String, Object?>;
    if (header['alg'] != 'RS256' || header['kid'] is! String) {
      throw StateError('Desteklenmeyen algoritma');
    }

    final req = await client.getUrl(jwksUri).timeout(const Duration(seconds: 5));
    req.followRedirects = false;
    final res = await req.close().timeout(const Duration(seconds: 5));
    final body = await utf8.decoder.bind(res).join().timeout(const Duration(seconds: 5));
    if (res.statusCode != 200) throw StateError('JWKS alınamadı');
    final jwks = jsonDecode(body) as Map<String, Object?>;
    final keys = (jwks['keys'] as List<Object?>?) ?? const [];

    Map<String, Object?>? matchingKey;
    for (final item in keys) {
      if (item is Map<String, Object?> &&
          item['kty'] == 'RSA' &&
          item['kid'] == header['kid'] &&
          (item['alg'] == null || item['alg'] == 'RS256') &&
          (item['use'] == null || item['use'] == 'sig')) {
        matchingKey = item;
        break;
      }
    }
    if (matchingKey == null) throw StateError('Eşleşen JWK yok');

    var nBytes = base64Url.decode(base64Url.normalize(matchingKey['n'] as String));
    while (nBytes.length > 1 && nBytes.first == 0) {
      nBytes = nBytes.sublist(1);
    }
    final eBytes = base64Url.decode(base64Url.normalize(matchingKey['e'] as String));
    final sigBytes = base64Url.decode(base64Url.normalize(parts[2]));
    final kLen = nBytes.length;
    if (kLen < 256 || sigBytes.length != kLen) throw StateError('Geçersiz RSA boyutu');

    final n = _bytesToBigInt(nBytes);
    final e = _bytesToBigInt(eBytes);
    final s = _bytesToBigInt(sigBytes);
    if (s >= n || e < BigInt.from(3) || e.isEven) throw StateError('Geçersiz RSA parametresi');

    final em = _bigIntToFixedBytes(s.modPow(e, n), kLen);
    final digest = sha256Bytes(utf8.encode(parts[0] + '.' + parts[1]));
    final tLen = _sha256DigestInfoPrefix.length + digest.length;
    final psLen = kLen - tLen - 3;
    if (psLen < 8) throw StateError('Geçersiz dolgu boyutu');

    final expected = Uint8List(kLen);
    expected[0] = 0x00;
    expected[1] = 0x01;
    for (var i = 0; i < psLen; i++) {
      expected[2 + i] = 0xff;
    }
    expected[2 + psLen] = 0x00;
    expected.setRange(3 + psLen, 3 + psLen + _sha256DigestInfoPrefix.length, _sha256DigestInfoPrefix);
    expected.setRange(3 + psLen + _sha256DigestInfoPrefix.length, kLen, digest);

    var diff = 0;
    for (var i = 0; i < kLen; i++) {
      diff |= em[i] ^ expected[i];
    }
    if (diff != 0) throw StateError('RS256 imzası doğrulanamadı');

    final claims = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(parts[1])))) as Map<String, Object?>;
    validateIdpassClaims(claims, issuer: issuer, clientId: clientId);
    return claims;
  }
}

Future<Map<String, Object?>> _control(HttpClient client, Uri origin, Map<String, Object?> payload) async {
  final req = await client.postUrl(origin.replace(path: '/__control'));
  req.headers.contentType = ContentType.json;
  req.write(jsonEncode(payload));
  final res = await req.close();
  final text = await utf8.decoder.bind(res).join();
  return jsonDecode(text) as Map<String, Object?>;
}

Future<void> main(List<String> args) async {
  final issuer = args[0];
  final clientId = args[1];
  final redirectUrl = args[2];
  final caPemPath = args[3];

  final tlsContext = SecurityContext(withTrustedRoots: false)..setTrustedCertificates(caPemPath);
  final client = HttpClient(context: tlsContext);
  final origin = Uri.parse(issuer);
  final config = IdpassExampleConfig(issuer: issuer, clientId: clientId, redirectUrl: redirectUrl);
  final verifier = HttpsJwksVerifier(config.jwksUri, client);
  final steps = <Map<String, Object?>>[];

  try {
    // 1. Olumlu akış: gerçek HTTPS sağlayıcı yanıtı doğrulanır ve oturum açılır.
    await _control(client, origin, {'reset': true, 'mode': 'normal'});
    final okBrowser = HttpsOidcBrowser(client);
    final okController = IdpassExampleController(config: config, browser: okBrowser, verifier: verifier);
    final okState = await okController.signIn();
    final serverAfterOk = await _control(client, origin, {});
    final subject = okState.session?.subject;
    final email = okState.session?.email;
    okController.signOut();
    final signedOutSession = okController.currentSession?.subject;
    okController.dispose();
    steps.add({
      'name': 'valid_login',
      'expected': 'Kayıtlı dönüş adresi, PKCE S256 ve RS256 JWKS doğrulamasıyla oturum açılır.',
      'observed': {
        'status': okState.statusName,
        'subject': subject,
        'email': email,
        'pkceMethod': okBrowser.lastChallengeMethod,
        'tokenExchanges': serverAfterOk['tokenExchanges'],
        'signedOutSession': signedOutSession,
      },
      'passed': okState.status == IdpassExampleStatus.authenticated &&
          subject == 'deneme-flutter-kisi' &&
          email == 'deneme-flutter@idpass.test' &&
          okBrowser.lastChallengeMethod == 'S256' &&
          serverAfterOk['tokenExchanges'] == 1 &&
          signedOutSession == null,
    });

    // 2. Sınır denemesi A: başka isteğin state yanıtı oturum açmaz, kod takası yapılmaz.
    await _control(client, origin, {'reset': true, 'mode': 'normal'});
    final otherChallenge = base64Url.encode(sha256Bytes(ascii.encode('x' * 43))).replaceAll('=', '');
    final otherReq = await client.getUrl(
      Uri.parse('$issuer/protocol/openid-connect/auth').replace(
        queryParameters: {
          'client_id': clientId,
          'redirect_uri': redirectUrl,
          'response_type': 'code',
          'scope': 'openid profile email',
          'state': 'baska-istek-state-degeri-12345',
          'nonce': 'baska-istek-nonce-degeri-12345',
          'code_challenge': otherChallenge,
          'code_challenge_method': 'S256',
        },
      ),
    );
    otherReq.followRedirects = false;
    final otherRes = await otherReq.close();
    await otherRes.drain<void>();
    final foreignLocation = otherRes.headers.value(HttpHeaders.locationHeader)!;

    final stateBrowser = HttpsOidcBrowser(client, overrideCallbackLocation: foreignLocation);
    final stateController = IdpassExampleController(config: config, browser: stateBrowser, verifier: verifier);
    final stateResult = await stateController.signIn();
    final serverAfterState = await _control(client, origin, {});
    steps.add({
      'name': 'foreign_state',
      'expected': 'Başka isteğin state değerini taşıyan dönüş kod takasına gitmeden reddedilir.',
      'observed': {
        'status': stateResult.statusName,
        'reason': stateResult.errorReason,
        'session': stateController.currentSession?.subject,
        'tokenExchanges': serverAfterState['tokenExchanges'],
      },
      'passed': stateResult.status == IdpassExampleStatus.rejected &&
          stateResult.errorReason == 'state_mismatch' &&
          stateController.currentSession == null &&
          serverAfterState['tokenExchanges'] == 0,
    });
    stateController.dispose();

    // 3. Sınır denemesi B: başka isteğin nonce değerini taşıyan imzalı belirteç oturum açmaz.
    await _control(client, origin, {'reset': true, 'mode': 'foreign_nonce'});
    final nonceBrowser = HttpsOidcBrowser(client);
    final nonceController = IdpassExampleController(config: config, browser: nonceBrowser, verifier: verifier);
    final nonceResult = await nonceController.signIn();
    steps.add({
      'name': 'foreign_nonce',
      'expected': 'Başka isteğin nonce değerini taşıyan kimlik belirteci oturum açmaz.',
      'observed': {
        'status': nonceResult.statusName,
        'reason': nonceResult.errorReason,
        'session': nonceController.currentSession?.subject,
      },
      'passed': nonceResult.status == IdpassExampleStatus.rejected &&
          nonceResult.errorReason == 'nonce_mismatch' &&
          nonceController.currentSession == null,
    });
    nonceController.dispose();

    // 4. Sınır denemesi C: yabancı anahtarla imzalanan kimlik belirteci reddedilir.
    await _control(client, origin, {'reset': true, 'mode': 'foreign_signature'});
    final sigBrowser = HttpsOidcBrowser(client);
    final sigController = IdpassExampleController(config: config, browser: sigBrowser, verifier: verifier);
    final sigResult = await sigController.signIn();
    steps.add({
      'name': 'foreign_signature',
      'expected': 'Sağlayıcı anahtarıyla doğrulanamayan kimlik belirteci reddedilir.',
      'observed': {
        'status': sigResult.statusName,
        'reason': sigResult.errorReason,
        'session': sigController.currentSession?.subject,
      },
      'passed': sigResult.status == IdpassExampleStatus.rejected &&
          sigResult.errorReason == 'id_token_invalid' &&
          sigController.currentSession == null,
    });
    sigController.dispose();

    // 5. Sınır denemesi D: eşzamanlı ikinci giriş busy ile reddedilir.
    await _control(client, origin, {'reset': true, 'mode': 'normal'});
    final release = Completer<void>();
    final busyBrowser = HttpsOidcBrowser(client, holdExchange: release);
    final busyController = IdpassExampleController(config: config, browser: busyBrowser, verifier: verifier);
    final firstFuture = busyController.signIn();
    await busyBrowser.enteredExchange.future;
    final secondState = await busyController.signIn();
    release.complete();
    final firstState = await firstFuture;
    final serverAfterBusy = await _control(client, origin, {});
    busyController.dispose();
    steps.add({
      'name': 'concurrent_busy',
      'expected': 'Bekleyen giriş varken başlayan ikinci istek ilk oturumu bozmadan reddedilir.',
      'observed': {
        'firstStatus': firstState.statusName,
        'secondReason': secondState.errorReason,
        'tokenExchanges': serverAfterBusy['tokenExchanges'],
      },
      'passed': firstState.status == IdpassExampleStatus.authenticated &&
          secondState.status == IdpassExampleStatus.rejected &&
          secondState.errorReason == 'busy' &&
          serverAfterBusy['tokenExchanges'] == 1,
    });

    // 6. Sınır denemesi E: geçersiz yapılandırmalar reddedilir.
    final acceptedBad = <String>[];
    final badCases = <String, List<String>>{
      'http_issuer': ['http://id.idpass.test/realms/demo', clientId, redirectUrl],
      'trailing_slash_issuer': ['$issuer/', clientId, redirectUrl],
      'userinfo_issuer': ['https://user:pass@id.idpass.test/realms/demo', clientId, redirectUrl],
      'empty_client': [issuer, ' ', redirectUrl],
      'http_redirect': [issuer, clientId, 'http://telefon.idpass.test/cb'],
      'plain_scheme_redirect': [issuer, clientId, 'myapp:/cb'],
      'query_redirect': [issuer, clientId, 'com.atonota.idpass:/cb?code=1'],
      'fragment_redirect': [issuer, clientId, 'https://telefon.idpass.test/cb#frag'],
      'root_https_redirect': [issuer, clientId, 'https://telefon.idpass.test/'],
    };
    for (final entry in badCases.entries) {
      try {
        IdpassExampleConfig(
          issuer: entry.value[0],
          clientId: entry.value[1],
          redirectUrl: entry.value[2],
        );
        acceptedBad.add(entry.key);
      } on ArgumentError {
        // Beklenen red.
      }
    }
    steps.add({
      'name': 'invalid_config',
      'expected': 'Güvensiz sağlayıcı, istemci ve dönüş adresleri kabul edilmez.',
      'observed': {'acceptedBadConfigs': acceptedBad},
      'passed': acceptedBad.isEmpty,
    });

    print(jsonEncode({'steps': steps}));
  } finally {
    client.close(force: true);
  }
}
`
