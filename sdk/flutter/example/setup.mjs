// sdk/flutter örneğini temiz Flutter projesine kurar ve doğrular.
// Flutter CLI yoksa temiz Flutter şablonuna paketi ve örneği yerleştirir,
// ardından Dart SDK ve yerel HTTPS OIDC sağlayıcısı ile olumlu ve olumsuz akışları sınar.
// Fiziksel Android/iOS telefon ve canlı Keycloak denemesi benzetimle geçer sayılmaz.

import {execFileSync, spawn, spawnSync} from 'node:child_process'
import {createHash, createSign, generateKeyPairSync, randomBytes} from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import {createServer} from 'node:https'
import {tmpdir} from 'node:os'
import {dirname, isAbsolute, join, relative, resolve, sep} from 'node:path'
import {fileURLToPath, pathToFileURL} from 'node:url'

const EXAMPLE_DIR = fileURLToPath(new URL('.', import.meta.url))
const SDK_DIR = resolve(EXAMPLE_DIR, '..')
const REPO_ROOT = resolve(SDK_DIR, '..', '..')

function plainUriText(raw) {
  return (
    typeof raw === 'string' &&
    raw.length > 0 &&
    !raw.includes('@') &&
    !raw.includes('\\') &&
    !raw.includes('?') &&
    !raw.includes('#') &&
    !/\s/.test(raw)
  )
}

export function validateExampleConfig({issuer, clientId, redirectUrl} = {}) {
  if (typeof clientId !== 'string' || clientId.trim().length === 0 || clientId.trim() !== clientId || /\s/.test(clientId)) {
    throw new Error('Geçerli bir clientId belirtin.')
  }
  if (!plainUriText(issuer) || issuer.endsWith('/')) {
    throw new Error('Sağlayıcı adresi güvenli HTTPS biçiminde olmalı.')
  }
  let issuerUrl
  try {
    issuerUrl = new URL(issuer)
  } catch {
    throw new Error('Sağlayıcı adresi ayrıştırılamadı.')
  }
  if (
    issuerUrl.protocol !== 'https:' ||
    !issuerUrl.hostname ||
    issuerUrl.username ||
    issuerUrl.password ||
    issuerUrl.search ||
    issuerUrl.hash
  ) {
    throw new Error('Sağlayıcı adresi yalnız HTTPS olmalı.')
  }
  const normalizedIssuer =
    issuerUrl.pathname === '/' && !issuer.endsWith('/') ? issuerUrl.origin : issuerUrl.href
  if (normalizedIssuer !== issuer) {
    throw new Error('Sağlayıcı adresi kurallı biçimde olmalı.')
  }

  if (!plainUriText(redirectUrl)) {
    throw new Error('Dönüş adresi güvenli biçimde olmalı.')
  }
  const httpsMatch = redirectUrl.startsWith('https://')
  if (httpsMatch) {
    let cb
    try {
      cb = new URL(redirectUrl)
    } catch {
      throw new Error('HTTPS dönüş adresi geçersiz.')
    }
    if (
      cb.protocol !== 'https:' ||
      !cb.hostname ||
      cb.username ||
      cb.password ||
      cb.search ||
      cb.hash ||
      !cb.pathname.startsWith('/') ||
      cb.pathname.length <= 1
    ) {
      throw new Error('HTTPS dönüş adresi kayıtlı bir yol içermeli.')
    }
  } else {
    const match = /^([a-z][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+):(\/[^\s?#\\@]+)$/.exec(redirectUrl)
    if (!match || match[2].startsWith('//')) {
      throw new Error('Uygulama şeması ters alan adı ve yol biçiminde olmalı.')
    }
  }
  return {issuer, clientId, redirectUrl}
}

function readSdkVersion() {
  const pubspec = readFileSync(join(SDK_DIR, 'pubspec.yaml'), 'utf8')
  const match = /^version:\s*([^\s#]+)/m.exec(pubspec)
  if (!match) throw new Error('sdk/flutter/pubspec.yaml sürümü okunamadı.')
  return match[1]
}

function resolveDartBin(explicitDartBin, dartHome) {
  const candidates = [
    explicitDartBin,
    process.env.DART,
    'dart',
    resolve(REPO_ROOT, '..', 'dart-sdk', 'bin', 'dart'),
  ].filter(Boolean)

  for (const bin of candidates) {
    if (bin !== 'dart' && !existsSync(bin)) continue
    const check = spawnSync(bin, ['--version'], {
      encoding: 'utf8',
      env: {...process.env, HOME: dartHome},
      timeout: 15_000,
    })
    if (check.status === 0) {
      const versionText = (check.stdout || check.stderr || '').trim()
      return {bin, version: versionText}
    }
  }
  throw new Error('Dart SDK bulunamadı.')
}

function resolveFlutterBin(explicitFlutterBin, dartHome) {
  if (explicitFlutterBin === false) return null
  const candidates = [explicitFlutterBin, process.env.FLUTTER, 'flutter'].filter(Boolean)
  for (const bin of candidates) {
    if (bin !== 'flutter' && !existsSync(bin)) continue
    const check = spawnSync(bin, ['--version'], {
      encoding: 'utf8',
      env: {...process.env, HOME: dartHome},
      timeout: 15_000,
    })
    if (check.status === 0) return bin
  }
  return null
}

function ensureCleanTargetDir(targetDir) {
  if (typeof targetDir !== 'string' || targetDir.trim().length === 0) {
    throw new Error('Hedef proje klasörü belirtilmeli.')
  }
  const resolved = isAbsolute(targetDir) ? resolve(targetDir) : resolve(targetDir)
  const relToRepo = relative(REPO_ROOT, resolved)
  if (relToRepo === '' || (!relToRepo.startsWith('..') && !isAbsolute(relToRepo))) {
    throw new Error('Temiz proje klasörü idpass deposunun dışında olmalı.')
  }
  if (existsSync(resolved)) {
    const info = statSync(resolved)
    if (!info.isDirectory() || readdirSync(resolved).length > 0) {
      throw new Error('Hedef proje klasörü boş olmalı.')
    }
  }
  return resolved
}

function xmlEscape(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;')
}

function runnerSigning(appDir) {
  const project = join(appDir, 'ios', 'Runner.xcodeproj', 'project.pbxproj')
  const source = readFileSync(project, 'utf8')
  const unsupported = new Error('Runner imzalama ayarları güvenle güncellenemedi.')
  // Only edit the known Flutter scaffold. Follow the target's own configuration
  // references, since the project and RunnerTests have the same build names.
  const blocks = [...source.matchAll(/^([ \t]+)([A-F0-9]{24}) \/\* [^\n]*? \*\/ = \{\r?\n[\s\S]*?^\1\};/gm)]
  function one(matches) {
    if (matches.length !== 1) throw unsupported
    return matches[0][0]
  }
  const target = one(blocks.filter(([body]) => body.includes('isa = PBXNativeTarget;')
    && /^\s*name = Runner;/m.test(body) && body.includes('productType = "com.apple.product-type.application";')))
  const listId = target.match(/buildConfigurationList = ([A-F0-9]{24}) /)?.[1]
  const list = one(blocks.filter(([body, , id]) => id === listId && body.includes('isa = XCConfigurationList;')))
  const entries = list.match(/buildConfigurations = \(([^)]*)\);/)?.[1] ?? ''
  const ids = entries.split(',').filter(row => row.trim()).map(row => row.trim().split(/\s/)[0])
  if (ids.length !== 3 || new Set(ids).size !== 3) throw unsupported
  let result = source
  for (const id of ids) {
    const config = one(blocks.filter(([, , key]) => key === id))
    if (!config.includes('isa = XCBuildConfiguration;') || config.includes('CODE_SIGN_ENTITLEMENTS')
        || blocks.some(([body]) => body !== list && body.includes('isa = XCConfigurationList;') && body.includes(id))) {
      throw unsupported
    }
    const info = /^([ \t]+)INFOPLIST_FILE = Runner\/Info\.plist;/m
    if (!info.test(config)) throw unsupported
    const eol = config.includes('\r\n') ? '\r\n' : '\n'
    result = result.replace(config, () => config.replace(info, `$1CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;${eol}$&`))
  }
  return {project, result}
}

function buildPlatformFiles(redirectUrl, appDir, generated) {
  const url = new URL(redirectUrl)
  const https = url.protocol === 'https:'
  const host = xmlEscape(url.hostname)
  const scheme = xmlEscape(url.protocol.slice(0, -1))
  const path = xmlEscape(url.pathname)
  const manifest = join(appDir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml')
  const plist = join(appDir, 'ios', 'Runner', 'Info.plist')

  // Only insert the callback into the fresh Flutter scaffold. Never replace
  // launcher activities, bundle identifiers or nested platform settings.
  const android = generated ? readFileSync(manifest, 'utf8') : `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:label="idpass_flutter_example">
  </application>
</manifest>
`
  const ios = generated ? readFileSync(plist, 'utf8') : `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key>
  <string>com.atonota.idpass.example</string>
  <key>CFBundleName</key>
  <string>idpass_flutter_example</string>
</dict>
</plist>
`
  const appEnd = android.lastIndexOf('</application>')
  const dictEnd = ios.lastIndexOf('</dict>')
  if (appEnd < 0 || dictEnd < 0 || android.includes('net.openid.appauth.RedirectUriReceiverActivity')
      || (!https && ios.includes('<key>CFBundleURLTypes</key>'))) {
    throw new Error('Flutter şablonundaki dönüş ayarları korunamadı.')
  }
  const signing = https && generated ? runnerSigning(appDir) : null
  const receiver = `
    <activity xmlns:tools="http://schemas.android.com/tools"
      tools:node="replace"
      android:name="net.openid.appauth.RedirectUriReceiverActivity"
      android:exported="true">
      <intent-filter${https ? ' android:autoVerify="true"' : ''}>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="${scheme}"${https ? ` android:host="${host}"` : ''} android:path="${path}" />
      </intent-filter>
    </activity>
  `
  writeFileSync(manifest, android.slice(0, appEnd) + receiver + android.slice(appEnd))
  if (https) {
    if (!generated) writeFileSync(plist, ios)
    writeFileSync(join(appDir, 'ios', 'Runner', 'Runner.entitlements'), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.developer.associated-domains</key>
  <array>
    <string>applinks:${host}</string>
  </array>
</dict>
</plist>
`, {flag: 'wx'})
    if (signing) writeFileSync(signing.project, signing.result)
  } else {
    const types = `  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeRole</key>
      <string>Editor</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>${scheme}</string>
      </array>
    </dict>
  </array>
`
    writeFileSync(plist, ios.slice(0, dictEnd) + types + ios.slice(dictEnd))
  }
}

// Quote each complete argument for a POSIX shell, including single quotes in client IDs.
function quoteArgument(value) {
  return "'" + value.replaceAll("'", "'\"'\"'") + "'"
}

export function installFlutterExample({
  targetDir,
  issuer,
  clientId,
  redirectUrl,
  flutterBin,
  includeRunCommand = true,
} = {}) {
  validateExampleConfig({issuer, clientId, redirectUrl})
  const root = ensureCleanTargetDir(targetDir)
  const sdkVersion = readSdkVersion()
  const tempHome = mkdtempSync(join(tmpdir(), 'idpass-flutter-home-'))

  try {
    const resolvedFlutter = resolveFlutterBin(flutterBin, tempHome)
    const packageDir = join(root, 'packages', 'idpass_flutter')
    const appDir = join(root, 'app')

    // 1. Dağıtılan paketin yalnız yayınlanan dosyalarını temiz alana kopyala.
    mkdirSync(join(packageDir, 'lib'), {recursive: true})
    for (const rel of ['pubspec.yaml', 'login.dart', join('lib', 'login.dart'), join('lib', 'appauth_adapter.dart')]) {
      copyFileSync(join(SDK_DIR, rel), join(packageDir, rel))
    }

    // 2. Flutter CLI varsa şablonu oluştur, yoksa standart temiz Flutter şablonunu üret.
    let mode = 'template'
    if (resolvedFlutter) {
      const created = spawnSync(
        resolvedFlutter,
        ['create', '--no-pub', '--platforms=android,ios', '--project-name', 'idpass_flutter_example', appDir],
        {encoding: 'utf8', env: {...process.env, HOME: tempHome}, timeout: 120_000},
      )
      if (created.status !== 0) {
        throw new Error(`Flutter şablonu oluşturulamadı: ${created.stderr || created.stdout}`)
      }
      mode = 'flutter_cli'
    } else {
      mkdirSync(join(appDir, 'lib'), {recursive: true})
      mkdirSync(join(appDir, 'test'), {recursive: true})
      mkdirSync(join(appDir, 'android', 'app', 'src', 'main'), {recursive: true})
      mkdirSync(join(appDir, 'ios', 'Runner'), {recursive: true})
      writeFileSync(
        join(appDir, 'analysis_options.yaml'),
        'analyzer:\n  language:\n    strict-casts: true\n',
      )
    }

    // 3. Örnek uygulamanın dosyalarını ve platform dönüş bildirimlerini yerleştir.
    const rawPubspec = readFileSync(join(EXAMPLE_DIR, 'pubspec.yaml'), 'utf8')
    const cleanPubspec = rawPubspec.replace(/path:\s*\.\.(\s*)$/m, 'path: ../packages/idpass_flutter$1')
    writeFileSync(join(appDir, 'pubspec.yaml'), cleanPubspec)
    copyFileSync(join(EXAMPLE_DIR, 'lib', 'example_app.dart'), join(appDir, 'lib', 'example_app.dart'))
    copyFileSync(join(EXAMPLE_DIR, 'lib', 'main.dart'), join(appDir, 'lib', 'main.dart'))
    copyFileSync(join(EXAMPLE_DIR, 'test', 'widget_test.dart'), join(appDir, 'test', 'widget_test.dart'))

    buildPlatformFiles(redirectUrl, appDir, Boolean(resolvedFlutter))
    if (resolvedFlutter) {
      // Keep the Pub cache alive after the temporary Flutter home is removed.
      const result = spawnSync(resolvedFlutter, ['pub', 'get'], {
        cwd: appDir, encoding: 'utf8', timeout: 120_000,
      })
      if (result.status !== 0 || !existsSync(join(appDir, '.dart_tool', 'package_config.json'))) {
        throw new Error('Flutter paketleri kurulamadı. flutter pub get komutunu denetleyin.')
      }
    } else {
      // Only the isolated Dart harness needs a hand-built, two-package map.
      mkdirSync(join(appDir, '.dart_tool'), {recursive: true})
      writeFileSync(
        join(appDir, '.dart_tool', 'package_config.json'),
        JSON.stringify(
          {
            configVersion: 2,
            packages: [
              {
                name: 'idpass_flutter',
                rootUri: '../../packages/idpass_flutter',
                packageUri: 'lib/',
                languageVersion: '3.3',
              },
              {
                name: 'idpass_flutter_example',
                rootUri: '../',
                packageUri: 'lib/',
                languageVersion: '3.3',
              },
            ],
          },
          null,
          2,
        ) + '\n',
      )
    }

    return {
      targetDir: root,
      appDir,
      packageDir,
      sdkVersion,
      flutterAvailable: Boolean(resolvedFlutter),
      mode,
      runCommand: includeRunCommand
        ? [
            'flutter run',
            quoteArgument(`--dart-define=IDPASS_ISSUER=${issuer}`),
            quoteArgument(`--dart-define=IDPASS_CLIENT_ID=${clientId}`),
            quoteArgument(`--dart-define=IDPASS_REDIRECT_URL=${redirectUrl}`),
          ].join(' ')
        : undefined,
    }
  } finally {
    rmSync(tempHome, {recursive: true, force: true})
  }
}

function generateTlsCertificates(dir) {
  const ssl = (...args) => execFileSync('openssl', args, {cwd: dir, stdio: 'ignore'})
  ssl(
    'req',
    '-x509',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-days',
    '1',
    '-subj',
    '/CN=idpass p312 trial CA',
    '-keyout',
    'ca.key',
    '-out',
    'ca.pem',
  )
  ssl(
    'req',
    '-newkey',
    'rsa:2048',
    '-nodes',
    '-subj',
    '/CN=127.0.0.1',
    '-keyout',
    'server.key',
    '-out',
    'server.csr',
  )
  writeFileSync(
    join(dir, 'server.ext'),
    'basicConstraints=critical,CA:FALSE\n' +
      'keyUsage=critical,digitalSignature,keyEncipherment\n' +
      'extendedKeyUsage=serverAuth\n' +
      'subjectAltName=IP:127.0.0.1,DNS:localhost\n',
  )
  ssl(
    'x509',
    '-req',
    '-in',
    'server.csr',
    '-CA',
    'ca.pem',
    '-CAkey',
    'ca.key',
    '-CAcreateserial',
    '-days',
    '1',
    '-extfile',
    'server.ext',
    '-out',
    'server.pem',
  )
  return {
    caPemPath: join(dir, 'ca.pem'),
    key: readFileSync(join(dir, 'server.key')),
    cert: readFileSync(join(dir, 'server.pem')),
  }
}

function signRs256Jwt(payload, privateKey, kid) {
  const headerB64 = Buffer.from(JSON.stringify({alg: 'RS256', typ: 'JWT', kid})).toString('base64url')
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url')
  const signingInput = `${headerB64}.${payloadB64}`
  const signer = createSign('RSA-SHA256')
  signer.update(signingInput)
  signer.end()
  const sigB64 = signer.sign(privateKey).toString('base64url')
  return `${signingInput}.${sigB64}`
}

async function startTrialOidcServer({cert, key, clientId, redirectUrl}) {
  const realmKey = generateKeyPairSync('rsa', {modulusLength: 2048})
  const foreignKey = generateKeyPairSync('rsa', {modulusLength: 2048})
  const kid = 'idpass-p312-rs256'
  const publicJwk = realmKey.publicKey.export({format: 'jwk'})
  const codes = new Map()
  const state = {
    mode: 'normal',
    authRequests: 0,
    tokenExchanges: 0,
    issuer: '',
  }

  const server = createServer({key, cert}, async (req, res) => {
    const url = new URL(req.url, state.issuer || 'https://127.0.0.1')
    const basePrefix = '/realms/idpass-trial/protocol/openid-connect'
    const sendJson = (status, body) => {
      res.writeHead(status, {'content-type': 'application/json'})
      res.end(JSON.stringify(body))
    }

    if (req.method === 'POST' && url.pathname === '/__control') {
      let raw = ''
      for await (const chunk of req) raw += chunk
      const cmd = JSON.parse(raw || '{}')
      if (cmd.reset) {
        state.authRequests = 0
        state.tokenExchanges = 0
        codes.clear()
      }
      if (typeof cmd.mode === 'string') {
        state.mode = cmd.mode
      }
      return sendJson(200, {
        mode: state.mode,
        authRequests: state.authRequests,
        tokenExchanges: state.tokenExchanges,
      })
    }

    if (req.method === 'GET' && url.pathname === `${basePrefix}/certs`) {
      return sendJson(200, {
        keys: [
          {
            kty: 'RSA',
            kid,
            use: 'sig',
            alg: 'RS256',
            n: publicJwk.n,
            e: publicJwk.e,
          },
        ],
      })
    }

    if (req.method === 'GET' && url.pathname === `${basePrefix}/auth`) {
      state.authRequests++
      const p = url.searchParams
      if (
        p.get('client_id') !== clientId ||
        p.get('redirect_uri') !== redirectUrl ||
        p.get('response_type') !== 'code' ||
        !p.get('scope')?.split(' ').includes('openid') ||
        p.get('code_challenge_method') !== 'S256' ||
        !p.get('code_challenge') ||
        !p.get('state') ||
        !p.get('nonce')
      ) {
        return sendJson(400, {error: 'invalid_request'})
      }
      const code = randomBytes(18).toString('base64url')
      codes.set(code, {
        codeChallenge: p.get('code_challenge'),
        nonce: p.get('nonce'),
      })
      const location = `${redirectUrl}?code=${encodeURIComponent(code)}&state=${encodeURIComponent(p.get('state'))}`
      res.writeHead(302, {location})
      return res.end()
    }

    if (req.method === 'POST' && url.pathname === `${basePrefix}/token`) {
      state.tokenExchanges++
      let raw = ''
      for await (const chunk of req) raw += chunk
      const form = new URLSearchParams(raw)
      const code = form.get('code')
      const entry = codes.get(code)
      codes.delete(code)
      const verifier = form.get('code_verifier') ?? ''
      const computedChallenge = createHash('sha256').update(verifier).digest('base64url')
      if (
        !entry ||
        form.get('grant_type') !== 'authorization_code' ||
        form.get('client_id') !== clientId ||
        form.get('redirect_uri') !== redirectUrl ||
        computedChallenge !== entry.codeChallenge
      ) {
        return sendJson(400, {error: 'invalid_grant'})
      }

      const now = Math.floor(Date.now() / 1000)
      const signingKey = state.mode === 'foreign_signature' ? foreignKey.privateKey : realmKey.privateKey
      const nonce = state.mode === 'foreign_nonce' ? 'baska-girisin-nonce-degeri' : entry.nonce
      const idToken = signRs256Jwt(
        {
          iss: state.issuer,
          aud: clientId,
          azp: clientId,
          sub: 'deneme-flutter-kisi',
          email: 'deneme-flutter@idpass.test',
          email_verified: true,
          name: 'Deneme Flutter',
          nonce,
          iat: now,
          exp: now + 180,
        },
        signingKey,
        kid,
      )
      return sendJson(200, {
        access_token: 'deneme-erisim-belirteci',
        token_type: 'Bearer',
        expires_in: 180,
        id_token: idToken,
      })
    }

    return sendJson(404, {error: 'not_found'})
  })

  await new Promise((done, fail) => {
    server.once('error', fail)
    server.listen(0, '127.0.0.1', done)
  })
  const {port} = server.address()
  state.issuer = `https://127.0.0.1:${port}/realms/idpass-trial`
  return {
    issuer: state.issuer,
    close: () => new Promise(done => server.close(done)),
  }
}

const DART_VERIFY_RUNNER = String.raw`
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

function runDartAsync(bin, args, options) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = spawn(bin, args, {...options, stdio: ['ignore', 'pipe', 'pipe']})
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      rejectPromise(new Error('Dart doğrulama süreci zaman aşımına uğradı.'))
    }, options.timeout ?? 30_000)
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', chunk => {
      stdout += chunk
    })
    child.stderr.on('data', chunk => {
      stderr += chunk
    })
    child.on('error', err => {
      clearTimeout(timer)
      rejectPromise(err)
    })
    child.on('close', status => {
      clearTimeout(timer)
      resolvePromise({status, stdout, stderr})
    })
  })
}

export async function verifyFlutterExample({
  targetDir,
  issuer,
  clientId = 'idpass-flutter-trial',
  redirectUrl = 'com.atonota.idpass:/oauth2redirect',
  flutterBin,
  dartBin,
} = {}) {
  const trialTemp = mkdtempSync(join(tmpdir(), 'idpass-p312-trial-'))
  const dartHome = join(trialTemp, 'dart-home')
  mkdirSync(dartHome, {recursive: true})

  let oidcServer
  let runnerFile
  try {
    const dart = resolveDartBin(dartBin, dartHome)
    const certs = generateTlsCertificates(trialTemp)
    oidcServer = await startTrialOidcServer({
      cert: certs.cert,
      key: certs.key,
      clientId,
      redirectUrl,
    })

    const effectiveIssuer = issuer ?? oidcServer.issuer
    const cleanProject = installFlutterExample({
      targetDir,
      issuer: effectiveIssuer,
      includeRunCommand: issuer != null,
      clientId,
      redirectUrl,
      flutterBin,
    })

    // 1. Temiz projede sözdizimi ve statik çözümleme denetimi yap.
    const syntax = spawnSync(dart.bin, ['format', '--output=none', 'lib', 'test'], {
      cwd: cleanProject.appDir,
      encoding: 'utf8',
      env: {...process.env, HOME: dartHome},
      timeout: 60_000,
    })
    if (syntax.status !== 0) {
      throw new Error(`Dart sözdizimi denetimi başarısız:\n${syntax.stderr || syntax.stdout}`)
    }
    const analyze = spawnSync(
      dart.bin,
      ['analyze', join('lib', 'example_app.dart'), join('..', 'packages', 'idpass_flutter', 'lib', 'login.dart')],
      {
        cwd: cleanProject.appDir,
        encoding: 'utf8',
        env: {...process.env, HOME: dartHome},
        timeout: 120_000,
      },
    )
    if (analyze.status !== 0) {
      throw new Error(`Dart çözümlemesi başarısız:\n${analyze.stderr || analyze.stdout}`)
    }

    // 2. Temiz projenin paket haritası üzerinden olumlu ve olumsuz HTTPS OIDC akışlarını çalıştır.
    runnerFile = join(cleanProject.appDir, '.dart_tool', 'idpass_verify_runner.dart')
    writeFileSync(runnerFile, DART_VERIFY_RUNNER)
    const packageConfig = join(cleanProject.appDir, '.dart_tool', 'package_config.json')
    const run = await runDartAsync(
      dart.bin,
      [`--packages=${packageConfig}`, runnerFile, oidcServer.issuer, clientId, redirectUrl, certs.caPemPath],
      {
        cwd: cleanProject.appDir,
        env: {...process.env, HOME: dartHome},
        timeout: 30_000,
      },
    )
    if (run.status !== 0) {
      throw new Error(`Temiz proje doğrulaması başarısız:\n${run.stderr || run.stdout}`)
    }

    const lines = run.stdout.trim().split('\n')
    const parsed = JSON.parse(lines.at(-1))
    const steps = [
      {
        name: 'clean_install_and_analyze',
        expected: 'Dağıtılan paket ve örnek temiz projeye kurulur, Dart çözümlemesinden hatasız geçer.',
        observed: {
          mode: cleanProject.mode,
          analyzeExitCode: analyze.status,
        },
        passed: analyze.status === 0,
      },
      ...parsed.steps,
    ]
    const allPassed = steps.every(step => step.passed === true)

    return {
      sdkVersion: cleanProject.sdkVersion,
      environment: {
        platform: `${process.platform}-${process.arch}`,
        nodeVersion: process.version,
        dartVersion: dart.version,
        flutterAvailable: cleanProject.flutterAvailable,
        installMode: cleanProject.mode,
      },
      cleanProject,
      localVerification: {
        passed: allPassed,
        steps,
      },
      deviceVerification: {
        status: 'not_run',
        ios: 'not_run',
        android: 'not_run',
        note:
          'Fiziksel iOS/Android telefonlar ve canlı Keycloak üzerinde AppAuth denemesi bu ortamda çalıştırılmadı; benzetim gerçek cihaz kabulü sayılmaz.',
      },
    }
  } finally {
    if (runnerFile && existsSync(runnerFile)) {
      rmSync(runnerFile, {force: true})
    }
    if (oidcServer) {
      await oidcServer.close()
    }
    rmSync(trialTemp, {recursive: true, force: true})
  }
}

function parseCliArgs(argv) {
  const positional = []
  const flags = {}
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--no-verify') {
      flags.verify = false
    } else if (arg === '--no-flutter') {
      flags.flutterBin = false
    } else if (arg === '--issuer' || arg === '--client-id' || arg === '--redirect-url') {
      const next = argv[++i]
      if (!next) throw new Error(`${arg} için değer gerekli.`)
      if (arg === '--issuer') flags.issuer = next
      if (arg === '--client-id') flags.clientId = next
      if (arg === '--redirect-url') flags.redirectUrl = next
    } else if (arg.startsWith('--')) {
      throw new Error(`Bilinmeyen seçenek: ${arg}`)
    } else {
      positional.push(arg)
    }
  }
  if (positional.length !== 1) {
    throw new Error(
      'Kullanım: node sdk/flutter/example/setup.mjs <hedef-klasor> [--issuer <https-url>] [--client-id <id>] [--redirect-url <url>] [--no-verify] [--no-flutter]',
    )
  }
  return {targetDir: positional[0], ...flags}
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const options = parseCliArgs(process.argv.slice(2))
    if (options.verify === false) {
      const installed = installFlutterExample({
        targetDir: options.targetDir,
        issuer: options.issuer ?? 'https://id.idpass.test/realms/trial',
        clientId: options.clientId ?? 'idpass-flutter-trial',
        redirectUrl: options.redirectUrl ?? 'com.atonota.idpass:/oauth2redirect',
        flutterBin: options.flutterBin,
        includeRunCommand: options.issuer != null,
      })
      console.log(JSON.stringify({installed, deviceVerification: {status: 'not_run'}}, null, 2))
    } else {
      const report = await verifyFlutterExample(options)
      console.log(JSON.stringify(report, null, 2))
      if (!report.localVerification.passed) process.exitCode = 1
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : 'Kurulum veya doğrulama başarısız.')
    process.exitCode = 1
  }
}
