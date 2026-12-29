// Installs the sdk/flutter example into a clean Flutter project.
// Owns configuration checks, tool lookup and platform files. Used by setup.mjs.

import {spawnSync} from 'node:child_process'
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
import {tmpdir} from 'node:os'
import {isAbsolute, join, relative, resolve} from 'node:path'
import {fileURLToPath} from 'node:url'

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

export function resolveDartBin(explicitDartBin, dartHome) {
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
