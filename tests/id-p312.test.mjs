import assert from 'node:assert/strict'
import {spawnSync} from 'node:child_process'
import test from 'node:test'
import {existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {
  installFlutterExample,
  validateExampleConfig,
  verifyFlutterExample,
} from '../sdk/flutter/example/setup.mjs'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))

test('ID-P312-A: sdk/flutter örneği temiz projeye kurulur ve HTTPS sağlayıcı yanıtıyla oturum açar', async t => {
  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p312-ok-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))

  const targetDir = join(workspace, 'clean-flutter-project')
  const redirectUrl = 'https://telefon.idpass.test/giris/donus'
  const clientId = 'idpass-flutter-trial'

  const report = await verifyFlutterExample({
    targetDir,
    clientId,
    redirectUrl,
    flutterBin: false,
  })

  assert.equal(report.cleanProject.runCommand, undefined)
  assert.equal(report.sdkVersion, '0.1.0')
  assert.equal(report.environment.installMode, 'template')
  assert.equal(report.environment.flutterAvailable, false)
  assert.ok(report.environment.dartVersion.includes('3.'))

  // Fiziksel telefon ve canlı sağlayıcı doğrulaması benzetimle geçer sayılmaz.
  assert.equal(report.deviceVerification.status, 'not_run')
  assert.equal(report.deviceVerification.ios, 'not_run')
  assert.equal(report.deviceVerification.android, 'not_run')

  // Temiz projede dağıtılan paket ve çalıştırılabilir örnek giriş dosyası yer alır.
  const mainDart = readFileSync(join(report.cleanProject.appDir, 'lib', 'main.dart'), 'utf8')
  const pubspec = readFileSync(join(report.cleanProject.appDir, 'pubspec.yaml'), 'utf8')
  const manifest = readFileSync(
    join(report.cleanProject.appDir, 'android', 'app', 'src', 'main', 'AndroidManifest.xml'),
    'utf8',
  )
  const entitlements = readFileSync(
    join(report.cleanProject.appDir, 'ios', 'Runner', 'Runner.entitlements'),
    'utf8',
  )

  assert.match(mainDart, /package:idpass_flutter\/appauth_adapter\.dart/)
  assert.match(mainDart, /AppAuthBrowser/)
  assert.match(mainDart, /JoseIdTokenVerifier/)
  assert.match(mainDart, /void main\(/)
  assert.match(pubspec, /path:\s*\.\.\/packages\/idpass_flutter/)
  assert.ok(!pubspec.includes(REPO_ROOT))
  assert.ok(existsSync(join(report.cleanProject.packageDir, 'lib', 'appauth_adapter.dart')))
  assert.ok(existsSync(join(report.cleanProject.appDir, 'test', 'widget_test.dart')))
  assert.match(manifest, /net\.openid\.appauth\.RedirectUriReceiverActivity/)
  assert.match(manifest, /android:host="telefon\.idpass\.test"/)
  assert.match(manifest, /android:path="\/giris\/donus"/)
  assert.match(entitlements, /applinks:telefon\.idpass\.test/)

  // Yerel HTTPS OIDC sağlayıcısı ile PKCE S256 ve RS256 JWKS doğrulaması geçer.
  assert.equal(report.localVerification.passed, true)
  const validStep = report.localVerification.steps.find(step => step.name === 'valid_login')
  assert.ok(validStep)
  assert.equal(validStep.passed, true)
  assert.equal(validStep.observed.status, 'authenticated')
  assert.equal(validStep.observed.subject, 'deneme-flutter-kisi')
  assert.equal(validStep.observed.email, 'deneme-flutter@idpass.test')
  assert.equal(validStep.observed.pkceMethod, 'S256')
  assert.equal(validStep.observed.tokenExchanges, 1)
  assert.equal(validStep.observed.signedOutSession, null)
})

test('ID-P312-B: başka isteğin yanıtı ve yanlış kurulum istekleri reddedilir, oturum açılmaz', async t => {
  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p312-reject-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))

  const report = await verifyFlutterExample({
    targetDir: join(workspace, 'clean-reject-project'),
    clientId: 'idpass-flutter-trial',
    redirectUrl: 'com.atonota.idpass:/oauth2redirect',
    flutterBin: false,
  })

  const byName = Object.fromEntries(report.localVerification.steps.map(step => [step.name, step]))

  // Başka giriş isteğinin state yanıtı kod takasına gitmeden reddedilir.
  assert.equal(byName.foreign_state.passed, true)
  assert.equal(byName.foreign_state.observed.status, 'rejected')
  assert.equal(byName.foreign_state.observed.reason, 'state_mismatch')
  assert.equal(byName.foreign_state.observed.session, null)
  assert.equal(byName.foreign_state.observed.tokenExchanges, 0)

  // Başka giriş isteğinin nonce değerini taşıyan imzalı kimlik belirteci oturum açmaz.
  assert.equal(byName.foreign_nonce.passed, true)
  assert.equal(byName.foreign_nonce.observed.status, 'rejected')
  assert.equal(byName.foreign_nonce.observed.reason, 'nonce_mismatch')
  assert.equal(byName.foreign_nonce.observed.session, null)

  // Yabancı anahtarla imzalanmış kimlik belirteci reddedilir.
  assert.equal(byName.foreign_signature.passed, true)
  assert.equal(byName.foreign_signature.observed.status, 'rejected')
  assert.equal(byName.foreign_signature.observed.reason, 'id_token_invalid')
  assert.equal(byName.foreign_signature.observed.session, null)

  // Eşzamanlı ikinci giriş denemesi ilk akışı bozmadan busy ile reddedilir.
  assert.equal(byName.concurrent_busy.passed, true)
  assert.equal(byName.concurrent_busy.observed.secondReason, 'busy')
  assert.equal(byName.concurrent_busy.observed.firstStatus, 'authenticated')
  assert.equal(byName.concurrent_busy.observed.tokenExchanges, 1)

  // Geçersiz sağlayıcı, istemci ve dönüş adresleri hem betikte hem Dart yapılandırmasında reddedilir.
  assert.equal(byName.invalid_config.passed, true)
  assert.deepEqual(byName.invalid_config.observed.acceptedBadConfigs, [])

  for (const bad of [
    {issuer: 'http://id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'com.atonota.idpass:/cb'},
    {issuer: 'https://id.idpass.test/realms/trial/', clientId: 'app', redirectUrl: 'com.atonota.idpass:/cb'},
    {issuer: 'https://user:pass@id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'com.atonota.idpass:/cb'},
    {issuer: 'https://id.idpass.test/realms/trial', clientId: '   ', redirectUrl: 'com.atonota.idpass:/cb'},
    {issuer: 'https://id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'http://app.idpass.test/cb'},
    {issuer: 'https://id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'myapp:/cb'},
    {issuer: 'https://id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'com.atonota.idpass:/cb?code=1'},
    {issuer: 'https://id.idpass.test/realms/trial', clientId: 'app', redirectUrl: 'https://app.idpass.test/cb#frag'},
  ]) {
    assert.throws(() => validateExampleConfig(bad))
  }

  // Dolu klasöre veya depo içine kurulum reddedilir.
  const nonEmpty = join(workspace, 'non-empty')
  mkdirSync(nonEmpty)
  writeFileSync(join(nonEmpty, 'keep.txt'), 'var')
  assert.throws(() =>
    installFlutterExample({
      targetDir: nonEmpty,
      issuer: 'https://id.idpass.test/realms/trial',
      clientId: 'idpass-flutter-trial',
      redirectUrl: 'com.atonota.idpass:/oauth2redirect',
      flutterBin: false,
    }),
  )
  assert.throws(() =>
    installFlutterExample({
      targetDir: join(REPO_ROOT, 'sdk', 'flutter', 'inside-repo-denied'),
      issuer: 'https://id.idpass.test/realms/trial',
      clientId: 'idpass-flutter-trial',
      redirectUrl: 'com.atonota.idpass:/oauth2redirect',
      flutterBin: false,
    }),
  )

  // Komut satırı girişi geçersiz isteği sıfırdan farklı çıkış koduyla reddeder.
  const setupScript = join(REPO_ROOT, 'sdk', 'flutter', 'example', 'setup.mjs')
  const badCli = spawnSync(
    process.execPath,
    [setupScript, join(workspace, 'cli-bad'), '--issuer', 'http://id.idpass.test/realms/trial', '--no-verify'],
    {encoding: 'utf8', timeout: 15_000},
  )
  assert.notEqual(badCli.status, 0)
  assert.equal(existsSync(join(workspace, 'cli-bad')), false)
})

function runnerProject(https = false) {
  const config = (index, name) => `        ${String(index).padStart(24, '0')} /* ${name} */ = {
            isa = XCBuildConfiguration;
            buildSettings = {
                ${https && index < 4 ? 'CODE_SIGN_ENTITLEMENTS = Runner/Runner.entitlements;\n                ' : ''}INFOPLIST_FILE = Runner/Info.plist;
                PRODUCT_NAME = "$(TARGET_NAME)";
            };
            name = ${name};
        };`
  return `        000000000000000000000010 /* Runner */ = {
            isa = PBXNativeTarget;
            buildConfigurationList = 000000000000000000000011 /* Runner */;
            name = Runner;
            productType = "com.apple.product-type.application";
        };
        000000000000000000000011 /* Runner */ = {
            isa = XCConfigurationList;
            buildConfigurations = (
                000000000000000000000001 /* Debug */,
                000000000000000000000002 /* Release */,
                000000000000000000000003 /* Profile */,
            );
        };
${config(1, 'Debug')}
${config(2, 'Release')}
${config(3, 'Profile')}
${config(4, 'Debug')}
`
}

test('Flutter kurulumunda açılış ekranı, uygulama kimliği ve paketler korunur', t => {
  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p312-cli-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))
  const flutterBin = join(workspace, 'flutter.mjs')
  // Only model the local Flutter CLI file contract. This is not a device test.
  writeFileSync(flutterBin, `#!/usr/bin/env node
import {mkdirSync, writeFileSync} from 'node:fs'
import {join} from 'node:path'
const args = process.argv.slice(2)
if (args[0] === '--version') process.exit(0)
if (args[0] === 'create') {
  mkdirSync(args.at(-1))
  process.chdir(args.at(-1))
  for (const dir of ['lib', 'test', 'android/app/src/main', 'ios/Runner']) mkdirSync(dir, {recursive: true})
  writeFileSync('android/app/src/main/AndroidManifest.xml',
    '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application><activity android:name=".MainActivity"><intent-filter><category android:name="android.intent.category.LAUNCHER" /></intent-filter></activity><meta-data android:name="flutterEmbedding" android:value="2"/></application></manifest>')
  mkdirSync('ios/Runner.xcodeproj')
  const project = ${JSON.stringify(runnerProject())}
  writeFileSync('ios/Runner.xcodeproj/project.pbxproj', process.cwd().endsWith('unsupported/app')
    ? project.replace('name = Profile;', 'CODE_SIGN_ENTITLEMENTS = Custom.entitlements;') : project)
  writeFileSync('ios/Runner/Info.plist',
    '<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string><key>Nested</key><dict></dict></dict></plist>')
} else if (args.join(' ') === 'pub get') {
  if (process.cwd().endsWith('bad/app')) process.exit(2)
  mkdirSync('.dart_tool', {recursive: true})
  writeFileSync(join('.dart_tool', 'package_config.json'), JSON.stringify({packages: [{name: 'flutter'}]}))
} else process.exit(3)
`, {mode: 0o700})
  const options = {issuer: 'https://id.idpass.test/realms/trial', clientId: 'example', flutterBin}
  for (const [name, redirectUrl] of [
    ['custom', 'com.atonota.idpass:/oauth2redirect'],
    ['https', 'https://telefon.idpass.test/giris/donus'],
  ]) {
    const {appDir, mode} = installFlutterExample({...options, targetDir: join(workspace, name), redirectUrl})
    assert.equal(mode, 'flutter_cli')
    const manifest = readFileSync(join(appDir, 'android/app/src/main/AndroidManifest.xml'), 'utf8')
    assert.match(manifest, /MainActivity/)
    assert.match(manifest, /android.intent.category.LAUNCHER/)
    assert.match(manifest, /flutterEmbedding/)
    assert.match(manifest, /net\.openid\.appauth\.RedirectUriReceiverActivity/)
    const plist = readFileSync(join(appDir, 'ios/Runner/Info.plist'), 'utf8')
    assert.ok(plist.includes('$(PRODUCT_BUNDLE_IDENTIFIER)'))
    assert.ok(plist.includes('<key>Nested</key><dict></dict>'))
    if (name === 'custom') assert.match(plist, /<string>com\.atonota\.idpass<\/string>/)
    else assert.doesNotMatch(plist, /CFBundleURLTypes/)
    const project = readFileSync(join(appDir, 'ios/Runner.xcodeproj/project.pbxproj'), 'utf8')
    assert.equal(project, runnerProject(name === 'https'))
    const config = JSON.parse(readFileSync(join(appDir, '.dart_tool/package_config.json'), 'utf8'))
    assert.ok(config.packages.some(p => p.name === 'flutter'))
  }
  const unsupported = join(workspace, 'unsupported')
  assert.throws(() => installFlutterExample({
    ...options, targetDir: unsupported, redirectUrl: 'https://telefon.idpass.test/giris/donus',
  }), /Runner/)
  const project = readFileSync(join(unsupported, 'app/ios/Runner.xcodeproj/project.pbxproj'), 'utf8')
  assert.match(project, /CODE_SIGN_ENTITLEMENTS = Custom.entitlements;/)
  assert.doesNotMatch(project, /Runner\/Runner.entitlements/)
  assert.throws(() => installFlutterExample({
    ...options, targetDir: join(workspace, 'bad'), redirectUrl: 'com.atonota.idpass:/oauth2redirect',
  }), /pub get/)
})

test('Flutter komutu yalnız verilen sağlayıcıyı ve ayrı kabuk argümanlarını kullanır', t => {
  const workspace = mkdtempSync(join(tmpdir(), 'idpass-p312-command-'))
  t.after(() => rmSync(workspace, {recursive: true, force: true}))
  const setup = join(REPO_ROOT, 'sdk', 'flutter', 'example', 'setup.mjs')
  const cli = spawnSync(process.execPath, [setup, join(workspace, 'default'), '--no-verify', '--no-flutter'], {encoding: 'utf8'})
  assert.equal(cli.status, 0, cli.stderr)
  assert.equal(JSON.parse(cli.stdout).installed.runCommand, undefined)
  const config = {
    issuer: 'https://id.idpass.test/realms/demo',
    clientId: "demo'$HOME",
    redirectUrl: 'com.atonota.idpass:/cb',
  }
  const {runCommand} = installFlutterExample({...config, targetDir: join(workspace, 'explicit'), flutterBin: false})
  const args = spawnSync('sh', ['-c', 'flutter() { printf "%s\n" "$@"; }; ' + runCommand], {encoding: 'utf8'})
  assert.equal(args.status, 0, args.stderr)
  assert.deepEqual(args.stdout.trim().split('\n'), [
    'run',
    `--dart-define=IDPASS_ISSUER=${config.issuer}`,
    `--dart-define=IDPASS_CLIENT_ID=${config.clientId}`,
    `--dart-define=IDPASS_REDIRECT_URL=${config.redirectUrl}`,
  ])
})
