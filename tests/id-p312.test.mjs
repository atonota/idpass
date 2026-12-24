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
