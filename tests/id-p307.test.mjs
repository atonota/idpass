import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P307 (IP-P12): create a fresh laravel/laravel project, install sdk/laravel into it as a package
// and protect a route with the Laravel session guard against a real Keycloak server.
// Keycloak runs in a throwaway container on its own Docker network. No production service is used.
// IDPASS_KEYCLOAK_IMAGE may point at the image built from this repository's Dockerfile.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const PHP_IMAGE = process.env.IDPASS_P307_PHP_IMAGE || 'composer:2'
const REALM = 'id-p307'
const CLIENT = 'laravel-demo'
const KC_HOST = 'kc.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`

const docker = (args, options = {}) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0

function realmFile(users, theme) {
  return {
    realm: REALM, enabled: true, sslRequired: 'all', ...(theme ? {loginTheme: 'identity'} : {}),
    clients: [{
      // The consent page gives the person a real cancel button.
      clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
      implicitFlowEnabled: false, consentRequired: true, redirectUris: ['https://app.idpass.test/login/return'], webOrigins: [],
      attributes: {'pkce.code.challenge.method': 'S256'},
    }],
    users: users.map(({id, name, password}) => ({
      id, username: name, enabled: true, emailVerified: true, email: `${name}@idpass.test`,
      firstName: name, lastName: 'Deneme', credentials: [{type: 'password', value: password, temporary: false}],
    })),
  }
}

let report
let run = null

test.before(() => {
  if (!dockerReady) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p307-'))
  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p307-${tag}`
  const kc = `idpass-p307-kc-${tag}`
  const php = `idpass-p307-php-${tag}`
  run = {work, network, kc, php}
  const users = ['alice', 'bob', 'carol', 'dave'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))
  // carol exists in Keycloak but has no profile in the app.
  const profiles = Object.fromEntries(users.filter(u => u.name !== 'carol').map(u => [u.id, u.name]))

  const kcDir = join(work, 'kc')
  const importDir = join(work, 'import')
  const trialDir = join(work, 'trial')
  for (const dir of [kcDir, importDir, join(trialDir, 'sdk')]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=${KC_HOST}`,
    '-addext', `subjectAltName=DNS:${KC_HOST}`, '-keyout', join(kcDir, 'p307.key'), '-out', join(kcDir, 'p307.crt')], {stdio: 'ignore'})
  // Keycloak runs as uid 1000 and keeps the copied owner, so the files must be world readable.
  for (const file of ['p307.key', 'p307.crt']) chmodSync(join(kcDir, file), 0o644)
  copyFileSync(join(kcDir, 'p307.crt'), join(trialDir, 'ca.pem'))
  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'], {stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p307.json'), JSON.stringify(realmFile(users, theme)))
  chmodSync(join(importDir, 'id-p307.json'), 0o644)
  for (const file of ['composer.json', 'login.php']) {
    copyFileSync(new URL(`../sdk/laravel/${file}`, import.meta.url), join(trialDir, 'sdk', file))
  }
  copyFileSync(new URL('./id-p307.php', import.meta.url), join(trialDir, 'test.php'))

  docker(['network', 'create', '--internal=false', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST, IMAGE, 'start-dev', '--import-realm',
    '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/p307.crt', '--https-certificate-key-file=/opt/keycloak/conf/p307.key'])
  // Copy single files so the conf folder keeps its own owner and mode.
  for (const file of ['p307.crt', 'p307.key']) docker(['cp', join(kcDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const env = {
    IDPASS_P307_ISSUER: ISSUER, IDPASS_P307_CLIENT: CLIENT, IDPASS_P307_PROFILES: JSON.stringify(profiles),
    IDPASS_P307_ALICE: users[0].password, IDPASS_P307_BOB: users[1].password,
    IDPASS_P307_CAROL: users[2].password, IDPASS_P307_DAVE: users[3].password,
    // The fresh project keeps its own files; these override .env the way a deployment would.
    APP_ENV: 'production', APP_DEBUG: 'false', APP_URL: 'https://app.idpass.test',
    SESSION_DRIVER: 'file', SESSION_SECURE_COOKIE: 'true', CACHE_STORE: 'file', LOG_CHANNEL: 'stderr',
  }
  const quiet = '--no-plugins --no-progress --no-interaction --quiet --prefer-dist'
  const repo = JSON.stringify({type: 'path', url: '/trial/sdk', options: {symlink: false, versions: {'idpass/laravel': '1.0.0'}}})
  // Values travel through the environment, never through command arguments.
  docker(['create', '--name', php, '--network', network, ...Object.keys(env).flatMap(name => ['-e', name]), '-w', '/work',
    PHP_IMAGE, 'sh', '-ec', [
      `composer create-project laravel/laravel app --no-scripts ${quiet}`,
      'cd app && cp .env.example .env && php artisan key:generate --no-interaction --quiet',
      `composer config repositories.idpass '${repo}'`,
      `composer require idpass/laravel:1.0.0 --no-scripts ${quiet}`,
      'cp /trial/test.php test.php',
      'php -d curl.cainfo=/trial/ca.pem -d openssl.cafile=/trial/ca.pem test.php',
    ].join(' && ')], {env: {...process.env, ...env}})
  docker(['cp', trialDir, `${php}:/trial`])
  const out = spawnSync('docker', ['start', '-a', php], {encoding: 'utf8', timeout: 600000})
  const line = out.stdout.split('\n').find(l => l.startsWith('ID-P307 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {encoding: 'utf8'})
    throw new Error(`Laravel trial failed\n${out.stdout}\n${out.stderr}\n${logs.stdout}${logs.stderr}`)
  }
  report = {...JSON.parse(line.slice('ID-P307 '.length)), image: IMAGE, theme}
  console.log(`ID-P307 evidence: ${JSON.stringify(report)}`)
})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.php, run.kc], {stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

const skip = !dockerReady && 'Docker is not reachable, real Keycloak not run'

test('ID-P307-A: Keycloak user signs in through the Laravel session guard and opens their own protected route', {skip}, () => {
  assert.match(report.laravel, /^\d+\.\d+\.\d+$/, 'a real Laravel framework answered')
  for (const name of ['alice', 'bob']) {
    const journey = report[name]
    assert.equal(journey.before, 302, `${name}: guest is sent away from the protected route`)
    assert.match(journey.beforeTarget, /\/login$/)
    assert.equal(journey.keycloak, 'returned', `${name}: Keycloak returned to the callback`)
    assert.equal(journey.returnError, null)
    assert.equal(journey.callback, 302)
    assert.match(journey.callbackTarget, /\/profile$/)
    assert.equal(journey.profileStatus, 200)
    assert.equal(journey.profile, name, `${name} lands on their own profile`)
  }
})

test('ID-P307-B: after cancel the person stays a guest, and logout closes the protected route', {skip}, () => {
  assert.equal(report.cancel.keycloak, 'returned', 'Keycloak sent the cancel back to the app')
  assert.equal(report.cancel.returnError, 'access_denied')
  assert.equal(report.cancel.callback, 401, 'cancel creates no session')
  assert.equal(report.cancel.profileStatus, 302, 'protected route still sends the guest to login')
  assert.match(report.cancel.profileTarget, /\/login$/)
  assert.equal(report.cancel.profile, null)

  assert.equal(report.carol.keycloak, 'returned', 'Keycloak accepted carol')
  assert.equal(report.carol.callback, 401, 'no app profile means no session')
  assert.equal(report.carol.profileStatus, 302)
  assert.notEqual(report.wrongPassword.keycloak, 'returned', 'wrong password never returns a code')

  assert.equal(report.logout, 302)
  assert.match(report.logoutTarget, /\/profile$/)
  assert.equal(report.afterLogout, 302, 'profile is closed after logout')
  assert.match(report.afterLogoutTarget, /\/login$/)
  assert.ok(report.oldCookieRestored)
  assert.equal(report.oldCookie, 302, 'the old session cookie no longer opens the profile')
  assert.equal(report.replayReturn, 401, 'the old Keycloak return link cannot sign in again')
  assert.equal(report.afterReplay, 302)
})
