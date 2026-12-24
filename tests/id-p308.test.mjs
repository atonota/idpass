import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P308 (IP-P13): install sdk/symfony as a package into a clean Symfony app and sign in
// through the Symfony security firewall against a real Keycloak server.
// Keycloak runs in a throwaway container on its own Docker network. No production service is used.
// IDPASS_KEYCLOAK_IMAGE may point at the image built from this repository's Dockerfile.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const PHP_IMAGE = process.env.IDPASS_P308_PHP_IMAGE || 'composer:2'
const REALM = 'id-p308'
const CLIENT = 'symfony-demo'
const KC_HOST = 'kc.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`

const docker = (args, options = {}) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0

function realmFile(users, theme) {
  return {
    realm: REALM, enabled: true, sslRequired: 'all', ...(theme ? {loginTheme: 'identity'} : {}),
    clients: [{
      clientId: CLIENT, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
      implicitFlowEnabled: false, redirectUris: ['https://app.idpass.test/login/return'], webOrigins: [],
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
  const work = mkdtempSync(join(tmpdir(), 'idpass-p308-'))
  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p308-${tag}`
  const kc = `idpass-p308-kc-${tag}`
  const php = `idpass-p308-php-${tag}`
  run = {work, network, kc, php}
  const users = ['alice', 'bob', 'carol'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))
  // carol exists in Keycloak but has no profile in the app.
  const profiles = Object.fromEntries(users.filter(u => u.name !== 'carol').map(u => [u.id, u.name]))

  const kcDir = join(work, 'kc')
  const importDir = join(work, 'import')
  const appDir = join(work, 'app')
  for (const dir of [kcDir, importDir, join(appDir, 'sdk')]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=${KC_HOST}`,
    '-addext', `subjectAltName=DNS:${KC_HOST}`, '-keyout', join(kcDir, 'p308.key'), '-out', join(kcDir, 'p308.crt')], {stdio: 'ignore'})
  // Keycloak runs as uid 1000 and keeps the copied owner, so the files must be world readable.
  for (const file of ['p308.key', 'p308.crt']) chmodSync(join(kcDir, file), 0o644)
  copyFileSync(join(kcDir, 'p308.crt'), join(appDir, 'ca.pem'))
  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'], {stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p308.json'), JSON.stringify(realmFile(users, theme)))
  chmodSync(join(importDir, 'id-p308.json'), 0o644)
  for (const file of ['composer.json', 'login.php']) {
    copyFileSync(new URL(`../sdk/symfony/${file}`, import.meta.url), join(appDir, 'sdk', file))
  }
  copyFileSync(new URL('./id-p308.php', import.meta.url), join(appDir, 'test.php'))
  writeFileSync(join(appDir, 'composer.json'), JSON.stringify({
    name: 'idpass/id-p308-trial', type: 'project', 'minimum-stability': 'stable',
    repositories: [{type: 'path', url: './sdk', options: {symlink: false, versions: {'idpass/symfony': '1.0.0'}}}],
    require: {
      'idpass/symfony': '1.0.0', 'symfony/framework-bundle': '*', 'symfony/security-bundle': '*', 'symfony/browser-kit': '*',
    },
    config: {'allow-plugins': false},
  }))

  docker(['network', 'create', '--internal=false', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST, IMAGE, 'start-dev', '--import-realm',
    '--features=update-email,recovery-codes', '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/p308.crt', '--https-certificate-key-file=/opt/keycloak/conf/p308.key'])
  // Copy single files so the conf folder keeps its own owner and mode.
  for (const file of ['p308.crt', 'p308.key']) docker(['cp', join(kcDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const env = {
    IDPASS_P308_ISSUER: ISSUER, IDPASS_P308_CLIENT: CLIENT, IDPASS_P308_PROFILES: JSON.stringify(profiles),
    IDPASS_P308_ALICE: users[0].password, IDPASS_P308_BOB: users[1].password, IDPASS_P308_CAROL: users[2].password,
  }
  // Values travel through the environment, never through command arguments.
  docker(['create', '--name', php, '--network', network, ...Object.keys(env).flatMap(name => ['-e', name]), '-w', '/app',
    PHP_IMAGE, 'sh', '-c', 'composer install --no-plugins --no-scripts --no-progress --no-interaction --quiet --prefer-dist' +
    ' && php -d curl.cainfo=/app/ca.pem -d openssl.cafile=/app/ca.pem test.php'], {env: {...process.env, ...env}})
  docker(['cp', `${appDir}/.`, `${php}:/app`])
  const out = spawnSync('docker', ['start', '-a', php], {encoding: 'utf8', timeout: 600000})
  const line = out.stdout.split('\n').find(l => l.startsWith('ID-P308 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {encoding: 'utf8'})
    throw new Error(`Symfony trial failed\n${out.stdout}\n${out.stderr}\n${logs.stdout}${logs.stderr}`)
  }
  report = {...JSON.parse(line.slice('ID-P308 '.length)), image: IMAGE, theme}
  console.log(`ID-P308 evidence: ${JSON.stringify(report)}`)
})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.php, run.kc], {stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

test('ID-P308-A: Keycloak user signs in through the Symfony firewall and returns to their own profile', {skip: !dockerReady && 'Docker is not reachable, real Keycloak not run'}, () => {
  for (const name of ['alice', 'bob']) {
    const journey = report[name]
    assert.equal(journey.before, 401, `${name}: profile is closed before sign-in`)
    assert.equal(journey.keycloak, 'returned', `${name}: Keycloak returned to the callback`)
    assert.equal(journey.callback, 302)
    assert.equal(journey.callbackTarget, '/')
    assert.equal(journey.profileStatus, 200)
    assert.equal(journey.profile, name, `${name} lands on their own profile`)
  }
})

test('ID-P308-B: unknown or failed sign-in stays closed, and logout closes the protected path', {skip: !dockerReady && 'Docker is not reachable, real Keycloak not run'}, () => {
  assert.equal(report.carol.keycloak, 'returned', 'Keycloak accepted carol')
  assert.equal(report.carol.callback, 401, 'no app profile means no session')
  assert.equal(report.carol.profileStatus, 401)
  assert.notEqual(report.wrongPassword.keycloak, 'returned', 'wrong password never returns a code')
  assert.equal(report.logout, 302)
  assert.match(report.logoutTarget, /\/profile$/)
  assert.equal(report.afterLogout, 401, 'profile is closed after logout')
  assert.ok(report.oldCookieRestored)
  assert.equal(report.oldCookie, 401, 'the old session cookie no longer opens the profile')
  assert.equal(report.replayReturn, 401, 'the old Keycloak return link cannot sign in again')
  assert.equal(report.afterReplay, 401)
})
