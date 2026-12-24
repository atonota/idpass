import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P305 (IP-P10): install sdk/django into a clean Django project and sign in against a real Keycloak.
// Keycloak runs in a throwaway container on its own Docker network. No production service is used.
// IDPASS_KEYCLOAK_IMAGE may point at the image built from this repository's Dockerfile.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const PY_IMAGE = process.env.IDPASS_P305_PYTHON_IMAGE || 'python:3.12-slim'
const REALM = 'id-p305'
const CLIENT = 'django-demo'
const KC_HOST = 'kc.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`

const docker = (args, options = {}) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0
const skip = !dockerReady && 'Docker is not reachable, real Keycloak not run'

function realmFile(users, secret, theme) {
  return {
    realm: REALM, enabled: true, sslRequired: 'all', ...(theme ? {loginTheme: 'identity'} : {}),
    clients: [{
      clientId: CLIENT, publicClient: false, secret, clientAuthenticatorType: 'client-secret',
      standardFlowEnabled: true, directAccessGrantsEnabled: false, implicitFlowEnabled: false,
      redirectUris: ['https://app.idpass.test/idpass/callback'], webOrigins: [],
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
  const work = mkdtempSync(join(tmpdir(), 'idpass-p305-'))
  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p305-${tag}`
  const kc = `idpass-p305-kc-${tag}`
  const py = `idpass-p305-py-${tag}`
  run = {work, network, kc, py}
  const users = ['alice', 'bob', 'carol'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))
  // carol exists in Keycloak but has no account in the Django app.
  const profiles = Object.fromEntries(users.filter(u => u.name !== 'carol').map(u => [u.id, u.name]))
  const secret = randomBytes(24).toString('base64url')

  const kcDir = join(work, 'kc')
  const importDir = join(work, 'import')
  const appDir = join(work, 'app')
  for (const dir of [kcDir, importDir, join(appDir, 'sdk', 'django')]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=${KC_HOST}`,
    '-addext', `subjectAltName=DNS:${KC_HOST}`, '-keyout', join(kcDir, 'p305.key'), '-out', join(kcDir, 'p305.crt')], {stdio: 'ignore'})
  // Keycloak runs as uid 1000 and keeps the copied owner, so the files must be world readable.
  for (const file of ['p305.key', 'p305.crt']) chmodSync(join(kcDir, file), 0o644)
  copyFileSync(join(kcDir, 'p305.crt'), join(appDir, 'ca.pem'))
  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'], {stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p305.json'), JSON.stringify(realmFile(users, secret, theme)))
  chmodSync(join(importDir, 'id-p305.json'), 0o644)
  // The shipped package: only the files a host copies from sdk/django.
  for (const file of ['config.py', 'login.py', 'requirements.txt']) {
    copyFileSync(new URL(`../sdk/django/${file}`, import.meta.url), join(appDir, 'sdk', 'django', file))
  }
  copyFileSync(new URL('./id-p305.py', import.meta.url), join(appDir, 'trial.py'))

  docker(['network', 'create', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST, IMAGE, 'start-dev', '--import-realm',
    '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/p305.crt', '--https-certificate-key-file=/opt/keycloak/conf/p305.key'])
  for (const file of ['p305.crt', 'p305.key']) docker(['cp', join(kcDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const env = {
    IDPASS_P305_ISSUER: ISSUER, IDPASS_P305_CLIENT: CLIENT, IDPASS_P305_SECRET: secret,
    IDPASS_P305_PROFILES: JSON.stringify(profiles), REQUESTS_CA_BUNDLE: '/app/ca.pem',
    IDPASS_P305_ALICE: users[0].password, IDPASS_P305_BOB: users[1].password, IDPASS_P305_CAROL: users[2].password,
  }
  // Values travel through the environment, never through command arguments.
  // The script waits until Keycloak serves the realm before the trial starts.
  docker(['create', '--name', py, '--network', network, ...Object.keys(env).flatMap(name => ['-e', name]), '-w', '/app',
    PY_IMAGE, 'sh', '-c', 'python -m pip install -q --disable-pip-version-check --root-user-action=ignore -r sdk/django/requirements.txt' +
    ` && python -c "import time,requests\nfor _ in range(120):\n  try:\n    requests.get('${ISSUER}',timeout=5).raise_for_status(); break\n  except Exception: time.sleep(2)"` +
    ' && python trial.py'], {env: {...process.env, ...env}})
  docker(['cp', `${appDir}/.`, `${py}:/app`])
  const out = spawnSync('docker', ['start', '-a', py], {encoding: 'utf8', timeout: 600000})
  const line = out.stdout.split('\n').find(l => l.startsWith('ID-P305 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {encoding: 'utf8'})
    throw new Error(`Django trial failed\n${out.stdout}\n${out.stderr}\n${logs.stdout}${logs.stderr}`)
  }
  report = {...JSON.parse(line.slice('ID-P305 '.length)), image: IMAGE, theme}
  console.log(`ID-P305 evidence: ${JSON.stringify(report)}`)
})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.py, run.kc], {stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

test('ID-P305-A: after Keycloak sign-in the second page request knows the right user', {skip}, () => {
  for (const name of ['alice', 'bob']) {
    const journey = report[name]
    assert.equal(journey.before, 401, `${name}: page is closed before sign-in`)
    assert.equal(journey.login, 302)
    assert.equal(journey.keycloak, 'returned', `${name}: Keycloak returned to the callback`)
    assert.equal(journey.callback, 302)
    assert.equal(journey.callbackTarget, '/profile')
    assert.equal(journey.profileStatus, 200)
    assert.equal(journey.profile, name)
    assert.equal(journey.secondStatus, 200)
    assert.equal(journey.second, name, `${name}: the second page knows ${name}`)
  }
})

test('ID-P305-B: after logout the old session cookie gives no access', {skip}, () => {
  assert.equal(report.carol.keycloak, 'returned', 'Keycloak accepted carol')
  assert.equal(report.carol.callback, 400, 'no app account means no session')
  assert.equal(report.carol.profileStatus, 401)
  assert.equal(report.wrongPassword.keycloak, 'stayed', 'wrong password never returns a code')
  assert.equal(report.logout, 302)
  assert.equal(report.logoutTarget, '/profile')
  assert.equal(report.afterLogout, 401)
  assert.ok(report.oldCookieRestored)
  assert.equal(report.oldCookie, 401, 'the old session cookie no longer opens the page')
  assert.equal(report.oldCookieSecond, 401)
  assert.equal(report.replayReturn, 400, 'the used Keycloak return link cannot sign in again')
  assert.equal(report.afterReplay, 401)
})
