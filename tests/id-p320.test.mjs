import test from 'node:test'
import assert from 'node:assert/strict'
import {execFileSync, spawnSync} from 'node:child_process'
import {randomBytes, randomUUID} from 'node:crypto'
import {chmodSync, copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {KEYCLOAK_IMAGE} from '../cluster.mjs'

// ID-P320 (IP-P25): create a fresh `dotnet new web` project, add sdk/net/login.cs to it and protect a
// controller with the ASP.NET Core cookie session against a real Keycloak server.
// Keycloak runs in a throwaway container on its own Docker network. No production service is used.
// IDPASS_KEYCLOAK_IMAGE may point at the image built from this repository's Dockerfile.

const IMAGE = process.env.IDPASS_KEYCLOAK_IMAGE || KEYCLOAK_IMAGE
const DOTNET_IMAGE = process.env.IDPASS_P320_DOTNET_IMAGE || 'mcr.microsoft.com/dotnet/sdk:10.0'
const REALM = 'id-p320'
const CLIENT = 'dotnet-demo'
const OTHER_CLIENT = 'other-app'
const KC_HOST = 'kc.idpass.test'
const ISSUER = `https://${KC_HOST}:8443/realms/${REALM}`
const REDIRECT = 'http://127.0.0.1:5320/signin-oidc'

const docker = (args, options = {}) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options})
const dockerReady = spawnSync('docker', ['info'], {stdio: 'ignore', timeout: 20000}).status === 0

const client = clientId => ({
  clientId, publicClient: true, standardFlowEnabled: true, directAccessGrantsEnabled: false,
  implicitFlowEnabled: false, redirectUris: [REDIRECT], webOrigins: [],
  attributes: {'pkce.code.challenge.method': 'S256'},
})

function realmFile(users, theme) {
  return {
    realm: REALM, enabled: true, sslRequired: 'all', ...(theme ? {loginTheme: 'identity'} : {}),
    // Both applications use the same return address, so only the client check can tell them apart.
    clients: [client(CLIENT), client(OTHER_CLIENT)],
    users: users.map(({id, name, password}) => ({
      id, username: name, enabled: true, emailVerified: true, email: `${name}@idpass.test`,
      firstName: name, lastName: 'Deneme', credentials: [{type: 'password', value: password, temporary: false}],
    })),
  }
}

let report
let users
let run = null

test.before(() => {
  if (!dockerReady) return
  const work = mkdtempSync(join(tmpdir(), 'idpass-p320-'))
  const tag = randomBytes(4).toString('hex')
  const network = `idpass-p320-${tag}`
  const kc = `idpass-p320-kc-${tag}`
  const net = `idpass-p320-net-${tag}`
  run = {work, network, kc, net}
  users = ['alice', 'bob', 'carol'].map(name => ({id: randomUUID(), name, password: randomBytes(18).toString('base64url')}))

  const kcDir = join(work, 'kc')
  const importDir = join(work, 'import')
  const trialDir = join(work, 'trial')
  for (const dir of [kcDir, importDir, trialDir]) mkdirSync(dir, {recursive: true, mode: 0o755})
  chmodSync(importDir, 0o755)
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', `/CN=${KC_HOST}`,
    '-addext', `subjectAltName=DNS:${KC_HOST}`, '-keyout', join(kcDir, 'p320.key'), '-out', join(kcDir, 'p320.crt')], {stdio: 'ignore'})
  // Keycloak runs as uid 1000 and keeps the copied owner, so the files must be world readable.
  for (const file of ['p320.key', 'p320.crt']) chmodSync(join(kcDir, file), 0o644)
  copyFileSync(join(kcDir, 'p320.crt'), join(trialDir, 'ca.crt'))
  const theme = spawnSync('docker', ['run', '--rm', '--entrypoint', 'test', IMAGE, '-d', '/opt/keycloak/themes/identity'], {stdio: 'ignore'}).status === 0
  writeFileSync(join(importDir, 'id-p320.json'), JSON.stringify(realmFile(users, theme)))
  chmodSync(join(importDir, 'id-p320.json'), 0o644)
  copyFileSync(new URL('../sdk/net/login.cs', import.meta.url), join(trialDir, 'login.cs'))
  copyFileSync(new URL('./id-p320.cs', import.meta.url), join(trialDir, 'Program.cs'))

  docker(['network', 'create', '--internal=false', network])
  docker(['create', '--name', kc, '--network', network, '--network-alias', KC_HOST, IMAGE, 'start-dev', '--import-realm',
    '--http-enabled=false', '--https-port=8443',
    '--https-certificate-file=/opt/keycloak/conf/p320.crt', '--https-certificate-key-file=/opt/keycloak/conf/p320.key'])
  for (const file of ['p320.crt', 'p320.key']) docker(['cp', join(kcDir, file), `${kc}:/opt/keycloak/conf/${file}`])
  docker(['cp', `${importDir}/.`, `${kc}:/opt/keycloak/data/import`])
  docker(['start', kc])
  rmSync(importDir, {recursive: true, force: true})

  const env = {
    IDPASS_P320_ISSUER: ISSUER, IDPASS_P320_CLIENT: CLIENT, IDPASS_P320_OTHER_CLIENT: OTHER_CLIENT,
    IDPASS_P320_ALICE: users[0].password, IDPASS_P320_BOB: users[1].password, IDPASS_P320_CAROL: users[2].password,
    DOTNET_CLI_TELEMETRY_OPTOUT: '1', DOTNET_NOLOGO: '1', DOTNET_SKIP_FIRST_TIME_EXPERIENCE: '1',
  }
  // Values travel through the environment, never through command arguments.
  docker(['create', '--name', net, '--network', network, ...Object.keys(env).flatMap(name => ['-e', name]), '-w', '/work',
    DOTNET_IMAGE, 'sh', '-ec', [
      // The trial trusts only the throwaway Keycloak certificate of this run.
      'cp /trial/ca.crt /usr/local/share/ca-certificates/idpass-p320.crt && update-ca-certificates >/dev/null',
      'dotnet new web -o app --name IdpassTrial >/dev/null',
      // The package version follows the runtime of the fresh project, like the ID-200 build does.
      'cd app && dotnet add package Microsoft.AspNetCore.Authentication.OpenIdConnect --version "$(dotnet --version | cut -d. -f1).0.*" >/dev/null',
      'mkdir Idpass && cp /trial/login.cs Idpass/login.cs && cp /trial/Program.cs Program.cs',
      'dotnet run -c Release',
    ].join(' && ')], {env: {...process.env, ...env}})
  docker(['cp', trialDir, `${net}:/trial`])
  const out = spawnSync('docker', ['start', '-a', net], {encoding: 'utf8', timeout: 600000})
  const line = out.stdout.split('\n').find(l => l.startsWith('ID-P320 '))
  if (!line) {
    const logs = spawnSync('docker', ['logs', '--tail', '40', kc], {encoding: 'utf8'})
    throw new Error(`.NET trial failed (${out.status} ${out.error?.message ?? ""})\n${out.stdout}\n${out.stderr}\n${logs.stdout}${logs.stderr}`)
  }
  report = {...JSON.parse(line.slice('ID-P320 '.length)), image: IMAGE, dotnetImage: DOTNET_IMAGE, theme}
  console.log(`ID-P320 evidence: ${JSON.stringify(report)}`)
}, {timeout: 700000})

test.after(() => {
  if (!run) return
  spawnSync('docker', ['rm', '-f', run.net, run.kc], {stdio: 'ignore'})
  spawnSync('docker', ['network', 'rm', run.network], {stdio: 'ignore'})
  rmSync(run.work, {recursive: true, force: true})
})

const skip = !dockerReady && 'Docker is not reachable, real Keycloak not run'

test('ID-P320-A: protected ASP.NET controller sees the Keycloak user who signed in', {skip}, () => {
  assert.match(report.dotnet, /^\d+\.\d+\.\d+$/, 'a real .NET runtime answered')
  for (const [index, name] of ['alice', 'bob'].entries()) {
    const journey = report[name]
    assert.equal(journey.guest, 302, `${name}: guest is sent away from the protected controller`)
    assert.equal(journey.challenge, true, `${name}: the challenge goes to the real Keycloak`)
    assert.equal(journey.keycloak, 'returned', `${name}: Keycloak returned to the app`)
    assert.equal(journey.returnError, null)
    assert.equal(journey.callback, 302)
    assert.match(journey.callbackTarget, /\/profile$/, `${name}: back to the protected controller`)
    assert.equal(journey.session, true, `${name}: the ASP.NET session cookie is set`)
    assert.equal(journey.profileStatus, 200)
    assert.equal(journey.name, name, `${name}: the controller sees this person`)
    assert.equal(journey.subject, users[index].id, `${name}: the Keycloak subject reaches the controller`)
  }
})

test('ID-P320-B: identity issued to another application is not accepted', {skip}, () => {
  const other = report.otherApp
  assert.equal(other.challenge, true)
  assert.equal(other.keycloak, 'returned', 'carol did sign in at Keycloak')
  assert.equal(other.foreignCode, true, 'Keycloak issued carol a code for the other application')
  assert.equal(other.callback, 403, 'the app refuses the code of the other application')
  assert.equal(other.session, false, 'no ASP.NET session is opened')
  assert.equal(other.profileStatus, 302, 'the protected controller still treats carol as a guest')
  assert.equal(other.name, undefined)
  assert.equal(report.requestSwap, 400, 'the app\'s sign-in request cannot be reused for the other application')

  assert.equal(report.wrongPassword.keycloak, 'stayed', 'a wrong password never reaches the app')
  assert.equal(report.replay.status, 403, 'a used return form cannot open a second session')
  assert.equal(report.replay.session, false)
})
