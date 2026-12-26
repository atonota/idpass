// ID-P355: login records are kept for 25 months with the IP address and the time.
// The decision is from 26 December 2026. 5651 sayılı kanun asks for the IP address and the time.
// A and C read the realm file and run `config-audit.mjs` as a command, the same way a release does.
// B starts a throwaway PostgreSQL and Keycloak on this machine. A trial person signs in.
// The stored row in PostgreSQL is read back. It must hold the IP address and the time, never a secret.
// The containers do not download images. When Docker or an image is missing, B is skipped.
// A skipped test is not a pass. The live server is never touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {execFile, execFileSync} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs'
import {isIP} from 'node:net'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'
import {
  IdentityConfigManager,
  LOGIN_EVENTS_EXPIRATION_SECONDS,
  LoginEventRetentionAudit,
  MemoryConfigChangeLog,
} from '@atonota/idpass/config-audit'

const run = promisify(execFile)
const AUDIT = fileURLToPath(new URL('../config-audit.mjs', import.meta.url))
const REALM = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const DAY = 24 * 60 * 60

// Runs the audit command on a realm file and returns its exit code and messages.
async function audit(realm) {
  const folder = mkdtempSync(join(tmpdir(), 'id-p355-'))
  try {
    const file = join(folder, 'keycloak.json')
    writeFileSync(file, JSON.stringify(realm))
    try {
      const {stdout, stderr} = await run(process.execPath, [AUDIT, file])
      return {code: 0, text: stdout + stderr}
    } catch (error) {
      return {code: error.code, text: String(error.stdout) + String(error.stderr)}
    }
  } finally {
    rmSync(folder, {recursive: true, force: true})
  }
}

test('ID-P355-A Realm dosyası giriş kayıtlarını 25 ay saklar', async () => {
  assert.equal(LOGIN_EVENTS_EXPIRATION_SECONDS, 65836800)
  assert.equal(REALM.eventsExpiration, 65836800)
  // 762 days cover the longest 25 calendar months: 31 + 31 + ... with one leap day.
  assert.equal(REALM.eventsExpiration / DAY, 762)
  const start = Date.UTC(2027, 6, 1)
  assert.ok(Date.UTC(2029, 7, 1) - start <= REALM.eventsExpiration * 1000)
  assert.equal(REALM.eventsEnabled, true)
  for (const type of ['LOGIN', 'LOGIN_ERROR']) assert.ok(REALM.enabledEventTypes.includes(type))
  // Admin events never stay longer than login records, and they keep no raw details.
  const admin = Number(REALM.attributes.adminEventsExpiration)
  assert.ok(Number.isInteger(admin) && admin > 0 && admin <= REALM.eventsExpiration)
  assert.equal(REALM.adminEventsDetailsEnabled, false)

  assert.deepEqual(LoginEventRetentionAudit.problems(REALM), [])
  const result = await audit(REALM)
  assert.equal(result.code, 0, result.text)
  assert.match(result.text, /25 ay saklanıyor/)
})

test('ID-P355-C Süre 25 aydan kısa yazılırsa config-audit.mjs hata verir', async () => {
  for (const eventsExpiration of [604800, LOGIN_EVENTS_EXPIRATION_SECONDS - 1, '65836800', undefined]) {
    const realm = {...structuredClone(REALM), eventsExpiration}
    const result = await audit(realm)
    assert.equal(result.code, 1, String(eventsExpiration))
    assert.match(result.text, /Giriş kayıtları 25 aydan kısa saklanıyor/)
  }

  // Other broken rules fail the same command.
  const broken = [
    [{attributes: {...REALM.attributes, adminEventsExpiration: String(LOGIN_EVENTS_EXPIRATION_SECONDS + 1)}},
      /Yönetim olaylarının süresi/],
    [{attributes: {}}, /Yönetim olaylarının süresi/],
    [{eventsExpiration: LOGIN_EVENTS_EXPIRATION_SECONDS + DAY}, /25 aydan uzun/],
    [{eventsEnabled: false}, /Giriş kayıtları kapalı/],
    [{enabledEventTypes: ['LOGIN_ERROR']}, /LOGIN olayı kaydedilmiyor/],
    [{adminEventsDetailsEnabled: true}, /ham ayrıntı/],
  ]
  for (const [change, message] of broken) {
    const result = await audit({...structuredClone(REALM), ...change})
    assert.equal(result.code, 1, JSON.stringify(change))
    assert.match(result.text, message)
  }

  // Only the listed service accounts may read the records. A person, a role or a group may not.
  const person = structuredClone(REALM)
  person.users.push({username: 'ayse', enabled: true, clientRoles: {'realm-management': ['view-events']}})
  assert.match((await audit(person)).text, /Yetkisiz hesap giriş kayıtlarını okuyabilir: ayse/)
  const role = structuredClone(REALM)
  role.roles.realm.push({name: 'destek', composite: true, composites: {client: {'realm-management': ['view-events']}}})
  assert.match((await audit(role)).text, /Yetkisiz rol giriş kayıtlarını okuyabilir: destek/)
  const group = structuredClone(REALM)
  group.groups = [{name: 'ekip', clientRoles: {'realm-management': ['realm-admin']}}]
  assert.match((await audit(group)).text, /Yetkisiz grup giriş kayıtlarını okuyabilir: ekip/)
  assert.equal((await audit(group)).code, 1)
})

// Stands in for Keycloak behind the settings screen. The admin has signed in with a password and a code.
function settingsKeycloak() {
  const state = {realm: {realm: 'idpass', eventsExpiration: 604800, ssoSessionIdleTimeout: 1800}, updates: []}
  return {
    state,
    issuer: 'http://localhost:8080/realms/idpass',
    accountOf: async token => token === 'yonetici' ? 'admin-1' : token === 'kullanici' ? 'user-1' : null,
    user: async id => ({id, enabled: true}),
    realmRoles: async id => id === 'admin-1' ? ['idpass-admin'] : [],
    signInMethods: async () => ['pwd', 'otp'],
    realm: async () => structuredClone(state.realm),
    updateRealm: async next => { state.updates.push(next); state.realm = structuredClone(next) },
    identityProvider: async () => null,
    updateIdentityProvider: async () => {},
  }
}

test('ID-P355-C Ayar ekranı giriş kaydı süresini 25 aydan kısa yapamaz', async () => {
  const keycloak = settingsKeycloak()
  const manager = new IdentityConfigManager({keycloak, store: new MemoryConfigChangeLog(), timeZone: 'UTC'})

  for (const value of [604800, LOGIN_EVENTS_EXPIRATION_SECONDS - 1, LOGIN_EVENTS_EXPIRATION_SECONDS + 1]) {
    assert.deepEqual(await manager.updateRealm('yonetici', {eventsExpiration: value}),
      {status: 400, error: 'Giriş kayıtları 25 ay saklanmalı'})
  }
  // A person without the admin role is refused before the value is read.
  assert.deepEqual(await manager.updateRealm('kullanici', {eventsExpiration: LOGIN_EVENTS_EXPIRATION_SECONDS}), {status: 403})
  assert.equal(keycloak.state.updates.length, 0)

  // The admin may set the 25-month value. The history shows the old 7 days and the new value.
  const result = await manager.updateRealm('yonetici', {eventsExpiration: LOGIN_EVENTS_EXPIRATION_SECONDS})
  assert.equal(result.status, 200)
  assert.equal(keycloak.state.realm.eventsExpiration, LOGIN_EVENTS_EXPIRATION_SECONDS)
  assert.deepEqual(result.entry.changes, [{setting: 'eventsExpiration', redacted: false,
    previous: 604800, next: LOGIN_EVENTS_EXPIRATION_SECONDS}])
  assert.equal(result.realm.eventsExpiration, LOGIN_EVENTS_EXPIRATION_SECONDS)
})

// ---- B: a real Keycloak and PostgreSQL in throwaway containers ----

const KEYCLOAK = process.env.IDPASS_P355_KEYCLOAK ?? 'quay.io/keycloak/keycloak:26.8.2'
const POSTGRES = process.env.IDPASS_P355_POSTGRES ?? 'postgres:17-alpine'
const docker = (...args) => execFileSync('docker', args, {encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe']}).trim()
const hasImage = image => { try { docker('image', 'inspect', image); return true } catch { return false } }
const skip = (() => {
  try { docker('version', '--format', '{{.Server.Version}}') } catch { return 'Kap çalıştırıcısı yok. Canlı deneme yapılmadı.' }
  for (const image of [KEYCLOAK, POSTGRES]) if (!hasImage(image)) return `${image} görüntüsü yok. Canlı deneme yapılmadı.`
  return false
})()

async function waitFor(check, {ms = 240_000, label}) {
  const end = Date.now() + ms
  for (;;) {
    try { if (await check()) return } catch {}
    if (Date.now() > end) throw new Error(`${label} zamanında açılmadı`)
    await new Promise(done => setTimeout(done, 1000))
  }
}

test('ID-P355-B Giriş kaydında IP adresi ve zaman bulunur, parola bulunmaz', {skip, timeout: 420_000}, async () => {
  const id = `idpass-p355-${randomBytes(4).toString('hex')}`
  const dbPassword = randomBytes(18).toString('base64url')
  const adminPassword = randomBytes(18).toString('base64url')
  const userPassword = `Deneme-${randomBytes(8).toString('hex')}aA1!`
  const wrongPassword = `Yanlis-${randomBytes(8).toString('hex')}aA1!`
  const containers = []
  try {
    docker('network', 'create', id)
    containers.push(docker('run', '-d', '--pull', 'never', '--name', `${id}-db`, '--network', id, '--network-alias', 'db',
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', `POSTGRES_PASSWORD=${dbPassword}`, POSTGRES))
    await waitFor(() => docker('exec', `${id}-db`, 'pg_isready', '-U', 'keycloak', '-d', 'keycloak').includes('accepting'),
      {label: 'PostgreSQL'})
    // Keycloak answers only on this machine.
    containers.push(docker('run', '-d', '--pull', 'never', '--name', `${id}-kc`, '--network', id, '-p', '127.0.0.1::8080',
      '-e', 'KC_DB=postgres', '-e', 'KC_DB_URL=jdbc:postgresql://db:5432/keycloak', '-e', 'KC_DB_USERNAME=keycloak',
      '-e', `KC_DB_PASSWORD=${dbPassword}`, '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=deneme-yonetici',
      '-e', `KC_BOOTSTRAP_ADMIN_PASSWORD=${adminPassword}`, KEYCLOAK, 'start-dev'))
    const origin = `http://${docker('port', `${id}-kc`, '8080/tcp').split('\n')[0]}`
    await waitFor(async () => (await fetch(`${origin}/realms/master`)).ok, {label: 'Keycloak'})

    const token = async (realm, client, username, password) => {
      const response = await fetch(`${origin}/realms/${realm}/protocol/openid-connect/token`, {
        method: 'POST',
        body: new URLSearchParams({grant_type: 'password', client_id: client, username, password, scope: 'openid'}),
      })
      return {status: response.status, body: await response.json()}
    }
    const admin = (await token('master', 'admin-cli', 'deneme-yonetici', adminPassword)).body.access_token
    const api = (path, method = 'GET', body) => fetch(`${origin}/admin/realms${path}`, {
      method,
      headers: {authorization: `Bearer ${admin}`, ...(body ? {'content-type': 'application/json'} : {})},
      body: body && JSON.stringify(body),
    })
    const ok = async response => assert.ok(response.ok, `${response.status} ${await response.text()}`)

    // The trial realm takes the login record settings straight from keycloak.json.
    const realm = 'id-p355'
    await ok(await api('', 'POST', {
      realm, enabled: true,
      eventsEnabled: REALM.eventsEnabled,
      eventsExpiration: REALM.eventsExpiration,
      enabledEventTypes: REALM.enabledEventTypes,
      adminEventsEnabled: REALM.adminEventsEnabled,
      adminEventsDetailsEnabled: REALM.adminEventsDetailsEnabled,
      attributes: {adminEventsExpiration: REALM.attributes.adminEventsExpiration},
    }))
    await ok(await api(`/${realm}/clients`, 'POST', {clientId: 'p355', publicClient: true, directAccessGrantsEnabled: true}))
    await ok(await api(`/${realm}/users`, 'POST', {username: 'deneme-kisi', enabled: true, email: 'deneme@example.test',
      emailVerified: true, firstName: 'Deneme', lastName: 'Kişi',
      credentials: [{type: 'password', value: userPassword, temporary: false}]}))

    // Keycloak keeps the 25-month setting and passes the same audit.
    const stored = await (await api(`/${realm}`)).json()
    assert.equal(stored.eventsExpiration, LOGIN_EVENTS_EXPIRATION_SECONDS)
    assert.equal(stored.attributes.adminEventsExpiration, String(LOGIN_EVENTS_EXPIRATION_SECONDS))
    assert.deepEqual(LoginEventRetentionAudit.problems(stored), [])

    const before = Date.now()
    const wrong = await token(realm, 'p355', 'deneme-kisi', wrongPassword)
    assert.equal(wrong.body.error, 'invalid_grant', JSON.stringify(wrong))
    const signed = await token(realm, 'p355', 'deneme-kisi', userPassword)
    assert.equal(signed.status, 200, JSON.stringify(signed.body))
    const after = Date.now()

    const sql = `select coalesce(json_agg(row_to_json(e) order by e.event_time), '[]') from event_entity e ` +
      `where e.realm_id = '${stored.id.replace(/[^0-9a-f-]/g, '')}'`
    const rows = JSON.parse(docker('exec', `${id}-db`, 'psql', '-U', 'keycloak', '-d', 'keycloak', '-At', '-c', sql))
    const login = rows.find(row => row.type === 'LOGIN')
    const error = rows.find(row => row.type === 'LOGIN_ERROR')
    assert.ok(login && error, JSON.stringify(rows.map(row => row.type)))
    for (const row of [login, error]) {
      assert.ok(isIP(row.ip_address), `IP adresi yok: ${row.ip_address}`)
      assert.ok(row.event_time >= before - 5000 && row.event_time <= after + 5000, 'zaman yok')
    }
    // The stored rows never hold the password, the wrong password or a token.
    const text = JSON.stringify(rows)
    for (const secret of [userPassword, wrongPassword, signed.body.access_token, signed.body.refresh_token,
      signed.body.id_token]) {
      assert.equal(text.includes(secret), false)
    }

    // A signed-in person without an event role cannot read the records.
    const personal = await fetch(`${origin}/admin/realms/${realm}/events`,
      {headers: {authorization: `Bearer ${signed.body.access_token}`}})
    assert.ok([401, 403].includes(personal.status), String(personal.status))
    assert.equal(Array.isArray(await personal.json().catch(() => null)), false)
    // The admin reads the same login with its IP address and time.
    const events = await (await api(`/${realm}/events?type=LOGIN`)).json()
    assert.ok(events.some(event => event.ipAddress === login.ip_address && event.time === Number(login.event_time)))
  } finally {
    for (const container of containers.reverse()) { try { docker('rm', '-f', '-v', container) } catch {} }
    try { docker('network', 'rm', id) } catch {}
  }
})
