// ID-P358: config-audit.mjs is split by responsibility. The public entry stays the same.
// A checks the line limit, the exported names and the package file list, and runs the command.
// B uses the package entry with two separate companies and a role without admin rights.
// Keycloak is represented by an in-memory fake. No live system is touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {execFile} from 'node:child_process'
import {mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import {promisify} from 'node:util'
import * as audit from '@atonota/idpass/config-audit'
import * as headless from '@atonota/idpass'

const run = promisify(execFile)
const ROOT = fileURLToPath(new URL('../', import.meta.url))
const ENTRY = join(ROOT, 'config-audit.mjs')
const MAX_LINES = 999
const PUBLIC_NAMES = [
  'ADMIN_ROLE', 'ConfigChangeSummary', 'IdentityConfigGateway', 'IdentityConfigManager',
  'IdentityConfigPanel', 'LOGIN_EVENTS_EXPIRATION_SECONDS', 'LOGIN_EVENT_READERS',
  'LoginEventRetentionAudit', 'MemoryConfigChangeLog', 'ORG_AUDITOR_ROLE', 'REDACTED',
  'identityConfigHandler', 'realmIssuer', 'recordProviderConfigChange',
]
const ISSUER = 'https://id.size-id-01.example.test/realms/size_id_01'

const lineCount = file => {
  const text = readFileSync(join(ROOT, file), 'utf8')
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

test('ID-P358-A config-audit.mjs ve parçaları 999 satırı aşmaz, giriş adları aynı kalır', async () => {
  const parts = readdirSync(ROOT).filter(name => /^config-audit(?:-[a-z-]+)?\.mjs$/.test(name)).sort()
  assert.ok(parts.length > 1, 'config-audit.mjs sorumluluklarına göre bölünmedi')
  for (const part of parts) {
    assert.ok(lineCount(part) <= MAX_LINES, `${part} ${lineCount(part)} satır`)
  }
  assert.deepEqual(Object.keys(audit).sort(), PUBLIC_NAMES)
  for (const name of PUBLIC_NAMES.filter(name => name in headless)) {
    assert.equal(headless[name], audit[name], name)
  }
  // Every part ships in the package, otherwise the installed entry cannot load it.
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  for (const part of parts) assert.ok(pkg.files.includes(part), `${part} pakette yok`)

  // The command still checks a realm file the same way.
  const folder = mkdtempSync(join(tmpdir(), 'id-p358-'))
  try {
    const realm = JSON.parse(readFileSync(join(ROOT, 'keycloak.json'), 'utf8'))
    const good = join(folder, 'good.json')
    writeFileSync(good, JSON.stringify(realm))
    const ok = await run(process.execPath, [ENTRY, good])
    assert.match(ok.stdout, /Giriş kayıtları 25 ay saklanıyor\./)
    const bad = join(folder, 'bad.json')
    writeFileSync(bad, JSON.stringify({...realm, eventsExpiration: 60}))
    await assert.rejects(run(process.execPath, [ENTRY, bad]), error => {
      assert.equal(error.code, 1)
      assert.match(error.stderr, /Giriş kayıtları 25 aydan kısa saklanıyor/)
      return true
    })
  } finally {
    rmSync(folder, {recursive: true, force: true})
  }
})

function fakeKeycloak() {
  const people = new Map([
    ['token-a', {id: 'admin-a', roles: [audit.ADMIN_ROLE], company: 'sirket-a'}],
    ['token-b', {id: 'admin-b', roles: [audit.ADMIN_ROLE], company: 'sirket-b'}],
    ['token-member', {id: 'member-a', roles: ['idpass-member'], company: 'sirket-a'}],
  ])
  const byId = new Map([...people.values()].map(person => [person.id, person]))
  let realm = {realm: 'size_id_01', ssoSessionIdleTimeout: 1800, ssoSessionMaxLifespan: 36000}
  const providers = new Map([
    ['sirket-a-sso', {alias: 'sirket-a-sso', providerId: 'oidc', enabled: true, config: {clientSecret: 'a-secret-1'}}],
    ['sirket-b-sso', {alias: 'sirket-b-sso', providerId: 'oidc', enabled: true, config: {clientSecret: 'b-secret-1'}}],
  ])
  return {
    issuer: ISSUER,
    people: byId,
    providers,
    async accountOf(token) { return people.get(token)?.id ?? null },
    async signInMethods() { return ['pwd', 'otp'] },
    async realmRoles(id) { return byId.get(id)?.roles ?? [] },
    async user(id) { return byId.has(id) ? {id, enabled: true} : null },
    async realm() { return structuredClone(realm) },
    async updateRealm(next) { realm = structuredClone(next) },
    async identityProvider(alias) {
      if (!providers.has(alias)) throw new Error('404')
      return structuredClone(providers.get(alias))
    },
    async updateIdentityProvider(alias, next) { providers.set(alias, structuredClone(next)) },
  }
}

test('ID-P358-B İki şirket ve yetkisiz rol bölünmüş girişten aynı sonucu alır', async () => {
  const keycloak = fakeKeycloak()
  const store = new audit.MemoryConfigChangeLog()
  // Each company admin may only change the provider of their own company.
  const authorize = async (actor, operation) => {
    const company = keycloak.people.get(actor.subject)?.company
    return operation.action !== 'update-provider' || operation.alias === `${company}-sso`
  }
  const manager = new audit.IdentityConfigManager({
    keycloak, store, authorize, timeZone: 'UTC', idPrefix: 'size-id-01', now: () => Date.UTC(2026, 11, 28, 9, 30),
  })
  const handler = audit.identityConfigHandler(manager)
  const call = (token, method, path, body) => handler(new Request('https://id.size-id-01.example.test/admin/identity-config' + path, {
    method,
    headers: {authorization: 'Bearer ' + token, 'content-type': 'application/json'},
    body: body === undefined ? undefined : JSON.stringify(body),
  }))

  const own = await call('token-a', 'PUT', '/providers/sirket-a-sso', {config: {clientSecret: 'a-secret-2'}})
  assert.equal(own.status, 200)
  const ownBody = await own.json()
  assert.deepEqual(ownBody.entry.changes, [{setting: 'config.clientSecret', redacted: true, previous: audit.REDACTED, next: audit.REDACTED}])
  assert.deepEqual(ownBody.entry.actor, {issuer: ISSUER, subject: 'admin-a'})
  assert.equal(ownBody.entry.when, '28 Aralık 2026 Pazartesi 09:30')
  assert.equal(keycloak.providers.get('sirket-a-sso').config.clientSecret, 'a-secret-2')

  // Company A cannot change the provider of company B.
  const other = await call('token-a', 'PUT', '/providers/sirket-b-sso', {config: {clientSecret: 'stolen'}})
  assert.equal(other.status, 403)
  assert.equal(keycloak.providers.get('sirket-b-sso').config.clientSecret, 'b-secret-1')

  // A member without the admin role sees neither history nor settings.
  assert.equal((await call('token-member', 'GET', '/history')).status, 403)
  assert.equal((await call('token-member', 'PUT', '/realm', {ssoSessionIdleTimeout: 900})).status, 403)
  assert.equal((await call('unknown', 'GET', '/history')).status, 401)

  const realm = await call('token-b', 'PUT', '/realm', {ssoSessionIdleTimeout: 900})
  assert.equal(realm.status, 200)
  const history = await (await call('token-b', 'GET', '/history')).json()
  assert.deepEqual(history.entries.map(entry => [entry.id, entry.actor.subject, entry.target.kind]),
    [['size-id-01-2', 'admin-b', 'realm'], ['size-id-01-1', 'admin-a', 'identity-provider']])
  assert.doesNotMatch(JSON.stringify(history), /secret-|stolen/)

  // Organization records stay apart between the two companies.
  for (const [organization, alias, secret] of [['sirket-a', 'sirket-a-sso', 'x1'], ['sirket-b', 'sirket-b-sso', 'x2']]) {
    const before = keycloak.providers.get(alias)
    await audit.recordProviderConfigChange({
      store, actor: {issuer: ISSUER, subject: `admin-${organization.slice(-1)}`}, alias, organization,
      before, after: {...before, config: {clientSecret: secret}}, now: Date.UTC(2026, 11, 28, 10), timeZone: 'UTC',
    })
  }
  const window = {issuer: ISSUER, from: Date.UTC(2026, 11, 28), to: Date.UTC(2026, 11, 29)}
  const a = store.providerChanges({...window, organization: 'sirket-a'})
  assert.deepEqual(a.map(entry => entry.target.alias), ['sirket-a-sso'])
  assert.equal(a[0].target.realm, 'size_id_01')
  assert.deepEqual(store.providerChanges({...window, organization: 'sirket-b'}).map(entry => entry.target.alias), ['sirket-b-sso'])
})
