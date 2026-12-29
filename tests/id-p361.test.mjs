// ID-P361: logout.mjs is split by responsibility. The public entry stays the same.
// A checks the line limit, the exported names, the headless re-exports and the package file list.
// B uses the package entry with two separate companies and a role without resend rights.
// Keycloak and the applications are represented by in-memory fakes. No live system is touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync, readdirSync} from 'node:fs'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import * as logout from '@atonota/idpass/logout'
import * as headless from '@atonota/idpass'

const ROOT = fileURLToPath(new URL('../', import.meta.url))
const MAX_LINES = 999
const PUBLIC_NAMES = [
  'AccountClosureNotifier', 'KeycloakClosedAccountSessions', 'LogoutReceiver',
  'LogoutRelay', 'MemoryLogoutStore', 'SingleAppLogout',
]
const ISSUER = 'https://id.size-id-04.example.test/realms/size_id_04'

const lineCount = file => {
  const text = readFileSync(join(ROOT, file), 'utf8')
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

test('ID-P361-A logout.mjs ve parçaları 999 satırı aşmaz, giriş adları aynı kalır', () => {
  const parts = readdirSync(ROOT).filter(name => /^logout(?:-[a-z-]+)?\.mjs$/.test(name)).sort()
  assert.ok(parts.length > 1, 'logout.mjs sorumluluklarına göre bölünmedi')
  for (const part of parts) {
    assert.ok(lineCount(part) <= MAX_LINES, `${part} ${lineCount(part)} satır`)
  }
  assert.deepEqual(Object.keys(logout).sort(), PUBLIC_NAMES)
  for (const name of PUBLIC_NAMES.filter(name => name in headless)) {
    assert.equal(headless[name], logout[name], name)
  }
  // Every part ships in the package, otherwise the installed entry cannot load it.
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  assert.equal(pkg.exports['./logout'], './logout.mjs')
  for (const part of parts) assert.ok(pkg.files.includes(part), `${part} pakette yok`)
})

function fakeSessions() {
  const accounts = new Map([
    ['user-a', {organization: 'sirket-a', sessions: [{id: 'sid-a', clients: ['app-a', 'app-b']}]}],
    ['user-b', {organization: 'sirket-b', sessions: [{id: 'sid-b', clients: ['app-a', 'app-b']}]}],
  ])
  return {
    issuer: ISSUER,
    async find({issuer, subject}) {
      const account = accounts.get(subject)
      return {issuer, subject, organization: account.organization, sessions: account.sessions}
    },
  }
}

test('ID-P361-B İki şirket ve yetkisiz rol bölünmüş girişten aynı sonucu alır', async () => {
  const posts = []
  const notifier = new logout.AccountClosureNotifier({
    issuer: ISSUER,
    sessions: fakeSessions(),
    targets: [
      {clientId: 'app-a', logoutUrl: 'https://a.size-id-04.example.test/logout', organization: 'sirket-a'},
      {clientId: 'app-b', logoutUrl: 'https://b.size-id-04.example.test/logout', organization: 'sirket-b'},
    ],
    sign: async claims => `h.${btoa(JSON.stringify(claims))}.s`,
    fetch: async (url, init) => { posts.push([url, init.body]); return {ok: true} },
    now: () => Date.UTC(2026, 11, 29, 9),
  })

  // A closed account of company A reaches only company A's application, and the reverse.
  const a = await notifier.notify({issuer: ISSUER, subject: 'user-a', organization: 'sirket-a'})
  assert.deepEqual(a.deliveries, [{clientId: 'app-a', sessions: 1, sent: 1, failed: 0}])
  const b = await notifier.notify({issuer: ISSUER, subject: 'user-b', organization: 'sirket-b'})
  assert.deepEqual(b.deliveries, [{clientId: 'app-b', sessions: 1, sent: 1, failed: 0}])
  assert.deepEqual(posts.map(([url]) => new URL(url).hostname),
    ['a.size-id-04.example.test', 'b.size-id-04.example.test'])
  assert.ok(posts.every(([, body]) => !/secret|password/i.test(body)))

  // Company B cannot close sessions of a company A account.
  await assert.rejects(notifier.notify({issuer: ISSUER, subject: 'user-a', organization: 'sirket-b'}),
    {message: 'Kurum kimliği eşleşmedi'})
  assert.equal(posts.length, 2)

  // A pending notice may only be resent by the admin role, never by a member role.
  const payload = {iss: ISSUER, events: {'http://schemas.openid.net/event/backchannel-logout': {}},
    aud: ['app-a'], jti: 'notice-a', sub: 'user-a'}
  const relay = new logout.LogoutRelay({
    issuer: ISSUER,
    verify: async () => ({payload}),
    authorize: async request => request.role === 'idpass-admin',
  })
  let calls = 0
  relay.register('app-a', () => { if (++calls === 1) throw new Error('offline') })
  await assert.rejects(relay.receive('token'), {message: 'Çıkış bildirimi iletilemedi'})
  await assert.rejects(relay.resend({id: 'notice-a', role: 'idpass-member'}),
    {message: 'Yeniden gönderme yetkisi yok'})
  assert.equal(calls, 1)
  assert.deepEqual(await relay.resend({id: 'notice-a', role: 'idpass-admin'}),
    {id: 'notice-a', sent: ['app-a'], pending: []})
  assert.equal(calls, 2)
})
