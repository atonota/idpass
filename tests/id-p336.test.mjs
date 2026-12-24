// ID-P336 IP-E03: the customer test directory changes a person's details and sends the same event twice.
// Only isolated trial data is used. Keycloak and the directory are local stand-ins.
// A live LDAP directory and a live Keycloak server are not checked here.
import assert from 'node:assert/strict'
import test from 'node:test'
import {DirectoryAccounts} from '../directory.mjs'
import {DirectoryMembershipSync, keycloakOrganizationMembers, DIRECTORY_SYNC_SCOPE} from '../cloud/directory-sync.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-directory'
const ADA_SERVICE = '11111111-3360-4111-8111-000000000001'
const BORA_SERVICE = '22222222-3360-4222-8222-000000000002'
const KEY = '7f1c2a40-0b6d-4c1e-9a52-3d1f0e6a3360'
const directory = new DirectoryAccounts({key: 'entryUUID', fields: {username: 'uid', firstName: 'givenName', lastName: 'sn', email: 'mail'}})

// A Keycloak 26 admin API stand-in with two organizations. Each organization has its own LDAP federation.
// importEntry imports one directory entry the way LDAP federation does: by the stable key.
function trial() {
  const users = []
  const members = new Set()
  const requests = []
  let next = 0
  const importEntry = (federation, entry) => {
    const {key, account} = directory.map(entry)
    let user = users.find(item => item.federationLink === federation && item.attributes.LDAP_ID[0] === key)
    if (!user) {
      user = {id: `33333333-3360-4333-8333-${String(++next).padStart(12, '0')}`, federationLink: federation, attributes: {LDAP_ID: [key]}}
      users.push(user)
    }
    Object.assign(user, account)
  }
  const fetch = async (url, init = {}) => {
    const {pathname, searchParams} = new URL(url)
    const method = init.method ?? 'GET'
    requests.push([method, pathname])
    if (pathname === '/admin/realms/idpass/users' && method === 'GET') {
      const key = searchParams.get('q').replace(/^LDAP_ID:/, '')
      const found = users.filter(user => user.attributes.LDAP_ID[0] === key)
      return Response.json(found.slice(Number(searchParams.get('first')), Number(searchParams.get('first')) + Number(searchParams.get('max'))))
    }
    const member = /^\/admin\/realms\/idpass\/organizations\/(org-ada|org-bora)\/members(?:\/([^/]+))?$/.exec(pathname)
    if (member && !member[2] && method === 'POST') {
      const id = `${member[1]}\n${JSON.parse(init.body)}`
      if (members.has(id)) return new Response(null, {status: 409})
      members.add(id)
      return new Response(null, {status: 201})
    }
    if (member && member[2]) {
      const id = `${member[1]}\n${decodeURIComponent(member[2])}`
      if (method === 'DELETE') return new Response(null, {status: members.delete(id) ? 204 : 404})
      return members.has(id) ? Response.json({id: member[2]}) : new Response(null, {status: 404})
    }
    return new Response(null, {status: 400})
  }
  const stored = new Map()
  const claims = (azp, sub) => ({iss: issuer, aud: [AUDIENCE], azp, sub, typ: 'Bearer', scope: DIRECTORY_SYNC_SCOPE})
  const tokens = new Map([['ada-dir', claims('ada-directory', ADA_SERVICE)], ['bora-dir', claims('bora-directory', BORA_SERVICE)]])
  const sync = new DirectoryMembershipSync({
    verifyAccessToken: async token => {
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    issuer,
    audience: AUDIENCE,
    clients: {
      'ada-directory': {organization: 'ada', subject: ADA_SERVICE},
      'bora-directory': {organization: 'bora', subject: BORA_SERVICE},
    },
    keycloak: keycloakOrganizationMembers({
      baseUrl: 'http://localhost:8080',
      realm: 'idpass',
      organizations: {ada: {id: 'org-ada', federation: 'ldap-ada'}, bora: {id: 'org-bora', federation: 'ldap-bora'}},
      accessToken: async () => 'test-admin-token',
      fetch,
    }),
    versions: {
      read: async ({organization, user}) => stored.get(`${organization}\n${user}`) ?? null,
      write: async ({organization, user, status, version}) => { stored.set(`${organization}\n${user}`, {status, version}) },
    },
    withMembershipLock: async (_, work) => work(),
  })
  return {users, members, requests, stored, importEntry, sync}
}

const before = {entryUUID: KEY, uid: 'deneme.kisi', givenName: 'Deneme', sn: 'Kişi', mail: 'deneme.kisi@ada.example'}
const after = {entryUUID: KEY, uid: 'deneme.yeni', givenName: 'Deneme', sn: 'Yeni', mail: 'deneme.yeni@ada.example'}

test('ID-P336 A: değişen kişi bilgisi ve aynı olay iki kez gelince Ada kurumunda tek güncel kayıt kalır', async () => {
  const {users, members, stored, importEntry, sync} = trial()
  importEntry('ldap-ada', before)
  await sync.apply({token: 'ada-dir', event: {person: KEY, status: 'active', version: 1}})

  // Müşteri test dizininde kişi bilgisi değişir. Aynı olay iki kez gelir.
  const event = {organization: 'ada', person: KEY, status: 'active', version: 2}
  const results = []
  for (let round = 0; round < 2; round++) {
    importEntry('ldap-ada', after)
    results.push(await sync.apply({token: 'ada-dir', event}))
  }

  const expected = {status: 'applied', organization: 'ada', person: KEY, membership: 'active', version: 2}
  assert.deepEqual(results, [expected, expected])
  assert.equal(users.length, 1)
  const [user] = users
  assert.deepEqual({username: user.username, lastName: user.lastName, email: user.email, federation: user.federationLink},
    {username: 'deneme.yeni', lastName: 'Yeni', email: 'deneme.yeni@ada.example', federation: 'ldap-ada'})
  assert.deepEqual([...members], [`org-ada\n${user.id}`])
  assert.deepEqual([...stored], [[`ada\n${user.id}`, {status: 'active', version: 2}]])
})

test('ID-P336 B: aynı olay başka kurumdan gelince Bora kurumunda kullanıcı ve üyelik oluşmaz', async () => {
  const {users, members, requests, stored, importEntry, sync} = trial()
  importEntry('ldap-ada', after)
  const event = {person: KEY, status: 'active', version: 2}

  // Bora dizini Ada kurumunu adlandıramaz.
  await assert.rejects(sync.apply({token: 'bora-dir', event: {...event, organization: 'ada'}}), /Başka kurum için işlem yapılamaz/)
  // Bora dizini Ada kişisini bulamaz. İki deneme de yok sayılır.
  for (let round = 0; round < 2; round++) {
    assert.deepEqual(await sync.apply({token: 'bora-dir', event}), {status: 'ignored', reason: 'unknown-person', organization: 'bora', person: KEY})
  }

  assert.equal(users.length, 1)
  assert.equal(users[0].federationLink, 'ldap-ada')
  assert.deepEqual([...members], [])
  assert.deepEqual([...stored], [])
  // Hiçbir istek kullanıcı oluşturmaz ya da üyelik eklemez.
  assert.ok(requests.every(([method]) => method === 'GET'))
})
