import assert from 'node:assert/strict'
import test from 'node:test'
import {DirectoryMembershipSync, keycloakOrganizationMembers, DIRECTORY_SYNC_SCOPE} from '../cloud/directory-sync.mjs'

const issuer = 'http://localhost:8080/realms/idpass'
const AUDIENCE = 'idpass-directory'
const ADA_SERVICE = '11111111-1780-4111-8111-000000000001'
const BORA_SERVICE = '22222222-1780-4222-8222-000000000002'
// One shared Keycloak account. It is a member of Ada and of Bora.
const SHARED = '33333333-1780-4333-8333-000000000003'
const ELIF = '44444444-1780-4444-8444-000000000004'

// Stands in for the server's lock, its version store and its trusted Keycloak connection.
// Every trial gets its own data.
function trial({adaSubject = ADA_SERVICE} = {}) {
  const members = new Set([`ada\n${SHARED}`, `bora\n${SHARED}`])
  const people = new Map([['ada\nada-0001', SHARED], ['bora\nbora-0001', SHARED], ['bora\nbora-0002', ELIF]])
  const stored = new Map([[`ada\n${SHARED}`, {status: 'active', version: 4}], [`bora\n${SHARED}`, {status: 'active', version: 9}]])
  const calls = []
  const hooks = {beforeRead: [], afterWrite: null}
  const held = new Map()
  // Serializes the work of one organization and one person, like a database row lock.
  const withMembershipLock = async ({organization, user}, work) => {
    const id = `${organization}\n${user}`
    const before = held.get(id) ?? Promise.resolve()
    let release
    const mine = new Promise(resolve => { release = resolve })
    held.set(id, before.then(() => mine))
    await before
    try {
      return await work()
    } finally {
      release()
    }
  }
  const keycloak = {
    person: async ({organization, key}) => {
      calls.push(['person', organization, key])
      return people.get(`${organization}\n${key}`) ?? null
    },
    isMember: async ({organization, user}) => members.has(`${organization}\n${user}`),
    add: async ({organization, user}) => { calls.push(['add', organization, user]); members.add(`${organization}\n${user}`) },
    remove: async ({organization, user}) => { calls.push(['remove', organization, user]); members.delete(`${organization}\n${user}`) },
  }
  const versions = {
    read: async ({organization, user}) => {
      await hooks.beforeRead.shift()?.()
      const value = stored.get(`${organization}\n${user}`)
      return value ? {...value} : null
    },
    write: async ({organization, user, status, version}) => {
      calls.push(['write', organization, user, status, version])
      stored.set(`${organization}\n${user}`, {status, version})
      hooks.afterWrite?.(stored)
    },
  }
  const claims = (azp, scope = DIRECTORY_SYNC_SCOPE) => ({
    iss: issuer, aud: [AUDIENCE, 'account'], azp, scope: `profile ${scope}`, typ: 'Bearer',
    sub: azp === 'ada-directory' ? ADA_SERVICE : BORA_SERVICE,
  })
  const tokens = new Map([
    ['ada-dir', claims('ada-directory')],
    ['bora-dir', claims('bora-directory')],
    ['person', {...claims('ada-directory'), sub: SHARED}],
    ['other-service', {...claims('ada-directory'), sub: BORA_SERVICE}],
    ['no-subject', {...claims('ada-directory'), sub: undefined}],
    ['no-type', {...claims('ada-directory'), typ: undefined}],
    ['id-token', {...claims('ada-directory'), typ: 'ID'}],
    ['no-scope', claims('ada-directory', 'email')],
    ['unknown-client', claims('other-directory')],
    ['other-issuer', {...claims('ada-directory'), iss: 'http://localhost:8080/realms/other'}],
    ['other-audience', {...claims('ada-directory'), aud: 'account'}],
  ])
  const sync = new DirectoryMembershipSync({
    verifyAccessToken: async token => {
      if (!tokens.has(token)) throw new Error('bad signature')
      return tokens.get(token)
    },
    issuer,
    audience: AUDIENCE,
    clients: {
      'ada-directory': {organization: 'ada', subject: adaSubject},
      'bora-directory': {organization: 'bora', subject: BORA_SERVICE},
    },
    keycloak,
    versions,
    withMembershipLock,
  })
  const changes = () => calls.filter(call => call[0] !== 'person')
  return {members, stored, calls, hooks, sync, changes}
}

test('ID-178 A: Ada kurumunda üyelik pasif oldu', async () => {
  const {members, stored, sync, changes} = trial()

  assert.deepEqual(
    await sync.apply({token: 'ada-dir', event: {organization: 'ada', person: 'ada-0001', status: 'inactive', version: 5}}),
    {status: 'applied', organization: 'ada', person: 'ada-0001', membership: 'inactive', version: 5},
  )

  // Ada üyeliği kapanır. Bora üyeliği kalır. Ortak hesap silinmez.
  assert.equal(members.has(`ada\n${SHARED}`), false)
  assert.equal(members.has(`bora\n${SHARED}`), true)
  assert.deepEqual(stored.get(`bora\n${SHARED}`), {status: 'active', version: 9})
  assert.deepEqual(changes(), [['write', 'ada', SHARED, 'inactive', 5], ['remove', 'ada', SHARED]])
})

test('ID-178 B: daha eski etkin üyelik olayı', async () => {
  const {members, sync, changes} = trial()
  await sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'inactive', version: 5}})

  // Geç gelen eski olay kapanan üyeliği yeniden açmaz.
  for (const version of [4, 1]) {
    assert.deepEqual(
      await sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'active', version}}),
      {status: 'kept', reason: 'stale', organization: 'ada', person: 'ada-0001', membership: 'inactive', version: 5},
    )
  }
  assert.equal(members.has(`ada\n${SHARED}`), false)
  assert.equal(changes().filter(call => call[0] === 'add').length, 0)

  // Aynı sürümde ters durum kabul edilmez.
  await assert.rejects(sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'active', version: 5}}), /Aynı sürümde farklı üyelik durumu/)
  assert.equal(members.has(`ada\n${SHARED}`), false)

  // Yeni sürüm üyeliği yeniden açar.
  assert.equal((await sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'active', version: 6}})).status, 'applied')
  assert.equal(members.has(`ada\n${SHARED}`), true)
})

test('ID-178: eşzamanlı olaylarda yeni sürüm kazanır', async () => {
  for (const order of [['new', 'old'], ['old', 'new']]) {
    const {members, stored, hooks, sync} = trial()
    // The first read waits, so the second event arrives while the first is still running.
    let wake
    hooks.beforeRead = [() => new Promise(resolve => { wake = resolve })]
    const events = {
      new: {person: 'ada-0001', status: 'inactive', version: 7},
      old: {person: 'ada-0001', status: 'active', version: 6},
    }
    const running = order.map(name => sync.apply({token: 'ada-dir', event: events[name]}))
    await new Promise(resolve => setImmediate(resolve))
    wake()
    const results = await Promise.all(running)

    assert.deepEqual(stored.get(`ada\n${SHARED}`), {status: 'inactive', version: 7})
    assert.equal(members.has(`ada\n${SHARED}`), false)
    assert.equal(members.has(`bora\n${SHARED}`), true)
    if (order[0] === 'new') assert.deepEqual(results.map(result => result.status), ['applied', 'kept'])
  }
})

test('ID-178: sürüm sınırları', async () => {
  for (const version of [0, -1, 1.5, 2 ** 53, '5', null, undefined, Number.NaN]) {
    const {sync, calls} = trial()
    await assert.rejects(sync.apply({token: 'bora-dir', event: {person: 'bora-0002', status: 'active', version}}), /Geçersiz olay sürümü/)
    assert.deepEqual(calls, [])
  }
  for (const event of [
    {person: 'bora-0002', status: 'deleted', version: 1},
    {person: 'bora 0002', status: 'active', version: 1},
    {person: 'bora-0002', status: 'active', version: 1, roles: ['admin']},
    [],
  ]) {
    const {sync, calls} = trial()
    await assert.rejects(sync.apply({token: 'bora-dir', event}), TypeError)
    assert.deepEqual(calls, [])
  }

  // En küçük ve en büyük geçerli sürüm kabul edilir.
  const {members, sync} = trial()
  assert.equal((await sync.apply({token: 'bora-dir', event: {person: 'bora-0002', status: 'active', version: 1}})).status, 'applied')
  assert.equal(members.has(`bora\n${ELIF}`), true)
  const last = await sync.apply({token: 'bora-dir', event: {person: 'bora-0002', status: 'inactive', version: Number.MAX_SAFE_INTEGER}})
  assert.equal(last.status, 'applied')
  assert.equal(members.has(`bora\n${ELIF}`), false)
})

test('ID-178: başka kurumun verisine ve yetkisiz gönderene erişim reddedilir', async () => {
  const {members, calls, sync} = trial()
  const event = {person: 'ada-0001', status: 'inactive', version: 50}

  // Bora dizini Ada kurumunu adlandıramaz.
  await assert.rejects(sync.apply({token: 'bora-dir', event: {...event, organization: 'ada'}}), /Başka kurum için işlem yapılamaz/)
  for (const token of ['forged', '', undefined, 'other-issuer', 'other-audience']) {
    await assert.rejects(sync.apply({token, event}), /Dizin sunucusu doğrulanamadı/)
  }
  for (const token of ['no-scope', 'unknown-client']) {
    await assert.rejects(sync.apply({token, event}), /Bu uygulamanın dizin yetkisi yok/)
  }
  assert.deepEqual(calls, [])

  // Bora dizini yalnız kendi kişilerini arar. Ada anahtarı Bora'da bulunmaz.
  assert.deepEqual(await sync.apply({token: 'bora-dir', event}), {status: 'ignored', reason: 'unknown-person', organization: 'bora', person: 'ada-0001'})
  assert.deepEqual(calls, [['person', 'bora', 'ada-0001']])
  assert.equal(members.has(`ada\n${SHARED}`), true)
  assert.equal(members.has(`bora\n${SHARED}`), true)
})

test('ID-178: doğrulanmayan yazma eşitlendi diye bildirilmez', async () => {
  const kept = trial()
  kept.hooks.afterWrite = stored => stored.set(`ada\n${SHARED}`, {status: 'active', version: 4})
  await assert.rejects(kept.sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'inactive', version: 5}}), /Üyelik eşitlenemedi/)

  const broken = trial()
  broken.stored.set(`ada\n${SHARED}`, {status: 'active', version: '4'})
  await assert.rejects(broken.sync.apply({token: 'ada-dir', event: {person: 'ada-0001', status: 'inactive', version: 5}}), /Üyelik eşitlenemedi/)
  assert.deepEqual(broken.changes(), [])
  assert.equal(broken.members.has(`ada\n${SHARED}`), true)
})

// Fake Keycloak admin API. It answers like Keycloak 26 and records every request.
function keycloakTrial({users = [], members = new Set(), fail = null, baseUrl = 'http://localhost:8080',
  pageSize = Infinity, repeatedOffset = Infinity} = {}) {
  const requests = []
  const fetch = async (url, init = {}) => {
    const {pathname, searchParams} = new URL(url)
    requests.push([init.method ?? 'GET', pathname, Object.fromEntries(searchParams), init.headers.authorization, init.body, init.redirect])
    if (fail) return new Response(null, {status: fail})
    const member = /^\/admin\/realms\/idpass\/organizations\/(org-ada|org-bora)\/members(?:\/([^/]+))?$/.exec(pathname)
    if (pathname === '/admin/realms/idpass/users') {
      const first = Math.min(repeatedOffset, Number(searchParams.get('first')))
      const limit = Math.min(pageSize, Number(searchParams.get('max')))
      return Response.json(users.slice(first, first + limit))
    }
    if (member && !member[2] && init.method === 'POST') {
      const id = `${member[1]}\n${JSON.parse(init.body)}`
      if (members.has(id)) return new Response(null, {status: 409})
      members.add(id)
      return new Response(null, {status: 201})
    }
    if (member && member[2]) {
      const id = `${member[1]}\n${decodeURIComponent(member[2])}`
      if (init.method === 'DELETE') return new Response(null, {status: members.delete(id) ? 204 : 404})
      return members.has(id) ? Response.json({id: member[2]}) : new Response(null, {status: 404})
    }
    return new Response(null, {status: 400})
  }
  const keycloak = keycloakOrganizationMembers({
    baseUrl,
    realm: 'idpass',
    organizations: {ada: {id: 'org-ada', federation: 'ldap-ada'}, bora: {id: 'org-bora', federation: 'ldap-bora'}},
    accessToken: async () => 'test-admin-token',
    fetch,
  })
  return {keycloak, requests, members}
}

test('ID-178: Keycloak bağlantısı yalnız kurumun kendi dizinindeki kişiyi bulur', async () => {
  const {keycloak, requests} = keycloakTrial({users: [
    {id: SHARED, federationLink: 'ldap-ada', attributes: {LDAP_ID: ['ada-0001']}},
    // Another directory has the same key. It does not belong to Ada.
    {id: ELIF, federationLink: 'ldap-bora', attributes: {LDAP_ID: ['ada-0001']}},
  ]})

  assert.equal(await keycloak.person({organization: 'ada', key: 'ada-0001'}), SHARED)
  assert.deepEqual(requests[0], [
    'GET', '/admin/realms/idpass/users',
    {q: 'LDAP_ID:ada-0001', exact: 'true', briefRepresentation: 'false', first: '0', max: '100'},
    'Bearer test-admin-token', undefined, 'error',
  ])
  assert.equal(await keycloak.person({organization: 'bora', key: 'ada-0001'}), ELIF)
  await assert.rejects(keycloak.person({organization: 'cem', key: 'ada-0001'}), /Kurum bulunamadı/)
  await assert.rejects(keycloak.person({organization: 'ada', key: 'x:y'}), /Geçersiz dizin kişisi/)

  const twice = keycloakTrial({users: [
    {id: SHARED, federationLink: 'ldap-ada', attributes: {LDAP_ID: ['ada-0001']}},
    {id: ELIF, federationLink: 'ldap-ada', attributes: {LDAP_ID: ['ada-0001']}},
  ]})
  await assert.rejects(twice.keycloak.person({organization: 'ada', key: 'ada-0001'}), /birden çok hesapta/)
})

test('ID-178: Keycloak bağlantısı yalnız seçilen kurumun üyeliğini değiştirir', async () => {
  const {keycloak, requests, members} = keycloakTrial({members: new Set([`org-ada\n${SHARED}`, `org-bora\n${SHARED}`])})

  await keycloak.remove({organization: 'ada', user: SHARED})
  assert.equal(await keycloak.isMember({organization: 'ada', user: SHARED}), false)
  assert.equal(await keycloak.isMember({organization: 'bora', user: SHARED}), true)
  // Closing again and adding twice are both safe.
  await keycloak.remove({organization: 'ada', user: SHARED})
  await keycloak.add({organization: 'ada', user: SHARED})
  await keycloak.add({organization: 'ada', user: SHARED})
  assert.deepEqual([...members].sort(), [`org-ada\n${SHARED}`, `org-bora\n${SHARED}`])
  assert.deepEqual(requests.slice(0, 1), [['DELETE', `/admin/realms/idpass/organizations/org-ada/members/${SHARED}`, {}, 'Bearer test-admin-token', undefined, 'error']])
  assert.deepEqual(requests.filter(request => request[0] === 'POST').map(request => [request[1], request[4]]), [
    ['/admin/realms/idpass/organizations/org-ada/members', JSON.stringify(SHARED)],
    ['/admin/realms/idpass/organizations/org-ada/members', JSON.stringify(SHARED)],
  ])
  assert.ok(requests.every(request => request[5] === 'error'))
  // No request ever deletes the account itself.
  assert.ok(requests.every(request => !request[1].startsWith('/admin/realms/idpass/users/')))

  await assert.rejects(keycloak.remove({organization: 'ada', user: '../users/x'}), /Geçersiz Keycloak kullanıcısı/)

  const down = keycloakTrial({fail: 503})
  await assert.rejects(down.keycloak.remove({organization: 'ada', user: SHARED}), /kapatması başarısız/)
  await assert.rejects(down.keycloak.add({organization: 'ada', user: SHARED}), /eklemesi başarısız/)
  await assert.rejects(down.keycloak.isMember({organization: 'ada', user: SHARED}), /okuması başarısız/)
  await assert.rejects(down.keycloak.person({organization: 'ada', key: 'ada-0001'}), /arama/)
})

test('ID-178: yalnız uygulamaya kayıtlı hizmet hesabının erişim belirteci kabul edilir', async () => {
  assert.throws(() => trial({adaSubject: null}), /Geçersiz dizin uygulaması/)
  const {calls, sync} = trial()
  const event = {person: 'ada-0001', status: 'inactive', version: 50}
  for (const token of ['person', 'other-service', 'no-subject', 'no-type', 'id-token']) {
    await assert.rejects(sync.apply({token, event}), /Dizin sunucusu doğrulanamadı/)
  }
  assert.deepEqual(calls, [])
})

test('ID-178: ilk sayfada başka dizinler varsa arama sürer ve ikinci eşleşmede durur', async () => {
  const person = {organization: 'ada', key: 'ada-0001'}
  const target = {id: SHARED, federationLink: 'ldap-ada', attributes: {LDAP_ID: ['ada-0001']}}
  const others = ['other-1', 'other-2'].map(id => ({...target, id, federationLink: 'ldap-bora'}))
  const {keycloak, requests} = keycloakTrial({users: [...others, target], pageSize: 2})
  assert.equal(await keycloak.person(person), SHARED)
  assert.deepEqual(requests.map(request => request[2].first), ['0', '2', '3'])

  const ambiguous = keycloakTrial({users: [target, ...others, {...target, id: ELIF}], pageSize: 2})
  await assert.rejects(ambiguous.keycloak.person(person), /birden çok hesapta/)
  for (const users of [others, [target, ...others]]) {
    // The last page repeats forever, even if a candidate was found earlier.
    const truncated = keycloakTrial({users, pageSize: 1, repeatedOffset: users.length - 1})
    await assert.rejects(truncated.keycloak.person(person), /arama/)
    assert.ok(truncated.requests.length <= 100)
  }
})

test('ID-178: Keycloak yönetim adresinde sırlar ve güvensiz bağlantılar reddedilir', () => {
  for (const baseUrl of ['ftp://localhost', 'http://directory.example', 'https://admin:pw@directory.example',
    'https://directory.example?query', 'https://directory.example#fragment']) {
    assert.throws(() => keycloakTrial({baseUrl}), /Geçersiz Keycloak adresi/)
  }
})

test('IP-E03 Aynı üyelik olayı başka kurumda kayıt açmaz', async () => {
  const {members, stored, sync} = trial()
  const request = {token: 'bora-dir', event: {organization: 'bora', person: 'bora-0002', status: 'active', version: 1}}
  await sync.apply(request)
  const before = [...stored]
  await sync.apply(request)
  assert.deepEqual([...stored], before)
  assert.deepEqual(stored.get(`bora\n${ELIF}`), {status: 'active', version: 1})
  assert.deepEqual([...members].filter(k => k.endsWith(ELIF)), [`bora\n${ELIF}`])
  assert.equal(stored.has(`ada\n${ELIF}`), false)
})
