import assert from 'node:assert/strict'
import test from 'node:test'
import {GroupRoles, Idpass} from '@atonota/idpass'

const authServerUrl = 'http://localhost:8080'
const realmName = 'id-41'
const issuer = `${authServerUrl}/realms/${realmName}`
const returnTo = 'http://localhost:5173/'
const clientId = 'id-41-app'

// In-memory Keycloak 26 stand-in. Its group copy is synced from the directory later,
// so right after a removal it still issues the group's role in realm_access.roles.
class Id41Realm {
  #seq = 0
  groups = new Map()
  direct = new Map()

  effectiveRoles(subject) {
    const roles = [...(this.direct.get(subject) ?? [])]
    for (const {members, roles: granted} of this.groups.values()) {
      if (members.has(subject)) roles.push(...granted)
    }
    return roles
  }

  createAdapter(subject) {
    const realm = this
    const issue = () => {
      const exp = Math.floor(Date.now() / 1000) + 300
      return {
        token: `opaque-access-${++realm.#seq}`,
        refreshToken: `opaque-refresh-${realm.#seq}`,
        tokenParsed: {iss: issuer, sub: subject, azp: clientId, exp, email_verified: true, sid: `sid-${realm.#seq}`,
          realm_access: {roles: realm.effectiveRoles(subject)}},
        idTokenParsed: {iss: issuer, sub: subject, aud: clientId, exp, sid: `sid-${realm.#seq}`},
      }
    }
    const adapter = {
      authServerUrl, realm: realmName, clientId, authenticated: false,
      async init() { return false },
      async login(options = {}) {
        assert.equal('password' in options, false)
        adapter.authenticated = true
        Object.assign(adapter, issue())
      },
      async updateToken() { Object.assign(adapter, issue()); return true },
      async logout() { adapter.clearToken() },
      clearToken() {
        adapter.authenticated = false
        adapter.token = adapter.refreshToken = adapter.tokenParsed = adapter.idTokenParsed = undefined
      },
    }
    return adapter
  }
}

// The membership source (for example the HR directory). It is the system of record for groups.
class Directory {
  members = new Map()
  asked = []
  failing = false

  add(group, subject) {
    if (!this.members.has(group)) this.members.set(group, new Set())
    this.members.get(group).add(subject)
  }

  remove(group, subject) { this.members.get(group)?.delete(subject) }

  async groups(identity) {
    this.asked.push(identity)
    if (this.failing) throw new Error('directory unavailable')
    return [...this.members].filter(([, people]) => people.has(identity.subject)).map(([group]) => group)
  }
}

function setup() {
  const subject = 'employee-41'
  const realm = new Id41Realm()
  const directory = new Directory()
  // Isolated group with a read role. The trial user also gets a reporting role directly.
  realm.groups.set('id-41-isolated', {members: new Set([subject]), roles: ['id41-read']})
  realm.direct.set(subject, ['id41-report'])
  directory.add('id-41-isolated', subject)
  const groupRoles = new GroupRoles({groups: {'id-41-isolated': ['id41-read']}, membership: directory})
  const auth = new Idpass(realm.createAdapter(subject), {returnTo, groupRoles})
  return {subject, realm, directory, auth}
}

async function leaveGroupAndSignInAgain({subject, directory, auth}) {
  await auth.start()
  await auth.login()
  assert.deepEqual([...await auth.roles()].sort(), ['id41-read', 'id41-report'])
  directory.remove('id-41-isolated', subject)
  await auth.logout()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  return auth.roles()
}

test('ID-41-A gruptan çıkarılan çalışanın yeni giriş yanıtında grup rolü bulunmaz', async () => {
  const scenario = setup()
  // Keycloak has not synced the removal yet and still puts the group role in the token.
  const roles = await leaveGroupAndSignInAgain(scenario)
  assert.ok(scenario.auth.state.authenticated)
  assert.ok(scenario.realm.effectiveRoles(scenario.subject).includes('id41-read'))
  assert.equal(roles.includes('id41-read'), false)
  assert.equal(scenario.directory.asked.at(-1).subject, scenario.subject)
  assert.equal(scenario.directory.asked.at(-1).issuer, issuer)
  scenario.auth.close()
})

test('ID-41-B aynı yanıtta doğrudan verilen raporlama rolü kaybolmaz', async () => {
  const scenario = setup()
  const roles = await leaveGroupAndSignInAgain(scenario)
  assert.deepEqual([...roles], ['id41-report'])
  scenario.auth.close()
})

test('ID-41 üyelik kaynağı yanıt vermezse grup rolü iletilmez ama doğrudan rol kalır', async () => {
  const scenario = setup()
  await scenario.auth.start()
  await scenario.auth.login()
  scenario.directory.failing = true
  assert.deepEqual([...await scenario.auth.roles()], ['id41-report'])
  scenario.auth.close()
})

test('ID-41 oturum yokken rol iletilmez ve geçersiz grup ayarı reddedilir', async () => {
  const scenario = setup()
  await scenario.auth.start()
  assert.equal(await scenario.auth.roles(), null)
  assert.throws(() => new GroupRoles({groups: {g: []}, membership: new Directory()}), TypeError)
  assert.throws(() => new GroupRoles({groups: {g: ['r']}}), TypeError)
  assert.throws(() => new Idpass(scenario.realm.createAdapter('x'), {returnTo, groupRoles: {}}), TypeError)
  scenario.auth.close()
})

test('Grup ayarı yokken roles() doğrudan verilen rolleri korur', async () => {
  const realm = new Id41Realm()
  realm.direct.set('direct-user', ['id41-report'])
  const auth = new Idpass(realm.createAdapter('direct-user'), {returnTo})
  try {
    await auth.start()
    assert.equal(await auth.roles(), null)
    await auth.login()
    assert.deepEqual(await auth.roles(), ['id41-report'])
  } finally {
    auth.close()
  }
})

test('IP-E02 Bir grubun üyeliği kaldırıldığında diğer grubun rolü korunur', async t => {
  const subject = 'calisan'
  const realm = new Id41Realm()
  const directory = new Directory()
  const groups = {okuyucular: ['okuma'], yazarlar: ['yazma', 'okuma']}
  for (const [group, roles] of Object.entries(groups)) {
    realm.groups.set(group, {members: new Set([subject]), roles})
  }
  directory.add('okuyucular', subject)
  const groupRoles = new GroupRoles({groups, membership: directory})
  const auth = new Idpass(realm.createAdapter(subject), {returnTo, groupRoles})
  t.after(() => auth.close())
  await auth.start()
  await auth.login()
  assert.deepEqual(await auth.roles(), ['okuma'])
  directory.add('yazarlar', subject)
  await auth.logout()
  await auth.login()
  assert.deepEqual([...await auth.roles()].sort(), ['okuma', 'yazma'])
  directory.remove('yazarlar', subject)
  await auth.logout()
  await auth.login()
  assert.deepEqual(await auth.roles(), ['okuma'])
})
