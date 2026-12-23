import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass, GroupRoles} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm
const clientId = 'idpass-local'
const returnTo = 'http://localhost:5173/'

// Stands in for Keycloak 26. Groups, group roles and token mappers are read from keycloak.json.
// A user gets a client role only through group membership. The token is rebuilt at each refresh.
class LocalKeycloak {
  users = new Map()

  constructor() {
    this.groups = new Map()
    const walk = (list, parent) => {
      for (const group of list ?? []) {
        const path = group.path ?? parent + '/' + group.name
        this.groups.set(path, group)
        walk(group.subGroups, path)
      }
    }
    walk(realm.groups, '')
    this.client = realm.clients.find(c => c.clientId === clientId)
    this.clientRoles = new Set((realm.roles.client?.[clientId] ?? []).map(role => role.name))
  }

  addUser(id) { this.users.set(id, {id, groups: new Set(), extraRoles: new Set()}) }
  join(id, path) {
    assert.ok(this.groups.has(path), `keycloak.json must define the group ${path}`)
    this.users.get(id).groups.add(path)
  }

  #token(user) {
    const exp = Math.floor(Date.now() / 1000) + 300
    const access = {iss: issuer, sub: user.id, azp: clientId, exp, email: user.id + '@deneme.example', email_verified: true}
    const roles = new Set(user.extraRoles)
    for (const path of user.groups) {
      for (const role of this.groups.get(path).clientRoles?.[clientId] ?? []) if (this.clientRoles.has(role)) roles.add(role)
    }
    for (const mapper of this.client.protocolMappers) {
      if (mapper.config['access.token.claim'] !== 'true') continue
      if (mapper.protocolMapper === 'oidc-group-membership-mapper') {
        access[mapper.config['claim.name']] = [...user.groups].map(path => mapper.config['full.path'] === 'true' ? path : path.split('/').at(-1))
      }
      if (mapper.protocolMapper === 'oidc-usermodel-client-role-mapper' &&
          mapper.config['usermodel.clientRoleMapping.clientId'] === clientId) {
        access[mapper.config['claim.name']] = [...roles]
      }
    }
    return {access, id: {iss: issuer, sub: user.id, aud: clientId, exp}}
  }

  adapter(userId) {
    const issue = () => {
      const {access, id} = this.#token(this.users.get(userId))
      client.authenticated = true
      client.token = 'access-secret'
      client.tokenParsed = access
      client.idTokenParsed = id
    }
    const client = {
      authServerUrl, realm: realm.realm, clientId, authenticated: false,
      init: async () => false,
      login: async () => issue(),
      updateToken: async () => { issue(); return true },
      clearToken() { client.authenticated = false; client.token = client.tokenParsed = client.idTokenParsed = undefined },
    }
    return client
  }
}

const approved = GroupRoles.fromRealm(realm, clientId)

test('keycloak.json deneme kurumunda tek grubu yalnız okuma rolüne bağlar', () => {
  assert.deepEqual(approved.pairs, {'/deneme-kurumu/okuyucular': ['okuma']})
  assert.deepEqual(realm.roles.client[clientId].map(role => role.name), ['okuma'])
  const mappers = new Map(realm.clients.find(c => c.clientId === clientId).protocolMappers.map(m => [m.protocolMapper, m.config]))
  assert.equal(mappers.get('oidc-group-membership-mapper')?.['claim.name'], 'idpass_groups')
  assert.equal(mappers.get('oidc-group-membership-mapper')?.['full.path'], 'true')
  assert.equal(mappers.get('oidc-usermodel-client-role-mapper')?.['claim.name'], 'idpass_roles')
  assert.equal(mappers.get('oidc-usermodel-client-role-mapper')?.['usermodel.clientRoleMapping.clientId'], clientId)
})

test('ID-22-A çalışan izinli gruba eklenip üyeliği yenilenince yalnız gruba bağlı rolü alır', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('calisan-a')
  const client = keycloak.adapter('calisan-a')
  const auth = new Idpass(client, {returnTo, groupRoles: approved})
  await auth.start()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  assert.deepEqual(auth.approvedRoles, [], 'no group yet, so no role')

  keycloak.join('calisan-a', '/deneme-kurumu/okuyucular')
  // A role Keycloak added outside the approved pairs is never passed on.
  keycloak.users.get('calisan-a').extraRoles.add('yazma')
  const seen = []
  auth.subscribe(state => seen.push(state.status))
  await auth.refresh()
  assert.deepEqual(auth.approvedRoles, ['okuma'])
  assert.deepEqual(await auth.roles(), ['okuma'])
  assert.ok(Object.isFrozen(auth.approvedRoles))
  assert.ok(seen.filter(status => status === 'authenticated').length >= 2, 'the role change is published')
  assert.equal(JSON.stringify(auth.state).includes('access-secret'), false)
  assert.equal(JSON.stringify(auth.approvedRoles).includes('yazma'), false)

  await auth.logout().catch(() => {})
  assert.equal(auth.approvedRoles, null)
  auth.close()
})

test('ID-22-B eşlemesi olmayan gruptaki çalışana rol iletilmez', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('calisan-b')
  keycloak.join('calisan-b', '/deneme-kurumu/genel')
  const auth = new Idpass(keycloak.adapter('calisan-b'), {returnTo, groupRoles: approved})
  await auth.start()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  assert.deepEqual(auth.approvedRoles, [])
  auth.close()
})

test('rol, onaylı grup ve rol çiftinin ikisi de jetonda yoksa iletilmez', () => {
  const pairs = new GroupRoles({'/deneme-kurumu/okuyucular': ['okuma']})
  assert.deepEqual(pairs.resolve({idpass_groups: ['/deneme-kurumu/okuyucular'], idpass_roles: ['okuma']}), ['okuma'])
  assert.deepEqual(pairs.resolve({idpass_groups: ['/deneme-kurumu/okuyucular'], idpass_roles: []}), [])
  assert.deepEqual(pairs.resolve({idpass_groups: ['/deneme-kurumu/genel'], idpass_roles: ['okuma']}), [])
  assert.deepEqual(pairs.resolve({idpass_groups: 'x', idpass_roles: {okuma: true}}), [])
  assert.deepEqual(pairs.resolve(undefined), [])
  assert.deepEqual(new GroupRoles().resolve({idpass_groups: ['/a'], idpass_roles: ['okuma']}), [])
})

test('geçersiz grup rolü eşlemesi kabul edilmez', () => {
  for (const bad of [null, [], {'deneme': ['okuma']}, {'/deneme': []}, {'/deneme': ['bad role']}, {'/deneme': 'okuma'}]) {
    assert.throws(() => new GroupRoles(bad), /Geçersiz grup rolü eşlemesi/)
  }
  const client = new LocalKeycloak().adapter('x')
  assert.throws(() => new Idpass(client, {returnTo, groupRoles: {'/deneme': ['bad role']}}), /Geçersiz grup rolü eşlemesi/)
})

test('grup rolü ayarı yoksa uygulamaya rol iletilmez', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('calisan-c')
  keycloak.join('calisan-c', '/deneme-kurumu/okuyucular')
  const auth = new Idpass(keycloak.adapter('calisan-c'), {returnTo})
  assert.equal(auth.approvedRoles, null)
  await auth.start()
  await auth.login()
  assert.deepEqual(auth.approvedRoles, [])
  auth.close()
})
