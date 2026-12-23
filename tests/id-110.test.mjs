import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {randomUUID} from 'node:crypto'
import {Idpass, DirectoryAccounts, GroupRoles} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = authServerUrl + '/realms/' + realm.realm
const clientId = 'idpass-local'
const returnTo = 'http://localhost:5173/'
const STORAGE = 'org.keycloak.storage.UserStorageProvider'
const MAPPER = 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper'
const first = value => Array.isArray(value) ? value[0] : value
const copy = value => JSON.parse(JSON.stringify(value))

// Stands in for Keycloak 26 with LDAP user federation. It applies every mapper of the
// federation found in the realm, the way Keycloak does on import and sync, so a role mapper
// added to keycloak.json would really carry directory rights into the token.
// No real directory or social account is used. The directory is a local list of entries.
class LocalKeycloak {
  users = new Map()
  directory = new Map()

  constructor(source = realm) {
    this.component = source.components[STORAGE].find(item => item.name === 'kurum-dizini')
    this.config = Object.fromEntries(Object.entries(this.component.config).map(([key, value]) => [key, first(value)]))
    this.mappers = this.component.subComponents[MAPPER]
  }

  // Keycloak reads LDAP attribute names without case.
  #read(entry, name) {
    const own = Object.keys(entry).find(key => key.toLowerCase() === name.toLowerCase())
    return own === undefined ? undefined : entry[own]
  }

  sync() {
    const keyName = this.config.uuidLDAPAttribute
    for (const entry of this.directory.values()) {
      const key = first(this.#read(entry, keyName))
      let user = [...this.users.values()].find(item => item.attributes.LDAP_ID === key)
      if (!user) {
        user = {id: randomUUID(), attributes: {LDAP_ID: key}, roles: new Set()}
        this.users.set(user.id, user)
      }
      for (const mapper of this.mappers) {
        const config = Object.fromEntries(Object.entries(mapper.config).map(([name, value]) => [name, first(value)]))
        if (mapper.providerId === 'user-attribute-ldap-mapper') {
          const value = first(this.#read(entry, config['ldap.attribute']))
          const field = config['user.model.attribute']
          if (['username', 'firstName', 'lastName', 'email'].includes(field)) user[field] = value
          else user.attributes[field] = value
        } else if (mapper.providerId === 'hardcoded-ldap-role-mapper') {
          user.roles.add(config.role)
        } else if (mapper.providerId === 'role-ldap-mapper') {
          for (const dn of [this.#read(entry, 'memberOf') ?? []].flat()) user.roles.add(/^cn=([^,]+)/i.exec(dn)?.[1])
        } else {
          throw new Error('Unknown mapper in the stand-in: ' + mapper.providerId)
        }
      }
    }
  }

  userFor(key) {
    return [...this.users.values()].find(item => item.attributes.LDAP_ID === key)
  }

  #token(user) {
    const exp = Math.floor(Date.now() / 1000) + 300
    const roles = [...user.roles]
    const access = {
      iss: issuer, sub: user.id, azp: clientId, exp,
      preferred_username: user.username, given_name: user.firstName, family_name: user.lastName,
      email: user.email, email_verified: true,
      realm_access: {roles},
      idpass_groups: roles.map(role => '/' + role), idpass_roles: roles,
    }
    return {access, id: {iss: issuer, sub: user.id, aud: clientId, exp, given_name: user.firstName, family_name: user.lastName}}
  }

  // Keycloak Account REST API: GET {issuer}/account returns the user's own record.
  fetch = async (url, init) => {
    assert.equal(url, issuer + '/account')
    assert.equal(init.method, 'GET', 'a directory account is never written from the app')
    const id = this.signedIn
    const user = this.users.get(id)
    return {ok: true, json: async () => copy({
      id: user.id, username: user.username, email: user.email,
      firstName: user.firstName, lastName: user.lastName, attributes: user.attributes,
    })}
  }

  adapter(key) {
    const issue = () => {
      const user = this.userFor(key)
      const {access, id} = this.#token(user)
      this.signedIn = user.id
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

const directory = DirectoryAccounts.fromRealm(realm)

test('keycloak.json kurum dizinini salt okunur ve yalnız izinli alanlarla bağlar', () => {
  assert.equal(directory.name, 'kurum-dizini')
  assert.equal(directory.key, 'entryUUID')
  assert.deepEqual(directory.fields, {username: 'uid', firstName: 'givenName', lastName: 'sn', email: 'mail'})
  assert.deepEqual(directory.owned, ['firstName', 'lastName', 'email', 'displayName'])
  const config = realm.components[STORAGE][0].config
  assert.equal(config.enabled[0], '${IDPASS_DIRECTORY_ENABLED:false}', 'the local realm never reaches a live directory')
  assert.match(config.bindCredential[0], /^\$\{vault\./, 'the bind password stays in the vault')
  assert.equal(JSON.stringify(realm).includes('role-ldap-mapper'), false)
})

test('ID-110-A örnek kurum dizininde ad güncelleme: kullanıcı adı güncellenir, kalıcı anahtar korunur', async () => {
  const keycloak = new LocalKeycloak()
  const key = '7f1c2a40-0b6d-4c1e-9a52-3d1f0e6a9b11'
  keycloak.directory.set(key, {entryUUID: key, uid: 'ayse.kaya', givenName: 'Ayşe', sn: 'Kaya', mail: 'ayse.kaya@deneme.example'})
  keycloak.sync()

  const auth = new Idpass(keycloak.adapter(key), {returnTo, fetch: keycloak.fetch, directory})
  assert.equal(auth.directory, directory)
  await auth.start()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  const before = auth.identity
  assert.deepEqual(await auth.loadProfile(), {firstName: 'Ayşe', lastName: 'Kaya', displayName: 'Ayşe Kaya', email: 'ayse.kaya@deneme.example'})

  // The directory changes the surname and the user name. The entry id stays the same.
  keycloak.directory.set(key, {entryUUID: key, uid: 'ayse.demir', givenName: 'Ayşe', sn: 'Demir', mail: 'ayse.demir@deneme.example'})
  keycloak.sync()
  assert.equal(keycloak.users.size, 1, 'a renamed entry is the same Keycloak user')
  await auth.refresh()

  const after = await auth.loadProfile()
  assert.deepEqual(after, {firstName: 'Ayşe', lastName: 'Demir', displayName: 'Ayşe Demir', email: 'ayse.demir@deneme.example'})
  assert.deepEqual(auth.identity, before, 'issuer and subject stay the stable user key')
  assert.equal(auth.identity.subject, keycloak.userFor(key).id)

  // The directory owns the name. The app cannot overwrite it with a second copy.
  assert.deepEqual(auth.editableProfileFields, [])
  assert.equal(auth.userProfile.fields.lastName.editable, false)
  await assert.rejects(auth.updateProfile({lastName: 'Başka'}), /Bu alan kurum dizininden gelir/)
  assert.equal(keycloak.userFor(key).lastName, 'Demir')
  assert.equal(JSON.stringify(auth.state).includes('access-secret'), false)
  auth.close()
})

test('ID-110-B dizin tarafından sunulan ek yönetici alanı: istenmeyen yetki aktarılmaz', async () => {
  const keycloak = new LocalKeycloak()
  const key = '0c9e7d55-6a2b-4f30-8e1d-5b7a2c4f8e22'
  const entry = {
    entryUUID: key, uid: 'mehmet.yilmaz', givenName: 'Mehmet', sn: 'Yılmaz', mail: 'mehmet@deneme.example',
    idpassAdmin: 'TRUE', employeeType: 'yonetici',
    memberOf: ['cn=idpass-admin,ou=groups,dc=deneme,dc=example', 'cn=okuma,ou=groups,dc=deneme,dc=example'],
  }
  keycloak.directory.set(key, entry)
  keycloak.sync()

  // Only the allowed fields reach the Keycloak user. No role comes from the directory.
  const user = keycloak.userFor(key)
  assert.deepEqual(user.attributes, {LDAP_ID: key})
  assert.deepEqual([...user.roles], [])
  assert.deepEqual(directory.map(entry), {key, account: {username: 'mehmet.yilmaz', firstName: 'Mehmet', lastName: 'Yılmaz', email: 'mehmet@deneme.example'}})

  const groupRoles = new GroupRoles({'/okuma': ['okuma']})
  const auth = new Idpass(keycloak.adapter(key), {returnTo, fetch: keycloak.fetch, directory, groupRoles})
  await auth.start()
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  assert.deepEqual(auth.approvedRoles, [])
  const profile = await auth.loadProfile()
  assert.deepEqual(Object.keys(profile).sort(), ['displayName', 'email', 'firstName', 'lastName'])
  assert.equal(JSON.stringify(profile).includes('yonetici'), false)
  auth.close()

  // A realm that would copy the admin field or the directory groups is refused before use.
  const withRoles = copy(realm)
  withRoles.components[STORAGE][0].subComponents[MAPPER].push({
    name: 'roles', providerId: 'role-ldap-mapper', subComponents: {},
    config: {'roles.dn': ['ou=groups,dc=deneme,dc=example'], 'use.realm.roles.mapping': ['true']},
  })
  assert.throws(() => DirectoryAccounts.fromRealm(withRoles), /İzinsiz dizin alanı/)
  // The stand-in shows why: with that mapper the directory admin group becomes a Keycloak role.
  const leaking = new LocalKeycloak(withRoles)
  leaking.directory.set(key, entry)
  leaking.sync()
  assert.ok(leaking.userFor(key).roles.has('idpass-admin'))

  const withAttribute = copy(realm)
  withAttribute.components[STORAGE][0].subComponents[MAPPER].push({
    name: 'admin', providerId: 'user-attribute-ldap-mapper', subComponents: {},
    config: {'ldap.attribute': ['idpassAdmin'], 'user.model.attribute': ['idpassAdmin'], 'read.only': ['true']},
  })
  assert.throws(() => DirectoryAccounts.fromRealm(withAttribute), /İzinsiz dizin alanı/)
  const hardcoded = copy(realm)
  hardcoded.components[STORAGE][0].subComponents[MAPPER].push({
    name: 'admin', providerId: 'hardcoded-ldap-role-mapper', subComponents: {}, config: {role: ['idpass-admin']},
  })
  assert.throws(() => DirectoryAccounts.fromRealm(hardcoded), /İzinsiz dizin alanı/)
})

test('dizin bağlantısı yazılabilirse veya kalıcı anahtar yoksa kabul edilmez', () => {
  const writable = copy(realm)
  writable.components[STORAGE][0].config.editMode = ['WRITABLE']
  assert.throws(() => DirectoryAccounts.fromRealm(writable), /salt okunur/)
  const noKey = copy(realm)
  delete noKey.components[STORAGE][0].config.uuidLDAPAttribute
  assert.throws(() => DirectoryAccounts.fromRealm(noKey), /Geçersiz dizin anahtarı/)
  assert.throws(() => directory.map({uid: 'x', givenName: 'A'}), /kalıcı anahtar yok/)
  assert.throws(() => new Idpass(new LocalKeycloak().adapter('x'), {returnTo, directory: {fields: {}}}), /Geçersiz dizin bağlantısı/)
})

test('dizin ayarı yoksa ad alanları uygulamadan düzenlenebilir kalır', () => {
  const auth = new Idpass(new LocalKeycloak().adapter('x'), {returnTo})
  assert.equal(auth.directory, null)
  assert.deepEqual(auth.editableProfileFields, ['firstName', 'lastName', 'displayName'])
  auth.close()
})

test('dizin yalnız onaylı profil kaynaklarını ve kalıcı anahtarı kabul eder', () => {
  const fields = {username: 'uid'}
  for (const source of ['userPassword', 'memberOf', 'mail']) {
    assert.throws(() => new DirectoryAccounts({key: 'entryUUID', fields: {...fields, firstName: source}}), /İzinsiz/)
    const bad = copy(realm)
    const mappings = bad.components[STORAGE][0].subComponents[MAPPER]
    const name = mappings.find(item => item.config['user.model.attribute'][0] === 'firstName')
    name.config['ldap.attribute'] = [source]
    assert.throws(() => DirectoryAccounts.fromRealm(bad), /İzinsiz/)
  }
  assert.throws(() => new DirectoryAccounts({key: 'userPassword', fields}), /Geçersiz dizin anahtarı/)
  const badKey = copy(realm)
  badKey.components[STORAGE][0].config.uuidLDAPAttribute = ['memberOf']
  assert.throws(() => DirectoryAccounts.fromRealm(badKey), /Geçersiz dizin anahtarı/)
  const allowed = new DirectoryAccounts({key: 'entryUUID', fields: {username: 'UID'}})
  assert.equal(allowed.map({entryUUID: '42', uid: 'test'}).account.username, 'test')
})
