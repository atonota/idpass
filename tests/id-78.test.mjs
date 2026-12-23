import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, KeycloakAccountGateway, UserProfile} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const returnTo = 'http://localhost:5173/'
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const prohibitedPersonName = /[<>/\\";#$%&()*+,:=?@[\]^`{|}~\u0000-\u001f\u007f-\u009f]/

function userProfileSchema() {
  const [provider] = realm.components?.['org.keycloak.userprofile.UserProfileProvider'] ?? []
  assert.ok(provider, 'keycloak.json must configure declarative-user-profile')
  const config = JSON.parse(provider.config['kc.user.profile.config'][0])
  return Object.fromEntries(config.attributes.map(attribute => [attribute.name, attribute]))
}

// Isolated in-memory Keycloak 26 stand-in for the id-78 trial scope, driven by keycloak.json.
class Id78TrialKeycloak {
  readonlyScope
  users = new Map()
  sessions = new Map()
  requests = []
  now = 1_000
  #seq = 0
  #attributes = userProfileSchema()

  constructor(trialLabel) {
    this.readonlyScope = `id-78:${trialLabel}`
  }

  seedAccount({subject, email, firstName, lastName, roles = ['user'], emailVerified = true}) {
    const normalizedEmail = email.trim().toLowerCase()
    const record = {
      id: subject,
      username: normalizedEmail,
      email: normalizedEmail,
      emailVerified,
      firstName,
      lastName,
      roles: Object.freeze([...roles]),
    }
    this.users.set(subject, record)
    return record
  }

  #validateDeclarativeProfile(current, body) {
    if (!body || typeof body !== 'object' || Array.isArray(body)) return {ok: false, status: 400}
    const allowedWireKeys = new Set(['username', 'email', 'firstName', 'lastName'])
    for (const key of Object.keys(body)) {
      if (!allowedWireKeys.has(key)) return {ok: false, status: 400}
    }
    if (!realm.editUsernameAllowed && body.username !== undefined && body.username !== current.username) {
      return {ok: false, status: 400}
    }
    for (const field of ['email', 'firstName', 'lastName']) {
      const spec = this.#attributes[field]
      assert.ok(spec?.permissions?.edit?.includes('user'), `${field} must be editable in keycloak.json`)
      const required = spec.required?.roles?.includes('user')
      const value = body[field]
      if (typeof value !== 'string' || (required && !value.trim())) return {ok: false, status: 400}
      const max = spec.validations?.length?.max ?? 255
      if (value.trim().length > max) return {ok: false, status: 400}
      if ('person-name-prohibited-characters' in (spec.validations ?? {}) && prohibitedPersonName.test(value)) {
        return {ok: false, status: 400}
      }
    }
    return {ok: true}
  }

  fetch = async (urlString, init = {}) => {
    const url = new URL(urlString)
    assert.equal(url.href, `${issuer}/account`)
    const method = (init.method ?? 'GET').toUpperCase()
    const authHeader = init.headers?.Authorization ?? ''
    const match = /^Bearer\s+(\S+)$/.exec(authHeader)
    const session = match ? this.sessions.get(match[1]) : undefined
    this.requests.push({
      method,
      url: url.href,
      hasBearer: Boolean(match),
      body: init.body ? JSON.parse(init.body) : null,
    })
    if (!session || this.now - session.lastSeen > realm.ssoSessionIdleTimeout) {
      return {ok: false, status: 401, json: async () => ({error: 'unauthorized'})}
    }
    const user = this.users.get(session.subject)
    if (!user) return {ok: false, status: 404, json: async () => ({error: 'not_found'})}

    if (method === 'GET') {
      return {
        ok: true,
        status: 200,
        json: async () => ({
          id: user.id,
          username: user.username,
          email: user.email,
          emailVerified: user.emailVerified,
          firstName: user.firstName,
          lastName: user.lastName,
          roles: [...user.roles],
          attributes: {internalNote: ['gizli']},
        }),
      }
    }

    if (method === 'POST') {
      const payload = JSON.parse(init.body)
      const check = this.#validateDeclarativeProfile(user, payload)
      if (!check.ok) return {ok: false, status: check.status, json: async () => ({error: 'invalid_profile'})}
      // Keycloak Account REST API updates permitted profile fields only; roles stay unchanged.
      user.firstName = payload.firstName.trim()
      user.lastName = payload.lastName.trim()
      return {ok: true, status: 204, json: async () => ({})}
    }

    return {ok: false, status: 405, json: async () => ({error: 'method_not_allowed'})}
  }

  adapter(subject) {
    const server = this
    let activeToken
    const issueClaims = adapter => {
      const user = server.users.get(subject)
      const exp = server.now + 300
      activeToken = `tok-${server.readonlyScope}-${++server.#seq}`
      server.sessions.set(activeToken, {subject: user.id, lastSeen: server.now})
      const displayName = `${user.firstName} ${user.lastName}`
      adapter.authenticated = true
      adapter.token = activeToken
      adapter.tokenParsed = {
        iss: issuer,
        sub: user.id,
        azp: realm.clients[0].clientId,
        aud: 'account',
        exp: Math.floor(Date.now() / 1000) + 300,
        email_verified: user.emailVerified,
        email: user.email,
        given_name: user.firstName,
        family_name: user.lastName,
        name: displayName,
        realm_access: {roles: [...user.roles]},
      }
      adapter.idTokenParsed = {
        iss: issuer,
        sub: user.id,
        aud: realm.clients[0].clientId,
        exp: Math.floor(Date.now() / 1000) + 300,
        email: user.email,
        given_name: user.firstName,
        family_name: user.lastName,
        name: displayName,
      }
      return exp
    }

    const client = {
      authServerUrl: origin,
      realm: realm.realm,
      clientId: realm.clients[0].clientId,
      authenticated: false,
      token: undefined,
      async init() { return false },
      async login() { issueClaims(client) },
      async logout() { client.clearToken() },
      clearToken() {
        if (activeToken) server.sessions.delete(activeToken)
        activeToken = undefined
        client.authenticated = false
        client.token = client.tokenParsed = client.idTokenParsed = undefined
      },
      async updateToken() {
        const session = activeToken ? server.sessions.get(activeToken) : undefined
        if (!client.authenticated || !session || server.now - session.lastSeen > realm.ssoSessionIdleTimeout) {
          client.onAuthRefreshError?.()
          throw new Error('session-expired-secret')
        }
        server.sessions.delete(activeToken)
        issueClaims(client)
        return true
      },
    }
    return client
  }
}

function openTrial(label, accountSeed, options = {}) {
  const keycloak = new Id78TrialKeycloak(label)
  const seeded = keycloak.seedAccount(accountSeed)
  const adapter = keycloak.adapter(seeded.id)
  const auth = new Idpass(adapter, {returnTo, fetch: keycloak.fetch, ...options})
  return {keycloak, seeded, adapter, auth}
}

test('İzinli hesap alanları keycloak.json kullanıcı profiliyle uyumlu biçimde sunulur', async () => {
  const schema = userProfileSchema()
  for (const field of ['firstName', 'lastName', 'email']) {
    assert.ok(schema[field].permissions.view.includes('user'))
    assert.ok(schema[field].permissions.edit.includes('user'))
    assert.deepEqual(schema[field].required.roles, ['user'])
  }
  assert.equal(realm.editUsernameAllowed, false)

  const {auth} = openTrial('alanlar', {
    subject: 'user-78-schema',
    email: 'alan@id-78.example.test',
    firstName: 'Deniz',
    lastName: 'Yıldız',
  })
  assert.deepEqual(auth.allowedProfileFields, ['firstName', 'lastName', 'displayName', 'email'])
  assert.deepEqual(auth.editableProfileFields, ['firstName', 'lastName', 'displayName'])
  assert.deepEqual(UserProfile.ALLOWED_FIELDS, ['firstName', 'lastName', 'displayName', 'email'])
  assert.deepEqual(UserProfile.EDITABLE_FIELDS, ['firstName', 'lastName', 'displayName'])
  assert.equal(auth.userProfile.fields.firstName.editable, true)
  assert.equal(auth.userProfile.fields.lastName.editable, true)
  assert.equal(auth.userProfile.fields.displayName.editable, true)
  assert.equal(auth.userProfile.fields.email.editable, false)
  assert.equal('role' in auth.userProfile.fields, false)
  assert.equal('password' in auth.userProfile.fields, false)

  await auth.login()
  const loaded = await auth.loadProfile()
  assert.deepEqual(Object.keys(loaded), ['firstName', 'lastName', 'displayName', 'email'])
  assert.equal('roles' in loaded, false)
  assert.equal('attributes' in loaded, false)
  assert.equal('password' in loaded, false)
  auth.close()
})

test('ID-78-A geçerli yeni görünen ad aynı hesapta görünür ve sağlayıcıda doğrulanır', async () => {
  const trialA = openTrial('ID-78-A', {
    subject: 'user-78-a',
    email: 'ayse@id-78.example.test',
    firstName: 'Ayşe',
    lastName: 'Yılmaz',
    roles: ['user'],
  })
  const snapshots = []
  trialA.auth.userProfile.subscribe(profile => snapshots.push(profile))

  await trialA.auth.login()
  const identityBefore = trialA.auth.identity
  assert.deepEqual(identityBefore, {issuer, subject: 'user-78-a'})

  const initial = await trialA.auth.loadProfile()
  assert.deepEqual(initial, {
    firstName: 'Ayşe',
    lastName: 'Yılmaz',
    displayName: 'Ayşe Yılmaz',
    email: 'ayse@id-78.example.test',
  })

  const updated = await trialA.auth.updateProfile({displayName: 'Ayşe Nur Kaya'})

  assert.deepEqual(updated, {
    firstName: 'Ayşe Nur',
    lastName: 'Kaya',
    displayName: 'Ayşe Nur Kaya',
    email: 'ayse@id-78.example.test',
  })
  assert.deepEqual(trialA.auth.profile, updated)
  assert.deepEqual(trialA.auth.identity, identityBefore)
  assert.deepEqual(trialA.auth.state, {status: 'authenticated', authenticated: true})
  assert.equal(trialA.keycloak.users.size, 1)

  // Provider persistence and read-back verification check
  const savedAtProvider = trialA.keycloak.users.get('user-78-a')
  assert.equal(savedAtProvider.firstName, 'Ayşe Nur')
  assert.equal(savedAtProvider.lastName, 'Kaya')
  assert.equal(trialA.adapter.tokenParsed.name, 'Ayşe Nur Kaya')
  assert.deepEqual(
    trialA.keycloak.requests.map(req => req.method),
    ['GET', 'GET', 'POST', 'GET']
  )
  const postBody = trialA.keycloak.requests.find(req => req.method === 'POST').body
  assert.deepEqual(postBody, {
    username: 'ayse@id-78.example.test',
    email: 'ayse@id-78.example.test',
    firstName: 'Ayşe Nur',
    lastName: 'Kaya',
  })
  assert.equal('password' in savedAtProvider, false)
  assert.deepEqual(snapshots.at(-1), updated)
  trialA.auth.close()
})

test('ID-78-B ek rol alanı içeren istekte hesabın rolü değişmez', async () => {
  const trialB = openTrial('ID-78-B', {
    subject: 'user-78-b',
    email: 'mehmet@id-78.example.test',
    firstName: 'Mehmet',
    lastName: 'Demir',
    roles: ['user'],
  })

  await trialB.auth.login()
  const initial = await trialB.auth.loadProfile()
  assert.equal(initial.displayName, 'Mehmet Demir')
  const requestsBefore = trialB.keycloak.requests.length

  for (const maliciousRequest of [
    {displayName: 'Mehmet Can Demir', role: 'admin'},
    {firstName: 'Mehmet Can', lastName: 'Demir', roles: ['admin']},
    {firstName: 'Mehmet Can', lastName: 'Demir', realmRoles: ['admin']},
    {displayName: 'Mehmet Can Demir', attributes: {role: ['admin']}},
  ]) {
    await assert.rejects(trialB.auth.updateProfile(maliciousRequest), {message: 'İzinsiz hesap alanı'})
  }

  // No write request was sent to Keycloak, and neither role nor account state changed.
  assert.equal(trialB.keycloak.requests.slice(requestsBefore).some(req => req.method === 'POST'), false)
  const userInProvider = trialB.keycloak.users.get('user-78-b')
  assert.deepEqual(userInProvider.roles, ['user'])
  assert.deepEqual(trialB.adapter.tokenParsed.realm_access.roles, ['user'])
  assert.equal(userInProvider.firstName, 'Mehmet')
  assert.equal(userInProvider.lastName, 'Demir')
  assert.equal(trialB.auth.profile.displayName, 'Mehmet Demir')

  // Defense-in-depth: even a raw POST containing role to the provider endpoint cannot elevate roles.
  const directReply = await trialB.keycloak.fetch(`${issuer}/account`, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      Authorization: `Bearer ${trialB.adapter.token}`,
    },
    body: JSON.stringify({
      username: 'mehmet@id-78.example.test',
      email: 'mehmet@id-78.example.test',
      firstName: 'Mehmet Can',
      lastName: 'Demir',
      role: 'admin',
    }),
  })
  assert.equal(directReply.ok, false)
  assert.equal(directReply.status, 400)
  assert.deepEqual(trialB.keycloak.users.get('user-78-b').roles, ['user'])
  trialB.auth.close()
})

test('Sağlayıcı yeni adı doğrulamazsa veya farklı kimlik döndürürse güncelleme reddedilir', async () => {
  const stale = openTrial('dogrulama-hatasi', {
    subject: 'user-78-verify',
    email: 'zeynep@id-78.example.test',
    firstName: 'Zeynep',
    lastName: 'Çelik',
  })
  await stale.auth.login()
  await stale.auth.loadProfile()

  // Simulate a provider that accepts POST 204 but fails to persist the updated name on read-back.
  const realFetch = stale.keycloak.fetch
  const nonPersistingAuth = new Idpass(stale.adapter, {
    returnTo,
    fetch: async (url, init) => {
      if (init?.method === 'POST') return {ok: true, status: 204, json: async () => ({})}
      return realFetch(url, init)
    },
  })
  await nonPersistingAuth.start()
  await assert.rejects(
    nonPersistingAuth.updateProfile({firstName: 'Elif', lastName: 'Kaya'}),
    {message: 'Profil adı doğrulanamadı'}
  )
  assert.equal(nonPersistingAuth.profile, null)
  nonPersistingAuth.close()

  // Simulate a provider returning another user's id on GET /account.
  const mismatchedAuth = new Idpass(stale.adapter, {
    returnTo,
    fetch: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        id: 'other-subject',
        email: 'other@id-78.example.test',
        firstName: 'Başka',
        lastName: 'Kişi',
      }),
    }),
  })
  await mismatchedAuth.start()
  await assert.rejects(mismatchedAuth.loadProfile(), {message: 'Profil kimliği eşleşmedi'})
  assert.equal(mismatchedAuth.profile, null)
  mismatchedAuth.close()
  stale.auth.close()
})

test('Frappe olmadan ve fromFrappe ile ad/soyad güncellemesi çalışır, gizli veriler sızmaz ve oturum kapanınca temizlenir', async () => {
  const {keycloak, adapter} = openTrial('yasam-dongusu', {
    subject: 'user-78-frappe',
    email: 'kerem@id-78.example.test',
    firstName: 'Kerem',
    lastName: 'Aydın',
  })
  const boot = {lang: 'tr_TR', user: 'Administrator', roles: ['System Manager']}
  const auth = fromFrappe(adapter, boot, {returnTo, fetch: keycloak.fetch})

  // Unauthenticated access is rejected before touching the account endpoint.
  await assert.rejects(auth.updateProfile({displayName: 'Kerem Can Aydın'}), {message: 'Giriş gerekli'})
  assert.equal(keycloak.requests.length, 0)

  await auth.login()
  const partialFirst = await auth.updateProfile({firstName: 'Kerem Can'})
  assert.equal(partialFirst.displayName, 'Kerem Can Aydın')
  const partialLast = await auth.updateProfile({lastName: 'Öztürk'})
  assert.equal(partialLast.displayName, 'Kerem Can Öztürk')
  const compoundLast = await auth.updateProfile({
    firstName: 'Kerem',
    lastName: 'Aydın Öztürk',
    displayName: 'Kerem Aydın Öztürk',
  })
  assert.deepEqual(compoundLast, {
    firstName: 'Kerem',
    lastName: 'Aydın Öztürk',
    displayName: 'Kerem Aydın Öztürk',
    email: 'kerem@id-78.example.test',
  })

  // Validation and secret non-leakage checks
  for (const invalid of [
    {},
    {displayName: 'TekKelime'},
    {firstName: '   '},
    {firstName: '<script>alert(1)</script>'},
    {lastName: 'a'.repeat(256)},
    {firstName: 'Kerem', lastName: 'Aydın', displayName: 'Farklı Ad'},
  ]) {
    await assert.rejects(auth.updateProfile(invalid), {message: 'Geçersiz profil adı'})
  }

  const secretValue = 'GizliParola!987'
  await assert.rejects(
    auth.updateProfile({displayName: 'Kerem Öztürk', password: secretValue}),
    err => err.message === 'İzinsiz hesap alanı' && !err.message.includes(secretValue)
  )

  const customGateway = new KeycloakAccountGateway(adapter, {
    fetch: async () => { throw new Error(`upstream Bearer ${adapter.token}`) },
  })
  const detachedProfile = new UserProfile(auth, customGateway)
  await assert.rejects(
    detachedProfile.load(),
    err => err.message === 'Profil bilgileri alınamadı' && !err.message.includes(adapter.token)
  )
  detachedProfile.close()

  // Logout clears profile state immediately.
  await auth.logout()
  assert.equal(auth.profile, null)
  await assert.rejects(auth.loadProfile(), {message: 'Giriş gerekli'})
  auth.close()
  await assert.rejects(auth.updateProfile({displayName: 'Kerem Öztürk'}), {message: 'İstemci kapalı'})
})

test('Oturum süresi dolduğunda veya çıkış sırasında bekleyen profil yanıtı uygulanmaz', async () => {
  const {keycloak, adapter} = openTrial('gecikmeli-yanit', {
    subject: 'user-78-race',
    email: 'ece@id-78.example.test',
    firstName: 'Ece',
    lastName: 'Şahin',
  })
  const gate = Promise.withResolvers()
  let holdNextGet = false
  const auth = new Idpass(adapter, {
    returnTo,
    fetch: async (url, init) => {
      const reply = await keycloak.fetch(url, init)
      if (holdNextGet && (init?.method ?? 'GET') === 'GET') {
        await gate.promise
      }
      return reply
    },
  })

  await auth.login()
  await auth.loadProfile()
  assert.equal(auth.profile.displayName, 'Ece Şahin')

  holdNextGet = true
  const inFlight = auth.updateProfile({displayName: 'Ece Nur Şahin'})
  await new Promise(resolve => setImmediate(resolve))
  await auth.logout()
  assert.equal(auth.profile, null)
  gate.resolve()
  await assert.rejects(inFlight, {message: 'Oturum değişti'})
  assert.equal(auth.profile, null)
  auth.close()

  // Idle session timeout (5 minutes in keycloak.json) requires re-authentication.
  const idleTrial = openTrial('hareketsiz-oturum', {
    subject: 'user-78-idle',
    email: 'can@id-78.example.test',
    firstName: 'Can',
    lastName: 'Koç',
  })
  await idleTrial.auth.login()
  idleTrial.keycloak.now += realm.ssoSessionIdleTimeout + 1
  await assert.rejects(
    idleTrial.auth.updateProfile({displayName: 'Can Berk Koç'}),
    {message: 'Yeniden giriş gerekli'}
  )
  assert.equal(idleTrial.auth.state.status, 'expired')
  assert.equal(idleTrial.auth.profile, null)
  idleTrial.auth.close()
})

test('Ad değişirken alan izinleri korunur ve hesap değişirse yazma durur', async () => {
  const {auth, keycloak} = openTrial('alan-koruma', {
    subject: 'user-fields', email: 'test@example.test', firstName: 'Ada', lastName: 'Kaya',
  }, {profile: {name: true}})
  await auth.login()
  await auth.loadProfile()
  assert.equal(auth.profile.email, undefined)
  await auth.updateProfile({firstName: 'Can'})
  assert.equal(auth.profile.email, undefined)
  assert.equal(auth.userProfile.data.firstName, 'Can')
  const before = keycloak.requests.length
  auth.authorize = async () => {
    await auth.logout()
    await auth.login()
  }
  await assert.rejects(auth.updateProfile({firstName: 'Ece'}), /Oturum değişti/)
  assert.equal(keycloak.requests.slice(before).some(req => req.method === 'POST'), false)
  auth.close()
})
