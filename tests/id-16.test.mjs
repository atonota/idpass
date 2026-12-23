import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {KeycloakAccount, SignInMethods} from '@atonota/idpass/account'

const origin = 'http://localhost:8080'
const realm = 'idpass-local'
const clientId = 'idpass-local'
const issuer = `${origin}/realms/${realm}`
const returnTo = 'http://localhost:5173/'
const accountBase = `${issuer}/account`

// Stands in for Keycloak 26 Account REST API. The real external provider account is never touched.
class LocalKeycloak {
  users = new Map()
  requests = []
  externalAccounts = new Map()
  #tokens = new Map()
  #seq = 0

  addUser(subject, {password = false, links = []} = {}) {
    const user = {subject, password, links: new Map()}
    for (const alias of links) {
      const externalId = alias + '-' + (++this.#seq)
      user.links.set(alias, {userId: externalId, userName: subject + '@' + alias})
      this.externalAccounts.set(externalId, alias)
    }
    this.users.set(subject, user)
    return user
  }

  // Signs in with one of the user's methods, then hands keycloak-js a token.
  signIn(adapter, subject, method) {
    const user = this.users.get(subject)
    const allowed = method === 'password' ? user.password : user.links.has(method)
    if (!allowed) return false
    const token = 'at-' + (++this.#seq)
    this.#tokens.set(token, subject)
    adapter.authenticated = true
    adapter.token = token
    adapter.tokenParsed = {iss: issuer, sub: subject, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
    return true
  }

  adapter() {
    const keycloak = this
    return {
      authServerUrl: origin, realm, clientId, authenticated: false, nextLogin: null,
      async init() { return false },
      async updateToken() { return true },
      async login() {
        const [subject, method] = this.nextLogin
        if (!keycloak.signIn(this, subject, method)) throw new Error('invalid_grant')
      },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
    }
  }

  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    const method = init.method ?? 'GET'
    this.requests.push(`${method} ${pathname}`)
    const subject = this.#tokens.get(String(init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    if (!subject) return new Response(null, {status: 401})
    const user = this.users.get(subject)
    const path = pathname.slice(new URL(accountBase).pathname.length)
    if (method === 'GET' && path === '/credentials') {
      return Response.json([
        {type: 'password', category: 'basic-authentication', userCredentialMetadatas: user.password ? [{credential: {id: 'pw-' + subject}}] : []},
        {type: 'otp', category: 'two-factor', userCredentialMetadatas: []},
      ])
    }
    if (method === 'GET' && path === '/linked-accounts') {
      return Response.json(['google', 'github'].map(alias => {
        const link = user.links.get(alias)
        return {providerAlias: alias, displayName: alias, connected: Boolean(link), ...(link ? {linkInfo: link} : {})}
      }))
    }
    const unlink = /^\/linked-accounts\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && unlink) {
      const alias = decodeURIComponent(unlink[1])
      if (!user.links.delete(alias)) return new Response(null, {status: 400})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 404})
  }
}

async function signedIn(keycloak, subject, method) {
  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo})
  adapter.nextLogin = [subject, method]
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  const methods = new SignInMethods(auth, new KeycloakAccount(adapter, {fetch: keycloak.fetch}))
  return {adapter, auth, methods}
}

test('ID-16-A iki yöntemi olan hesapta dış bağlantı kalkar ve parolayla giriş sürer', async () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.addUser('user-two', {password: true, links: ['google']})
  keycloak.addUser('user-one', {links: ['github']})
  const {methods} = await signedIn(keycloak, 'user-two', 'google')

  await methods.load()
  assert.equal(methods.state.status, 'ready')
  assert.deepEqual(methods.state.methods.map(m => m.id).sort(), ['google', 'password'])

  await methods.unlink('google')
  assert.equal(methods.state.status, 'ready')
  assert.deepEqual(methods.state.methods.map(m => m.id), ['password'])
  assert.equal(user.links.has('google'), false)
  assert.ok(keycloak.requests.includes('DELETE /realms/idpass-local/account/linked-accounts/google'))
  // The provider-side account stays. Only the Keycloak link is removed.
  assert.equal(keycloak.externalAccounts.size, 2)

  const again = keycloak.adapter()
  const fresh = new Idpass(again, {returnTo})
  again.nextLogin = ['user-two', 'google']
  await assert.rejects(fresh.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  again.nextLogin = ['user-two', 'password']
  await fresh.login()
  assert.equal(fresh.state.authenticated, true)
  assert.equal(fresh.identity.subject, 'user-two')
})

test('ID-16-B tek yöntemli hesapta son giriş yolu kaldırılamaz ve ikinci yöntem istenir', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('user-two', {password: true, links: ['google']})
  const user = keycloak.addUser('user-one', {links: ['github']})
  const {methods, auth} = await signedIn(keycloak, 'user-one', 'github')

  await methods.load()
  assert.deepEqual(methods.state.methods.map(m => m.id), ['github'])

  await assert.rejects(methods.unlink('github'), {message: 'Son giriş yolu kaldırılamaz', code: 'LAST_SIGN_IN_METHOD'})
  assert.equal(methods.state.status, 'needsSecondMethod')
  assert.deepEqual(methods.state.methods.map(m => m.id), ['github'])
  assert.equal(user.links.has('github'), true)
  assert.equal(keycloak.requests.some(r => r.startsWith('DELETE')), false)
  assert.equal(auth.state.authenticated, true)
  assert.equal(JSON.stringify(methods.state).includes('at-'), false)
})

test('Kaldırmadan hemen önce yöntemler sunucudan yeniden sayılır', async () => {
  const keycloak = new LocalKeycloak()
  const user = keycloak.addUser('user-two', {password: true, links: ['google']})
  const {methods} = await signedIn(keycloak, 'user-two', 'google')
  await methods.load()
  user.password = false // another device removed the password after the list loaded
  await assert.rejects(methods.unlink('google'), {code: 'LAST_SIGN_IN_METHOD'})
  assert.equal(user.links.has('google'), true)
  assert.deepEqual(methods.state.methods.map(m => m.id), ['google'])
})

test('Oturum yoksa yöntem listesi açılmaz ve bağlantı kaldırılmaz', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('user-two', {password: true, links: ['google']})
  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo})
  await auth.start()
  const methods = new SignInMethods(auth, new KeycloakAccount(adapter, {fetch: keycloak.fetch}))
  await assert.rejects(methods.unlink('google'), {message: 'Giriş gerekli'})
  assert.deepEqual(keycloak.requests, [])
  assert.throws(() => new KeycloakAccount({authServerUrl: origin, realm}, {fetch: 42}), TypeError)
})
