import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {Idpass} from '@atonota/idpass'
import {KeycloakAccount, SignInMethods} from '@atonota/idpass/account'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const clientId = realm.clients[0].clientId
const returnTo = 'http://localhost:5173/'
const accountPath = `/realms/${realm.realm}/account`
const email = 'ayse@example.test'

// Stands in for Keycloak 26. Only trial data is used. No real provider is reached.
// Two separate trial identities at the social provider share the same email address.
class LocalKeycloak {
  users = new Map()
  external = new Map() // externalId -> {alias, email}
  requests = []
  logins = []
  #tokens = new Map()
  #seq = 0

  addUser(id, {password = false, links = {}} = {}) {
    const user = {id, email, password, links: new Map(Object.entries(links))}
    this.users.set(id, user)
    return user
  }

  addExternal(externalId, alias) {
    this.external.set(externalId, {alias, email})
  }

  owner(alias, externalId) {
    return [...this.users.values()].find(user => user.links.get(alias) === externalId)
  }

  // First broker login for an unlinked external identity. Steps come from keycloak.json.
  firstBrokerLogin(alias, externalId) {
    const provider = realm.identityProviders.find(item => item.alias === alias)
    const flow = realm.authenticationFlows.find(item => item.alias === provider.firstBrokerLoginFlowAlias)
    for (const step of flow.authenticationExecutions.filter(item => item.requirement !== 'DISABLED')) {
      if (step.authenticator !== 'idp-create-user-if-unique') throw new Error('Bilinmeyen adım: ' + step.authenticator)
      const incoming = this.external.get(externalId).email
      // Keycloak stops here when the email already belongs to an account. It neither merges nor links.
      if ([...this.users.values()].some(user => user.email === incoming)) throw new Error('federatedIdentityExistsMessage')
      return this.addUser('user-' + (++this.#seq), {links: {[alias]: externalId}})
    }
    throw new Error('Akış boş')
  }

  #issue(adapter, user) {
    const token = 'at-' + (++this.#seq)
    this.#tokens.set(token, user.id)
    adapter.authenticated = true
    adapter.token = token
    adapter.tokenParsed = {iss: issuer, sub: user.id, azp: clientId, exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
  }

  adapter() {
    const keycloak = this
    return {
      authServerUrl: origin, realm: realm.realm, clientId, authenticated: false, nextLogin: null, nextExternal: null,
      async init() { return false },
      async updateToken() { return true },
      async login(options = {}) {
        keycloak.logins.push(options)
        const action = /^idp_link:(.+)$/.exec(options.action ?? '')
        if (action) {
          // Application initiated action: links to the signed-in user only, then reports the result.
          const alias = action[1]
          const subject = keycloak.#tokens.get(this.token)
          const externalId = this.nextExternal
          const other = keycloak.owner(alias, externalId)
          const user = keycloak.users.get(subject)
          const status = !user || (other && other !== user) ? 'error' : 'success'
          if (status === 'success') user.links.set(alias, externalId)
          this.onActionUpdate?.(status, options.action)
          return
        }
        const [method, value] = this.nextLogin
        if (method === 'password') {
          const user = keycloak.users.get(value)
          if (!user?.password) throw new Error('invalid_grant')
          return keycloak.#issue(this, user)
        }
        const user = keycloak.owner(method, value) ?? keycloak.firstBrokerLogin(method, value)
        keycloak.#issue(this, user)
      },
      clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined },
    }
  }

  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    const method = init.method ?? 'GET'
    this.requests.push(`${method} ${pathname}`)
    const subject = this.#tokens.get(String(init.headers?.Authorization ?? '').replace(/^Bearer /, ''))
    const user = this.users.get(subject)
    if (!user) return new Response(null, {status: 401})
    const path = pathname.slice(accountPath.length)
    if (method === 'GET' && path === '/credentials') {
      return Response.json([{type: 'password', category: 'basic-authentication',
        userCredentialMetadatas: user.password ? [{credential: {id: 'pw-' + subject}}] : []}])
    }
    if (method === 'GET' && path === '/linked-accounts') {
      return Response.json(['google', 'github'].map(alias => {
        const link = user.links.get(alias)
        return {providerAlias: alias, displayName: alias, connected: Boolean(link), ...(link ? {linkInfo: {userId: link}} : {})}
      }))
    }
    const unlink = /^\/linked-accounts\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && unlink) {
      return new Response(null, {status: user.links.delete(decodeURIComponent(unlink[1])) ? 204 : 400})
    }
    return new Response(null, {status: 404})
  }
}

async function signedIn(keycloak, login) {
  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo})
  adapter.nextLogin = login
  await auth.login()
  assert.equal(auth.state.authenticated, true)
  const methods = new SignInMethods(auth, new KeycloakAccount(adapter, {fetch: keycloak.fetch}), {returnTo})
  return {adapter, auth, methods}
}

test('ID-P260-A sahip onayıyla sosyal kimlik mevcut hesaba bağlanır ve tek hesap kalır', async () => {
  const keycloak = new LocalKeycloak()
  const ayse = keycloak.addUser('user-ayse', {password: true})
  keycloak.addExternal('google-a', 'google')
  const {adapter, auth, methods} = await signedIn(keycloak, ['password', 'user-ayse'])

  await methods.load()
  assert.deepEqual(methods.state.methods.map(m => m.id), ['password'])

  adapter.nextExternal = 'google-a'
  await methods.link('google')
  const linkStart = keycloak.logins.at(-1)
  assert.deepEqual(linkStart, {redirectUri: returnTo, action: 'idp_link:google'})
  assert.deepEqual(auth.lastAction, {action: 'idp_link:google', status: 'success'})
  assert.equal(methods.state.status, 'ready')
  assert.deepEqual(methods.state.methods.map(m => m.id).sort(), ['google', 'password'])
  assert.equal(keycloak.users.size, 1)
  assert.equal(ayse.links.get('google'), 'google-a')

  // The linked social identity now opens the same account.
  const again = keycloak.adapter()
  const fresh = new Idpass(again, {returnTo})
  again.nextLogin = ['google', 'google-a']
  await fresh.login()
  assert.equal(fresh.identity.subject, 'user-ayse')
  assert.equal(keycloak.users.size, 1)

  // Linking an already linked provider does not start a second link.
  const before = keycloak.logins.length
  await methods.link('google')
  assert.equal(keycloak.logins.length, before)
  assert.equal(JSON.stringify(methods.state).includes('at-'), false)
})

test('ID-P260-B e-posta benzerliği hesapları birleştirmez ve son giriş yolu silinmez', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('user-ayse', {password: true})
  keycloak.addExternal('google-b', 'google')
  keycloak.addExternal('github-b', 'github')

  // The second trial identity has the same email but no owner confirmation.
  const adapterB = keycloak.adapter()
  const appB = new Idpass(adapterB, {returnTo})
  adapterB.nextLogin = ['google', 'google-b']
  await assert.rejects(appB.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.equal(appB.identity, null)
  assert.equal(keycloak.users.size, 1)
  assert.equal(keycloak.users.get('user-ayse').links.size, 0)

  // A social-only trial account, already holding github-b, cannot hand it to Ayşe.
  keycloak.users.clear()
  const ayse = keycloak.addUser('user-ayse', {links: {google: 'google-a'}})
  keycloak.addExternal('google-a', 'google')
  const other = keycloak.addUser('user-other', {links: {github: 'github-b'}})
  other.email = 'other@example.test'
  const {adapter, auth, methods} = await signedIn(keycloak, ['google', 'google-a'])
  adapter.nextExternal = 'github-b'
  await assert.rejects(methods.link('github'), {message: 'Bağlantı kurulamadı'})
  assert.deepEqual(auth.lastAction, {action: 'idp_link:github', status: 'error'})
  assert.equal(methods.state.status, 'ready')
  assert.deepEqual(methods.state.methods.map(m => m.id), ['google'])
  assert.equal(other.links.get('github'), 'github-b')
  assert.equal(ayse.links.has('github'), false)

  // An unknown provider never leaves the app.
  const before = keycloak.logins.length
  await assert.rejects(methods.link('baska'), {message: 'Sağlayıcı bağlanamıyor'})
  await assert.rejects(methods.link('bad/alias'), TypeError)
  assert.equal(keycloak.logins.length, before)

  // The only sign-in path stays.
  await assert.rejects(methods.unlink('google'), {code: 'LAST_SIGN_IN_METHOD'})
  assert.equal(ayse.links.get('google'), 'google-a')
  assert.equal(keycloak.requests.some(r => r.startsWith('DELETE')), false)
  assert.equal(auth.state.authenticated, true)
})

test('ID-P260 oturum yoksa bağlama başlamaz', async () => {
  const keycloak = new LocalKeycloak()
  keycloak.addUser('user-ayse', {password: true})
  const adapter = keycloak.adapter()
  const auth = new Idpass(adapter, {returnTo})
  await auth.start()
  const methods = new SignInMethods(auth, new KeycloakAccount(adapter, {fetch: keycloak.fetch}), {returnTo})
  await assert.rejects(methods.link('google'), {message: 'Giriş gerekli'})
  assert.equal(keycloak.logins.length, 0)
  assert.deepEqual(keycloak.requests, [])
})
