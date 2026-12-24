// ID-P260: examples/link-account shows the owner's link approval with SignInMethods.
// Start, return and refusal run against a test provider. No real provider or account is reached.
import assert from 'node:assert/strict'
import {cpSync, mkdirSync, mkdtempSync, rmSync, symlinkSync} from 'node:fs'
import {tmpdir} from 'node:os'
import {join} from 'node:path'
import {after, test} from 'node:test'
import {fileURLToPath, pathToFileURL} from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const work = mkdtempSync(join(tmpdir(), 'id-p260-link-'))
after(() => rmSync(work, {recursive: true, force: true}))
cpSync(join(root, 'examples/link-account'), work, {recursive: true})
mkdirSync(join(work, 'node_modules/@atonota'), {recursive: true})
symlinkSync(root, join(work, 'node_modules/@atonota/idpass'), 'dir')
const {mountLinkPage, ACCOUNT_PATH} = await import(pathToFileURL(join(work, 'page.mjs')))

const url = 'http://localhost:8080'
const realm = 'deneme'
const clientId = 'hesap'
const origin = 'http://localhost:5173'
const returnTo = origin + ACCOUNT_PATH
const accountPath = `/realms/${realm}/account`
const email = 'ayse@example.test'

// Stands in for Keycloak 26. Two separate trial identities at the social provider share one email.
class TestKeycloak {
  users = new Map()
  logins = []
  #codes = new Map()
  #tokens = new Map()
  #seq = 0

  addUser(id, {password = false, links = {}, mail = email} = {}) {
    const user = {id, email: mail, password, links: new Map(Object.entries(links))}
    this.users.set(id, user)
    return user
  }

  owner(alias, externalId) {
    return [...this.users.values()].find(user => user.links.get(alias) === externalId)
  }

  #code(user) {
    const code = 'code-' + (++this.#seq)
    this.#codes.set(code, user.id)
    return code
  }

  // What the person does on Keycloak's page. The answer is the return address keycloak-js reads.
  answer(options, {user, external, approve = true}) {
    const params = new URLSearchParams({state: 's', session_state: 'x'})
    const action = /^idp_link:(.+)$/.exec(options.action ?? '')
    if (!action) {
      params.set('code', this.#code(this.users.get(user)))
      return options.redirectUri + '#' + params
    }
    const subject = this.#subject(options.token)
    const owner = this.users.get(subject)
    const other = this.owner(action[1], external)
    let status = 'success'
    if (!approve) status = 'cancelled'
    else if (!owner || (other && other !== owner)) status = 'error'
    else owner.links.set(action[1], external)
    params.set('code', this.#code(owner))
    params.set('kc_action_status', status)
    params.set('kc_action', options.action)
    return options.redirectUri + '#' + params
  }

  #subject(token) { return this.#tokens.get(token) }

  redeem(code) {
    const subject = this.#codes.get(code)
    this.#codes.delete(code)
    if (!subject) return null
    const token = 'at-' + (++this.#seq)
    this.#tokens.set(token, subject)
    return {token, subject}
  }

  fetch = async (address, init = {}) => {
    const {pathname} = new URL(address)
    const method = init.method ?? 'GET'
    const user = this.users.get(this.#subject(String(init.headers?.Authorization ?? '').replace(/^Bearer /, '')))
    if (!user) return new Response(null, {status: 401})
    const path = pathname.slice(accountPath.length)
    if (method === 'GET' && path === '/credentials') {
      return Response.json([{type: 'password', category: 'basic-authentication', displayName: 'Parola',
        userCredentialMetadatas: user.password ? [{credential: {id: 'pw'}}] : []}])
    }
    if (method === 'GET' && path === '/linked-accounts') {
      return Response.json([['google', 'Google'], ['github', 'GitHub'], ['unknown', 'Unknown']].map(([alias, displayName]) => {
        const link = user.links.get(alias)
        return {providerAlias: alias, displayName, connected: Boolean(link), ...(link ? {linkInfo: {userId: link}} : {})}
      }))
    }
    const unlink = /^\/linked-accounts\/([^/]+)$/.exec(path)
    if (method === 'DELETE' && unlink) {
      return new Response(null, {status: user.links.delete(decodeURIComponent(unlink[1])) ? 204 : 400})
    }
    return new Response(null, {status: 404})
  }
}

function element(tag = 'div') {
  return Object.assign(new EventTarget(), {
    tagName: tag.toUpperCase(), hidden: false, textContent: '', type: '', children: [], attributes: {},
    setAttribute(name, value) { this.attributes[name] = value },
    removeAttribute(name) { delete this.attributes[name] },
    replaceChildren(...children) { this.children = children },
    append(...children) { this.children.push(...children) },
  })
}

// One browser tab. keycloak-js is replaced by a test provider that reads the address like the real one.
function tab(keycloak, href, provider) {
  let adapter
  const ids = {status: element('p'), methods: element('ul'), 'link-options': element('div'), 'sign-in': element('div')}
  const location = {url: new URL(href), get href() { return this.url.href }, get pathname() { return this.url.pathname }}
  const window = {
    location,
    history: {state: null, replaceState(state, title, next) { location.url = new URL(next, location.url) }},
    document: {getElementById: id => ids[id], createElement: tag => element(tag)},
  }
  class Provider {
    constructor(config) { adapter = this; Object.assign(this, {authServerUrl: config.url, realm: config.realm, clientId: config.clientId}) }
    async init() {
      const params = new URLSearchParams(location.url.hash.slice(1))
      const session = params.has('code') ? keycloak.redeem(params.get('code')) : null
      if (session) {
        this.authenticated = true
        this.token = session.token
        this.tokenParsed = {iss: `${url}/realms/${realm}`, sub: session.subject, azp: clientId,
          exp: Math.floor(Date.now() / 1000) + 300, email_verified: true, identity_provider: provider}
      }
      if (params.has('kc_action_status')) this.onActionUpdate?.(params.get('kc_action_status'), params.get('kc_action'))
      return Boolean(session)
    }
    async updateToken() { return false }
    // The real adapter leaves the page here. Nothing comes back to this document.
    async login(options = {}) { keycloak.logins.push({...options, token: this.token}); await keycloak.pendingLogin }
    clearToken() { this.authenticated = false; this.token = undefined; this.tokenParsed = undefined }
  }
  const page = mountLinkPage(Provider, {url, realm, clientId, returnTo, window, fetch: keycloak.fetch})
  return {...ids, location, page, logout: () => adapter.onAuthLogout()}
}

const settle = async () => { for (let i = 0; i < 50; i++) await new Promise(resolve => setImmediate(resolve)) }
const labels = list => list.children.map(item => item.textContent)
const press = async (list, text) => {
  const button = list.children.flatMap(item => [item, ...item.children]).find(item => item.tagName === 'BUTTON' && item.textContent === text)
  assert.ok(button, text + ' düğmesi görünmeli')
  button.dispatchEvent(new Event('click'))
  await settle()
}

// Signs Ayşe in through the page's own button and returns the tab after the trip.
async function signIn(keycloak, user) {
  const first = tab(keycloak, returnTo)
  await first.page.ready
  assert.equal(first['sign-in'].hidden, false)
  await press(first['sign-in'], 'Giriş yap')
  const back = tab(keycloak, keycloak.answer(keycloak.logins.at(-1), {user}))
  await back.page.ready
  return back
}

test('ID-P260-C örnek sayfa bağlamayı başlatır ve sahip onayıyla tek hesap kalır', async () => {
  const keycloak = new TestKeycloak()
  const ayse = keycloak.addUser('user-ayse', {password: true})
  const page = await signIn(keycloak, 'user-ayse')
  assert.equal(page['sign-in'].hidden, true)
  assert.deepEqual(labels(page.methods), ['Parola'])
  assert.deepEqual(page['link-options'].children.map(item => item.textContent), ['Google bağla', 'GitHub bağla'])

  // Start: the owner presses the button. The page says where it goes and Keycloak gets idp_link.
  await press(page['link-options'], 'Google bağla')
  assert.deepEqual(keycloak.logins.at(-1).action, 'idp_link:google')
  assert.equal(keycloak.logins.at(-1).redirectUri, returnTo)
  assert.match(page.status.textContent, /Google sayfası açılıyor/)

  // Return: the owner approved at the provider. The page reads the result from the server again.
  const back = tab(keycloak, keycloak.answer(keycloak.logins.at(-1), {external: 'google-a'}))
  await back.page.ready
  assert.match(back.status.textContent, /Google hesabı bağlandı/)
  assert.deepEqual(labels(back.methods).map(text => text.split(' ')[0]).sort(), ['Google', 'Parola'])
  assert.equal(back.location.href.includes('kc_action'), false)
  assert.equal(back.location.href.includes('code='), false)
  assert.equal(keycloak.users.size, 1)
  assert.equal(ayse.links.get('google'), 'google-a')
  assert.deepEqual(back['link-options'].children.map(item => item.textContent), ['GitHub bağla'])
  assert.equal(JSON.stringify([back.status, back.methods, back['link-options']]).includes('at-'), false)
})

test('ID-P260-D reddedilen bağlantı ve aynı e-posta hesapları birleştirmez, son giriş yolu kalır', async () => {
  const keycloak = new TestKeycloak()
  const ayse = keycloak.addUser('user-ayse', {links: {google: 'google-a'}})
  // A separate trial identity with the same email already owns github-b.
  const other = keycloak.addUser('user-other', {links: {github: 'github-b'}})
  const page = await signIn(keycloak, 'user-ayse')
  assert.deepEqual(labels(page.methods).map(text => text.split(' ')[0]), ['Google'])

  // Refusal: Keycloak refuses an identity that belongs to another account. Email is never compared.
  await press(page['link-options'], 'GitHub bağla')
  const refused = tab(keycloak, keycloak.answer(keycloak.logins.at(-1), {external: 'github-b'}))
  await refused.page.ready
  assert.match(refused.status.textContent, /GitHub hesabı bağlanamadı/)
  assert.deepEqual(labels(refused.methods).map(text => text.split(' ')[0]), ['Google'])
  assert.equal(ayse.links.has('github'), false)
  assert.equal(other.links.get('github'), 'github-b')
  assert.equal(keycloak.users.size, 2)

  // The owner says no at the provider. Nothing changes.
  await press(refused['link-options'], 'GitHub bağla')
  const cancelled = tab(keycloak, keycloak.answer(keycloak.logins.at(-1), {external: 'github-c', approve: false}))
  await cancelled.page.ready
  assert.match(cancelled.status.textContent, /iptal ettiniz/)
  assert.equal(ayse.links.has('github'), false)

  // The only sign-in path cannot be removed from the page.
  await press(cancelled.methods, 'Kaldır')
  assert.match(cancelled.status.textContent, /tek giriş yolunuz/)
  assert.equal(ayse.links.get('google'), 'google-a')
})

test('ID-P260 uygulama Google girişini kabul eder ve bilinmeyen sağlayıcıyı reddeder', async () => {
  const keycloak = new TestKeycloak()
  keycloak.addUser('owner', {links: {google: 'google-a'}})
  for (const provider of ['google', 'unknown']) {
    const view = tab(keycloak, keycloak.answer({redirectUri: returnTo}, {user: 'owner'}), provider)
    await view.page.ready
    assert.equal(view.page.auth.state.authenticated, provider === 'google')
    assert.deepEqual(labels(view['link-options']), provider === 'google' ? ['GitHub bağla'] : [])
  }
})

test('ID-P260 bağlama sürerken çıkış yapan kişinin bilgileri geri gelmez', async () => {
  const keycloak = new TestKeycloak()
  keycloak.addUser('owner', {password: true})
  const view = await signIn(keycloak, 'owner')
  const pending = Promise.withResolvers()
  keycloak.pendingLogin = pending.promise
  await press(view['link-options'], 'Google bağla')
  assert.equal(keycloak.logins.at(-1).action, 'idp_link:google')
  view.logout()
  pending.resolve()
  await settle()
  assert.equal(view.page.methods.state.status, 'idle')
  assert.deepEqual(view.page.methods.state.methods, [])
  assert.deepEqual(labels(view.methods), [])
  assert.deepEqual(labels(view['link-options']), [])
  assert.match(view.status.textContent, /önce giriş yapın/)
})

test('ID-P260 çıkıştan sonra sağlayıcı listesi ekrana geri dönmez', async () => {
  const keycloak = new TestKeycloak()
  keycloak.addUser('owner', {password: true})
  const pending = Promise.withResolvers()
  const fetch = keycloak.fetch
  let requests = 0
  keycloak.fetch = async (...args) => {
    const response = await fetch(...args)
    if (args[0].endsWith('/linked-accounts') && ++requests === 2) await pending.promise
    return response
  }
  const view = tab(keycloak, keycloak.answer({redirectUri: returnTo}, {user: 'owner'}))
  await settle()
  assert.equal(requests, 2)
  view.logout()
  pending.resolve()
  await view.page.ready
  assert.deepEqual(labels(view.methods), [])
  assert.deepEqual(labels(view['link-options']), [])
  assert.equal(view['sign-in'].hidden, false)
})
