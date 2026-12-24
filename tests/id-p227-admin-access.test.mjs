// IP-B15 (ID-P227): examples/admin-access wires the admin panel and HTTP server to the real second-factor guard.
// Client role or second-factor claims in headers, cookies, query parameters, bodies or unverified tokens are ignored.
// Everything runs against an isolated Keycloak 26 stand-in on 127.0.0.1. This is not live service acceptance.
import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac, randomBytes} from 'node:crypto'
import {existsSync, readFileSync} from 'node:fs'
import {readFile} from 'node:fs/promises'
import {fileURLToPath} from 'node:url'
import {userAttributeCondition} from './support/keycloak-conditions.mjs'
import {ADMIN_CONFIG_BASE, createAdminAccessServer} from '../examples/admin-access/server.mjs'
import {ADMIN_PATH, mountAdminPanel} from '../examples/admin-access/page.mjs'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const keycloakOrigin = 'http://localhost:8080'
const issuer = `${keycloakOrigin}/realms/idpass-local`

function totp(secret, at = Date.now()) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / realm.otpPolicyPeriod)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** realm.otpPolicyDigits).padStart(realm.otpPolicyDigits, '0')
}

const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url')

// Stands in for Keycloak 26: walks the browser flow from keycloak.json and answers userinfo + admin REST calls.
// Tokens carry a cryptographic MAC and live session check so any client-tampered payload is refused at userinfo.
function keycloakServer(users) {
  const flows = new Map(realm.authenticationFlows.map(flow => [flow.alias, flow]))
  const configs = new Map(realm.authenticatorConfig.map(config => [config.alias, config.config]))
  const signingKey = randomBytes(32)
  const sessions = new Map()
  const serviceToken = 'hizmet-' + randomBytes(8).toString('hex')
  const settings = {realm: 'idpass-local', ssoSessionIdleTimeout: 1800, ssoSessionMaxLifespan: 36000}

  const condition = (step, user) => {
    const config = configs.get(step.authenticatorConfig) ?? {}
    if (step.authenticator === 'conditional-user-configured') return Boolean(user.secret)
    if (step.authenticator === 'conditional-user-role') return user.roles.includes(config.condUserRole) !== (config.negate === 'true')
    if (step.authenticator === 'conditional-user-attribute') return userAttributeCondition(config, user)
    throw new Error('Bilinmeyen koşul ' + step.authenticator)
  }
  const run = (step, user, input, amr, actions) => {
    const reference = configs.get(step.authenticatorConfig)?.['default.reference.value']
    switch (step.authenticator) {
      case 'auth-cookie': return false
      case 'auth-username-password-form':
        if (input.password !== user.password) return false
        break
      case 'auth-otp-form':
        if (!user.secret) {
          actions.push('CONFIGURE_TOTP')
          return true
        }
        if (!user.used || input.code !== totp(user.secret) || input.code === user.used) return false
        user.used = input.code
        break
      case 'auth-recovery-authn-code-form': return false
      default: throw new Error('Bilinmeyen adım ' + step.authenticator)
    }
    if (reference) amr.push(reference)
    return true
  }
  const flow = (alias, user, input, amr, actions) => {
    const steps = [...flows.get(alias).authenticationExecutions].sort((a, b) => a.priority - b.priority)
    if (steps.some(step => step.requirement === 'ALTERNATIVE') && !steps.some(step => step.requirement === 'REQUIRED' && !step.authenticator?.startsWith('conditional-'))) {
      return steps.filter(step => !step.authenticator?.startsWith('conditional-'))
        .some(step => step.authenticatorFlow ? flow(step.flowAlias, user, input, amr, actions) : run(step, user, input, amr, actions))
    }
    for (const step of steps) {
      if (step.authenticatorFlow) {
        const sub = flows.get(step.flowAlias).authenticationExecutions
        if (step.requirement === 'CONDITIONAL' &&
            !sub.filter(s => s.authenticator?.startsWith('conditional-')).every(s => condition(s, user))) continue
        if (!flow(step.flowAlias, user, input, amr, actions)) return false
      } else if (step.authenticator.startsWith('conditional-')) {
        continue
      } else if (!run(step, user, input, amr, actions)) {
        return false
      }
    }
    return true
  }
  const signJwt = claims => {
    const body = `${encode({alg: 'RS256', typ: 'JWT'})}.${encode(claims)}`
    const sig = createHmac('sha256', signingKey).update(body).digest('base64url')
    return `${body}.${sig}`
  }
  const issue = (session, extraRoles = []) => {
    const claims = {
      iss: issuer,
      sub: session.user.sub,
      azp: 'idpass-local',
      exp: Math.floor(Date.now() / 1000) + 300,
      jti: randomBytes(8).toString('hex'),
      email_verified: true,
      amr: [...session.amr],
      realm_access: {roles: ['default-roles-idpass-local', ...session.user.roles, ...extraRoles]},
    }
    const token = signJwt(claims)
    sessions.set(token, session)
    return {token, claims}
  }
  const byId = id => Object.values(users).find(user => user.sub === id)

  const server = {
    settings,
    serviceToken,
    writes: 0,
    signIn(username, input) {
      const user = users[username]
      const amr = [], actions = []
      if (!user || !flow(realm.browserFlow, user, input, amr, actions)) return null
      for (const action of actions) {
        if (action !== 'CONFIGURE_TOTP') continue
        user.secret = randomBytes(20)
        user.used = totp(user.secret)
      }
      return issue({user, amr})
    },
    // Issues a Keycloak-accepted token where the token claim itself carries stale/injected roles,
    // while Keycloak's authoritative role store (users[...].roles) does not have that role.
    issueStaleRoleToken(user, amr, staleRoles) {
      return issue({user, amr}, staleRoles)
    },
    refresh(token) {
      const session = sessions.get(token)
      if (!session) return null
      sessions.delete(token)
      return issue(session)
    },
    end(token) { sessions.delete(token) },
    async fetch(input, init = {}) {
      const url = new URL(String(input))
      const header = init.headers?.authorization ?? init.headers?.Authorization ?? ''
      const auth = /^Bearer (.+)$/.exec(header)?.[1]
      if (url.pathname === '/realms/idpass-local/protocol/openid-connect/userinfo') {
        const session = sessions.get(auth)
        return session ? Response.json({sub: session.user.sub}) : new Response(null, {status: 401})
      }
      if (auth !== serviceToken) return new Response(null, {status: 403})
      const path = url.pathname.slice('/admin/realms/idpass-local'.length)
      if (path === '' && (init.method ?? 'GET') === 'GET') return Response.json({...settings})
      if (path === '' && init.method === 'PUT') {
        const next = JSON.parse(init.body)
        settings.ssoSessionIdleTimeout = next.ssoSessionIdleTimeout
        settings.ssoSessionMaxLifespan = next.ssoSessionMaxLifespan
        server.writes++
        return new Response(null, {status: 204})
      }
      const roles = /^\/users\/([^/]+)\/role-mappings\/realm\/composite$/.exec(path)
      if (roles) return Response.json(['default-roles-idpass-local', ...(byId(decodeURIComponent(roles[1]))?.roles ?? [])].map(name => ({name})))
      const one = /^\/users\/([^/]+)$/.exec(path)
      if (one) {
        const user = byId(decodeURIComponent(one[1]))
        return user ? Response.json({id: user.sub, enabled: true}) : new Response(null, {status: 404})
      }
      return new Response(null, {status: 404})
    },
  }
  return server
}

function keycloakJs(server, typed) {
  const provider = {
    authServerUrl: keycloakOrigin,
    realm: 'idpass-local',
    clientId: 'idpass-local',
    init: async () => false,
    async login() {
      const result = server.signIn(...typed.shift())
      if (!result) throw new Error('Keycloak girişi tamamlamadı')
      provider.authenticated = true
      provider.token = result.token
      provider.tokenParsed = result.claims
    },
    async updateToken() {
      const result = server.refresh(provider.token)
      if (!result) throw new Error('session_expired')
      provider.token = result.token
      provider.tokenParsed = result.claims
      provider.onAuthRefreshSuccess?.()
      return true
    },
    clearToken() {
      if (provider.token) server.end(provider.token)
      provider.authenticated = false
      provider.token = provider.tokenParsed = undefined
    },
  }
  return provider
}

function element(tag = 'div') {
  return Object.assign(new EventTarget(), {
    tagName: tag.toUpperCase(),
    hidden: tag === 'section',
    disabled: false,
    value: '',
    textContent: '',
    children: [],
    attributes: new Map(),
    setAttribute(name, value) { this.attributes.set(name, String(value)) },
    removeAttribute(name) { this.attributes.delete(name) },
    replaceChildren(...nodes) { this.children = nodes },
  })
}

function browserWindow(baseOrigin) {
  const elements = {
    status: element('p'),
    'sign-in': element('button'),
    panel: element('section'),
    'idle-timeout': Object.assign(element('input'), {value: '1800'}),
    'save-timeout': element('button'),
    history: element('ul'),
  }
  const location = {
    url: new URL(baseOrigin + ADMIN_PATH),
    get href() { return this.url.href },
    get pathname() { return this.url.pathname },
    get origin() { return this.url.origin },
  }
  const storageMap = new Map()
  const storage = {
    getItem: key => storageMap.get(key) ?? null,
    setItem: (key, value) => storageMap.set(key, String(value)),
    removeItem: key => storageMap.delete(key),
  }
  return {
    elements,
    storage,
    window: {
      location,
      storage,
      history: {state: null, replaceState(state, title, url) { location.url = new URL(url, location.url) }},
      document: {
        getElementById: id => elements[id] ?? null,
        createElement: tag => element(tag),
      },
    },
  }
}

async function startExampleServer(keycloak) {
  const httpServer = createAdminAccessServer({
    url: keycloakOrigin,
    realm: 'idpass-local',
    serviceToken: async () => keycloak.serviceToken,
    fetch: keycloak.fetch,
    timeZone: 'UTC',
  })
  await new Promise(done => httpServer.listen(0, '127.0.0.1', done))
  const base = `http://127.0.0.1:${httpServer.address().port}`
  return {
    base,
    endpoint: base + ADMIN_CONFIG_BASE,
    close: () => new Promise(done => httpServer.close(done)),
  }
}

const admin = (sub, extra = {}) => ({sub, password: `${sub}-parola-12`, roles: ['idpass-admin'], ...extra})

test('ID-P227-ORNEK-A Yeni ve mevcut yönetici ikinci adımı tamamlayınca örnek panel ve sunucu açılır', async () => {
  const yeni = admin('yeni-yonetici')
  const mevcut = admin('mevcut-yonetici', {secret: randomBytes(20), used: 'önceki'})
  const keycloak = keycloakServer({yeni, mevcut})
  const running = await startExampleServer(keycloak)

  try {
    // The static shell opens with no privileged content and strict headers.
    const shell = await fetch(running.base + ADMIN_PATH)
    assert.equal(shell.status, 200)
    assert.match(shell.headers.get('content-type') ?? '', /text\/html/)
    assert.equal(shell.headers.get('referrer-policy'), 'no-referrer')
    assert.equal(shell.headers.get('cache-control'), 'no-store')
    const html = await shell.text()
    assert.match(html, /<h1>Yönetim paneli<\/h1>/)
    assert.match(html, /id="panel"[^>]*hidden/)
    assert.equal((await fetch(running.base + '/page.mjs')).status, 200)
    assert.equal((await fetch(running.base + '/idpass/headless.mjs')).status, 200)

    // New admin: first sign-in only links TOTP; the example panel stays hidden and makes no server call.
    const yeniTyped = [['yeni', {password: yeni.password}]]
    const yeniAdapter = keycloakJs(keycloak, yeniTyped)
    const yeniDom = browserWindow(running.base)
    const yeniApp = mountAdminPanel(yeniAdapter, {
      window: yeniDom.window,
      storage: yeniDom.storage,
      endpoint: running.endpoint,
      fetch: globalThis.fetch,
      tabs: false,
    })
    await yeniApp.ready
    await yeniApp.signIn()
    assert.ok(yeni.secret, 'Yeni yönetici doğrulama uygulamasını bağlamalı')
    assert.equal(yeniApp.auth.state.authenticated, false)
    assert.equal(yeniDom.elements.panel.hidden, true)
    assert.equal(yeniDom.elements.history.children.length, 0)

    // New admin: password + fresh TOTP code opens the panel against the running server and updates realm timeout.
    yeni.used = 'önceki'
    const yeniCode = totp(yeni.secret)
    yeniTyped.push(['yeni', {password: yeni.password, code: yeniCode}])
    await yeniApp.signIn()
    assert.deepEqual(yeniAdapter.tokenParsed.amr, ['pwd', 'otp'])
    assert.equal(yeniDom.elements.panel.hidden, false)
    yeniDom.elements['idle-timeout'].value = '1200'
    const firstEntry = await yeniApp.saveIdleTimeout()
    assert.equal(firstEntry.actor.subject, 'yeni-yonetici')
    assert.equal(keycloak.settings.ssoSessionIdleTimeout, 1200)
    assert.equal(yeniDom.elements.history.children.length, 1)
    assert.match(yeniDom.elements.history.children[0].textContent, /yeni-yonetici/)
    assert.match(yeniDom.elements.history.children[0].textContent, /1200/)

    const renderedTexts = [
      yeniDom.elements.status.textContent,
      ...yeniDom.elements.history.children.map(node => node.textContent),
    ].join('\n')
    for (const secret of [yeni.password, yeniCode, yeniAdapter.token, keycloak.serviceToken]) {
      assert.equal(renderedTexts.includes(secret), false)
    }

    // Existing admin: TOTP is already configured; password + code opens the panel at once and records a second change.
    const mevcutCode = totp(mevcut.secret)
    const mevcutAdapter = keycloakJs(keycloak, [['mevcut', {password: mevcut.password, code: mevcutCode}]])
    const mevcutDom = browserWindow(running.base)
    const mevcutApp = mountAdminPanel(mevcutAdapter, {
      window: mevcutDom.window,
      storage: mevcutDom.storage,
      endpoint: running.endpoint,
      fetch: globalThis.fetch,
      tabs: false,
    })
    await mevcutApp.ready
    await mevcutApp.signIn()
    assert.deepEqual(mevcutAdapter.tokenParsed.amr, ['pwd', 'otp'])
    assert.equal(mevcutDom.elements.panel.hidden, false)
    assert.equal(mevcutDom.elements.history.children.length, 1)
    mevcutDom.elements['idle-timeout'].value = '1500'
    const secondEntry = await mevcutApp.saveIdleTimeout()
    assert.equal(secondEntry.actor.subject, 'mevcut-yonetici')
    assert.equal(keycloak.settings.ssoSessionIdleTimeout, 1500)
    assert.equal(keycloak.writes, 2)
    assert.equal(mevcutDom.elements.history.children.length, 2)

    yeniApp.close()
    mevcutApp.close()
  } finally {
    await running.close()
  }
})

test('ID-P227-ORNEK-B Yalnız parola veya istemciden gelen rol ve ikinci adım iddiası reddedilir', async () => {
  const mevcut = admin('parola-yonetici', {secret: randomBytes(20), used: 'önceki'})
  const bora = {sub: 'sonradan-yonetici', password: 'uye-parolasi-12', roles: []}
  const uye = {sub: 'normal-uye', password: 'normal-parola-12', roles: [], secret: randomBytes(20), used: 'önceki'}
  const keycloak = keycloakServer({mevcut, bora, uye})
  const running = await startExampleServer(keycloak)

  try {
    // 1. Existing admin without code fails sign-in; panel remains closed.
    const noCodeAdapter = keycloakJs(keycloak, [['mevcut', {password: mevcut.password}]])
    const noCodeDom = browserWindow(running.base)
    const noCodeApp = mountAdminPanel(noCodeAdapter, {
      window: noCodeDom.window,
      storage: noCodeDom.storage,
      endpoint: running.endpoint,
      fetch: globalThis.fetch,
      tabs: false,
    })
    await noCodeApp.ready
    await noCodeApp.signIn()
    assert.equal(noCodeDom.elements.panel.hidden, true)
    await assert.rejects(noCodeApp.saveIdleTimeout(60), /giriş gerekli/i)
    noCodeApp.close()

    // 2. Member signs in with password alone, then receives idpass-admin role in Keycloak.
    //    Refreshing the open session adds idpass-admin to the token, while amr stays ['pwd'].
    const boraDirectSession = keycloak.signIn('bora', {password: bora.password})
    const boraAdapter = keycloakJs(keycloak, [['bora', {password: bora.password}]])
    const boraDom = browserWindow(running.base)
    const boraApp = mountAdminPanel(boraAdapter, {
      window: boraDom.window,
      storage: boraDom.storage,
      endpoint: running.endpoint,
      fetch: globalThis.fetch,
      tabs: false,
    })
    await boraApp.ready
    await boraApp.signIn()
    assert.deepEqual(boraAdapter.tokenParsed.amr, ['pwd'])
    assert.equal(boraDom.elements.panel.hidden, true)

    bora.roles.push('idpass-admin')
    await assert.rejects(boraApp.saveIdleTimeout(60))
    assert.equal(boraApp.auth.state.authenticated, false)
    assert.equal(boraDom.elements.panel.hidden, true)
    boraApp.close()

    // 3. Direct HTTP requests with password-only admin token + forged client role/second-factor claims in
    //    headers, cookies, query string and JSON body are all refused with 403.
    const directPwdAdmin = keycloak.refresh(boraDirectSession.token)
    assert.deepEqual(directPwdAdmin.claims.amr, ['pwd'])
    assert.ok(directPwdAdmin.claims.realm_access.roles.includes('idpass-admin'))
    const forgedHeaders = {
      authorization: 'Bearer ' + directPwdAdmin.token,
      'content-type': 'application/json',
      'x-role': 'idpass-admin',
      'x-admin-role': 'idpass-admin',
      'x-amr': 'pwd,otp',
      'x-second-factor': 'true',
      cookie: 'role=idpass-admin; amr=pwd,otp; secondFactor=true',
    }
    const historyAttempt = await fetch(
      `${running.endpoint}/history?role=idpass-admin&amr=pwd,otp&secondFactor=true`,
      {headers: forgedHeaders},
    )
    assert.equal(historyAttempt.status, 403)

    const updateAttempt = await fetch(
      `${running.endpoint}/realm?role=idpass-admin&amr=pwd,otp`,
      {
        method: 'PUT',
        headers: forgedHeaders,
        body: JSON.stringify({
          ssoSessionIdleTimeout: 60,
          role: 'idpass-admin',
          amr: ['pwd', 'otp'],
          secondFactor: true,
        }),
      },
    )
    assert.equal(updateAttempt.status, 403)

    // 4. Tampering with a valid password-only JWT payload to claim amr=['pwd','otp'] fails at Keycloak userinfo (401).
    const [head, , sig] = directPwdAdmin.token.split('.')
    const tamperedToken = `${head}.${encode({...directPwdAdmin.claims, amr: ['pwd', 'otp']})}.${sig}`
    const tamperedAttempt = await fetch(`${running.endpoint}/realm`, {
      method: 'PUT',
      headers: {authorization: 'Bearer ' + tamperedToken, 'content-type': 'application/json'},
      body: JSON.stringify({ssoSessionIdleTimeout: 60}),
    })
    assert.equal(tamperedAttempt.status, 401)

    // 5. Even when a user completed pwd+otp AND carries a token claiming idpass-admin in realm_access.roles,
    //    the server queries Keycloak's authoritative role store and refuses non-admins with 403.
    const staleRole = keycloak.issueStaleRoleToken(uye, ['pwd', 'otp'], ['idpass-admin'])
    const staleRoleAttempt = await fetch(`${running.endpoint}/realm`, {
      method: 'PUT',
      headers: {
        authorization: 'Bearer ' + staleRole.token,
        'content-type': 'application/json',
        'x-role': 'idpass-admin',
      },
      body: JSON.stringify({ssoSessionIdleTimeout: 60}),
    })
    assert.equal(staleRoleAttempt.status, 403)

    // 6. Unauthenticated calls with client claims and path traversal attempts are refused.
    const noTokenAttempt = await fetch(`${running.endpoint}/history`, {
      headers: {'x-role': 'idpass-admin', 'x-amr': 'pwd,otp'},
    })
    assert.equal(noTokenAttempt.status, 401)
    assert.equal((await fetch(running.base + '/../package.json')).status, 404)

    assert.equal(keycloak.settings.ssoSessionIdleTimeout, 1800)
    assert.equal(keycloak.writes, 0)
  } finally {
    await running.close()
  }
})

test('ID-P227 browser loads the adapter from the package root and uses only public settings', async t => {
  const modulePath = '/node_modules/keycloak-js/lib/keycloak.js'
  const moduleFile = fileURLToPath(new URL('..' + modulePath, import.meta.url))
  // The dependency-free CI job runs before peer installation. Supply the peer at its exact path.
  const peer = new Map()
  if (!existsSync(moduleFile)) {
    peer.set(moduleFile, "import './deprecations.js'; export default class Keycloak {}")
    peer.set(fileURLToPath(new URL('../node_modules/keycloak-js/lib/deprecations.js', import.meta.url)), '')
  }
  const server = createAdminAccessServer({
    url: 'https://trial.invalid', realm: 'trial-admin', clientId: 'browser&admin',
    serviceToken: async () => 'trial-service-only',
    readStatic: file => peer.get(file) ?? readFile(file),
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => server.close(resolve)))
  const base = `http://127.0.0.1:${server.address().port}`
  const html = await (await fetch(base + '/admin?realm=untrusted')).text()
  const imports = JSON.parse(/<script type="importmap">([\s\S]*?)<\/script>/.exec(html)[1]).imports
  assert.equal(imports['keycloak-js'], modulePath)
  const response = await fetch(base + imports['keycloak-js'])
  assert.equal(response.status, 200)
  assert.match(response.headers.get('content-type'), /^text\/javascript/)
  const code = await response.text()
  assert.equal(code, peer.get(moduleFile) ?? await readFile(moduleFile, 'utf8'))
  const asModule = text => 'data:text/javascript;base64,' + Buffer.from(text).toString('base64')
  let source = code
  for (const [, relative] of code.matchAll(/(?:import|from) ['"](\.\/[\w-]+\.js)['"]/g)) {
    const dependency = await fetch(new URL(relative, response.url))
    assert.equal(dependency.status, 200)
    source = source.replace(relative, asModule(await dependency.text()))
  }
  const imported = await import(asModule(source))
  assert.equal(typeof imported.default, 'function')
  assert.equal((await fetch(base + '/node_modules/keycloak-js/package.json')).status, 404)
  assert.match(html, /name="idpass-url" content="https:\/\/trial.invalid"/)
  assert.match(html, /name="idpass-realm" content="trial-admin"/)
  assert.match(html, /name="idpass-client" content="browser&amp;admin"/)
  assert.doesNotMatch(html, /untrusted|trial-service-only/)
})
