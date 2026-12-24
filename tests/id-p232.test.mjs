// ID-P232 (IP-B20): Tek uygulamadan çıkışı doğrula.
// A ve B uygulamaları aynı kişinin tarayıcı oturumuyla açılır; yalnız A oturumu kapatılır.
// Beklenen sonuç: B çalışmaya devam eder, A yeniden giriş (prompt=login) ister.
// Sınır ve hata denemesi: A eski oturumla, gecikmiş yanıtla veya B jetonuyla korunan veriyi alamaz;
// kayıt dışı çıkış adresine yönlenmez.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, ProtectedPage} from '@atonota/idpass'
import {SingleAppLogout} from '@atonota/idpass/logout'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const [clientA, clientB] = ['idpass-local', 'idpass-local-second'].map(id =>
  realm.clients.find(entry => entry.clientId === id)
)
const RS256 = {
  name: 'RSASSA-PKCS1-v1_5',
  modulusLength: 2048,
  publicExponent: new Uint8Array([1, 0, 1]),
  hash: 'SHA-256',
}

function encodeBase64Url(input) {
  return Buffer.from(input).toString('base64url')
}

// Isolated trial storage and tab broadcast bus per test run.
let channelNamespace = 0
function createBrowserContext() {
  const prefix = `id-p232-${++channelNamespace}:`
  const openedChannels = []
  const tabMessages = []
  const tabs = name => {
    const channel = new BroadcastChannel(prefix + name)
    const post = channel.postMessage.bind(channel)
    channel.postMessage = message => {
      tabMessages.push({channel: name, message})
      post(message)
    }
    openedChannels.push(channel)
    return channel
  }

  const stores = new Map()
  const storageFor = origin => {
    if (!stores.has(origin)) {
      const entries = new Map()
      stores.set(origin, {
        entries,
        getItem: key => (entries.has(key) ? entries.get(key) : null),
        setItem: (key, value) => { entries.set(key, String(value)) },
        removeItem: key => { entries.delete(key) },
      })
    }
    return stores.get(origin)
  }

  const closeAll = () => {
    for (const channel of openedChannels) {
      try { channel.close() } catch {}
    }
  }

  return {tabs, tabMessages, storageFor, closeAll}
}

// Local stand-in for Keycloak 26 with real RS256 signing keys, one browser SSO cookie and two registered clients.
// No external network request leaves this process; only synthetic trial credentials are used.
async function createTrialKeycloak() {
  const signingPair = await crypto.subtle.generateKey(RS256, true, ['sign', 'verify'])
  const authServerUrl = 'http://localhost:8080'
  const issuer = `${authServerUrl}/realms/${realm.realm}`

  let ssoSession = null
  let sessionSeq = 0
  let tokenSeq = 0
  let passwordPrompts = 0
  const providerLogouts = []
  const loginRequests = []
  const refreshGates = new Map()

  const signJwt = async payload => {
    const header = encodeBase64Url(JSON.stringify({alg: 'RS256', typ: 'JWT', kid: 'p232-rs256'}))
    const body = encodeBase64Url(JSON.stringify(payload))
    const signature = await crypto.subtle.sign(
      RS256,
      signingPair.privateKey,
      new TextEncoder().encode(`${header}.${body}`)
    )
    return `${header}.${body}.${encodeBase64Url(new Uint8Array(signature))}`
  }

  const verifySignature = async token => {
    const parts = typeof token === 'string' ? token.split('.') : []
    if (parts.length !== 3) throw new Error('Geçersiz jeton')
    const [rawHeader, rawPayload, rawSig] = parts
    const header = JSON.parse(Buffer.from(rawHeader, 'base64url').toString('utf8'))
    if (header.alg !== 'RS256' || header.kid !== 'p232-rs256') throw new Error('Geçersiz imza başlığı')
    const valid = await crypto.subtle.verify(
      RS256,
      signingPair.publicKey,
      Buffer.from(rawSig, 'base64url'),
      new TextEncoder().encode(`${rawHeader}.${rawPayload}`)
    )
    if (!valid) throw new Error('İmza doğrulanamadı')
    return JSON.parse(Buffer.from(rawPayload, 'base64url').toString('utf8'))
  }

  const issueFor = async (adapter, clientConfig) => {
    const now = Math.floor(Date.now() / 1000)
    const exp = now + 300
    const jti = `p232-tok-${++tokenSeq}`
    const accessClaims = {
      iss: issuer,
      sub: ssoSession.subject,
      aud: 'account',
      azp: clientConfig.clientId,
      typ: 'Bearer',
      sid: ssoSession.id,
      iat: now,
      exp,
      jti,
      email_verified: true,
    }
    const idClaims = {
      iss: issuer,
      sub: ssoSession.subject,
      aud: clientConfig.clientId,
      azp: clientConfig.clientId,
      typ: 'ID',
      sid: ssoSession.id,
      iat: now,
      exp,
    }
    adapter.authenticated = true
    adapter.sessionId = ssoSession.id
    adapter.token = await signJwt(accessClaims)
    adapter.idToken = await signJwt(idClaims)
    adapter.refreshToken = `refresh-${clientConfig.clientId}-${jti}`
    adapter.tokenParsed = accessClaims
    adapter.idTokenParsed = idClaims
    adapter.refreshTokenParsed = {iss: issuer, sub: ssoSession.subject, sid: ssoSession.id, exp}
  }

  // Simulates keycloak-js 26 adapter bound to this trial browser's SSO cookie.
  const createAdapter = (clientConfig, {interactive = true} = {}) => {
    const adapter = {
      authServerUrl,
      realm: realm.realm,
      clientId: clientConfig.clientId,
      authenticated: false,
      inits: [],
      logins: [],
      async init(options = {}) {
        adapter.inits.push({...options})
        assert.equal(options.redirectUri, clientConfig.redirectUris[0])
        if (options.onLoad === 'check-sso' && ssoSession) {
          await issueFor(adapter, clientConfig)
        }
        return adapter.authenticated
      },
      async login(options = {}) {
        adapter.logins.push({...options})
        loginRequests.push({clientId: clientConfig.clientId, ...options})
        assert.equal(options.redirectUri, clientConfig.redirectUris[0])
        if (!ssoSession || options.prompt === 'login') {
          if (!interactive) return
          passwordPrompts++
          ssoSession = ssoSession ?? {id: `sso-deneme-${++sessionSeq}`, subject: 'deneme-uye-232'}
        }
        await issueFor(adapter, clientConfig)
      },
      async updateToken() {
        const waitHook = refreshGates.get(clientConfig.clientId)
        if (waitHook) {
          refreshGates.delete(clientConfig.clientId)
          waitHook.entered()
          await waitHook.release
        }
        if (!adapter.authenticated || !ssoSession || adapter.sessionId !== ssoSession.id) {
          adapter.onAuthRefreshError?.()
          throw new Error('invalid_grant')
        }
        await issueFor(adapter, clientConfig)
        return true
      },
      async logout(options = {}) {
        providerLogouts.push({clientId: clientConfig.clientId, ...options})
        ssoSession = null
      },
      clearToken() {
        const held = adapter.authenticated || Boolean(adapter.token)
        adapter.authenticated = false
        adapter.sessionId = undefined
        adapter.token = undefined
        adapter.idToken = undefined
        adapter.refreshToken = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
        adapter.refreshTokenParsed = undefined
        if (held) adapter.onAuthLogout?.()
      },
    }
    return adapter
  }

  return {
    authServerUrl,
    issuer,
    createAdapter,
    verifySignature,
    get passwordPrompts() { return passwordPrompts },
    get ssoActive() { return ssoSession !== null },
    providerLogouts,
    loginRequests,
    pauseNextRefresh(clientId) {
      const entered = Promise.withResolvers()
      const release = Promise.withResolvers()
      refreshGates.set(clientId, {entered: entered.resolve, release: release.promise})
      return {entered: entered.promise, release: release.resolve}
    },
  }
}

function openApplication(kc, browser, clientConfig, {
  interactive = true,
  logoutTargets = [],
  locationHref = clientConfig.redirectUris[0],
} = {}) {
  const returnTo = clientConfig.redirectUris[0]
  const origin = new URL(returnTo).origin
  const storage = browser.storageFor(origin)
  const navigations = []
  const location = {href: locationHref}
  const adapter = kc.createAdapter(clientConfig, {interactive})
  const singleLogout = SingleAppLogout.forClient(realm, clientConfig.clientId, {
    authServerUrl: kc.authServerUrl,
    returnTo,
    logoutTargets: [returnTo, ...logoutTargets],
    navigate: url => {
      navigations.push(url)
      location.href = url
    },
    storage,
    location,
    tabs: browser.tabs,
  })
  const auth = new Idpass(adapter, {
    returnTo,
    logoutTargets,
    sharedSession: true,
    storage,
    location,
    tabs: browser.tabs,
  })
  singleLogout.bind(adapter, auth)

  // Application's own protected resource endpoint: accepts only active, unrevoked access tokens for this client.
  const readProtectedResource = async bearerToken => {
    const verified = await singleLogout.authorizeToken(bearerToken, kc.verifySignature)
    return {
      app: clientConfig.clientId,
      owner: verified.subject,
      summary: `${clientConfig.clientId}:korunan-veri`,
    }
  }

  const page = new ProtectedPage(auth, () => readProtectedResource(adapter.token))
  return {
    adapter,
    auth,
    singleLogout,
    page,
    navigations,
    storage,
    location,
    readProtectedResource,
    close() {
      page.close()
      singleLogout.close()
      auth.close()
    },
  }
}

test('ID-P232-A A ve B açıkken yalnız A oturumu kapatılınca B çalışır ve A yeniden giriş ister', async t => {
  const kc = await createTrialKeycloak()
  const browser = createBrowserContext()
  t.after(() => {
    browser.closeAll()
  })

  const appA = openApplication(kc, browser, clientA, {
    logoutTargets: ['http://localhost:5173/hosca-kal'],
  })
  const appATab2 = openApplication(kc, browser, clientA)
  const appB = openApplication(kc, browser, clientB)
  t.after(() => {
    appA.close()
    appATab2.close()
    appB.close()
  })

  // 1. Open Application A: first sign-in asks for password once, then loads protected data.
  assert.equal(await appA.page.open(), null)
  assert.equal(kc.passwordPrompts, 1)
  assert.deepEqual(await appA.page.open(), {
    app: 'idpass-local',
    owner: 'deneme-uye-232',
    summary: 'idpass-local:korunan-veri',
  })
  // Second tab of A and Application B open on the shared Keycloak session without extra password prompts.
  assert.deepEqual(await appATab2.page.open(), {
    app: 'idpass-local',
    owner: 'deneme-uye-232',
    summary: 'idpass-local:korunan-veri',
  })
  assert.deepEqual(await appB.page.open(), {
    app: 'idpass-local-second',
    owner: 'deneme-uye-232',
    summary: 'idpass-local-second:korunan-veri',
  })
  assert.equal(kc.passwordPrompts, 1)

  const seenAStates = []
  appA.auth.subscribe(state => seenAStates.push(state))
  seenAStates.length = 0

  // 2. Close ONLY Application A's session.
  const tab2Notice = new Promise(resolve => {
    const stop = appATab2.auth.subscribe(state => {
      if (state.status === 'guest') {
        stop()
        resolve()
      }
    })
  })
  const result = await appA.singleLogout.logout('http://localhost:5173/hosca-kal')
  await tab2Notice

  assert.deepEqual(result, {
    status: 'guest',
    authenticated: false,
    reason: 'signed-out',
    relogin: true,
    redirectUri: 'http://localhost:5173/hosca-kal',
  })
  assert.deepEqual(appA.navigations, ['http://localhost:5173/hosca-kal'])
  // Provider-wide logout was NEVER called; Keycloak SSO session remains alive for B.
  assert.deepEqual(kc.providerLogouts, [])
  assert.equal(kc.ssoActive, true)

  // A emitted a single signed-out transition without leaking any token or subject.
  assert.deepEqual(seenAStates, [{
    status: 'guest',
    authenticated: false,
    reason: 'signed-out',
    relogin: true,
  }])
  assert.equal(appA.page.content, null)
  assert.equal(appA.auth.identity, null)
  assert.equal(appA.adapter.token, undefined)
  assert.equal(appATab2.auth.state.status, 'guest')
  assert.equal(appATab2.page.content, null)
  assert.equal(JSON.stringify([seenAStates, [...appA.storage.entries.entries()], browser.tabMessages]).includes('deneme-uye-232'), false)

  // 3. Expected result: Application B continues working and renewing tokens at Keycloak.
  assert.deepEqual(appB.auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(appB.page.content, {
    app: 'idpass-local-second',
    owner: 'deneme-uye-232',
    summary: 'idpass-local-second:korunan-veri',
  })
  const priorBToken = appB.adapter.token
  await appB.auth.authorize()
  assert.notEqual(appB.adapter.token, priorBToken)
  assert.deepEqual(await appB.page.open(), {
    app: 'idpass-local-second',
    owner: 'deneme-uye-232',
    summary: 'idpass-local-second:korunan-veri',
  })

  // 4. Expected result: Application A requires re-login (even across a check-sso reload while B's SSO cookie is live).
  await assert.rejects(appA.auth.authorize(), {message: 'Giriş gerekli'})

  const reloadedAWaiting = openApplication(kc, browser, clientA, {interactive: false})
  t.after(() => reloadedAWaiting.close())
  await reloadedAWaiting.auth.start()
  assert.equal(reloadedAWaiting.auth.state.status, 'guest')
  assert.equal(reloadedAWaiting.auth.state.authenticated, false)
  // Opening A's protected page sends prompt='login' rather than silently reusing B's SSO session.
  assert.equal(await reloadedAWaiting.page.open(), null)
  assert.equal(reloadedAWaiting.adapter.logins.at(-1)?.prompt, 'login')
  assert.equal(reloadedAWaiting.auth.state.authenticated, false)
  assert.equal(reloadedAWaiting.page.content, null)

  // Once the person completes interactive sign-in on A (prompt='login'), A works again.
  const reloadedASignedIn = openApplication(kc, browser, clientA, {interactive: true})
  t.after(() => reloadedASignedIn.close())
  assert.equal(await reloadedASignedIn.page.open(), null)
  assert.equal(reloadedASignedIn.adapter.logins.at(-1)?.prompt, 'login')
  assert.equal(kc.passwordPrompts, 2)
  assert.deepEqual(await reloadedASignedIn.page.open(), {
    app: 'idpass-local',
    owner: 'deneme-uye-232',
    summary: 'idpass-local:korunan-veri',
  })
})

test('ID-P232-B A eski oturumla, gecikmiş yanıtla veya B jetonuyla korunan veriyi alamaz ve yabancı çıkış adresine gitmez', async t => {
  const kc = await createTrialKeycloak()
  const browser = createBrowserContext()
  t.after(() => {
    browser.closeAll()
  })

  const appA = openApplication(kc, browser, clientA)
  const appB = openApplication(kc, browser, clientB)
  t.after(() => {
    appA.close()
    appB.close()
  })

  await appA.page.open()
  await appA.page.open()
  await appB.page.open()

  const oldTicketA = appA.auth.ticket()
  const oldTokenA = appA.adapter.token
  assert.ok(oldTicketA !== undefined && typeof oldTokenA === 'string')

  // 1. Start an in-flight protected data read on A before closing A's session.
  const loadEntered = Promise.withResolvers()
  const slowGate = Promise.withResolvers()
  const latePageA = new ProtectedPage(appA.auth, async () => {
    const data = await appA.readProtectedResource(oldTokenA)
    loadEntered.resolve()
    await slowGate.promise
    return data
  })
  t.after(() => latePageA.close())
  const pendingLoad = latePageA.open()
  await loadEntered.promise

  // 2. Also start an in-flight token refresh on A at Keycloak, then close ONLY A with an untrusted redirect URL.
  const refreshPause = kc.pauseNextRefresh(clientA.clientId)
  const pendingAuthorize = assert.rejects(appA.auth.authorize(), {message: 'Yeniden giriş gerekli'})
  await refreshPause.entered

  const logoutOutcome = await appA.singleLogout.logout('https://kotu.example/cal')
  slowGate.resolve()
  refreshPause.release()

  // Untrusted logout target is refused; falls back to registered returnTo (ID-93).
  assert.equal(logoutOutcome.redirectUri, clientA.redirectUris[0])
  assert.deepEqual(appA.navigations, [clientA.redirectUris[0]])

  // Late protected page response and late token refresh from old session are both rejected/dropped.
  assert.equal(await pendingLoad, null)
  assert.equal(latePageA.content, null)
  await pendingAuthorize
  assert.equal(appA.auth.isCurrent(oldTicketA), false)
  assert.equal(appA.auth.ticket(), undefined)
  assert.equal(appA.auth.state.authenticated, false)
  assert.equal(appA.adapter.token, undefined)

  // Replaying A's pre-logout Bearer token or borrowing B's active Bearer token cannot read A's protected data,
  // even after A completes a fresh re-authentication.
  assert.equal(await appA.singleLogout.isTokenRevoked(oldTokenA), true)
  await assert.rejects(appA.readProtectedResource(oldTokenA), /Oturum kapatıldı/)
  await assert.rejects(appA.readProtectedResource(appB.adapter.token), /Geçersiz erişim belirteci/)
  await assert.rejects(appA.readProtectedResource(undefined), /Oturum kapatıldı/)

  // Other untrusted logout addresses also stay on registered returnTo, and repeated logout stays idempotent.
  for (const untrusted of [
    'http://localhost:5173/baska',
    'http://localhost:5173/?next=https://kotu.example/',
    'http://localhost:5173/#x',
    '//kotu.example/',
    'javascript:alert(1)',
    {redirectUri: 'https://kotu.example/'},
    42,
  ]) {
    const repeated = await appA.singleLogout.logout(untrusted)
    assert.equal(repeated.redirectUri, clientA.redirectUris[0])
  }

  // After A signs in again with prompt=login, A's new token works while A's pre-logout token stays revoked.
  assert.equal(await appA.page.open(), null)
  assert.equal(appA.adapter.logins.at(-1)?.prompt, 'login')
  assert.deepEqual(await appA.page.open(), {
    app: 'idpass-local',
    owner: 'deneme-uye-232',
    summary: 'idpass-local:korunan-veri',
  })
  await assert.rejects(appA.readProtectedResource(oldTokenA), /Oturum kapatıldı/)

  // Invalid logoutTargets are rejected at setup time.
  for (const badTargets of [['https://kotu.example/?x=1'], ['ftp://localhost/'], 'http://localhost:5173/x', [{}]]) {
    assert.throws(
      () => new SingleAppLogout({issuer: kc.issuer, clientId: clientA.clientId, returnTo: clientA.redirectUris[0], logoutTargets: badTargets}),
      TypeError
    )
  }

  // Meanwhile Application B's session and protected data remain live throughout.
  assert.equal(appB.auth.state.authenticated, true)
  assert.deepEqual(await appB.readProtectedResource(appB.adapter.token), {
    app: 'idpass-local-second',
    owner: 'deneme-uye-232',
    summary: 'idpass-local-second:korunan-veri',
  })
  assert.deepEqual(await appB.page.open(), {
    app: 'idpass-local-second',
    owner: 'deneme-uye-232',
    summary: 'idpass-local-second:korunan-veri',
  })
})
