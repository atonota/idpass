import assert from 'node:assert/strict'
import {createHash, createHmac} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {
  Idpass,
  SensitiveActionGuard,
  ThemeCatalog,
  VerificationLevel,
  VerificationPolicy,
} from '@atonota/idpass'
import {AccountDevices, KeycloakAccount} from '@atonota/idpass/account'
import {KeycloakDevices, RecognizedDevices} from '@atonota/idpass/devices'

const ORIGIN = 'http://localhost:8080'
const TRIAL_REALM = 'id-122'
const ISSUER = `${ORIGIN}/realms/${TRIAL_REALM}`

function totp(secret, nowMs, period = 30, digits = 6) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1000 / period)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits).padStart(digits, '0')
}

// Application-owned package and registration rules, strictly separated from Keycloak authentication.
class CompanyWorkspacePolicy {
  #registrationAllowed
  #packages = new Map()

  constructor({registrationAllowed = true, assignments = []} = {}) {
    this.#registrationAllowed = registrationAllowed
    for (const {issuer, subject, packages} of assignments) {
      this.#packages.set(`${issuer}\0${subject}`, new Set(packages))
    }
  }

  get registrationAllowed() {
    return this.#registrationAllowed
  }

  allows(identity, requiredPackage) {
    if (!identity || typeof identity.issuer !== 'string' || typeof identity.subject !== 'string') return false
    return this.#packages.get(`${identity.issuer}\0${identity.subject}`)?.has(requiredPackage) === true
  }
}

// Isolated in-memory Keycloak 26 OIDC + PKCE + Account REST API sandbox for the "id-122" trial space.
// Passwords exist only inside Keycloak as hashed verifiers; application code never holds a copy.
class Id122KeycloakTrial {
  #clock
  #clientId
  #returnTo
  #usersByEmail = new Map()
  #devicesBySubject = new Map()
  #tokens = new Map()
  #seq = 0
  #pendingPrompt = null
  redirects = []
  accountRequests = []

  constructor({clock, clientId, returnTo}) {
    this.#clock = clock
    this.#clientId = clientId
    this.#returnTo = returnTo
  }

  #hashPassword(subject, password) {
    return createHash('sha256').update(`${TRIAL_REALM}:${subject}:${password}`).digest('hex')
  }

  registerTrialUser({subject, email, password, otpSecret, devices = []}) {
    const normalizedEmail = email.toLowerCase()
    const record = {
      subject,
      email: normalizedEmail,
      passwordDigest: this.#hashPassword(subject, password),
      otpSecret: otpSecret ? Buffer.from(otpSecret, 'utf8') : null,
    }
    this.#usersByEmail.set(normalizedEmail, record)
    this.#devicesBySubject.set(
      subject,
      new Map(devices.map(device => [device.sessionId, {...device}])),
    )
    return Object.freeze({issuer: ISSUER, subject})
  }

  activeDeviceIds(subject) {
    return [...(this.#devicesBySubject.get(subject)?.values() ?? [])].map(item => item.id)
  }

  get pendingPrompt() {
    return this.#pendingPrompt?.request ?? null
  }

  completePrompt({email, password, code}) {
    assert.ok(this.#pendingPrompt, 'bekleyen Keycloak doğrulama ekranı yok')
    const current = this.#pendingPrompt
    const user = this.#usersByEmail.get(String(email).trim().toLowerCase())
    if (!user || user.passwordDigest !== this.#hashPassword(user.subject, password)) {
      throw new Error('invalid_credentials')
    }
    const amr = ['pwd']
    let acr = '1'
    const requiredLevels = current.request.requestedAcr
    const needsSecondFactor = Boolean(user.otpSecret) &&
      (code !== undefined || requiredLevels.some(level => /^\d+$/.test(level) && Number(level) >= 2))
    if (needsSecondFactor) {
      const expected = totp(user.otpSecret, this.#clock.now())
      if (code !== expected) throw new Error('invalid_otp')
      amr.push('otp')
      acr = '2'
    }
    this.#pendingPrompt = null
    current.resolve({subject: user.subject, amr, acr, authTime: Math.floor(this.#clock.now() / 1000)})
  }

  cancelPrompt(mode = 'access_denied') {
    assert.ok(this.#pendingPrompt, 'bekleyen Keycloak doğrulama ekranı yok')
    const current = this.#pendingPrompt
    this.#pendingPrompt = null
    if (mode === 'dismiss') current.resolve(null)
    else current.reject({error: mode, error_description: 'User cancelled authentication'})
  }

  createAdapter() {
    const server = this
    let activeSession = null

    const mintToken = ({subject, authTime, acr, amr}) => {
      const nowSeconds = Math.floor(server.#clock.now() / 1000)
      const exp = nowSeconds + 300
      const generation = ++server.#seq
      const rawToken = `kc-secret-token-${generation}`
      server.#tokens.set(rawToken, {subject, authTime, acr, amr: [...amr], exp, generation})
      activeSession = {subject, authTime, acr, amr: [...amr], lastSeen: nowSeconds}
      adapter.authenticated = true
      adapter.token = rawToken
      adapter.tokenParsed = {
        iss: ISSUER,
        sub: subject,
        azp: server.#clientId,
        iat: nowSeconds,
        exp,
        auth_time: authTime,
        acr,
        amr: [...amr],
        email_verified: true,
      }
      adapter.idTokenParsed = {
        iss: ISSUER,
        sub: subject,
        aud: server.#clientId,
        azp: server.#clientId,
        iat: nowSeconds,
        exp,
        auth_time: authTime,
        acr,
        amr: [...amr],
        email_verified: true,
      }
      return generation
    }

    const buildAuthUrl = options => {
      const url = new URL(`${ISSUER}/protocol/openid-connect/auth`)
      url.searchParams.set('client_id', server.#clientId)
      url.searchParams.set('redirect_uri', options.redirectUri)
      url.searchParams.set('response_type', 'code')
      url.searchParams.set('scope', options.scope ? `openid ${options.scope}` : 'openid')
      url.searchParams.set('code_challenge_method', 'S256')
      url.searchParams.set('code_challenge', `pkce-${++server.#seq}`)
      url.searchParams.set('state', `state-${server.#seq}`)
      if (options.locale) url.searchParams.set('ui_locales', options.locale)
      if (options.prompt) url.searchParams.set('prompt', options.prompt)
      if (options.maxAge !== undefined) url.searchParams.set('max_age', String(options.maxAge))
      if (options.acrValues) url.searchParams.set('acr_values', options.acrValues)
      if (options.acr) {
        url.searchParams.set('claims', JSON.stringify({id_token: {acr: options.acr}}))
      }
      return url
    }

    const adapter = {
      authServerUrl: ORIGIN,
      realm: TRIAL_REALM,
      clientId: server.#clientId,
      authenticated: false,
      async init(config) {
        assert.equal(config.flow, 'standard')
        assert.equal(config.pkceMethod, 'S256')
        assert.equal(config.redirectUri, server.#returnTo)
        return false
      },
      async createLoginUrl(options = {}) {
        return buildAuthUrl(options).href
      },
      async login(options = {}) {
        for (const forbidden of ['password', 'passcode', 'code', 'otp', 'secret', 'username']) {
          assert.equal(forbidden in options, false, `login options must never carry ${forbidden}`)
        }
        const url = buildAuthUrl(options)
        assert.equal(url.searchParams.get('redirect_uri'), server.#returnTo)
        const requestedAcr = options.acr?.values ?? (options.acrValues ? options.acrValues.split(' ') : [])
        const request = Object.freeze({
          prompt: url.searchParams.get('prompt'),
          maxAge: url.searchParams.has('max_age') ? Number(url.searchParams.get('max_age')) : undefined,
          acrValues: url.searchParams.get('acr_values'),
          claims: url.searchParams.get('claims'),
          requestedAcr: Object.freeze([...requestedAcr]),
          codeChallengeMethod: url.searchParams.get('code_challenge_method'),
        })
        server.redirects.push(request)
        const gate = Promise.withResolvers()
        server.#pendingPrompt = {request, resolve: gate.resolve, reject: gate.reject}
        const outcome = await gate.promise
        if (!outcome) return
        mintToken(outcome)
      },
      async updateToken(minValidity = 30) {
        const nowSeconds = Math.floor(server.#clock.now() / 1000)
        if (!activeSession || !adapter.authenticated) throw new Error('invalid_grant')
        if (nowSeconds - activeSession.lastSeen > 300) {
          adapter.onAuthRefreshError?.()
          throw new Error('session_expired')
        }
        if (minValidity >= 0 && adapter.tokenParsed.exp - nowSeconds > minValidity) {
          return false
        }
        // Refreshing an access token keeps the original auth_time; it never fabricates fresh authentication proof.
        mintToken({
          subject: activeSession.subject,
          authTime: activeSession.authTime,
          acr: activeSession.acr,
          amr: activeSession.amr,
        })
        return true
      },
      async logout() {
        activeSession = null
      },
      clearToken() {
        adapter.authenticated = false
        adapter.token = undefined
        adapter.tokenParsed = undefined
        adapter.idTokenParsed = undefined
      },
    }
    return adapter
  }

  fetch = async (url, init = {}) => {
    const {pathname} = new URL(url)
    const method = init.method ?? 'GET'
    const bearer = String(init.headers?.Authorization ?? '').replace(/^Bearer /, '')
    const tokenMeta = this.#tokens.get(bearer)
    const nowSeconds = Math.floor(this.#clock.now() / 1000)
    if (!tokenMeta || tokenMeta.exp <= nowSeconds) {
      this.accountRequests.push({method, pathname, status: 401})
      return new Response(null, {status: 401})
    }
    const devices = this.#devicesBySubject.get(tokenMeta.subject)
    if (method === 'GET' && pathname === `/realms/${TRIAL_REALM}/account/sessions/devices`) {
      this.accountRequests.push({
        method,
        pathname,
        status: 200,
        tokenGeneration: tokenMeta.generation,
        tokenAuthTime: tokenMeta.authTime,
      })
      const payload = [...(devices?.values() ?? [])].map(item => ({
        id: item.id,
        device: item.device,
        os: item.os,
        osVersion: item.osVersion,
        browser: item.browser,
        mobile: Boolean(item.mobile),
        current: Boolean(item.current),
        sessions: [
          {
            id: item.sessionId,
            ipAddress: '198.51.100.10',
            started: item.started ?? 1_700_000_000,
            lastAccess: item.lastAccess ?? nowSeconds,
            expires: nowSeconds + 3600,
            browser: item.browser,
            current: Boolean(item.current),
            clients: [{clientId: this.#clientId, clientName: 'idpass'}],
          },
        ],
      }))
      return Response.json(payload)
    }
    const match = pathname.match(new RegExp(`^/realms/${TRIAL_REALM}/account/sessions/([^/]+)$`))
    if (method === 'DELETE' && match) {
      const sessionId = decodeURIComponent(match[1])
      const removed = devices?.delete(sessionId) === true
      const status = removed ? 204 : 404
      this.accountRequests.push({
        method,
        pathname,
        status,
        tokenGeneration: tokenMeta.generation,
        tokenAuthTime: tokenMeta.authTime,
        tokenAcr: tokenMeta.acr,
      })
      return new Response(null, {status})
    }
    this.accountRequests.push({method, pathname, status: 404})
    return new Response(null, {status: 404})
  }
}

function openId122Space({
  clientId,
  returnTo,
  verificationPolicy,
  companyPolicy = new CompanyWorkspacePolicy(),
  authorizeDeviceAction,
} = {}) {
  let currentMs = 1_700_000_000_000
  const clock = {
    now: () => currentMs,
    advanceSeconds(seconds) { currentMs += seconds * 1000 },
  }
  const keycloak = new Id122KeycloakTrial({clock, clientId, returnTo})
  const adapter = keycloak.createAdapter()
  const auth = new Idpass(adapter, {
    returnTo,
    registration: companyPolicy.registrationAllowed,
    verificationPolicy,
    now: clock.now,
    tabs: false,
  })
  const account = new KeycloakAccount(adapter, {fetch: keycloak.fetch})
  const devices = new AccountDevices(auth, account, {
    policy: verificationPolicy,
    authorize: authorizeDeviceAction,
  })
  return {clock, keycloak, adapter, auth, account, devices, companyPolicy}
}

async function captureConsole(run) {
  const lines = []
  const methods = ['log', 'info', 'warn', 'error', 'debug']
  const saved = Object.fromEntries(methods.map(name => [name, console[name]]))
  for (const name of methods) {
    console[name] = (...args) => lines.push(args.map(String).join(' '))
  }
  try {
    await run(lines)
  } finally {
    for (const name of methods) console[name] = saved[name]
  }
}

test('id-122.test.mjs#bir: ID-122-A eski oturumla cihaz kaldırma yeni kanıt sonrası işlemi tamamlar', async () => {
  assert.equal('frappe' in globalThis, false)

  const passwordOnlyInKeycloak = 'Ayse-Gizli-Parola-122A!'
  const space = openId122Space({
    clientId: 'id-122-web-a',
    returnTo: 'https://app-a.id-122.example.test/',
    companyPolicy: new CompanyWorkspacePolicy({
      registrationAllowed: true,
      assignments: [{issuer: ISSUER, subject: 'u-id122-ayse', packages: ['kurumsal-guvenlik']}],
    }),
    authorizeDeviceAction: identity => space.companyPolicy.allows(identity, 'kurumsal-guvenlik'),
  })

  const registeredIdentity = space.keycloak.registerTrialUser({
    subject: 'u-id122-ayse',
    email: 'ayse@id-122.example.test',
    password: passwordOnlyInKeycloak,
    devices: [
      {id: 'cihaz-ana-tarayici', sessionId: 'gizli-oturum-a1', device: 'Mac', os: 'macOS', osVersion: '14', browser: 'Firefox', current: true},
      {id: 'cihaz-eski-dizustu', sessionId: 'gizli-oturum-a2', device: 'Dizüstü', os: 'Windows', osVersion: '11', browser: 'Chrome', current: false},
    ],
  })

  // Headless UI presents the same authentication state to distinct clients (e.g. light web & dark desktop views).
  const webView = space.auth.view(ThemeCatalog.DEFAULT.get('light'))
  const desktopView = space.auth.view(ThemeCatalog.DEFAULT.get('dark'))
  const deviceTransitions = []
  space.devices.subscribe(snapshot => deviceTransitions.push(snapshot.status))

  await captureConsole(async logs => {
    // 1. İlk giriş Keycloak yönlendirmesiyle yapılır
    const initialSignIn = webView.login()
    await new Promise(resolve => setImmediate(resolve))
    space.keycloak.completePrompt({email: 'ayse@id-122.example.test', password: passwordOnlyInKeycloak})
    await initialSignIn

    assert.deepEqual(space.auth.identity, registeredIdentity)
    await space.devices.load()
    assert.deepEqual(
      space.devices.state.devices.map(item => item.id),
      ['cihaz-ana-tarayici', 'cihaz-eski-dizustu'],
    )

    // 2. Oturum düzenli yenilemelerle açık kalır ancak kimlik doğrulama kanıtı (auth_time) eskir (10 dk > 5 dk maxAge)
    const initialAuthTime = Math.floor(space.clock.now() / 1000)
    space.clock.advanceSeconds(240)
    await space.auth.authorize()
    space.clock.advanceSeconds(240)
    await space.auth.authorize()
    space.clock.advanceSeconds(120)

    assert.equal(space.auth.state.authenticated, true)
    assert.equal(webView.state.authenticated, true)
    assert.equal(desktopView.state.authenticated, true)

    // 3. İşlemin doğrulama düzeyi alınır; eski oturum bu düzeyi karşılamaz
    const level = space.devices.verificationLevel()
    assert.ok(level instanceof VerificationLevel)
    assert.equal(level.maxAge, 300)
    assert.deepEqual(level.acr, ['1'])
    assert.equal(webView.verificationLevel('remove-device'), level)
    assert.equal(desktopView.isVerifiedFor('remove-device'), false)

    // 4. Eski oturumla cihaz kaldırma başlatılınca sağlayıcı doğrulaması açılır; yeni kanıt gelmeden silme yapılmaz
    const removal = space.devices.remove('cihaz-eski-dizustu')
    await new Promise(resolve => setImmediate(resolve))

    assert.equal(space.devices.state.status, 'verifying')
    assert.equal(space.auth.state.status, 'reauthenticate')
    assert.deepEqual(webView.actions, ['logout'])
    assert.deepEqual(desktopView.actions, ['logout'])

    const stepUpPrompt = space.keycloak.pendingPrompt
    assert.ok(stepUpPrompt, 'Keycloak adım yükseltme ekranı açılmalı')
    assert.equal(stepUpPrompt.prompt, 'login')
    assert.equal(stepUpPrompt.maxAge, 300)
    assert.equal(stepUpPrompt.acrValues, '1')
    assert.deepEqual(JSON.parse(stepUpPrompt.claims), {
      id_token: {acr: {values: ['1'], essential: true}},
    })
    assert.equal(stepUpPrompt.codeChallengeMethod, 'S256')
    assert.equal(
      space.keycloak.accountRequests.some(req => req.method === 'DELETE'),
      false,
      'yeni kanıt alınmadan DELETE isteği gönderilemez',
    )
    assert.deepEqual(
      space.keycloak.activeDeviceIds('u-id122-ayse'),
      ['cihaz-ana-tarayici', 'cihaz-eski-dizustu'],
    )

    // 5. Kullanıcı Keycloak ekranında kimliğini yeniler; yeni kanıt sonrası cihaz kaldırılır
    const stepUpAuthTime = Math.floor(space.clock.now() / 1000)
    space.keycloak.completePrompt({email: 'ayse@id-122.example.test', password: passwordOnlyInKeycloak})
    const finalState = await removal

    assert.equal(finalState.status, 'ready')
    assert.deepEqual(finalState.devices.map(item => item.id), ['cihaz-ana-tarayici'])
    assert.deepEqual(space.keycloak.activeDeviceIds('u-id122-ayse'), ['cihaz-ana-tarayici'])
    assert.equal(space.auth.isVerifiedFor('remove-device'), true)
    assert.deepEqual(space.auth.identity, registeredIdentity)

    const deleteCalls = space.keycloak.accountRequests.filter(req => req.method === 'DELETE')
    assert.equal(deleteCalls.length, 1)
    assert.equal(deleteCalls[0].pathname, `/realms/${TRIAL_REALM}/account/sessions/gizli-oturum-a2`)
    assert.equal(deleteCalls[0].status, 204)
    assert.ok(deleteCalls[0].tokenAuthTime > initialAuthTime)
    assert.equal(deleteCalls[0].tokenAuthTime, stepUpAuthTime)
    assert.equal(deleteCalls[0].tokenAcr, '1')
    assert.ok(deviceTransitions.includes('verifying'))
    assert.ok(deviceTransitions.includes('removing'))

    // Günlüklerde ve görünüm durumunda parola, doğrulama kodu veya oturum anahtarı yer almaz
    const serialized = JSON.stringify({
      logs,
      authState: space.auth.state,
      webModel: webView.model,
      desktopModel: desktopView.model,
      devicesState: space.devices.state,
    })
    assert.equal(serialized.includes(passwordOnlyInKeycloak), false)
    assert.equal(serialized.includes('kc-secret-token-'), false)
    assert.equal(serialized.includes('gizli-oturum-'), false)
    assert.equal(serialized.includes('198.51.100.10'), false)
  })

  webView.close()
  desktopView.close()
  space.auth.close()
})

test('id-122.test.mjs#iki: ID-122-B ek doğrulamanın iptalinde cihaz kaldırılmaz', async () => {
  for (const cancelMode of ['access_denied', 'dismiss']) {
    const passwordOnlyInKeycloak = `Mehmet-Gizli-Parola-122B-${cancelMode}!`
    const space = openId122Space({
      clientId: `id-122-web-b-${cancelMode}`,
      returnTo: `https://app-b-${cancelMode}.id-122.example.test/`,
    })

    const registeredIdentity = space.keycloak.registerTrialUser({
      subject: `u-id122-mehmet-${cancelMode}`,
      email: `mehmet.${cancelMode}@id-122.example.test`,
      password: passwordOnlyInKeycloak,
      devices: [
        {id: 'cihaz-telefon-aktif', sessionId: 'gizli-oturum-b1', device: 'Telefon', os: 'Android', osVersion: '15', browser: 'Chrome', mobile: true, current: true},
        {id: 'cihaz-tablet-hedef', sessionId: 'gizli-oturum-b2', device: 'Tablet', os: 'iPadOS', osVersion: '18', browser: 'Safari', mobile: true, current: false},
      ],
    })

    await captureConsole(async logs => {
      const signIn = space.auth.login()
      await new Promise(resolve => setImmediate(resolve))
      space.keycloak.completePrompt({
        email: `mehmet.${cancelMode}@id-122.example.test`,
        password: passwordOnlyInKeycloak,
      })
      await signIn

      await space.devices.load()
      assert.deepEqual(
        space.devices.state.devices.map(item => item.id),
        ['cihaz-telefon-aktif', 'cihaz-tablet-hedef'],
      )

      // Oturum açık tutulur ama kimlik kanıtı 10 dakika yaşlandırılır
      space.clock.advanceSeconds(240)
      await space.auth.authorize()
      space.clock.advanceSeconds(240)
      await space.auth.authorize()
      space.clock.advanceSeconds(120)
      assert.equal(space.auth.isVerifiedFor('remove-device'), false)

      const requestsBeforeCancel = space.keycloak.accountRequests.length
      const removal = space.devices.remove('cihaz-tablet-hedef')
      await new Promise(resolve => setImmediate(resolve))
      assert.ok(space.keycloak.pendingPrompt, 'ek doğrulama ekranı açılmalı')
      assert.equal(space.keycloak.pendingPrompt.prompt, 'login')

      // Kullanıcı ek doğrulamayı iptal eder
      space.keycloak.cancelPrompt(cancelMode)
      await assert.rejects(removal, {
        code: 'REAUTH_CANCELLED',
        message: 'Ek doğrulama iptal edildi',
      })

      // Cihaz kaldırılmaz, DELETE çağrısı hiç gönderilmez, mevcut açık oturum korunur ama yükseltilmiş sayılmaz
      assert.deepEqual(
        space.keycloak.activeDeviceIds(registeredIdentity.subject),
        ['cihaz-telefon-aktif', 'cihaz-tablet-hedef'],
      )
      assert.equal(space.keycloak.accountRequests.length, requestsBeforeCancel)
      assert.equal(space.keycloak.accountRequests.some(req => req.method === 'DELETE'), false)
      assert.equal(space.devices.state.status, 'ready')
      assert.deepEqual(
        space.devices.state.devices.map(item => item.id),
        ['cihaz-telefon-aktif', 'cihaz-tablet-hedef'],
      )
      assert.equal(space.auth.state.authenticated, true)
      assert.deepEqual(space.auth.identity, registeredIdentity)
      assert.equal(space.auth.isVerifiedFor('remove-device'), false)

      const serialized = JSON.stringify({logs, authState: space.auth.state, devicesState: space.devices.state})
      assert.equal(serialized.includes(passwordOnlyInKeycloak), false)
      assert.equal(serialized.includes('kc-secret-token-'), false)
      assert.equal(serialized.includes('gizli-oturum-'), false)
    })

    space.auth.close()
  }
})

test('ID-122 taze kanıt varsa gereksiz yönlendirme yapılmaz ve RecognizedDevices doğrulama korumasıyla da çalışır', async () => {
  const secretPassword = 'Taze-Oturum-Parolasi-122!'
  const space = openId122Space({
    clientId: 'id-122-fresh',
    returnTo: 'https://fresh.id-122.example.test/',
  })
  space.keycloak.registerTrialUser({
    subject: 'u-id122-fresh',
    email: 'fresh@id-122.example.test',
    password: secretPassword,
    devices: [
      {id: 'cihaz-birincil', sessionId: 'gizli-f1', device: 'Masaüstü', os: 'Linux', browser: 'Firefox', current: true},
      {id: 'cihaz-ikincil', sessionId: 'gizli-f2', device: 'Dizüstü', os: 'macOS', browser: 'Safari', current: false},
      {id: 'cihaz-ucuncul', sessionId: 'gizli-f3', device: 'Tablet', os: 'iPadOS', browser: 'Safari', current: false},
    ],
  })

  const signIn = space.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.completePrompt({email: 'fresh@id-122.example.test', password: secretPassword})
  await signIn
  assert.equal(space.keycloak.redirects.length, 1)

  // Yalnız 30 saniye geçti (30s <= 300s maxAge) -> yeni yönlendirme başlamaz
  space.clock.advanceSeconds(30)
  assert.equal(space.auth.isVerifiedFor('remove-device'), true)
  const state = await space.devices.remove('cihaz-ikincil')
  assert.equal(space.keycloak.redirects.length, 1)
  assert.deepEqual(state.devices.map(item => item.id), ['cihaz-birincil', 'cihaz-ucuncul'])

  // Kullandığımız etkin cihaz AccountDevices üzerinden kaldırılmaz; çıkış kullanılmalıdır
  await assert.rejects(space.devices.remove('cihaz-birincil'), {code: 'CURRENT_DEVICE'})

  // RecognizedDevices ({verify: true}) de eski oturumda ek doğrulama ister ve iptalde cihazı korur
  const recognized = new RecognizedDevices(
    space.auth,
    new KeycloakDevices(space.adapter, {fetch: space.keycloak.fetch}),
    {verify: true},
  )
  await recognized.load()
  space.clock.advanceSeconds(240)
  await space.auth.authorize()
  space.clock.advanceSeconds(120)

  const forgetCancelled = recognized.forget('cihaz-ucuncul')
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.cancelPrompt('access_denied')
  await assert.rejects(forgetCancelled, {code: 'REAUTH_CANCELLED'})
  assert.deepEqual(space.keycloak.activeDeviceIds('u-id122-fresh'), ['cihaz-birincil', 'cihaz-ucuncul'])

  const forgetConfirmed = recognized.forget('cihaz-ucuncul')
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.completePrompt({email: 'fresh@id-122.example.test', password: secretPassword})
  await forgetConfirmed
  assert.deepEqual(space.keycloak.activeDeviceIds('u-id122-fresh'), ['cihaz-birincil'])

  space.auth.close()
})

test('ID-122 farklı hesapla dönüş, ikinci adım yükseltme ve süresi dolmuş belirteç durumları güvenli denetlenir', async () => {
  // 1. Ek doğrulamada farklı bir kullanıcıyla giriş yapılırsa işlem reddedilir ve cihaz korunur
  const pwZeynep = 'Zeynep-Parola-122!'
  const pwCan = 'Can-Parola-122!'
  const mismatchSpace = openId122Space({
    clientId: 'id-122-mismatch',
    returnTo: 'https://mismatch.id-122.example.test/',
  })
  mismatchSpace.keycloak.registerTrialUser({
    subject: 'u-zeynep',
    email: 'zeynep@id-122.example.test',
    password: pwZeynep,
    devices: [
      {id: 'zeynep-ana', sessionId: 's-z1', device: 'Mac', current: true},
      {id: 'zeynep-tablet', sessionId: 's-z2', device: 'Tablet', current: false},
    ],
  })
  mismatchSpace.keycloak.registerTrialUser({
    subject: 'u-can',
    email: 'can@id-122.example.test',
    password: pwCan,
    devices: [{id: 'can-ana', sessionId: 's-c1', device: 'PC', current: true}],
  })

  const zeynepLogin = mismatchSpace.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  mismatchSpace.keycloak.completePrompt({email: 'zeynep@id-122.example.test', password: pwZeynep})
  await zeynepLogin
  await mismatchSpace.devices.load()
  assert.ok(mismatchSpace.devices.state.devices.length)

  mismatchSpace.clock.advanceSeconds(240)
  await mismatchSpace.auth.authorize()
  mismatchSpace.clock.advanceSeconds(120)

  const mismatchAttempt = mismatchSpace.devices.remove('zeynep-tablet')
  await new Promise(resolve => setImmediate(resolve))
  mismatchSpace.keycloak.completePrompt({email: 'can@id-122.example.test', password: pwCan})
  await assert.rejects(mismatchAttempt, {code: 'IDENTITY_MISMATCH'})
  assert.deepEqual(mismatchSpace.devices.state.devices, [])
  assert.deepEqual(mismatchSpace.keycloak.activeDeviceIds('u-zeynep'), ['zeynep-ana', 'zeynep-tablet'])
  assert.equal(mismatchSpace.keycloak.accountRequests.some(req => req.method === 'DELETE'), false)
  mismatchSpace.auth.close()

  // 2. İkinci adım (acr='2' ve amr=['pwd','otp']) gerektiren politika, OTP ile adım yükseltilince tamamlanır
  const stepUpPolicy = new VerificationPolicy({
    'remove-device': new VerificationLevel({maxAge: 180, acr: '2', amr: ['pwd', 'otp']}),
  })
  const otpSecret = 'ID122-OTP-GIZLI-ANAHTAR'
  const pwDeniz = 'Deniz-Parola-122!'
  const strictSpace = openId122Space({
    clientId: 'id-122-strict',
    returnTo: 'https://strict.id-122.example.test/',
    verificationPolicy: stepUpPolicy,
  })
  strictSpace.keycloak.registerTrialUser({
    subject: 'u-deniz',
    email: 'deniz@id-122.example.test',
    password: pwDeniz,
    otpSecret,
    devices: [
      {id: 'deniz-ana', sessionId: 's-d1', device: 'Masaüstü', current: true},
      {id: 'deniz-eski', sessionId: 's-d2', device: 'Eski Telefon', mobile: true, current: false},
    ],
  })

  const denizLogin = strictSpace.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  strictSpace.keycloak.completePrompt({email: 'deniz@id-122.example.test', password: pwDeniz})
  await denizLogin
  assert.equal(strictSpace.auth.isVerifiedFor('remove-device'), false)

  strictSpace.adapter.onTokenExpired()
  assert.equal(strictSpace.auth.state.status, 'expired')

  const otpRemoval = strictSpace.devices.remove('deniz-eski')
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(strictSpace.keycloak.pendingPrompt.acrValues, '2')
  assert.equal(strictSpace.keycloak.pendingPrompt.maxAge, 180)
  const freshOtp = totp(Buffer.from(otpSecret, 'utf8'), strictSpace.clock.now())
  strictSpace.keycloak.completePrompt({
    email: 'deniz@id-122.example.test',
    password: pwDeniz,
    code: freshOtp,
  })
  await otpRemoval
  assert.deepEqual(strictSpace.keycloak.activeDeviceIds('u-deniz'), ['deniz-ana'])
  strictSpace.auth.close()
})

test('ID-122 giriş ile uygulama paket yetkisi ayrı denetlenir, arayüz parola almaz ve keycloak.json ayarları tamdır', async () => {
  const pwEce = 'Ece-Parola-122!'
  const policy = new VerificationPolicy({
    'remove-device': {maxAge: 300, acr: '1'},
    'company-billing': {maxAge: 120, acr: '1'},
  })
  const company = new CompanyWorkspacePolicy({
    registrationAllowed: false,
    assignments: [{issuer: ISSUER, subject: 'u-ece', packages: ['temel-paket']}],
  })
  const space = openId122Space({
    clientId: 'id-122-policy',
    returnTo: 'https://policy.id-122.example.test/',
    verificationPolicy: policy,
    companyPolicy: company,
  })
  space.keycloak.registerTrialUser({
    subject: 'u-ece',
    email: 'ece@id-122.example.test',
    password: pwEce,
    devices: [{id: 'ece-ana', sessionId: 's-e1', device: 'Mac', current: true}],
  })

  await assert.rejects(space.auth.register(), {message: 'Kayıt kapalı'})

  const login = space.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.completePrompt({email: 'ece@id-122.example.test', password: pwEce})
  await login

  let executed = false
  const billingGuard = new SensitiveActionGuard(space.auth, {
    policy,
    authorize: identity => company.allows(identity, 'kurumsal-fatura'),
  })
  await assert.rejects(
    billingGuard.run('company-billing', async () => { executed = true }),
    {code: 'FORBIDDEN'},
  )
  assert.equal(executed, false)

  const view = space.auth.view('light')
  assert.throws(() => new VerificationLevel({maxAge: 60, password: 'gizli'}), TypeError)
  await assert.rejects(space.auth.verifyIdentity('remove-device', 'parola'), TypeError)
  await assert.rejects(space.auth.verifyIdentity({maxAge: 60, otp: '123456'}), TypeError)
  await assert.rejects(view.verifyIdentity({maxAge: 60, password: 'gizli'}), TypeError)
  await assert.rejects(space.devices.remove('ece-ana', {password: 'gizli'}), TypeError)
  await assert.rejects(space.devices.remove('../gecersiz'), TypeError)

  view.close()
  space.auth.close()

  const realmConfig = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
  assert.deepEqual(JSON.parse(realmConfig.attributes['acr.loa.map']), {'1': 1, '2': 2})
  const localClient = realmConfig.clients.find(item => item.clientId === 'idpass-local')
  assert.equal(localClient.directAccessGrantsEnabled, false)
  assert.equal(localClient.attributes['pkce.code.challenge.method'], 'S256')
  const mappers = new Map(localClient.protocolMappers.map(mapper => [mapper.name, mapper]))
  assert.equal(mappers.get('amr')?.protocolMapper, 'oidc-amr-mapper')
  assert.equal(mappers.get('acr')?.protocolMapper, 'oidc-acr-mapper')
  assert.equal(mappers.get('auth_time')?.protocolMapper, 'oidc-usersessionmodel-note-mapper')
  assert.equal(mappers.get('auth_time')?.config['user.session.note'], 'AUTH_TIME')
  assert.equal(mappers.get('auth_time')?.config['claim.name'], 'auth_time')
})

test('Hesap değişince önceki kullanıcıya verilen izin işlemi başlatmaz', async () => {
  const level = new VerificationLevel({maxAge: 60})
  let current = 1
  const auth = {
    identity: {subject: 'a'},
    verifyIdentity: async () => {},
    verificationLevel: () => level,
    ticket: () => current,
    isCurrent: ticket => ticket === current,
    isVerifiedFor: () => true,
  }
  let calls = 0
  const guard = new SensitiveActionGuard(auth, {authorize: async () => {
    current++
    auth.identity = {subject: 'b'}
    return true
  }})
  await assert.rejects(guard.run(level, () => { calls++ }), /Oturum değişti/)
  assert.equal(calls, 0)
  let valid = true
  auth.isVerifiedFor = () => valid
  const delayed = new SensitiveActionGuard(auth, {authorize: async () => {
    valid = false
    return true
  }})
  await assert.rejects(delayed.run(level, () => { calls++ }), {code: 'INSUFFICIENT_VERIFICATION'})
  assert.equal(calls, 0)
  auth.isVerifiedFor = () => false
  await assert.rejects(guard.run(level, () => { calls++ }), {code: 'INSUFFICIENT_VERIFICATION'})
  assert.equal(calls, 0)
})

test('Cihaz sırası değişince başka bir oturum silinmez', async () => {
  const level = new VerificationLevel({maxAge: 60})
  const auth = {
    identity: {subject: 'u'},
    subscribe() {},
    authorize: async () => {},
    verifyIdentity: async () => {},
    verificationLevel: () => level,
    ticket: () => 1,
    isCurrent: ticket => ticket === 1,
    isVerifiedFor: () => true,
  }
  let target = 'a'
  const removed = []
  const list = new AccountDevices(auth, {
    devices: async () => [{id: 'device-1', sessions: [target]}],
    removeDevice: async id => removed.push(id),
  })
  await list.load()
  target = 'b'
  await assert.rejects(list.remove('device-1'), {code: 'DEVICE_NOT_FOUND'})
  assert.deepEqual(removed, [])
})
