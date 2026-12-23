import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {ErrorLog, Idpass, ProtectedPage, sanitizeUrl} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const baseRealm = Object.freeze(JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8')))
const origin = 'http://localhost:8080'

// Dedicated in-memory "id-118" realm workspace derived from keycloak.json without touching live config.
class Id118Workspace {
  realmConfig
  returnTo
  clientId
  sinkEntries = []
  errorLog

  constructor(sinkOptions) {
    const [client] = baseRealm.clients
    this.realmConfig = Object.freeze({
      ...baseRealm,
      realm: 'id-118',
      clients: Object.freeze([Object.freeze({...client, attributes: Object.freeze({...client.attributes})})]),
    })
    this.clientId = client.clientId
    this.returnTo = client.redirectUris[0]
    this.errorLog = new ErrorLog(entry => this.sinkEntries.push(entry), sinkOptions)
  }

  adapter(overrides = {}) {
    assert.equal(this.realmConfig.clients[0].directAccessGrantsEnabled, false)
    assert.equal(this.realmConfig.clients[0].implicitFlowEnabled, false)
    assert.equal(this.realmConfig.clients[0].attributes['pkce.code.challenge.method'], 'S256')
    const client = {
      authServerUrl: origin,
      realm: this.realmConfig.realm,
      clientId: this.clientId,
      authenticated: false,
      init: async () => false,
      login: async () => {},
      register: async () => {},
      logout: async () => {},
      updateToken: async () => true,
      clearToken() {
        client.authenticated = false
        client.token = client.refreshToken = client.idToken = undefined
        client.tokenParsed = client.idTokenParsed = undefined
      },
      ...overrides,
    }
    return client
  }

  createClient(overrides = {}, settings = {}) {
    const adapter = this.adapter(overrides)
    const auth = new Idpass(adapter, {
      returnTo: this.returnTo,
      errorLog: this.errorLog,
      ...settings,
    })
    return {adapter, auth, errorLog: this.errorLog, sinkEntries: this.sinkEntries}
  }
}

test('ID-118-A örnek hata ve işlem kimliği ile hata kodu izlenebilir kalır', async () => {
  const workspace = new Id118Workspace()
  const txId = 'tx-id-118-a-001'
  const secrets = [
    'GizliParola!118',
    'access-jeton-118',
    'refresh-jeton-118',
    'id-jeton-118',
    'istemci-sirri-118',
    'pkce-verifier-118',
    'oturum-durumu-118',
  ]

  const {auth, errorLog, sinkEntries} = workspace.createClient({
    async login() {
      const failure = new Error(`Provider failure: password=${secrets[0]} bearer=${secrets[1]}`)
      Object.assign(failure, {
        error: 'temporarily_unavailable',
        error_description: `Token=${secrets[1]} session=${secrets[6]}`,
        transactionId: txId,
        status: 503,
        url: `${origin}/realms/id-118/protocol/openid-connect/token`,
        password: secrets[0],
        access_token: secrets[1],
        refresh_token: secrets[2],
        id_token: secrets[3],
        client_secret: secrets[4],
        code_verifier: secrets[5],
        session_state: secrets[6],
        headers: {authorization: `Bearer ${secrets[1]}`},
      })
      throw failure
    },
  })

  const seenStates = []
  auth.subscribe(state => seenStates.push(state))

  await assert.rejects(auth.login(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.deepEqual(auth.state, {status: 'error', authenticated: false})
  for (const state of seenStates) {
    assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
  }

  assert.equal(errorLog.entries.length, 1)
  assert.deepEqual(sinkEntries, errorLog.entries)

  const [entry] = errorLog.entries
  assert.equal(Object.isFrozen(entry), true)
  assert.deepEqual(entry, {
    action: 'login',
    code: 'temporarily_unavailable',
    transactionId: txId,
    status: 503,
    url: `${origin}/realms/id-118/protocol/openid-connect/token`,
    realm: 'id-118',
    clientId: 'idpass-local',
  })

  for (const key of Object.keys(entry)) {
    assert.equal(ErrorLog.ALLOWED_FIELDS.includes(key), true, `unexpected field: ${key}`)
  }
  const serialized = JSON.stringify(errorLog.entries)
  for (const secret of secrets) {
    assert.equal(serialized.includes(secret), false, `leaked secret: ${secret}`)
  }
  assert.equal(JSON.stringify(seenStates).includes(txId), false)
  assert.equal(JSON.stringify(seenStates).includes('temporarily_unavailable'), false)
})

test('ID-118-B gizli kod içeren adreste kod günlükte görünmez', async () => {
  const workspace = new Id118Workspace()
  assert.equal(workspace.errorLog.entries.length, 0)

  const authCode = 'gizli-dogrulama-kodu-118-b'
  const stateValue = 'oauth-state-118-b'
  const sessionValue = 'session-state-118-b'
  const fragmentToken = 'gizli-fragment-anahtari-118-b'
  const urlSecretPass = 'url-ici-gizli-parola-118-b'
  const jsessionSecret = 'gizli-jsession-118-b'
  const callbackAddress =
    `http://kullanici:${urlSecretPass}@localhost:5173/auth/callback;jsessionid=${jsessionSecret}` +
    `?code=${authCode}&state=${stateValue}&session_state=${sessionValue}#access_token=${fragmentToken}&code=${authCode}`

  const {adapter, auth, errorLog} = workspace.createClient({
    async init() {
      adapter.onAuthError?.({
        error: 'invalid_grant',
        error_description: `Code not valid at ${callbackAddress}`,
        code: authCode,
        state: stateValue,
        session_state: sessionValue,
        requestId: 'req-id-118-b-002',
        status: 400,
        url: callbackAddress,
      })
      const exchangeError = new Error(`Code exchange failed for ${callbackAddress}`)
      exchangeError.url = callbackAddress
      throw exchangeError
    },
  })

  await assert.rejects(auth.start(), {message: 'Kimlik hizmeti başlatılamadı'})
  assert.deepEqual(auth.state, {status: 'error', authenticated: false})

  // Isolated from ID-118-A and deduplicated across onAuthError + init rejection.
  assert.equal(errorLog.entries.length, 1)
  const [entry] = errorLog.entries
  assert.deepEqual(entry, {
    action: 'start',
    code: 'invalid_grant',
    transactionId: 'req-id-118-b-002',
    status: 400,
    url: 'http://localhost:5173/auth/callback',
    realm: 'id-118',
    clientId: 'idpass-local',
  })

  const serialized = JSON.stringify(errorLog.entries)
  for (const forbidden of [
    authCode,
    stateValue,
    sessionValue,
    fragmentToken,
    urlSecretPass,
    jsessionSecret,
    'tx-id-118-a-001',
    '?',
    '#',
    'code=',
  ]) {
    assert.equal(serialized.includes(forbidden), false, `log must not contain "${forbidden}"`)
  }
})

test('Parola sıfırlama, oturum yenileme, korunan sayfa ve Frappe giriş noktaları da sorguyu ve sırları ayıklar', async () => {
  const resetWorkspace = new Id118Workspace()
  const resetKey = 'gizli-sifirlama-anahtari-118'
  const pkceChallenge = 'gizli-pkce-challenge-118'
  const resetClient = resetWorkspace.createClient(
    {
      createLoginUrl: async options =>
        `${origin}/realms/id-118/protocol/openid-connect/auth?client_id=idpass-local` +
        `&redirect_uri=${encodeURIComponent(options.redirectUri)}&code_challenge=${pkceChallenge}&key=${resetKey}`,
    },
    {
      navigate: async target => {
        const navError = new Error(`Navigation blocked: ${target}`)
        navError.errorCode = 'ERR_NAVIGATION'
        navError.correlationId = 'corr-118-reset'
        throw navError
      },
    }
  )

  await assert.rejects(resetClient.auth.resetPassword(), {message: 'Kimlik işlemi tamamlanamadı'})
  assert.deepEqual(resetWorkspace.errorLog.entries, [{
    action: 'resetPassword',
    code: 'ERR_NAVIGATION',
    transactionId: 'corr-118-reset',
    url: `${origin}/realms/id-118/protocol/openid-connect/forgot-credentials`,
    realm: 'id-118',
    clientId: 'idpass-local',
  }])
  assert.equal(JSON.stringify(resetWorkspace.errorLog.entries).includes(resetKey), false)
  assert.equal(JSON.stringify(resetWorkspace.errorLog.entries).includes(pkceChallenge), false)

  const pageWorkspace = new Id118Workspace()
  const refreshSecret = 'refresh-token-gizli-118'
  const exp = Math.floor(Date.now() / 1000) + 300
  const pageAdapter = pageWorkspace.adapter({
    async init() {
      pageAdapter.authenticated = true
      pageAdapter.token = 'access-token-gizli-118'
      pageAdapter.tokenParsed = {
        iss: `${origin}/realms/id-118`,
        sub: 'user-118',
        azp: 'idpass-local',
        exp,
        email_verified: true,
      }
      return true
    },
    async updateToken() {
      pageAdapter.onAuthRefreshError?.({
        error: 'expired_code',
        traceId: 'trace-118-refresh',
        refresh_token: refreshSecret,
        requestUrl: `${origin}/realms/id-118/protocol/openid-connect/token?refresh_token=${refreshSecret}`,
      })
      throw new Error(`invalid_grant ${refreshSecret}`)
    },
  })
  const frappeAuth = fromFrappe(
    pageAdapter,
    {lang: 'tr_TR', user: 'Administrator', api_secret: 'frappe-gizli-118'},
    {returnTo: pageWorkspace.returnTo, errorLog: pageWorkspace.errorLog}
  )
  const page = new ProtectedPage(frappeAuth, async () => 'Gizli sayfa')

  await assert.rejects(page.open(), {message: 'Yeniden giriş gerekli'})
  assert.deepEqual(frappeAuth.state, {status: 'expired', authenticated: false})
  assert.deepEqual(pageWorkspace.errorLog.entries, [{
    action: 'authorize',
    code: 'expired_code',
    transactionId: 'trace-118-refresh',
    url: `${origin}/realms/id-118/protocol/openid-connect/token`,
    realm: 'id-118',
    clientId: 'idpass-local',
  }])
  const pageSerialized = JSON.stringify(pageWorkspace.errorLog.entries)
  assert.equal(pageSerialized.includes(refreshSecret), false)
  assert.equal(pageSerialized.includes('access-token-gizli-118'), false)
  assert.equal(pageSerialized.includes('frappe-gizli-118'), false)
})

test('Bozuk veya sızdırma amaçlı alan biçimleri reddedilir ve günlük sınırı korunur', async () => {
  assert.equal(sanitizeUrl('https://user:secret@id.example.test/realms/id-118/auth;sid=123?code=abc#tok=xyz'), 'https://id.example.test/realms/id-118/auth')
  assert.equal(sanitizeUrl('/callback;jsessionid=secret?code=gizli#access_token=jeton'), '/callback')
  assert.equal(sanitizeUrl('javascript:alert("gizli-kod")'), undefined)
  assert.equal(sanitizeUrl('not a url ?code=gizli'), undefined)

  // OAuth callback payload without an error field must never mistake authorization `code` for an error code.
  const callbackSanitized = ErrorLog.sanitize(
    {code: 'yetkilendirme_kodu_118', state: 'st-1', url: new URL('http://localhost:5173/?code=yetkilendirme_kodu_118')},
    {action: 'start', realm: 'id-118', clientId: 'idpass-local'}
  )
  assert.equal(callbackSanitized.code, 'unknown_error')
  assert.equal(callbackSanitized.url, 'http://localhost:5173/')
  assert.equal(JSON.stringify(callbackSanitized).includes('yetkilendirme_kodu_118'), false)

  // JWTs, UUIDs, and URLs injected into code or transactionId fields are rejected.
  const jwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyIn0.imza'
  const uuid = '550e8400-e29b-41d4-a716-446655440000'
  const injected = ErrorLog.sanitize(
    {
      error: jwt,
      code: uuid,
      transactionId: 'http://localhost:5173/?code=gizli',
      status: 9999,
      extraSecret: 'gizli-deger',
    },
    {action: 'unknown_action'}
  )
  assert.deepEqual(injected, {action: 'auth', code: 'unknown_error'})

  // Bounded capacity and resilience against throwing error getters or throwing log sinks.
  const bounded = new Id118Workspace({maxEntries: 2})
  for (const id of ['tx-1', 'tx-2', 'tx-3']) {
    const {auth} = bounded.createClient({
      async logout() {
        const hostile = {
          error: 'server_error',
          transactionId: id,
          url: `http://localhost:8080/realms/id-118/protocol/openid-connect/logout?id_token_hint=gizli-${id}`,
          get password() { throw new Error('getter must never be called') },
        }
        throw hostile
      },
    })
    await assert.rejects(auth.logout(), {message: 'Kimlik işlemi tamamlanamadı'})
  }
  assert.deepEqual(bounded.errorLog.entries.map(item => item.transactionId), ['tx-2', 'tx-3'])
  assert.equal(JSON.stringify(bounded.errorLog.entries).includes('id_token_hint'), false)

  assert.throws(() => new ErrorLog('invalid'), TypeError)
  assert.throws(() => new ErrorLog(undefined, {maxEntries: 0}), RangeError)
  assert.throws(() => new Idpass({init: async () => false}, {returnTo: 'http://localhost:5173/', errorLog: 42}), TypeError)
})
