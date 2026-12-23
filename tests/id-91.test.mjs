import assert from 'node:assert/strict'
import {createHash, createHmac} from 'node:crypto'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, RiskPolicy, SensitiveActionGuard} from '@atonota/idpass'

// ID-91: a high risk session must prove its identity again before a sensitive operation.
// Keycloak decides the risk. It copies the admin-only "idp_risk" user attribute into the token.
const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const ORIGIN = 'http://localhost:8080'
const TRIAL_REALM = 'id-91'
const ISSUER = `${ORIGIN}/realms/${TRIAL_REALM}`
const riskMapper = realm.clients.find(client => client.clientId === 'idpass-local').protocolMappers.find(mapper => mapper.name === 'risk')

function totp(secret, nowMs) {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(nowMs / 1000 / 30)))
  const mac = createHmac('sha1', secret).update(counter).digest()
  const offset = mac[mac.length - 1] & 15
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1e6).padStart(6, '0')
}

// Stands in for Keycloak 26 in its own trial realm. Each test opens a new one, so the cases share nothing.
// The password digest stays inside this stand-in. The app never receives it.
class Id91Keycloak {
  #users = new Map()
  #clock
  #clientId
  #pending = null
  #seq = 0
  #session = null
  prompts = []

  constructor(clock, clientId) {
    this.#clock = clock
    this.#clientId = clientId
  }

  #digest(subject, password) { return createHash('sha256').update(subject + ':' + password).digest('hex') }

  // risk is an admin-only user attribute. Only Keycloak puts it into the token.
  addUser({subject, email, password, otpSecret, risk}) {
    this.#users.set(email, {subject, digest: this.#digest(subject, password), otpSecret, attributes: risk ? {idp_risk: risk} : {}})
  }

  get prompt() { return this.#pending?.request ?? null }

  finishPrompt({email, password, code}) {
    const pending = this.#pending
    assert.ok(pending, 'Keycloak doğrulama ekranı açık değil')
    const user = this.#users.get(email)
    if (!user || user.digest !== this.#digest(user.subject, password)) throw new Error('invalid_credentials')
    const amr = ['pwd']
    if (code !== undefined) {
      if (!user.otpSecret || code !== totp(user.otpSecret, this.#clock.now())) throw new Error('invalid_otp')
      amr.push('otp')
    }
    this.#pending = null
    pending.resolve({user, amr, acr: amr.includes('otp') ? '2' : '1', authTime: Math.floor(this.#clock.now() / 1000)})
  }

  adapter({stripRiskFromAccessToken = false} = {}) {
    const server = this
    // Same claims the "risk" protocol mapper of keycloak.json adds.
    const mapped = user => {
      const value = user.attributes[riskMapper.config['user.attribute']]
      return value === undefined ? {} : {[riskMapper.config['claim.name']]: value}
    }
    const mint = ({user, amr, acr, authTime}) => {
      const now = Math.floor(server.#clock.now() / 1000)
      const common = {iss: ISSUER, sub: user.subject, azp: server.#clientId, iat: now, exp: now + 300, auth_time: authTime, acr, amr: [...amr], email_verified: true}
      server.#session = {user, amr, acr, authTime}
      client.authenticated = true
      client.token = 'kc-secret-token-' + ++server.#seq
      const access = {...common, ...mapped(user)}
      // A tampered client may drop the claim from one token. The other token still carries it.
      if (stripRiskFromAccessToken) delete access.idp_risk
      client.tokenParsed = access
      client.idTokenParsed = {...common, aud: server.#clientId, ...mapped(user)}
    }
    const client = {
      authServerUrl: ORIGIN,
      realm: TRIAL_REALM,
      clientId: server.#clientId,
      authenticated: false,
      async init() { return false },
      async createLoginUrl() { return ISSUER + '/protocol/openid-connect/auth' },
      async login(options = {}) {
        for (const field of ['password', 'code', 'otp', 'username', 'risk']) {
          assert.equal(field in options, false, 'giriş seçenekleri ' + field + ' taşımaz')
        }
        const request = Object.freeze({prompt: options.prompt, maxAge: options.maxAge, acrValues: options.acrValues})
        server.prompts.push(request)
        const gate = Promise.withResolvers()
        server.#pending = {request, resolve: gate.resolve}
        mint(await gate.promise)
      },
      async updateToken() {
        if (!server.#session) throw new Error('invalid_grant')
        const now = Math.floor(server.#clock.now() / 1000)
        if (client.tokenParsed.exp - now > 30) return false
        mint(server.#session)
        return true
      },
      async logout() { server.#session = null },
      clearToken() {
        client.authenticated = false
        client.token = client.tokenParsed = client.idTokenParsed = undefined
      },
    }
    return client
  }
}

// One trial space per case. remove-device needs a sign-in in the last 5 minutes.
// A high risk session needs a sign-in in the last minute with the authenticator app code (acr 2).
function openSpace({clientId, adapterOptions} = {}) {
  let ms = Date.UTC(2026, 11, 23, 9, 0)
  const clock = {now: () => ms, advance: seconds => { ms += seconds * 1000 }}
  const keycloak = new Id91Keycloak(clock, clientId)
  const client = keycloak.adapter(adapterOptions)
  const auth = new Idpass(client, {
    returnTo: 'https://' + clientId + '.example.test/',
    now: clock.now,
    tabs: false,
    riskPolicy: new RiskPolicy({high: {maxAge: 60, acr: '2'}}),
  })
  // App permission is separate from sign-in. Here only the listed account may remove devices.
  const permitted = new Set()
  const guard = new SensitiveActionGuard(auth, {authorize: identity => permitted.has(identity.subject)})
  const removed = []
  const removeDevice = deviceId => guard.run('remove-device', ({identity}) => {
    removed.push({deviceId, subject: identity.subject})
    return 'kaldırıldı'
  })
  return {clock, client, keycloak, auth, permitted, removed, removeDevice}
}

async function signIn(space, credentials) {
  const login = space.auth.login()
  await new Promise(resolve => setImmediate(resolve))
  space.keycloak.finishPrompt(credentials)
  await login
}

const tick = () => new Promise(resolve => setImmediate(resolve))

async function quietConsole(run) {
  const lines = []
  const names = ['log', 'info', 'warn', 'error', 'debug']
  const saved = Object.fromEntries(names.map(name => [name, console[name]]))
  for (const name of names) console[name] = (...args) => lines.push(args.map(String).join(' '))
  try { await run(lines) } finally { for (const name of names) console[name] = saved[name] }
}

test('id-91.test.mjs#bir: ID-91-A yüksek riskli deneme oturumunda işlem ek doğrulama bitene kadar durur', async () => {
  assert.equal('frappe' in globalThis, false)
  const password = 'Deniz-Gizli-91A!'
  const otpSecret = Buffer.from('id-91-a-uygulama-kodu')
  const space = openSpace({clientId: 'id-91-a'})
  space.keycloak.addUser({subject: 'u-91-deniz', email: 'deniz@id-91.example.test', password, otpSecret, risk: 'high'})
  space.permitted.add('u-91-deniz')

  await quietConsole(async logs => {
    await signIn(space, {email: 'deniz@id-91.example.test', password})
    space.clock.advance(90)

    // The sign-in is 90 seconds old. That meets the normal 5 minute rule, but Keycloak marked the session as high risk.
    assert.equal(space.auth.risk, 'high')
    assert.equal(space.auth.verificationLevel('remove-device').maxAge, 300)
    assert.equal(space.auth.isVerifiedFor('remove-device'), false)

    // The operation starts. Keycloak asks for a new sign-in at the high risk level. Nothing is removed yet.
    const first = space.removeDevice('cihaz-eski')
    await tick()
    assert.deepEqual(space.keycloak.prompt, {prompt: 'login', maxAge: 60, acrValues: '2'})
    assert.equal(space.auth.state.status, 'reauthenticate')
    assert.deepEqual(space.removed, [])

    // A password alone does not reach the high risk level. The operation stays stopped.
    space.keycloak.finishPrompt({email: 'deniz@id-91.example.test', password})
    await assert.rejects(first, {code: 'INSUFFICIENT_VERIFICATION'})
    assert.deepEqual(space.removed, [])

    // With the password and the authenticator app code the extra verification is complete. The operation runs once.
    const second = space.removeDevice('cihaz-eski')
    await tick()
    assert.deepEqual(space.keycloak.prompt, {prompt: 'login', maxAge: 60, acrValues: '2'})
    assert.deepEqual(space.removed, [])
    space.keycloak.finishPrompt({email: 'deniz@id-91.example.test', password, code: totp(otpSecret, space.clock.now())})
    assert.equal(await second, 'kaldırıldı')
    assert.deepEqual(space.removed, [{deviceId: 'cihaz-eski', subject: 'u-91-deniz'}])
    assert.equal(space.auth.isVerifiedFor('remove-device'), true)

    // The new proof is fresh for one minute. After that a high risk session must verify again.
    space.clock.advance(61)
    assert.equal(space.auth.isVerifiedFor('remove-device'), false)

    const seen = JSON.stringify({logs, state: space.auth.state, prompts: space.keycloak.prompts})
    assert.equal(seen.includes(password), false)
    assert.equal(seen.includes('kc-secret-token-'), false)
  })
})

test('id-91.test.mjs#iki: ID-91-B istemci tarafından düşük gösterilen risk zorunlu adımı atlatmaz', async () => {
  const password = 'Ege-Gizli-91B!'
  const otpSecret = Buffer.from('id-91-b-uygulama-kodu')
  // The client drops the claim from the access token. The ID token from Keycloak still says high.
  const space = openSpace({clientId: 'id-91-b', adapterOptions: {stripRiskFromAccessToken: true}})
  space.keycloak.addUser({subject: 'u-91-ege', email: 'ege@id-91.example.test', password, otpSecret, risk: 'high'})
  space.permitted.add('u-91-ege')

  await signIn(space, {email: 'ege@id-91.example.test', password})
  space.clock.advance(90)
  assert.equal(space.auth.risk, 'high')

  // A client cannot change a verified decision by editing both parsed token objects.
  for (const risk of [undefined, 'low']) {
    for (const claims of [space.client.tokenParsed, space.client.idTokenParsed]) {
      if (risk === undefined) delete claims.idp_risk
      else claims.idp_risk = risk
    }
    assert.equal(space.auth.risk, 'high')
    assert.equal(space.auth.isVerifiedFor('remove-device'), false)
  }

  // The client says "low risk" in the request. The risk value is ignored and Keycloak still asks for the high level.
  const claimed = space.auth.verifyIdentity({maxAge: 300, acr: '1', risk: 'low'})
  await tick()
  assert.deepEqual(space.keycloak.prompt, {prompt: 'login', maxAge: 60, acrValues: '2'})
  space.keycloak.finishPrompt({email: 'ege@id-91.example.test', password})
  await assert.rejects(claimed, {code: 'INSUFFICIENT_VERIFICATION'})

  // The guarded operation takes no risk argument. A second argument is refused before anything runs.
  await assert.rejects(SensitiveActionGuard.prototype.run.call(
    new SensitiveActionGuard(space.auth), 'remove-device', () => space.removed.push('atlandı'), {risk: 'low'},
  ), TypeError)
  assert.deepEqual(space.removed, [])

  // A risk policy cannot be built from client input that hides a credential.
  assert.throws(() => new RiskPolicy({high: {maxAge: 60}, password: 'x'}), TypeError)
  // An unknown or unreadable value counts as high risk.
  const policy = new RiskPolicy()
  assert.equal(policy.riskOf({idp_risk: 'low'}, {idp_risk: 'high'}), 'high')
  assert.equal(policy.riskOf({idp_risk: 'bilinmiyor'}), 'high')
  assert.equal(policy.riskOf({idp_risk: ['low']}), 'high')
  assert.equal(policy.riskOf({idp_risk: 'normal'}), 'high')
  assert.equal(policy.riskOf({}, {}), 'low')
  // The high level never weakens the operation's own level.
  const strict = new RiskPolicy({high: {maxAge: 60, acr: '2'}})
  const merged = strict.levelFor({maxAge: 30, acr: '3', amr: ['pwd']}, 'high')
  assert.deepEqual([merged.maxAge, [...merged.acr], [...merged.amr]], [30, ['3'], ['pwd']])
  assert.throws(() => strict.levelFor({acr: 'gold'}, 'high'), {code: 'INSUFFICIENT_VERIFICATION'})
  // Keycloak cannot be asked for an amr rule, so a high risk user could never finish it.
  assert.throws(() => new RiskPolicy({high: {amr: ['otp']}}), TypeError)

  // The step is not skipped. The operation runs only after the code proves the high level.
  const run = space.removeDevice('cihaz-b')
  await tick()
  assert.deepEqual(space.removed, [])
  space.keycloak.finishPrompt({email: 'ege@id-91.example.test', password, code: totp(otpSecret, space.clock.now())})
  assert.equal(await run, 'kaldırıldı')
  assert.deepEqual(space.removed, [{deviceId: 'cihaz-b', subject: 'u-91-ege'}])
})

test('id-91.test.mjs#uc: düşük riskli oturumda taze giriş ek ekran açmadan işlemi yapar', async () => {
  const password = 'Ada-Gizli-91C!'
  const space = openSpace({clientId: 'id-91-c'})
  space.keycloak.addUser({subject: 'u-91-ada', email: 'ada@id-91.example.test', password, risk: 'low'})
  space.permitted.add('u-91-ada')

  await signIn(space, {email: 'ada@id-91.example.test', password})
  space.clock.advance(90)
  assert.equal(space.auth.risk, 'low')
  assert.equal(await space.removeDevice('cihaz-c'), 'kaldırıldı')
  assert.equal(space.keycloak.prompts.length, 1)

  // Sign-in and app permission stay separate. A verified account without app permission is refused.
  space.permitted.delete('u-91-ada')
  await assert.rejects(space.removeDevice('cihaz-d'), {code: 'FORBIDDEN'})
  assert.deepEqual(space.removed, [{deviceId: 'cihaz-c', subject: 'u-91-ada'}])
})

test('oturum yenilenirken artan risk ek doğrulama gerektirir', async () => {
  const space = openSpace({clientId: 'id-91-refresh'})
  const credentials = {email: 'user@example.test', password: 'trial-session'}
  space.keycloak.addUser({...credentials, subject: 'test-subject', risk: 'low'})
  await signIn(space, credentials)
  const authorize = space.auth.authorize.bind(space.auth)
  space.auth.authorize = async () => {
    const state = await authorize()
    space.client.tokenParsed.idp_risk = 'high'
    return state
  }
  await assert.rejects(space.auth.verifyIdentity(), {code: 'AUTH_REQUIRED'})
  assert.equal(space.auth.isVerifiedFor(), false)
  space.auth.close()
})
