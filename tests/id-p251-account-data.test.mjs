// ID-P251 example: the account data page exports the owner's data, takes a deletion back and opens a second one.
// Everything runs against an isolated in-memory Keycloak 26 stand-in with two trial accounts.
// No request leaves the process. This checks the example wiring only. It is not acceptance on a live server.
import assert from 'node:assert/strict'
import test from 'node:test'
import {ApprovedAccountDeletion, KeycloakDeletionAccounts} from '@atonota/idpass/deletion'
import {createAccountData} from '../examples/account-data/page.mjs'

const ORIGIN = 'http://localhost:8080'
const REALM = 'p251-ornek'
const ISSUER = `${ORIGIN}/realms/${REALM}`
const AUDIENCE = 'idpass-account'
const ADMIN_TOKEN = 'p251-ornek-admin'
const START = Date.parse('2026-12-24T09:00:00.000Z')
const MINUTE = 60_000
const WINDOW = 14 * 24 * 60 * MINUTE
const AYSE = '11111111-0251-4111-8111-00000000000a'
const BORA = '22222222-0251-4222-8222-00000000000b'
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const DELETION = [REQUESTED, VERIFIED, CANCEL_BEFORE, 'idpassDeletionHold']

// One holder per {issuer, subject} at a time. Stands in for the server's shared account lock.
class TrialLocks {
  #tails = new Map()
  #held = new Set()

  isHeld(subject) { return this.#held.has(`${ISSUER}\n${subject}`) }

  withAccountLock = async (key, work) => {
    const id = `${key.issuer}\n${key.subject}`
    const before = this.#tails.get(id) ?? Promise.resolve()
    let release
    this.#tails.set(id, new Promise(resolve => { release = resolve }))
    await before
    this.#held.add(id)
    try {
      return await work({signal: new AbortController().signal})
    } finally {
      this.#held.delete(id)
      release()
    }
  }
}

// In-memory Keycloak 26 realm: Account REST API for the owner, Admin REST user endpoints for the job.
class TrialKeycloak {
  #users = new Map()
  #tokens = new Map()
  #seq = 0
  requests = []
  now = START
  tamperProfile = null

  constructor(locks) { this.locks = locks }

  add(id, {username, email, firstName, password}) {
    this.#users.set(id, {
      id, username, email, emailVerified: true, firstName, lastName: 'Deneme', password, attributes: {},
      credentials: [{type: 'password', secretData: `hash-of-${username}`}],
      applications: [{clientId: 'notes', clientName: 'Notlar', consent: {grantedScopes: [{name: 'email', displayText: 'E-posta'}]}}],
    })
  }

  has(id) { return this.#users.has(id) }

  attributes(id) { return structuredClone(this.#users.get(id)?.attributes ?? null) }

  signIn(username, password) {
    for (const user of this.#users.values()) {
      if (user.username === username && user.password === password) {
        const token = `p251-ornek-access-${++this.#seq}`
        this.#tokens.set(token, {iss: ISSUER, aud: [AUDIENCE], azp: AUDIENCE, sub: user.id, auth_time: Math.floor(this.now / 1000)})
        return token
      }
    }
    return null
  }

  verifyAccessToken = async token => {
    const claims = this.#tokens.get(token)
    if (!claims || !this.#users.has(claims.sub)) throw new Error('bad token')
    return {...claims}
  }

  // The approval writer. A real server takes the same account lock before it writes.
  approve = subject => this.locks.withAccountLock({issuer: ISSUER, subject}, async () => {
    this.#users.get(subject).attributes[VERIFIED] = [new Date(this.now).toISOString()]
  })

  provider = {
    issuer: ISSUER,
    read: async ({subject}) => {
      assert.equal(this.locks.isHeld(subject), true)
      const user = this.#users.get(subject)
      if (!user) return null
      const fields = {}
      for (const name of [REQUESTED, VERIFIED, CANCEL_BEFORE]) {
        if (user.attributes[name]) fields[name] = user.attributes[name][0]
      }
      return {issuer: ISSUER, subject, fields}
    },
    update: async ({subject, set, remove}) => {
      assert.equal(this.locks.isHeld(subject), true)
      const user = this.#users.get(subject)
      for (const name of remove) delete user.attributes[name]
      for (const [name, value] of Object.entries(set)) user.attributes[name] = [value]
    },
  }

  fetch = async (url, init = {}) => {
    const method = init.method ?? 'GET'
    const authorization = init.headers?.authorization ?? init.headers?.Authorization
    this.requests.push({method, url})
    const adminPrefix = `${ORIGIN}/admin/realms/${REALM}/users/`
    if (url.startsWith(adminPrefix)) {
      if (authorization !== `Bearer ${ADMIN_TOKEN}`) return new Response(null, {status: 401})
      const [path, query = ''] = url.slice(adminPrefix.length).split('?')
      const id = decodeURIComponent(path)
      const user = this.#users.get(id)
      if (method === 'DELETE') {
        if (!this.#users.delete(id)) return new Response(null, {status: 404})
        for (const [token, claims] of this.#tokens) if (claims.sub === id) this.#tokens.delete(token)
        return new Response(null, {status: 204})
      }
      if (!user) return new Response(null, {status: 404})
      const answer = {id: user.id, username: user.username, attributes: structuredClone(user.attributes)}
      if (query === 'userProfileMetadata=true') answer.userProfileMetadata = {attributes: DELETION.map(name => ({name}))}
      return Response.json(answer)
    }
    if (url === `${ISSUER}/account` || url === `${ISSUER}/account/applications`) {
      const claims = this.#tokens.get(authorization?.replace(/^Bearer /, ''))
      const user = claims && this.#users.get(claims.sub)
      if (!user) return new Response(null, {status: 401})
      if (url.endsWith('/applications')) return Response.json(user.applications)
      const {password, applications, attributes, ...view} = user
      const answer = {...view, attributes: structuredClone(attributes)}
      return Response.json(this.tamperProfile ? this.tamperProfile(answer, this.#users) : answer)
    }
    return new Response(null, {status: 404})
  }
}

function trialSpace() {
  const locks = new TrialLocks()
  const keycloak = new TrialKeycloak(locks)
  keycloak.add(AYSE, {username: 'p251-ornek-ayse', email: 'ayse@p251-ornek.invalid', firstName: 'Ayşe', password: 'trial-only-a'})
  keycloak.add(BORA, {username: 'p251-ornek-bora', email: 'bora@p251-ornek.invalid', firstName: 'Bora', password: 'trial-only-b'})
  const now = () => keycloak.now
  const handle = createAccountData({
    baseUrl: ORIGIN, realm: REALM, audience: AUDIENCE, cancelWindowMs: WINDOW,
    verifyAccessToken: keycloak.verifyAccessToken, deletionProvider: keycloak.provider,
    withAccountLock: locks.withAccountLock, fetch: keycloak.fetch, now,
  })
  const accounts = new KeycloakDeletionAccounts({
    url: ORIGIN, realm: REALM, token: async () => ADMIN_TOKEN, withAccountLock: locks.withAccountLock, fetch: keycloak.fetch,
  })
  const job = new ApprovedAccountDeletion({accounts, now})
  return {keycloak, handle, job}
}

const get = (handle, token) => handle(new Request(`http://127.0.0.1/account-data`, {
  headers: token ? {authorization: `Bearer ${token}`} : {},
}))

const post = (handle, path, token, form = {}) => handle(new Request(`http://127.0.0.1${path}`, {
  method: 'POST',
  headers: {'content-type': 'application/x-www-form-urlencoded', ...(token ? {authorization: `Bearer ${token}`} : {})},
  body: new URLSearchParams(form),
}))

const hiddenValue = (html, name) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)?.[1]

test('ID-P251 example: export, cancel and a second request run for the signed-in owner only', async () => {
  const {keycloak, handle, job} = trialSpace()
  let token = keycloak.signIn('p251-ornek-ayse', 'trial-only-a')

  // The page offers the export and the deletion request. No token is written into it.
  let page = await get(handle, token)
  assert.equal(page.status, 200)
  assert.equal(page.headers.get('cache-control'), 'no-store')
  let html = await page.text()
  assert.match(html, /Verimi indir/)
  assert.match(html, /Hesabımı sil/)
  assert.doesNotMatch(html, new RegExp(token))

  // 1. The export is Ayşe's own file. It holds no password, credential or other account.
  const file = await post(handle, '/account-data/export', token)
  assert.equal(file.status, 200)
  assert.equal(file.headers.get('content-type'), 'application/json')
  assert.equal(file.headers.get('content-disposition'), 'attachment; filename="idpass-hesap-2026-12-24.json"')
  assert.equal(file.headers.get('cache-control'), 'no-store')
  const body = await file.text()
  assert.equal(JSON.parse(body).profile.id, AYSE)
  assert.doesNotMatch(body, /hash-of|trial-only|bora|credentials|attributes/i)

  // 2. Ayşe asks for deletion. The page shows the deadline and the button that takes it back.
  page = await post(handle, '/account-data/delete', token)
  assert.equal(page.status, 200)
  html = await page.text()
  assert.match(html, /7 Ocak 2027 Perşembe günü saat 12\.00/)
  assert.match(html, /Silme talebini geri al/)
  const requestedAt = hiddenValue(html, 'requestedAt')
  assert.equal(requestedAt, new Date(START).toISOString())

  keycloak.now += 10 * MINUTE
  page = await post(handle, '/account-data/cancel', token, {requestedAt})
  assert.equal(page.status, 200)
  assert.match(await page.text(), /Silme talebiniz geri alındı. Hesabınız açık kalır./)
  assert.deepEqual(keycloak.attributes(AYSE), {})

  // The cancelled request keeps the account even after the old deadline.
  keycloak.now = START + WINDOW + MINUTE
  assert.equal((await job.run({issuer: ISSUER, subject: AYSE})).reason, 'not-requested')
  assert.equal(keycloak.has(AYSE), true)

  // 3. A second request after a new sign-in. The approved request follows the recorded rule.
  token = keycloak.signIn('p251-ornek-ayse', 'trial-only-a')
  const secondAt = keycloak.now
  page = await post(handle, '/account-data/delete', token)
  assert.equal(hiddenValue(await page.text(), 'requestedAt'), new Date(secondAt).toISOString())
  assert.equal((await job.run({issuer: ISSUER, subject: AYSE})).reason, 'not-approved')
  await keycloak.approve(AYSE)
  keycloak.now = secondAt + WINDOW - 1
  assert.equal((await job.run({issuer: ISSUER, subject: AYSE})).reason, 'not-due')
  // Too late for the button after the deadline. The page says so and keeps the request.
  keycloak.now = secondAt + WINDOW
  page = await post(handle, '/account-data/cancel', token, {requestedAt: new Date(secondAt).toISOString()})
  assert.equal(page.status, 409)
  html = await page.text()
  assert.match(html, /İptal süresi doldu/)
  assert.doesNotMatch(html, /action="\/account-data\/cancel"|geri alabilirsiniz/)
  assert.doesNotMatch(await (await get(handle, token)).text(), /Silme talebini geri al/)
  assert.equal((await job.run({issuer: ISSUER, subject: AYSE})).status, 'deleted')
  assert.equal(keycloak.has(AYSE), false)

  // The deleted account can no longer open the page or export.
  assert.equal((await get(handle, token)).status, 401)
  assert.equal((await post(handle, '/account-data/export', token)).status, 401)
  assert.equal(keycloak.has(BORA), true)
  assert.deepEqual(keycloak.attributes(BORA), {})
})

test('ID-P251 example: another account is refused and an old sign-in must sign in again', async () => {
  const {keycloak, handle} = trialSpace()
  const token = keycloak.signIn('p251-ornek-ayse', 'trial-only-a')

  // Ayşe names Bora in the form. Nothing is sent to Keycloak and no file is made.
  let answer = await post(handle, '/account-data/export', token, {subject: BORA})
  assert.equal(answer.status, 403)
  assert.equal(answer.headers.get('content-disposition'), null)
  assert.match(await answer.text(), /Başka bir hesabın verisi için işlem yapılamaz/)
  assert.equal(keycloak.requests.length, 0)

  // Keycloak mixes up the answer and returns Bora's record. The page refuses it.
  keycloak.tamperProfile = (view, users) => ({...view, ...structuredClone(users.get(BORA)), password: undefined})
  answer = await post(handle, '/account-data/export', token)
  assert.equal(answer.status, 502)
  assert.equal(answer.headers.get('content-disposition'), null)
  assert.doesNotMatch(await answer.text(), /bora/i)
  keycloak.tamperProfile = null

  // Bora opens a request. Ayşe can neither take it back nor open one for Bora.
  const boraToken = keycloak.signIn('p251-ornek-bora', 'trial-only-b')
  await post(handle, '/account-data/delete', boraToken)
  const bora = keycloak.attributes(BORA)
  assert.equal((await post(handle, '/account-data/cancel', token, {subject: BORA})).status, 403)
  assert.equal((await post(handle, '/account-data/delete', token, {subject: BORA})).status, 403)
  assert.deepEqual(keycloak.attributes(BORA), bora)
  assert.deepEqual(keycloak.attributes(AYSE), {})

  // No token means no page. A wrong method is refused.
  assert.equal((await get(handle)).status, 401)
  assert.equal((await post(handle, '/account-data/export', '')).status, 401)
  assert.equal((await handle(new Request('http://127.0.0.1/account-data/export'))).status, 405)

  // An old sign-in may still read the page but must sign in again to export or to ask for deletion.
  keycloak.now += 10 * MINUTE
  assert.equal((await get(handle, token)).status, 200)
  answer = await post(handle, '/account-data/export', token)
  assert.equal(answer.status, 401)
  assert.match(await answer.text(), /Bu işlem için yeniden giriş yapın/)
  assert.equal((await post(handle, '/account-data/delete', token)).status, 401)
  assert.deepEqual(keycloak.attributes(AYSE), {})
})

test('ID-P251 example: a missing deadline never offers cancellation', async () => {
  const {keycloak, handle} = trialSpace()
  const token = keycloak.signIn('p251-ornek-ayse', 'trial-only-a')
  await post(handle, '/account-data/delete', token)
  const read = keycloak.provider.read
  keycloak.provider.read = async input => {
    const account = await read(input)
    delete account.fields[CANCEL_BEFORE]
    return account
  }
  const html = await (await get(handle, token)).text()
  assert.match(html, /İptal süresi okunamadı/)
  assert.doesNotMatch(html, /Silme talebini geri al/)
})

test('ID-P251 example: cancellation requires one timestamp from the current request', async () => {
  const {keycloak, handle} = trialSpace()
  const token = keycloak.signIn('p251-ornek-ayse', 'trial-only-a')
  await post(handle, '/account-data/delete', token)
  const before = keycloak.attributes(AYSE)
  const path = '/account-data/cancel'
  const stamp = ['requestedAt', new Date(START).toISOString()]
  for (const fields of [{}, {requestedAt: ''}, {requestedAt: 'bad'}, [stamp, stamp]]) {
    assert.equal((await post(handle, path, token, fields)).status, 400)
    assert.deepEqual(keycloak.attributes(AYSE), before)
  }
  for (const type of ['application/json', 'application/x-www-form-urlencoded-invalid']) {
    const answer = await handle(new Request(`http://127.0.0.1${path}`, {
      method: 'POST', headers: {authorization: `Bearer ${token}`, 'content-type': type},
      body: new URLSearchParams([stamp]),
    }))
    assert.equal(answer.status, 400)
    assert.deepEqual(keycloak.attributes(AYSE), before)
  }
  const stale = await post(handle, path, token, {requestedAt: new Date(START - MINUTE).toISOString()})
  assert.equal(stale.status, 409)
  assert.deepEqual(keycloak.attributes(AYSE), before)
})
