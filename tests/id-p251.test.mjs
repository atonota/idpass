// IP-B39 acceptance: export a trial account, take a deletion back, then complete a second request.
// Only in-memory trial accounts are used. No request leaves the process.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {AccountExport, KeycloakAccountExportSource} from '@atonota/idpass/account/export'
import {OwnDeletionRequests} from '@atonota/idpass/deletion-requests'
import {ApprovedAccountDeletion, KeycloakDeletionAccounts} from '@atonota/idpass/deletion'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const AUDIENCE = 'idpass-account'
const ADMIN_TOKEN = 'p251-admin-token'
const START = Date.parse('2026-12-24T09:00:00.000Z')
const MINUTE = 60_000
const WINDOW = 14 * 24 * 60 * MINUTE
const AYSE = '11111111-0251-4111-8111-000000000001'
const BORA = '22222222-0251-4222-8222-000000000002'
const REQUESTED = 'idpassDeletionRequestedAt'
const VERIFIED = 'idpassDeletionVerifiedAt'
const CANCEL_BEFORE = 'idpassDeletionCancelBefore'
const HOLD = 'idpassDeletionHold'
const DELETION = [REQUESTED, VERIFIED, CANCEL_BEFORE, HOLD]

// Stands in for the server's shared per-account lock. One holder per {issuer, subject} at a time.
class TrialLocks {
  #tails = new Map()
  #held = new Set()

  isHeld(subject) { return this.#held.has(`${issuer}\n${subject}`) }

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

// One in-memory Keycloak 26 realm for one trial. Each trial builds its own, so no state is shared.
// It answers the Account REST API with the owner's token and the Admin REST user endpoints.
class TrialKeycloak {
  #users = new Map()
  #tokens = new Map()
  #seq = 0
  requests = []
  clock = {now: START}
  // Lets a trial bend the Account API answer to model a mixed-up reply.
  tamperProfile = null

  constructor(locks) { this.locks = locks }

  add(id, {username, email, firstName, lastName, password}) {
    this.#users.set(id, {
      id, username, email, emailVerified: true, firstName, lastName, password, attributes: {},
      credentials: [{type: 'password', secretData: `hash-of-${username}`}],
      applications: [{clientId: 'notes', clientName: 'Notlar', consent: {grantedScopes: [{name: 'email', displayText: 'E-posta'}]}}],
    })
  }

  has(id) { return this.#users.has(id) }

  attributes(id) { return structuredClone(this.#users.get(id)?.attributes ?? null) }

  // Keycloak checks the password and issues a fresh access token. The application never sees the password.
  signIn(username, password) {
    for (const user of this.#users.values()) {
      if (user.username === username && user.password === password) {
        const token = `p251-access-${++this.#seq}`
        this.#tokens.set(token, {iss: issuer, aud: [AUDIENCE], azp: AUDIENCE, sub: user.id, auth_time: Math.floor(this.clock.now / 1000)})
        return token
      }
    }
    return null
  }

  // The trusted signature check of a real server is represented by the token table.
  verifyAccessToken = async token => {
    const claims = this.#tokens.get(token)
    if (!claims || !this.#users.has(claims.sub)) throw new Error('bad token')
    return {...claims}
  }

  // A writer of the approval. A real server takes the same lock before it writes.
  async approve(id) {
    assert.equal(this.locks.isHeld(id), true)
    this.#users.get(id).attributes[VERIFIED] = [new Date(this.clock.now).toISOString()]
  }

  // The trusted provider connection that OwnDeletionRequests uses. It changes only the named fields.
  provider = {
    issuer,
    read: async ({issuer: asked, subject}) => {
      assert.equal(asked, issuer)
      assert.equal(this.locks.isHeld(subject), true)
      const user = this.#users.get(subject)
      if (!user) return null
      const fields = {}
      for (const name of [REQUESTED, VERIFIED, CANCEL_BEFORE]) {
        if (user.attributes[name]) fields[name] = user.attributes[name][0]
      }
      return {issuer, subject, fields}
    },
    update: async ({subject, set, remove}) => {
      assert.equal(this.locks.isHeld(subject), true)
      const user = this.#users.get(subject)
      if (!user) throw new Error('User not found')
      for (const name of remove) delete user.attributes[name]
      for (const [name, value] of Object.entries(set)) user.attributes[name] = [value]
    },
  }

  fetch = async (url, init = {}) => {
    const method = init.method ?? 'GET'
    const authorization = init.headers?.authorization ?? init.headers?.Authorization
    this.requests.push({method, url, authorization})
    assert.equal(init.redirect, 'error')
    assert.equal(init.credentials, 'omit')
    const adminPrefix = `${authServerUrl}/admin/realms/${realm.realm}/users/`
    if (url.startsWith(adminPrefix)) return this.#admin(method, url.slice(adminPrefix.length), authorization)
    const accountPrefix = `${issuer}/account`
    if (url === accountPrefix || url === `${accountPrefix}/applications`) {
      const claims = this.#tokens.get(authorization?.replace(/^Bearer /, ''))
      const user = claims && this.#users.get(claims.sub)
      if (!user) return new Response(null, {status: 401})
      if (url.endsWith('/applications')) return Response.json(user.applications)
      const {password, applications, attributes, ...view} = user
      const answer = {...view, attributes: structuredClone(attributes), userProfileMetadata: {}}
      return Response.json(this.tamperProfile ? this.tamperProfile(answer, this.#users) : answer)
    }
    return new Response(null, {status: 404})
  }

  #admin(method, rest, authorization) {
    if (authorization !== `Bearer ${ADMIN_TOKEN}`) return new Response(null, {status: 401})
    const [path, query = ''] = rest.split('?')
    const id = decodeURIComponent(path)
    assert.equal(this.locks.isHeld(id), true)
    const user = this.#users.get(id)
    if (method === 'GET') {
      if (!user) return Response.json({error: 'User not found'}, {status: 404})
      const answer = {id: user.id, username: user.username, attributes: structuredClone(user.attributes)}
      if (query === 'userProfileMetadata=true') answer.userProfileMetadata = {attributes: DELETION.map(name => ({name}))}
      return Response.json(answer)
    }
    if (method === 'DELETE') {
      if (!this.#users.delete(id)) return Response.json({error: 'User not found'}, {status: 404})
      for (const [token, claims] of this.#tokens) if (claims.sub === id) this.#tokens.delete(token)
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 405})
  }
}

// Opens one isolated trial space: two sample accounts, the export, the request flow and the deletion job.
function trialSpace() {
  const locks = new TrialLocks()
  const keycloak = new TrialKeycloak(locks)
  keycloak.add(AYSE, {username: 'p251-ayse', email: 'ayse@p251.invalid', firstName: 'Ayşe', lastName: 'Deneme', password: 'trial-only-a'})
  keycloak.add(BORA, {username: 'p251-bora', email: 'bora@p251.invalid', firstName: 'Bora', lastName: 'Deneme', password: 'trial-only-b'})
  const now = () => keycloak.clock.now
  const exporter = new AccountExport({
    verifyAccessToken: keycloak.verifyAccessToken, audience: AUDIENCE, now,
    source: new KeycloakAccountExportSource({baseUrl: authServerUrl, realm: realm.realm, fetch: keycloak.fetch}),
  })
  const requests = new OwnDeletionRequests({
    verifyAccessToken: keycloak.verifyAccessToken, provider: keycloak.provider, withAccountLock: locks.withAccountLock,
    audience: AUDIENCE, cancelWindowMs: WINDOW, now,
  })
  const accounts = new KeycloakDeletionAccounts({
    url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, withAccountLock: locks.withAccountLock, fetch: keycloak.fetch,
  })
  const job = new ApprovedAccountDeletion({accounts, now})
  const approve = subject => locks.withAccountLock({issuer, subject}, () => keycloak.approve(subject))
  return {keycloak, exporter, requests, job, approve}
}

test('IP-B39: export, cancel and a second approved request follow the recorded deletion rule', async () => {
  const {keycloak, exporter, requests, job, approve} = trialSpace()

  // 1. Ayşe exports her own trial account.
  let token = keycloak.signIn('p251-ayse', 'trial-only-a')
  const file = await exporter.export({token})
  assert.equal(file.mediaType, 'application/json')
  assert.equal(file.filename, 'idpass-hesap-2026-12-24.json')
  const data = JSON.parse(file.body)
  assert.deepEqual(data.profile, {id: AYSE, username: 'p251-ayse', email: 'ayse@p251.invalid', emailVerified: true, firstName: 'Ayşe', lastName: 'Deneme'})
  assert.deepEqual(data.consents, [{clientId: 'notes', name: 'Notlar', scopes: ['E-posta']}])
  assert.doesNotMatch(file.body, /hash-of|trial-only|bora|credentials|attributes/i)

  // 2. Ayşe asks for deletion and takes it back in time. The account is kept.
  const first = await requests.request({token})
  assert.equal(first.status, 'pending')
  assert.equal(first.created, true)
  assert.equal(first.cancelBefore, new Date(START + WINDOW).toISOString())
  keycloak.clock.now += 10 * MINUTE
  assert.deepEqual(await requests.cancel({token, requestedAt: first.requestedAt}), {status: 'cancelled', issuer, subject: AYSE})
  assert.deepEqual(keycloak.attributes(AYSE), {})
  // Even long after the old deadline the job keeps the account. There is no request left.
  keycloak.clock.now = START + WINDOW + MINUTE
  assert.deepEqual(await job.run({issuer, subject: AYSE}), {status: 'kept', reason: 'not-requested', issuer, subject: AYSE})
  assert.equal(keycloak.has(AYSE), true)
  token = keycloak.signIn('p251-ayse', 'trial-only-a')
  assert.equal(JSON.parse((await exporter.export({token})).body).profile.id, AYSE)

  // 3. Ayşe asks again. The second request gets a new deadline and no approval yet.
  const secondAt = keycloak.clock.now
  const second = await requests.request({token})
  assert.equal(second.created, true)
  assert.equal(second.requestedAt, new Date(secondAt).toISOString())
  assert.equal(second.cancelBefore, new Date(secondAt + WINDOW).toISOString())
  assert.deepEqual(await job.run({issuer, subject: AYSE}), {status: 'kept', reason: 'not-approved', issuer, subject: AYSE})

  // The approval arrives. Before the cancel deadline the recorded rule still keeps the account.
  keycloak.clock.now += 5 * MINUTE
  await approve(AYSE)
  keycloak.clock.now = secondAt + WINDOW - 1
  assert.deepEqual(await job.run({issuer, subject: AYSE}), {status: 'kept', reason: 'not-due', issuer, subject: AYSE})
  assert.equal(keycloak.has(AYSE), true)

  // After the deadline the approved request completes. The account is gone and cannot sign in or export.
  keycloak.clock.now = secondAt + WINDOW
  assert.deepEqual(await job.run({issuer, subject: AYSE}), {status: 'deleted', issuer, subject: AYSE})
  assert.equal(keycloak.has(AYSE), false)
  assert.equal(keycloak.signIn('p251-ayse', 'trial-only-a'), null)
  await assert.rejects(exporter.export({token}), /Oturum doğrulanamadı/)

  // Bora was never touched.
  assert.equal(keycloak.has(BORA), true)
  assert.deepEqual(keycloak.attributes(BORA), {})
})

test('IP-B39: another account is never exported, requested or cancelled', async () => {
  const {keycloak, exporter, requests, job} = trialSpace()
  const token = keycloak.signIn('p251-ayse', 'trial-only-a')

  // Ayşe names Bora. The export stops before any Keycloak request.
  await assert.rejects(exporter.export({token, subject: BORA}), /Başka hesap için işlem yapılamaz/)
  assert.equal(keycloak.requests.length, 0)

  // Keycloak answers with Bora's record for Ayşe's token. The answer is refused and no file is made.
  keycloak.tamperProfile = (answer, users) => ({...answer, ...structuredClone(users.get(BORA)), password: undefined})
  await assert.rejects(exporter.export({token}), /Geçersiz hesap verisi/)
  keycloak.tamperProfile = null

  // Bora opens a request. Ayşe can neither take it back nor open one in Bora's name.
  const boraToken = keycloak.signIn('p251-bora', 'trial-only-b')
  const bora = await requests.request({token: boraToken})
  await assert.rejects(requests.cancel({token, subject: BORA}), /Başka hesap için işlem yapılamaz/)
  await assert.rejects(requests.request({token, subject: BORA}), /Başka hesap için işlem yapılamaz/)
  assert.deepEqual(keycloak.attributes(BORA), {[REQUESTED]: [bora.requestedAt], [CANCEL_BEFORE]: [bora.cancelBefore]})

  // Ayşe cancelling her own empty request changes nothing for Bora.
  assert.deepEqual(await requests.cancel({token}), {status: 'kept', reason: 'not-requested', issuer, subject: AYSE})
  assert.deepEqual(keycloak.attributes(BORA), {[REQUESTED]: [bora.requestedAt], [CANCEL_BEFORE]: [bora.cancelBefore]})

  // Bora's request has no approval. Even after the deadline both accounts stay.
  keycloak.clock.now = START + WINDOW
  assert.equal((await job.run({issuer, subject: BORA})).reason, 'not-approved')
  assert.equal((await job.run({issuer, subject: AYSE})).reason, 'not-requested')
  assert.equal(keycloak.has(AYSE) && keycloak.has(BORA), true)

  // Ayşe's own export still holds only her data.
  const fresh = keycloak.signIn('p251-ayse', 'trial-only-a')
  const body = (await exporter.export({token: fresh})).body
  assert.equal(JSON.parse(body).profile.id, AYSE)
  assert.doesNotMatch(body, new RegExp(`${BORA}|bora`, 'i'))
})
