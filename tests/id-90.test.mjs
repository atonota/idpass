import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {ApprovedAccountDeletion, KeycloakDeletionAccounts} from '@atonota/idpass/deletion'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const authServerUrl = 'http://localhost:8080'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const ADMIN_TOKEN = 'id90-admin-token'
const NOW = Date.parse('2026-12-23T10:00:00.000Z')
const EXPIRED = '11111111-9090-4111-8111-000000000001'
const HELD = '22222222-9090-4222-8222-000000000002'

// Every trial gets its own in-memory Keycloak 26 stand-in. No trial shares users with another one.
// It answers the Admin REST user endpoints and a sign-in check that stands for the password form.
// Stands in for the server's distributed per-account lock. One holder per {issuer, subject} at a time.
// The approval, cancel and protection writers of a real server must take this same lock.
class TrialLocks {
  #tails = new Map()
  #held = new Set()
  log = []

  isHeld(lockIssuer, subject) { return this.#held.has(`${lockIssuer}\n${subject}`) }

  withAccountLock = async (key, work) => {
    const id = `${key.issuer}\n${key.subject}`
    const before = this.#tails.get(id) ?? Promise.resolve()
    let release
    this.#tails.set(id, new Promise(resolve => { release = resolve }))
    await before
    this.#held.add(id)
    this.log.push(['acquire', key])
    try {
      return await work({signal: new AbortController().signal})
    } finally {
      this.#held.delete(id)
      this.log.push(['release', key])
      release()
    }
  }
}

class TrialKeycloak {
  #users = new Map()
  requests = []
  beforeRead = []
  beforeDelete = []
  // Tells whether the account lock is held while a request arrives.
  lockProbe = null
  // Lets a trial bend one user answer to model a broken record.
  tamper = null
  profileAttributes = JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0]).attributes

  add(id, {username, password, attributes}) {
    this.#users.set(id, {id, username, enabled: true, password, attributes: structuredClone(attributes)})
  }

  has(id) { return this.#users.has(id) }

  setAttribute(id, name, values) { this.#users.get(id).attributes[name] = values }

  // Keycloak checks the password. The application never sees or stores it.
  signIn(username, password) {
    for (const user of this.#users.values()) {
      if (user.username === username && user.password === password && user.enabled) return {sub: user.id}
    }
    return null
  }

  fetch = async (url, init = {}) => {
    const method = init.method ?? 'GET'
    const request = {method, url}
    this.requests.push(request)
    assert.equal(init.redirect, 'error')
    assert.equal(init.credentials, 'omit')
    if (init.headers?.authorization !== `Bearer ${ADMIN_TOKEN}`) return new Response(null, {status: 401})
    const prefix = `${authServerUrl}/admin/realms/${realm.realm}/users/`
    if (!url.startsWith(prefix)) return new Response(null, {status: 404})
    const [path, query = ''] = url.slice(prefix.length).split('?')
    const id = decodeURIComponent(path)
    if (this.lockProbe) request.locked = this.lockProbe(id)
    if (method === 'GET') {
      const hook = this.beforeRead.shift()
      if (hook) hook()
      const user = this.#users.get(id)
      if (!user) return Response.json({error: 'User not found'}, {status: 404})
      const {password, ...view} = user
      // Keycloak 26 keeps only attributes its user profile defines.
      const names = new Set(this.profileAttributes.map(a => a.name))
      view.attributes = Object.fromEntries(Object.entries(view.attributes).filter(([name]) => names.has(name)))
      if (query === 'userProfileMetadata=true') {
        view.userProfileMetadata = {attributes: this.profileAttributes.map(({name}) => ({name}))}
      }
      // JSON has no NaN or undefined, exactly like a real answer.
      const answer = JSON.parse(JSON.stringify(view))
      return Response.json(this.tamper ? this.tamper(answer) : answer)
    }
    if (method === 'DELETE') {
      const hook = this.beforeDelete.shift()
      if (hook) hook()
      if (!this.#users.delete(id)) return Response.json({error: 'User not found'}, {status: 404})
      return new Response(null, {status: 204})
    }
    return new Response(null, {status: 405})
  }
}

function approvedRequest({cancelBefore, hold} = {}) {
  return {
    idpassDeletionRequestedAt: ['2026-11-01T09:00:00.000Z'],
    idpassDeletionVerifiedAt: ['2026-11-01T09:05:00.000Z'],
    idpassDeletionCancelBefore: [cancelBefore ?? '2026-12-01T09:05:00.000Z'],
    ...(hold === undefined ? {} : {idpassDeletionHold: [hold]}),
  }
}

// Opens a separate trial space: one stand-in, one job, two isolated sample accounts.
function trialSpace() {
  const keycloak = new TrialKeycloak()
  keycloak.add(EXPIRED, {username: 'id90-sure-dolan', password: 'trial-only-a', attributes: approvedRequest()})
  keycloak.add(HELD, {username: 'id90-koruma', password: 'trial-only-b', attributes: approvedRequest({hold: 'Mahkeme kararı'})})
  const locks = new TrialLocks()
  keycloak.lockProbe = subject => locks.isHeld(issuer, subject)
  const accounts = connect(keycloak, locks)
  const job = new ApprovedAccountDeletion({accounts, now: () => NOW})
  return {keycloak, job, locks, accounts}
}

function connect(keycloak, locks = new TrialLocks(), token = async () => ADMIN_TOKEN) {
  return new KeycloakDeletionAccounts({
    url: authServerUrl, realm: realm.realm, token, withAccountLock: locks.withAccountLock, fetch: keycloak.fetch,
  })
}

// Opens a space with one account whose attributes the trial chooses.
function singleAccount(attributes) {
  const keycloak = new TrialKeycloak()
  keycloak.add(EXPIRED, {username: 'id90', password: 'trial-only', attributes})
  const job = new ApprovedAccountDeletion({accounts: connect(keycloak), now: () => NOW})
  return {keycloak, job}
}

const deletes = keycloak => keycloak.requests.filter(r => r.method === 'DELETE').length

test('id-90.test.mjs#bir: ID-90-A süresi gelmiş örnek hesap silinir ve kimlik erişilemez olur', async () => {
  const {keycloak, job} = trialSpace()
  assert.deepEqual(keycloak.signIn('id90-sure-dolan', 'trial-only-a'), {sub: EXPIRED})

  const result = await job.run({issuer, subject: EXPIRED})

  assert.deepEqual(result, {status: 'deleted', issuer, subject: EXPIRED})
  assert.ok(Object.isFrozen(result))
  assert.equal(keycloak.has(EXPIRED), false)
  assert.equal(keycloak.signIn('id90-sure-dolan', 'trial-only-a'), null)
  await assert.rejects(job.run({issuer, subject: EXPIRED}), /Kullanıcı bulunamadı/)
  // Only the eligible trial identity is removed. The other sample account stays as it was.
  assert.equal(keycloak.has(HELD), true)
  assert.deepEqual(keycloak.signIn('id90-koruma', 'trial-only-b'), {sub: HELD})
  assert.deepEqual(keycloak.requests.filter(r => r.method === 'DELETE').map(r => r.url),
    [`${authServerUrl}/admin/realms/${realm.realm}/users/${EXPIRED}`])
})

test('id-90.test.mjs#iki: ID-90-B koruma kararı olan hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()

  const result = await job.run({issuer, subject: HELD})

  assert.deepEqual(result, {status: 'kept', reason: 'hold', issuer, subject: HELD})
  assert.equal(keycloak.has(HELD), true)
  assert.deepEqual(keycloak.signIn('id90-koruma', 'trial-only-b'), {sub: HELD})
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
  // The expired sample in the same space is untouched by the held account's run.
  assert.equal(keycloak.has(EXPIRED), true)
})

test('ID-90: koruma kararı silmeden hemen önce gelirse hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()
  keycloak.beforeRead.push(() => {}, () => keycloak.setAttribute(EXPIRED, 'idpassDeletionHold', ['Denetim']))

  const result = await job.run({issuer, subject: EXPIRED})

  assert.equal(result.status, 'kept')
  assert.equal(result.reason, 'hold')
  assert.equal(keycloak.has(EXPIRED), true)
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
})

test('ID-90: süresi dolmamış, onaylanmamış veya okunamayan talep silinmez', async () => {
  const cases = [
    [approvedRequest({cancelBefore: '2026-12-24T00:00:00.000Z'}), 'not-due'],
    [approvedRequest({cancelBefore: new Date(NOW).toISOString()}), 'deleted'],
    [{idpassDeletionRequestedAt: ['2026-11-01T09:00:00.000Z'], idpassDeletionCancelBefore: ['2026-12-01T00:00:00.000Z']}, 'not-approved'],
    [{}, 'not-requested'],
    [approvedRequest({cancelBefore: 'yarın'}), 'not-due'],
    [{...approvedRequest(), idpassDeletionVerifiedAt: ['2026-10-01T00:00:00.000Z']}, 'not-approved'],
    [approvedRequest({hold: ''}), 'hold'],
    [{...approvedRequest(), idpassDeletionHold: ['false', 'Dava']}, 'hold'],
    [approvedRequest({cancelBefore: '2026-12-01 09:05'}), 'not-due'],
    // A deadline left over from an earlier request does not open a new one.
    [approvedRequest({cancelBefore: '2026-10-01T00:00:00.000Z'}), 'not-due'],
  ]
  for (const [attributes, expected] of cases) {
    const {keycloak, job} = singleAccount(attributes)
    const result = await job.run({issuer, subject: EXPIRED})
    if (expected === 'deleted') {
      assert.equal(result.status, 'deleted')
      assert.equal(keycloak.has(EXPIRED), false)
    } else {
      assert.equal(result.status, 'kept', JSON.stringify(attributes))
      assert.equal(result.reason, expected, JSON.stringify(attributes))
      assert.equal(keycloak.has(EXPIRED), true)
    }
  }
})

test('ID-90: koruma alanı Keycloak profilinde yoksa iş durur ve hesap silinmez', async () => {
  const {keycloak, job} = trialSpace()
  keycloak.profileAttributes = keycloak.profileAttributes.filter(a => a.name !== 'idpassDeletionHold')
  await assert.rejects(job.run({issuer, subject: HELD}), /Silme alanları tanımlı değil/)
  assert.equal(keycloak.has(HELD), true)
  assert.equal(keycloak.requests.some(r => r.method === 'DELETE'), false)
})

test('ID-90: başka sağlayıcının kimliği ve yetkisiz istek reddedilir', async () => {
  const {keycloak, job} = trialSpace()
  await assert.rejects(job.run({issuer: 'https://other.example/realms/idpass', subject: EXPIRED}), /Sağlayıcı adresi eşleşmedi/)
  await assert.rejects(job.run({issuer, subject: '../users'}), /Geçersiz kullanıcı numarası/)
  const denied = connect(keycloak, new TrialLocks(), async () => 'wrong')
  await assert.rejects(new ApprovedAccountDeletion({accounts: denied, now: () => NOW}).run({issuer, subject: EXPIRED}), /izin vermedi/)
  assert.equal(keycloak.has(EXPIRED), true)
  assert.throws(() => new KeycloakDeletionAccounts({
    url: 'http://idp.example', realm: realm.realm, token: async () => ADMIN_TOKEN, withAccountLock: new TrialLocks().withAccountLock,
  }), /Geçersiz kimlik sunucusu adresi/)
})

test('ID-90: hesap kilidi yoksa silme işi kurulmaz ve istek gitmez', async () => {
  const keycloak = new TrialKeycloak()
  keycloak.add(EXPIRED, {username: 'id90', password: 'trial-only', attributes: approvedRequest()})
  const base = {url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, fetch: keycloak.fetch}
  for (const withAccountLock of [undefined, null, true, {}, 'kilit']) {
    assert.throws(() => new KeycloakDeletionAccounts({...base, withAccountLock}), /Hesap kilidi zorunludur/)
  }
  // The old shape with bare read and remove is refused. Nothing can reach Keycloak outside the lock.
  const bare = {issuer, read: async () => null, remove: async () => {}}
  assert.throws(() => new ApprovedAccountDeletion({accounts: bare}), /Hesap kilidi zorunludur/)
  assert.throws(() => new ApprovedAccountDeletion({accounts: {...bare, withAccountLock: 'kilit'}}), /Hesap kilidi zorunludur/)
  const accounts = connect(keycloak)
  assert.equal(accounts.read, undefined)
  assert.equal(accounts.remove, undefined)
  assert.equal(keycloak.requests.length, 0)
  assert.equal(keycloak.has(EXPIRED), true)
})

test('ID-90: kilit hesabın bütün okumalarını, silmeyi ve teyidi kapsar', async () => {
  const {keycloak, job, locks} = trialSpace()

  const result = await job.run({issuer, subject: EXPIRED})

  assert.equal(result.status, 'deleted')
  // One lock for this provider and this user. It opens before the first read and closes after the confirmation.
  assert.deepEqual(locks.log, [['acquire', {issuer, subject: EXPIRED}], ['release', {issuer, subject: EXPIRED}]])
  assert.ok(Object.isFrozen(locks.log[0][1]))
  assert.deepEqual(keycloak.requests.map(r => [r.method, r.locked]),
    [['GET', true], ['GET', true], ['DELETE', true], ['GET', true]])

  // A kept account is read under the lock as well.
  const kept = trialSpace()
  await kept.job.run({issuer, subject: HELD})
  assert.deepEqual(kept.locks.log.map(([step, key]) => [step, key.subject]), [['acquire', HELD], ['release', HELD]])
  assert.deepEqual(kept.keycloak.requests.map(r => [r.method, r.locked]), [['GET', true]])
})

test('ID-90: ikinci okumadan sonra gelen koruma yazısı kilidi bekler', async () => {
  const {keycloak, job, locks} = trialSpace()
  let writer
  let seenByWriter
  // The protection writer arrives after the last check, just as the delete request leaves.
  keycloak.beforeDelete.push(() => {
    writer = locks.withAccountLock({issuer, subject: EXPIRED}, async () => {
      seenByWriter = keycloak.requests.map(r => r.method)
      if (!keycloak.has(EXPIRED)) return 'account-gone'
      keycloak.setAttribute(EXPIRED, 'idpassDeletionHold', ['Denetim'])
      return 'hold-written'
    })
  })

  const result = await job.run({issuer, subject: EXPIRED})

  assert.equal(result.status, 'deleted')
  // The writer never got in between the last check and the delete. It learns the account is gone.
  assert.equal(await writer, 'account-gone')
  // The writer entered only after the job's delete and confirmation were over.
  assert.deepEqual(seenByWriter, ['GET', 'GET', 'DELETE', 'GET'])
  assert.deepEqual(locks.log.map(([step]) => step), ['acquire', 'release', 'acquire', 'release'])
})

test('ID-90: koruma yazısı kilidi tutarken silme işi bekler ve hesabı korur', async () => {
  const {keycloak, job, locks} = trialSpace()
  let open
  const gate = new Promise(resolve => { open = resolve })
  const writer = locks.withAccountLock({issuer, subject: EXPIRED}, async () => {
    await gate
    keycloak.setAttribute(EXPIRED, 'idpassDeletionHold', ['Mahkeme kararı'])
  })

  const running = job.run({issuer, subject: EXPIRED})
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(keycloak.requests.length, 0, 'iş kilidi beklerken Keycloak isteği göndermemeli')
  // Another account has its own lock and is not held up.
  assert.equal((await job.run({issuer, subject: HELD})).reason, 'hold')
  open()
  await writer

  assert.deepEqual(await running, {status: 'kept', reason: 'hold', issuer, subject: EXPIRED})
  assert.equal(keycloak.has(EXPIRED), true)
  assert.equal(deletes(keycloak), 0)
})

test('ID-90: çalışmayan, bırakılmış veya kaybedilmiş kilitle hesap silinmez', async () => {
  const keycloak = new TrialKeycloak()
  keycloak.add(EXPIRED, {username: 'id90', password: 'trial-only', attributes: approvedRequest()})
  const base = {url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, fetch: keycloak.fetch}
  const run = withAccountLock => new ApprovedAccountDeletion({
    accounts: new KeycloakDeletionAccounts({...base, withAccountLock}), now: () => NOW,
  }).run({issuer, subject: EXPIRED})

  // The lock answers without running the work, or cannot be taken at all.
  await assert.rejects(run(async () => ({status: 'deleted'})), /Hesap kilidi alınamadı/)
  await assert.rejects(run(async () => { throw new Error('redis: connection refused') }), /^Error: Hesap kilidi alınamadı$/)
  await assert.rejects(run(() => { throw new Error('sync') }), /Hesap kilidi alınamadı/)
  assert.equal(keycloak.requests.length, 0)

  // The lock is lost after the second read. The delete request must not leave.
  const lost = new AbortController()
  keycloak.beforeRead.push(() => {}, () => lost.abort())
  await assert.rejects(run(async (key, work) => work({signal: lost.signal})), /Hesap kilidi geçerli değil/)
  assert.equal(keycloak.requests.length, 2)
  assert.equal(deletes(keycloak), 0)

  // The lock is already lost before the first read.
  await assert.rejects(run(async (key, work) => work({signal: AbortSignal.abort()})), /Hesap kilidi geçerli değil/)
  assert.equal(keycloak.requests.length, 2)

  // Access handed out under the lock is dead once the lock is released.
  const accounts = connect(keycloak)
  const leaked = await accounts.withAccountLock(EXPIRED, async account => account)
  await assert.rejects(leaked.read(), /Hesap kilidi geçerli değil/)
  assert.equal(leaked.remove, undefined)
  assert.equal(keycloak.requests.length, 2)
  await assert.rejects(accounts.withAccountLock('../users', async () => {}), /Geçersiz kullanıcı numarası/)

  // A lock that runs the work twice gets no second pass.
  const before = keycloak.requests.length
  keycloak.setAttribute(EXPIRED, 'idpassDeletionHold', ['Denetim'])
  await assert.rejects(run(async (key, work) => { await work(); return work() }), /Hesap kilidi bırakılamadı/)
  assert.equal(keycloak.requests.length, before + 1)
  assert.equal(keycloak.has(EXPIRED), true)
  assert.equal(deletes(keycloak), 0)
})

test('ID-90: hatalı tarih, boş değer ve bozuk hesap kaydı silme yapmaz', async () => {
  const dates = [
    '2026-12-01T09:05:00.0001Z', '2026-02-30T00:00:00.000Z', '2026-13-01T00:00:00.000Z', '2026-12-01T24:00:00.000Z', '2026-12-01T09:05:00.000+03:00',
    '2026-12-01T09:05:00.000', 'NaN', 'null', '', ' 2026-12-01T09:05:00.000Z', '1764579900000', NaN, null, 1764579900000,
    true, {},
  ]
  for (const name of ['idpassDeletionRequestedAt', 'idpassDeletionVerifiedAt', 'idpassDeletionCancelBefore']) {
    for (const value of dates) {
      // Stored as one value, as a bare value, next to a valid second value, and as an empty list.
      for (const stored of [[value], value, [value, '2026-12-01T09:05:00.000Z'], []]) {
        const {keycloak, job} = singleAccount({...approvedRequest(), [name]: stored})
        const result = await job.run({issuer, subject: EXPIRED})
        assert.equal(result.status, 'kept', `${name} ${JSON.stringify(stored)}`)
        assert.equal(keycloak.has(EXPIRED), true)
        assert.equal(deletes(keycloak), 0)
      }
    }
  }

  // A hold field that is present protects the account, whatever it carries.
  for (const hold of [null, [], [null], '', 0, false, 'false', {}]) {
    const {keycloak, job} = singleAccount({...approvedRequest(), idpassDeletionHold: hold})
    assert.equal((await job.run({issuer, subject: EXPIRED})).reason, 'hold', JSON.stringify(hold))
    assert.equal(deletes(keycloak), 0)
  }

  // Broken answers stop the job. Each one would otherwise be read as an eligible account.
  const broken = [
    [user => ({...user, id: HELD}), /Geçersiz kullanıcı yanıtı/],
    [user => ({...user, id: undefined}), /Geçersiz kullanıcı yanıtı/],
    [user => ({...user, attributes: 'yok'}), /Geçersiz kullanıcı yanıtı/],
    [user => ({...user, attributes: [user.attributes]}), /Geçersiz kullanıcı yanıtı/],
    [() => null, /Geçersiz kullanıcı yanıtı/],
    [() => [], /Geçersiz kullanıcı yanıtı/],
    [() => 'user', /Geçersiz kullanıcı yanıtı/],
    [user => ({...user, userProfileMetadata: undefined}), /Silme alanları tanımlı değil/],
    [user => ({...user, userProfileMetadata: {attributes: 'hepsi'}}), /Silme alanları tanımlı değil/],
    [user => ({...user, userProfileMetadata: {attributes: [null, {name: 'idpassDeletionRequestedAt'}]}}), /Silme alanları tanımlı değil/],
  ]
  for (const [tamper, expected] of broken) {
    const {keycloak, job} = singleAccount(approvedRequest())
    keycloak.tamper = tamper
    await assert.rejects(job.run({issuer, subject: EXPIRED}), expected)
    assert.equal(keycloak.has(EXPIRED), true)
    assert.equal(deletes(keycloak), 0)
  }

  // The record breaks only on the last check. The first read alone must not carry the decision.
  const {keycloak, job} = singleAccount(approvedRequest())
  let reads = 0
  keycloak.tamper = user => (++reads === 2 ? {...user, id: HELD} : user)
  await assert.rejects(job.run({issuer, subject: EXPIRED}), /Geçersiz kullanıcı yanıtı/)
  assert.equal(deletes(keycloak), 0)

  // No attributes at all means no request. That is a normal Keycloak answer.
  const plain = singleAccount({})
  plain.keycloak.tamper = ({attributes, ...user}) => user
  assert.equal((await plain.job.run({issuer, subject: EXPIRED})).reason, 'not-requested')
})

test('ID-90: bağdaştırıcı bozuk bilgi verirse iş silme yapmaz', async () => {
  const T0 = Date.parse('2026-11-01T09:00:00.000Z')
  const good = {issuer, subject: EXPIRED, requestedAt: T0, verifiedAt: T0 + 1, cancelBefore: T0 + 2, hold: false}
  // A hand-made adapter. Its lock is trusted, its answers are not.
  function space(answers, {now = () => NOW, handle = {}} = {}) {
    const calls = {read: 0, remove: 0}
    const accounts = {
      issuer,
      withAccountLock: async (subject, work) => work({
        issuer,
        subject,
        read: async () => answers[Math.min(calls.read++, answers.length - 1)],
        remove: async () => { calls.remove++ },
        ...handle,
      }),
    }
    return {calls, job: new ApprovedAccountDeletion({accounts, now})}
  }

  const ok = space([good, good, null])
  assert.deepEqual(await ok.job.run({issuer, subject: EXPIRED}), {status: 'deleted', issuer, subject: EXPIRED})
  assert.deepEqual(ok.calls, {read: 3, remove: 1})

  const {hold, ...noHold} = good
  const bad = [
    noHold, {...good, hold: undefined}, {...good, hold: null}, {...good, hold: 'false'}, {...good, hold: 0},
    {...good, requestedAt: NaN}, {...good, requestedAt: null}, {...good, verifiedAt: null}, {...good, verifiedAt: Infinity},
    {...good, cancelBefore: NaN}, {...good, cancelBefore: null}, {...good, cancelBefore: '2026-12-01T09:05:00.000Z'},
    {...good, cancelBefore: new Date(T0 + 2)}, {...good, requestedAt: `${T0}`}, {...good, verifiedAt: -Infinity},
    {...good, subject: HELD}, {...good, subject: undefined}, {...good, issuer: 'https://other.example/realms/idpass'},
    {...good, issuer: undefined}, undefined, false, 0, '', 'deleted', [], [good],
  ]
  for (const facts of bad) {
    // Broken on the first read, and broken only on the last check.
    for (const answers of [[facts], [good, facts]]) {
      const {calls, job} = space(answers)
      await assert.rejects(job.run({issuer, subject: EXPIRED}), /Geçersiz hesap verisi/, JSON.stringify(facts))
      assert.equal(calls.remove, 0, JSON.stringify(facts))
    }
  }

  // Missing times are a normal "no request" answer. They keep the account with a reason.
  for (const [facts, reason] of [
    [{...good, requestedAt: undefined}, 'not-requested'], [{...good, verifiedAt: undefined}, 'not-approved'],
    [{...good, cancelBefore: undefined}, 'not-due'], [{...good, hold: true, requestedAt: undefined}, 'hold'],
  ]) {
    const {calls, job} = space([facts])
    assert.equal((await job.run({issuer, subject: EXPIRED})).reason, reason)
    assert.equal(calls.remove, 0)
  }

  // A clock that cannot tell the time never opens the deadline.
  for (const now of [() => NaN, () => null, () => undefined, () => '2026-12-23', () => Infinity - Infinity, () => new Date(NOW)]) {
    const {calls, job} = space([good], {now})
    assert.equal((await job.run({issuer, subject: EXPIRED})).reason, 'not-due')
    assert.equal(calls.remove, 0)
  }

  // The account is still there after the delete, or the answer is unreadable.
  for (const after of [good, undefined, false, {}]) {
    await assert.rejects(space([good, good, after]).job.run({issuer, subject: EXPIRED}), /Hesap silinemedi/)
  }

  // The lock was opened for another account, or it lacks the two operations.
  for (const handle of [{subject: HELD}, {issuer: 'https://other.example/realms/idpass'}, {read: undefined}, {remove: null}]) {
    const {calls, job} = space([good, good, null], {handle})
    await assert.rejects(job.run({issuer, subject: EXPIRED}), /Hesap kilidi geçerli değil/)
    assert.equal(calls.remove, 0)
  }
  const silent = new ApprovedAccountDeletion({accounts: {issuer, withAccountLock: async () => ({status: 'deleted'})}})
  await assert.rejects(silent.run({issuer, subject: EXPIRED}), /Hesap kilidi alınamadı/)
})

test('ID-90: hesap kaydında parola tutulmaz ve koruma alanını yalnız yönetici değiştirir', () => {
  const profile = JSON.parse(realm.components['org.keycloak.userprofile.UserProfileProvider'][0].config['kc.user.profile.config'][0])
  const byName = Object.fromEntries(profile.attributes.map(a => [a.name, a]))
  for (const name of ['idpassDeletionRequestedAt', 'idpassDeletionVerifiedAt', 'idpassDeletionCancelBefore', 'idpassDeletionHold']) {
    assert.ok(byName[name], name)
  }
  // The person never sees or changes the deletion fields on their own forms.
  for (const name of Object.keys(byName).filter(n => n.startsWith('idpassDeletion'))) {
    assert.deepEqual(byName[name].permissions, {view: ['admin'], edit: ['admin']}, name)
  }
  const source = readFileSync(new URL('../deletion.mjs', import.meta.url), 'utf8')
  assert.doesNotMatch(source, /password|console\./i)
})

test('Kilit yöneticisi döndükten sonra saklanan iş hesabı silemez', async () => {
  const {keycloak} = singleAccount(approvedRequest())
  let delayed
  const accounts = new KeycloakDeletionAccounts({
    url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN, fetch: keycloak.fetch,
    withAccountLock: async (key, work) => { delayed = work },
  })
  const job = new ApprovedAccountDeletion({accounts, now: () => NOW})
  await assert.rejects(job.run({issuer, subject: EXPIRED}), /Hesap kilidi alınamadı/)
  await assert.rejects(delayed(), /Hesap kilidi geçerli değil/)
  assert.equal(deletes(keycloak), 0)
})

test('Kilit alan kod onay denetimini atlayarak silme yapamaz', async () => {
  const {keycloak} = singleAccount(approvedRequest({hold: 'Koruma'}))
  const accounts = connect(keycloak)
  await accounts.withAccountLock(EXPIRED, async account => {
    assert.equal(account.remove, undefined)
  })
  assert.equal(deletes(keycloak), 0)
})

test('İlk okuma bitmeden bırakılan kilit silmeye izin vermez', async () => {
  const {keycloak} = singleAccount(approvedRequest())
  const started = Promise.withResolvers()
  const resume = Promise.withResolvers()
  let result
  const accounts = new KeycloakDeletionAccounts({
    url: authServerUrl, realm: realm.realm, token: async () => ADMIN_TOKEN,
    fetch: async (...args) => { started.resolve(); await resume.promise; return keycloak.fetch(...args) },
    withAccountLock: async (key, work) => {
      result = assert.rejects(work(), /Hesap kilidi geçerli değil/)
      await started.promise
    },
  })
  const job = new ApprovedAccountDeletion({accounts, now: () => NOW})
  await assert.rejects(job.run({issuer, subject: EXPIRED}), /Hesap kilidi alınamadı/)
  resume.resolve()
  await result
  assert.equal(deletes(keycloak), 0)
})
