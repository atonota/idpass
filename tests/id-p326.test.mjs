// ID-P326 (IP-S03): the promised sign-in load is applied to a trial set.
// Every attempt goes through Idpass.login(). The trial keeps the duration and the outcome of each one.
// Slow and failed attempts stay in the count. The verdict is made only after all attempts ended.
// CI has no Keycloak, so a local stand-in with a fixed number of workers answers the sign-ins.
// A live Keycloak load run is not part of this test.
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import test from 'node:test'
import {Idpass, LoginTimings, LoginLoadTrial} from '@atonota/idpass'

const realm = JSON.parse(readFileSync(new URL('../keycloak.json', import.meta.url), 'utf8'))
const client = realm.clients[0]
const returnTo = client.redirectUris[0]
const origin = 'http://localhost:8080'
const issuer = `${origin}/realms/${realm.realm}`
const {version} = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))

// Virtual clock. Many sign-ins run at the same time. Time jumps to the next timer only
// after every waiting promise had its turn, so the order of events is always the same.
class Clock {
  #time = 1_700_000_000_000
  #timers = new Map()
  #seq = 0
  now = () => this.#time
  setTimeout = (fn, ms) => { const id = ++this.#seq; this.#timers.set(id, {at: this.#time + Math.max(0, ms), id, fn}); return id }
  clearTimeout = id => { this.#timers.delete(id) }
  async drive(promise) {
    let settled = false
    promise.then(() => { settled = true }, () => { settled = true })
    for (;;) {
      for (let i = 0; i < 20; i++) await new Promise(resolve => setImmediate(resolve))
      if (settled) return promise
      const next = [...this.#timers.values()].sort((a, b) => a.at - b.at || a.id - b.id)[0]
      if (!next) throw new Error('Deneme ilerlemiyor')
      this.#timers.delete(next.id)
      this.#time = next.at
      next.fn()
    }
  }
}

// Local stand-in for Keycloak under load. No request leaves this process.
// `workers` sign-ins are served at once. The others wait in line, as on a busy server.
function localKeycloak(clock, {workers, serviceMs, outcomeOf}) {
  const line = []
  let busy = 0
  const served = {count: 0, late: 0}
  const next = () => {
    while (busy < workers && line.length) {
      const job = line.shift()
      busy++
      clock.setTimeout(() => {
        busy--
        served.count++
        job.finish()
        next()
      }, serviceMs(job.index))
    }
  }
  const adapterFor = index => {
    const subject = 'deneme-p326-' + index
    const adapter = {
      authServerUrl: origin, realm: realm.realm, clientId: client.clientId, authenticated: false,
      init: async () => false,
      clearToken() { adapter.authenticated = false; adapter.token = undefined; adapter.tokenParsed = undefined },
      login: options => {
        assert.equal(options.redirectUri, returnTo)
        assert.equal(options.password, undefined)
        const outcome = outcomeOf(index)
        // A hanging answer never comes back. Only the app's own limit ends the wait.
        if (outcome === 'hang') return new Promise(() => {})
        return new Promise((resolve, reject) => {
          line.push({index, finish: () => {
            if (outcome === 'denied') return reject({error: 'access_denied'})
            adapter.authenticated = true
            adapter.token = 'raw-token-' + subject
            adapter.tokenParsed = {sub: subject, iss: issuer, azp: client.clientId,
              exp: Math.floor(clock.now() / 1000) + 300, email_verified: true}
            resolve()
          }})
          next()
        })
      },
    }
    return adapter
  }
  return {adapterFor, served}
}

// The promised load and the approved limits for this trial.
const TRAFFIC = {perSecond: 20, seconds: 10}
const LIMITS = {p95Ms: 800, maxErrorRate: 0.05, minPerSecond: 19}

function signIn(clock, keycloak, apps) {
  return async (index, timings) => {
    const app = new Idpass(keycloak.adapterFor(index), {returnTo, clock, timings, loginTimeout: 2000})
    apps.push(app)
    return app.login().then(state => state.status)
  }
}

test('id-p326.test.mjs#bir: söz verilen yük onaylı sınırlar içinde kalır', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  // Eight workers serve one sign-in in 120 to 280 ms. That is about 40 sign-ins a second.
  // Every 50th person cancels. Two answers never come back.
  const keycloak = localKeycloak(clock, {
    workers: 8,
    serviceMs: i => 120 + (i % 5) * 40,
    outcomeOf: i => i === 37 || i === 137 ? 'hang' : i % 50 === 49 ? 'denied' : 'success',
  })
  const apps = []
  const trial = new LoginLoadTrial({version, environment: 'yerel deneme kümesi', traffic: TRAFFIC, limits: LIMITS, timings, clock})
  const evidence = await clock.drive(trial.run(signIn(clock, keycloak, apps)))
  for (const app of apps) app.close()

  assert.equal(evidence.passed, true)
  assert.deepEqual(evidence.reasons, [])
  assert.equal(evidence.version, version)
  assert.equal(evidence.environment, 'yerel deneme kümesi')
  assert.deepEqual(evidence.expected, {...LIMITS, perSecond: 20, seconds: 10, total: 200})
  assert.ok(evidence.steps.length >= 3)
  assert.match(evidence.steps.join(' '), /200 giriş/)

  const seen = evidence.observed
  assert.equal(seen.total, 200)
  assert.equal(seen.success, 194)
  assert.equal(seen.failure, 4)
  assert.equal(seen.timeout, 2)
  assert.equal(seen.errorRate, 0.03)
  assert.equal(seen.perSecond, 20)
  // The two hanging answers stay in the count with the full wait.
  assert.equal(seen.maxMs, 2000)
  assert.ok(seen.p50Ms >= 120 && seen.p50Ms <= 280)
  assert.ok(seen.p95Ms <= LIMITS.p95Ms)
  assert.ok(seen.p99Ms >= seen.p95Ms)
  assert.equal(timings.entries.length, 200)
  // Only outcome and duration are kept. No account, token or address enters the evidence.
  assert.doesNotMatch(JSON.stringify(evidence), /deneme-p326-|raw-token|localhost/)
  assert.ok(Object.isFrozen(evidence))
})

test('id-p326.test.mjs#iki: yavaş ve başarısız istekler hesaptan çıkmaz, aşım geçer sayılmaz', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  // Two workers serve about 10 sign-ins a second. The promised load is 20 a second.
  const keycloak = localKeycloak(clock, {workers: 2, serviceMs: i => 120 + (i % 5) * 40, outcomeOf: () => 'success'})
  const apps = []
  const trial = new LoginLoadTrial({version, environment: 'yerel deneme kümesi', traffic: TRAFFIC, limits: LIMITS, timings, clock})
  const evidence = await clock.drive(trial.run(signIn(clock, keycloak, apps)))

  assert.equal(evidence.passed, false)
  assert.deepEqual(evidence.reasons, ['p95', 'error-rate'])
  const seen = evidence.observed
  // All 200 attempts are counted. The line grows and late sign-ins hit the 2 second limit.
  assert.equal(seen.total, 200)
  assert.equal(seen.success + seen.failure + seen.timeout, 200)
  assert.ok(seen.timeout > 10)
  assert.equal(seen.p95Ms, 2000)
  assert.equal(seen.maxMs, 2000)
  assert.ok(seen.errorRate > LIMITS.maxErrorRate)
  assert.ok(timings.entries.filter(entry => entry.outcome === 'timeout').every(entry => entry.ms === 2000))
  // A late answer opens no session.
  // The line keeps working after the trial. A late answer still opens no session.
  await clock.drive(new Promise(resolve => setImmediate(resolve)).then(() => new Promise(resolve => clock.setTimeout(resolve, 60_000))))
  assert.equal(apps.filter(app => app.state.authenticated).length, seen.success)
  for (const app of apps) app.close()
})

test('Ölçülmeyen giriş eksik ölçüm sayılır ve deneme geçmez', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const keycloak = localKeycloak(clock, {workers: 8, serviceMs: () => 100, outcomeOf: () => 'success'})
  const apps = []
  const run = signIn(clock, keycloak, apps)
  const trial = new LoginLoadTrial({version, environment: 'yerel deneme kümesi', traffic: {perSecond: 10, seconds: 2}, limits: LIMITS, timings, clock})
  // One attempt breaks before it reaches Idpass. It leaves no measurement.
  const evidence = await clock.drive(trial.run((index, entry) => index === 5 ? Promise.reject(new Error('bozuk')) : run(index, entry)))
  for (const app of apps) app.close()
  assert.equal(evidence.passed, false)
  assert.ok(evidence.reasons.includes('missing'))
  assert.equal(evidence.observed.total, 20)
  assert.equal(evidence.observed.missing, 1)
  assert.match(evidence.steps.join(' '), /19 giriş ölçüldü. 1 girişin ölçümü eksik/)
  assert.equal(evidence.observed.errorRate, 0.05)
})

test('Deneme üretim ortamında ve eksik sınırla başlamaz', () => {
  const timings = new LoginTimings({target: 500})
  const base = {version, environment: 'yerel deneme kümesi', traffic: TRAFFIC, limits: LIMITS, timings}
  assert.throws(() => new LoginLoadTrial({...base, environment: 'production'}), /deneme ortamı/)
  assert.throws(() => new LoginLoadTrial({...base, environment: 'canlı üretim'}), /deneme ortamı/)
  assert.throws(() => new LoginLoadTrial({...base, limits: {p95Ms: 800}}), /sınır/)
  assert.throws(() => new LoginLoadTrial({...base, traffic: {perSecond: 0, seconds: 10}}), /trafik/)
  assert.throws(() => new LoginLoadTrial({...base, version: ''}), /sürüm/)
})

test('İki kayıt eksik denemeyi gizleyemez, reddedilen giriş başarı sayılmaz', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const trial = new LoginLoadTrial({version, environment: 'test', traffic: {perSecond: 3, seconds: 1},
    limits: {minPerSecond: 1, maxErrorRate: 0, p95Ms: 500}, timings, clock})
  const result = await clock.drive(trial.run((index, entry) => {
    if (index === 1) throw new Error('eksik')
    entry.record('success', 42)
    if (index === 0) entry.record('success', 43)
    if (index === 2) return Promise.reject(new Error('iptal'))
  }))
  assert.equal(result.passed, false)
  assert.equal(result.observed.success, 0)
  assert.equal(result.observed.errorRate, 1)
})

test('Üçte bir hata oranı yuvarlamayla onay sınırına düşmez', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const trial = new LoginLoadTrial({version, environment: 'test', traffic: {perSecond: 3, seconds: 1},
    limits: {minPerSecond: 1, maxErrorRate: 0.333333, p95Ms: 500}, timings, clock})
  const result = await clock.drive(trial.run((index, entry) => entry.record(index ? 'success' : 'failure', 50)))
  assert.equal(result.passed, false)
  assert.ok(result.reasons.includes('error-rate'))
})

test('Başlatma hızı yuvarlanarak alt sınırı geçmiş görünmez', async () => {
  const clock = new Clock()
  const timings = new LoginTimings({target: 500})
  const trial = new LoginLoadTrial({version, environment: 'test', traffic: {perSecond: 2, seconds: 1},
    limits: {minPerSecond: 2, maxErrorRate: 0, p95Ms: 500}, timings,
    clock: {now: clock.now, setTimeout: (fn, ms) => clock.setTimeout(fn, ms + 0.125)}})
  const result = await clock.drive(trial.run((_, entry) => entry.record('success', 25)))
  assert.equal(result.observed.success, 2)
  assert.ok(result.observed.perSecond < 2)
  assert.equal(Number(result.observed.perSecond.toFixed(3)), 2)
  assert.deepEqual(result.reasons, ['rate'])
  assert.equal(result.passed, false)
})
