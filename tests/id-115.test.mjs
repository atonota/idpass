import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'

const returnTo = 'http://localhost:5173/'
const issuer = 'http://localhost:8080/realms/idpass-local'

// Stands in for the time source. Each sample gets its own clock and timers.
class FakeClock {
  time = 1_000_000
  timers = new Map()
  next = 1
  now = () => this.time
  setTimeout = (fn, ms) => { const id = this.next++; this.timers.set(id, {fn, at: this.time + ms}); return id }
  clearTimeout = id => { this.timers.delete(id) }
  advance(ms) {
    this.time += ms
    for (const [id, timer] of [...this.timers]) {
      if (timer.at <= this.time) { this.timers.delete(id); timer.fn() }
    }
  }
}

// Stands in for the Keycloak adapter. Keycloak checks the password and sets the back-off.
// Known accounts and unknown accounts fail the same way, so the result cannot reveal an account.
class LocalKeycloak {
  authServerUrl = 'http://localhost:8080'
  realm = 'idpass-local'
  clientId = 'idpass-local'
  authenticated = false
  attempts = []
  constructor(script) { this.script = script }
  async init() { return false }
  async login(options) {
    this.attempts.push(options)
    const step = this.script.shift()
    if (step === 'ok') {
      this.authenticated = true
      this.tokenParsed = {iss: issuer, sub: 'user-1', azp: this.clientId,
        exp: Math.floor(Date.now() / 1000) + 300, email_verified: true}
      return
    }
    throw step
  }
}

function lockout(seconds, detail) {
  return Object.assign(new Error(detail), {retryAfter: seconds})
}

test('ID-115-A: otuz saniyelik örnek engel bitince yeniden deneme açılır', async () => {
  const clock = new FakeClock()
  const provider = new LocalKeycloak([lockout(30, 'user-1 temporarily disabled'), 'ok'])
  const app = new Idpass(provider, {returnTo, clock})
  const seen = []
  app.subscribe(state => seen.push(state))

  await assert.rejects(app.login(), {message: 'Yeniden denemeden önce bekleyin'})
  assert.deepEqual(app.state, {status: 'throttled', authenticated: false, retryAfter: 30,
    retryAt: clock.time + 30_000, announce: 'polite',
    message: 'Çok sayıda deneme yaptınız. 30 saniye bekleyin. Sonra yeniden deneyin.'})
  assert.ok(Object.isFrozen(app.state))

  // While waiting, the button press does not reach Keycloak.
  clock.advance(29_000)
  await assert.rejects(app.login(), {message: 'Yeniden denemeden önce bekleyin'})
  assert.equal(provider.attempts.length, 1)
  assert.equal(app.state.status, 'throttled')

  clock.advance(1_000)
  assert.deepEqual(app.state, {status: 'guest', authenticated: false})
  assert.equal(clock.timers.size, 0)

  await app.login()
  assert.equal(app.state.authenticated, true)
  assert.equal(provider.attempts.length, 2)
  assert.ok(seen.some(state => state.status === 'throttled'))
  app.close()
})

test('ID-115-A: Retry-After başlığı ve İngilizce metin okunur', async () => {
  const clock = new FakeClock()
  const failure = Object.assign(new Error('locked'), {headers: new Headers({'Retry-After': '120'})})
  const app = new Idpass(new LocalKeycloak([failure]), {returnTo, clock, locale: 'en'})
  await assert.rejects(app.login())
  assert.equal(app.state.retryAfter, 120)
  assert.equal(app.state.message, 'Too many attempts. Wait 2 minutes. Then try again.')
  app.close()
  assert.equal(clock.timers.size, 0)
})

test('ID-115-A: geçersiz ya da aşırı süre bekleme açmaz', async () => {
  for (const value of [0, -5, 'abc', Infinity, 10 ** 9]) {
    const clock = new FakeClock()
    const app = new Idpass(new LocalKeycloak([lockout(value, 'x')]), {returnTo, clock})
    await assert.rejects(app.login(), {message: value === 10 ** 9 ? 'Yeniden denemeden önce bekleyin' : 'Kimlik işlemi tamamlanamadı'})
    if (value === 10 ** 9) assert.equal(app.state.retryAfter, 86_400)
    else assert.deepEqual(app.state, {status: 'error', authenticated: false})
    app.close()
  }
})

test('ID-115-B: kayıtsız hesap denemesi hesabın varlığını açıklamaz', async () => {
  const run = async failure => {
    const clock = new FakeClock()
    const app = new Idpass(new LocalKeycloak([failure]), {returnTo, clock})
    const error = await app.login().catch(e => e)
    const result = {error: error.message, state: app.state}
    app.close()
    return result
  }

  const known = await run(new Error('invalid_credentials user-1'))
  const unknown = await run(new Error('user_not_found kayitsiz@example.test'))
  assert.deepEqual(unknown, known)
  assert.deepEqual(unknown.state, {status: 'error', authenticated: false})

  const knownWait = await run(lockout(30, 'user-1 temporarily disabled'))
  const unknownWait = await run(lockout(30, 'user_not_found kayitsiz@example.test'))
  assert.deepEqual(unknownWait, knownWait)
  const text = JSON.stringify(unknownWait)
  for (const leak of ['kayitsiz', 'example.test', 'user_not_found', 'hesap', 'kayıt']) {
    assert.equal(text.toLowerCase().includes(leak), false, leak)
  }
})
