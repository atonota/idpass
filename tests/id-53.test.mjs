import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ErrorMessages} from '../headless.mjs'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'

// Each example gets its own provider and client, so the two cases share no state.
function signedIn(updateToken) {
  return {
    ...claims('user-53'),
    authenticated: true,
    init: async () => true,
    login: async () => {},
    updateToken,
    clearToken() { this.authenticated = false },
  }
}

test('ID-53-A süresi dolan oturum Türkçe yeniden giriş açıklaması gösterir', async () => {
  const provider = signedIn(async () => { throw {error: 'invalid_grant', error_description: 'Session not active'} })
  const app = new Idpass(provider, {returnTo, locale: 'tr-TR'})
  const seen = []
  app.subscribe(state => seen.push([state.status, app.notice]))
  await app.start()
  assert.equal(app.notice, null)

  await assert.rejects(app.authorize(), {message: 'Yeniden giriş gerekli'})

  assert.equal(app.state.status, 'expired')
  assert.equal(app.notice, 'Oturumunuzun süresi doldu. Devam etmek için yeniden giriş yapın.')
  assert.deepEqual(seen.at(-1), ['expired', app.notice])
  assert.doesNotMatch(app.notice, /invalid_grant|Session not active/)
})

test('ID-53-B bilinmeyen sağlayıcı kodu teknik ayrıntı göstermez', async () => {
  const secret = {error: 'kc_db_pool_exhausted', error_description: 'java.sql.SQLException at db01.internal:5432'}
  const provider = {init: async () => false, login: async () => { throw secret }}
  const app = new Idpass(provider, {returnTo})
  const seen = []
  app.subscribe(state => seen.push([state.status, app.notice]))

  const failure = await app.login().catch(error => error)

  assert.equal(app.state.status, 'error')
  assert.equal(app.notice, 'Bir sorun oluştu. Lütfen yeniden deneyin.')
  assert.deepEqual(seen.at(-1), ['error', app.notice])
  for (const shown of [app.notice, failure.message, JSON.stringify(app.state)]) {
    assert.doesNotMatch(shown, /kc_db_pool_exhausted|SQLException|db01|5432/)
  }
})

test('Bilinen kodlar dil sözlüğüyle eşleşir', () => {
  const tr = new ErrorMessages('tr'), en = new ErrorMessages('en')
  assert.equal(tr.describe('access_denied'), 'Giriş tamamlanmadı. İsterseniz yeniden deneyin.')
  assert.equal(en.describe('session_expired'), 'Your session has expired. Sign in again to continue.')
  for (const code of ['__proto__', 'constructor', 'unknown', undefined, 42, 'x'.repeat(65)]) {
    assert.equal(tr.describe(code), 'Bir sorun oluştu. Lütfen yeniden deneyin.')
  }
})

test('Keycloak dönüşündeki hata kodu başlangıçta çevrilir', async () => {
  const provider = {}
  provider.init = async () => {
    provider.onAuthError({error: 'temporarily_unavailable', error_description: 'internal'})
    throw {error: 'temporarily_unavailable', error_description: 'internal'}
  }
  const app = new Idpass(provider, {returnTo, locale: 'en'})
  await assert.rejects(app.start(), {message: 'Kimlik hizmeti başlatılamadı'})
  assert.equal(app.notice, 'The sign-in service is not responding. Try again shortly.')
  app.close()
  assert.equal(app.notice, null)
  assert.equal(provider.onAuthError, undefined)
})
