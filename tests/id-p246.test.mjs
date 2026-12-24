import assert from 'node:assert/strict'
import test from 'node:test'
import {fromFrappe} from '../frappe.mjs'
import {claims} from './provider.mjs'

// Marked trial values. None of them may reach an application log.
const MARK = 'DENEME-P246'
const PASSWORD = MARK + '-parola'
const SESSION = MARK + '-oturum'
const TOKEN = MARK + '-erisim'
const requestId = '7c1e5a40-9b2d-4f6e-8a31-2d4c6b8e0f46'

function client({login, tokenParsed}) {
  const adapter = {
    ...claims('kullanici-p246'), authenticated: false,
    init: async () => false, login,
    register: async () => {}, logout: async () => {}, updateToken: async () => true, clearToken() {},
  }
  if (tokenParsed) adapter.tokenParsed = {...adapter.tokenParsed, ...tokenParsed}
  return adapter
}

function session(adapter, entries) {
  const log = entry => entries.push(entry)
  return fromFrappe(adapter, {}, {returnTo: 'http://localhost:5173/', errorLog: log, sessionLog: log})
}

test('ID-P246-A başarılı oturum istek numarasıyla kaydedilir, oturum bilgisi kayda girmez', async () => {
  const entries = []
  const adapter = client({
    tokenParsed: {jti: 'onrtac:' + requestId, sid: SESSION, session_state: SESSION, password: PASSWORD},
    login: async () => {
      adapter.authenticated = true
      adapter.token = TOKEN
      adapter.refreshToken = TOKEN
      adapter.sessionId = SESSION
    },
  })
  const auth = session(adapter, entries)
  await auth.start()
  await auth.login()
  assert.equal(auth.state.status, 'authenticated')
  assert.deepEqual(entries, [{code: 'login_succeeded', transactionId: requestId}])
  assert.ok(!JSON.stringify(entries).includes(MARK))
  auth.close()
})

test('ID-P246-B hatalı oturumda parola ve oturum bilgisi kayda girmez', async () => {
  const entries = []
  const adapter = client({
    login: async () => {
      throw {error: 'invalid_grant', transactionId: requestId, password: PASSWORD,
        session_state: SESSION, url: 'http://localhost:5173/?code=' + TOKEN}
    },
  })
  const auth = session(adapter, entries)
  await auth.start()
  await assert.rejects(auth.login(), /Kimlik işlemi/)
  assert.deepEqual(entries, [{code: 'invalid_grant', transactionId: requestId}])
  assert.ok(!JSON.stringify(entries).includes(MARK))
  auth.close()
})

test('ID-P246 istek numarası biçimsizse başarı kaydı yalnız sonucu taşır', async () => {
  const entries = []
  const adapter = client({
    tokenParsed: {jti: SESSION},
    login: async () => { adapter.authenticated = true },
  })
  const auth = session(adapter, entries)
  await auth.start()
  await auth.login()
  assert.deepEqual(entries, [{code: 'login_succeeded'}])
  auth.close()
})
