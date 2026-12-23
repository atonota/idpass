import assert from 'node:assert/strict'
import test from 'node:test'
import {fromFrappe} from '../frappe.mjs'

function client(reason, errorLog) {
  const adapter = {
    authServerUrl: 'http://localhost:8080', realm: 'idpass-local', clientId: 'idpass-local',
    authenticated: false, init: async () => false, login: async () => { throw reason },
    register: async () => {}, logout: async () => {}, updateToken: async () => true, clearToken() {},
  }
  return fromFrappe(adapter, {}, {returnTo: 'http://localhost:5173/', errorLog})
}

test('ID-118-A hata kodu ve işlem kimliği dışında bilgi kaydedilmez', async () => {
  const entries = []
  const transactionId = '1a3fd2b0-a110-4e5a-87ac-1f9d568a2b22'
  const auth = client({error: 'temporarily_unavailable', transactionId, password: 'private',
    url: 'https://example.org/callback?code=secret#token', headers: {Authorization: 'private'}},
  entry => entries.push(entry))
  await auth.start()
  await assert.rejects(auth.login(), /Kimlik işlemi/)
  assert.deepEqual(entries, [{code: 'temporarily_unavailable', transactionId}])
  auth.close()
})

test('ID-118-B adres ve bilinmeyen hata alanları kayda taşınmaz', async () => {
  const entries = []
  const auth = client({error: 'private_value', transactionId: 'https://example.org/?code=secret',
    message: 'private', redirect_uri: '/?code=secret'}, entry => entries.push(entry))
  await auth.start()
  await assert.rejects(auth.login(), /Kimlik işlemi/)
  assert.deepEqual(entries, [{code: 'unknown_error'}])
  auth.close()
})

test('günlük hatası giriş hatasını değiştirmez', async () => {
  const auth = client({error: 'server_error'}, async () => { throw new Error('private') })
  await auth.start()
  await assert.rejects(auth.login(), /Kimlik işlemi/)
  assert.equal(auth.state.status, 'error')
  auth.close()
})
