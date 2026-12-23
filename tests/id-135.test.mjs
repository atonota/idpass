import assert from 'node:assert/strict'
import test from 'node:test'
import {fromFrappe} from '@atonota/idpass/frappe'
import {claims} from './provider.mjs'

const returnTo = 'http://localhost:5173/'
async function setup(onLocalLogout, errorLog) {
  const client = {...claims('uye'), authenticated: true, init: async () => true,
    clearToken() { this.authenticated = false }, logout: async () => {}}
  client.tokenParsed.sid = 'aktif'
  const auth = fromFrappe(client, {}, {returnTo, onLocalLogout, errorLog})
  await auth.start()
  assert.equal(auth.state.authenticated, true)
  return {auth, client, event: {issuer: client.tokenParsed.iss, subject: 'uye', sessionId: 'aktif'}}
}

test('ID-135-A yalnız eşleşen çıkış bildirimi yerel oturumu kapatır', async () => {
  let calls = 0
  const {auth, event} = await setup(() => { calls++ })
  assert.equal(auth.receiveLogout({...event, sessionId: 'eski'}), false)
  assert.equal(calls, 0)
  assert.equal(auth.receiveLogout(event), true)
  assert.equal(calls, 1)
  assert.equal(auth.receiveLogout(event), false)
  assert.equal(calls, 1)
  auth.close()
})

test('ID-135-B aynı oturumun yinelenen çıkış olayı bir kez işlenir', async () => {
  const calls = []
  const {auth, client} = await setup((...args) => { calls.push(args) })
  client.onAuthLogout()
  client.onAuthLogout()
  assert.deepEqual(calls, [[]])
  auth.close()
})

test('ID-135 uygulama çıkışı ile eşzamanlı bildirim yerel temizliği yinelemez', async () => {
  let calls = 0
  const {auth, client, event} = await setup(() => { calls++ })
  client.logout = async () => { auth.receiveLogout(event) }
  await auth.logout()
  assert.equal(calls, 1)
  auth.close()
})

for (const [kind, fail] of [
  ['throw', () => { throw new Error('private') }],
  ['reject', async () => { throw new Error('private') }],
]) {
  test('ID-135 yerel çıkış hatasında yalnız güvenli kod gönderilir ' + kind, async () => {
    const errors = []
    const {auth, client} = await setup(fail, entry => errors.push(entry))
    client.onAuthLogout()
    client.onAuthLogout()
    await Promise.resolve()
    assert.deepEqual(errors, [{code: 'local_logout_failed'}])
    assert.equal(auth.state.authenticated, false)
    auth.close()
  })
}
