import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

// Her örnek kendi sağlayıcısını ve istemcisini kurar. Örnekler durum paylaşmaz.
function sandbox() {
  const provider = {
    ...claims('user-51'), authenticated: true, refreshes: 0, logins: 0, gates: [],
    init: async () => true,
    updateToken() {
      provider.refreshes++
      return new Promise((resolve, reject) => provider.gates.push({resolve, reject}))
    },
    login: async () => { provider.logins++; Object.assign(provider, claims('user-51'), {authenticated: true}) },
    clearToken() { provider.authenticated = false; provider.tokenParsed = undefined },
  }
  const app = new Idpass(provider, {returnTo: 'http://localhost:5173/'})
  return {provider, app}
}
const tick = () => new Promise(resolve => setImmediate(resolve))

test('ID-51-A eşzamanlı üç yenileme sağlayıcıyı bir kez yeniler', async () => {
  const {provider, app} = sandbox()
  await app.start()
  const calls = [app.refresh(), app.refresh(), app.refresh()]
  await tick()
  assert.equal(provider.refreshes, 1)
  provider.gates[0].resolve(true)
  const states = await Promise.all(calls)
  for (const state of states) assert.equal(state.authenticated, true)
  assert.equal(provider.refreshes, 1)

  // Bekleyen çağrı temizlenir. Sonraki yenileme yeni bir istek açar.
  const next = app.refresh()
  await tick()
  assert.equal(provider.refreshes, 2)
  provider.gates[1].resolve(false)
  assert.equal((await next).authenticated, true)
})

test('ID-51-B başarısız ilk denemeden sonra sonraki deneme kilitli kalmaz', async () => {
  const {provider, app} = sandbox()
  await app.start()
  const calls = [app.refresh(), app.refresh()]
  await tick()
  provider.gates[0].reject(new Error('provider-private'))
  for (const call of calls) await assert.rejects(call, {message: 'Yeniden giriş gerekli'})
  assert.equal(provider.refreshes, 1)
  assert.equal(app.state.status, 'expired')

  // Başarısız deneme bekleyen çağrıyı bırakmaz. Yeni giriş hemen başlar.
  await app.login()
  assert.equal(provider.logins, 1)
  assert.equal(app.state.authenticated, true)
  const retry = app.refresh()
  await tick()
  assert.equal(provider.refreshes, 2)
  provider.gates[1].resolve(true)
  assert.equal((await retry).authenticated, true)
})
