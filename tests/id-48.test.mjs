import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

const options = {returnTo: 'http://localhost:5173/'}

// Stands in for keycloak-js 26. A real adapter exchanges the return code during init
// and refuses a second init on the same instance.
function provider() {
  const record = {inits: 0, exchanges: 0}
  let release
  const gate = new Promise(resolve => { release = resolve })
  const adapter = {
    async init() {
      if (++record.inits > 1) throw new Error("A 'Keycloak' instance can only be initialized once.")
      await gate
      record.exchanges++
      Object.assign(adapter, claims('user-48'), {authenticated: true})
      return true
    },
    login() {}, register() {}, logout() {}, updateToken() {},
  }
  return {adapter, record, release}
}

test('ID-48-A: eşzamanlı iki başlatmada sağlayıcı tek kez başlatılır', async () => {
  const {adapter, record, release} = provider()
  const first = new Idpass(adapter, options)
  const second = new Idpass(adapter, options)
  await assert.rejects(first.start(), {message: 'İstemci kapalı'})
  const starts = Promise.all([second.start(), second.start()])
  await new Promise(resolve => setImmediate(resolve))
  release()
  const states = await starts
  assert.equal(record.inits, 1)
  for (const state of states) assert.deepEqual(state, {status: 'authenticated', authenticated: true})
  assert.equal(first.identity, null)
  assert.deepEqual(second.identity, {issuer: 'http://localhost:8080/realms/idpass-local', subject: 'user-48'})
})

test('ID-48-B: aynı dönüş yinelenince yeni oturum oluşturulmaz', async () => {
  const {adapter, record, release} = provider()
  release()
  const first = new Idpass(adapter, options)
  await first.start()
  const ticket = first.ticket()
  assert.equal(record.exchanges, 1)

  // The page opens the same return again, for example after a remount.
  first.close()
  const again = new Idpass(adapter, options)
  const state = await again.start()
  assert.equal(record.inits, 1)
  assert.equal(record.exchanges, 1)
  assert.deepEqual(state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(again.identity, {issuer: 'http://localhost:8080/realms/idpass-local', subject: 'user-48'})

  await again.start()
  assert.equal(record.inits, 1)
  assert.equal(again.ticket(), ticket)
})
