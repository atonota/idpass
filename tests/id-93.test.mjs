import {claims} from './provider.mjs'
import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'

const home = 'http://localhost:5173/'

// Stand-in for keycloak-js: records where the browser would go after logout.
function browser() {
  const opened = []
  const adapter = {
    authenticated: false,
    async init() {
      Object.assign(adapter, claims('kisi-1'))
      adapter.authenticated = true
      return true
    },
    logout(options) { opened.push(options.redirectUri) },
    clearToken() { adapter.authenticated = false },
  }
  return {adapter, opened}
}

test('ID-93-A Kayıtlı ana sayfa çıkıştan sonra açılır', async () => {
  const {adapter, opened} = browser()
  const auth = new Idpass(adapter, {returnTo: home, logoutTargets: ['http://localhost:5173/hosca-kal']})
  await auth.start()
  assert.equal(auth.state.status, 'authenticated')
  await auth.logout(home)
  assert.deepEqual(opened, [home])
  assert.equal(auth.state.status, 'guest')

  const second = browser()
  const other = new Idpass(second.adapter, {returnTo: home, logoutTargets: ['http://localhost:5173/hosca-kal']})
  await other.start()
  await other.logout('http://localhost:5173/hosca-kal')
  assert.deepEqual(second.opened, ['http://localhost:5173/hosca-kal'])
})

test('ID-93-B İstekten gelen farklı adres açılmaz', async () => {
  for (const requested of [
    'https://kotu.example/', 'http://localhost:5173/baska', 'http://localhost:5173/?next=https://kotu.example/',
    'http://localhost:5173/#x', '//kotu.example/', 'javascript:alert(1)', {redirectUri: 'https://kotu.example/'}, 42,
  ]) {
    const {adapter, opened} = browser()
    const auth = new Idpass(adapter, {returnTo: home})
    await auth.start()
    await auth.logout(requested)
    assert.deepEqual(opened, [home], String(requested))
    assert.equal(auth.state.status, 'guest')
  }
})

test('ID-93 Kayıtlı çıkış adresleri kurulurken denetlenir', () => {
  for (const bad of [['https://kotu.example/?x=1'], ['ftp://localhost/'], 'http://localhost:5173/x', [{}]]) {
    assert.throws(() => new Idpass(browser().adapter, {returnTo: home, logoutTargets: bad}), TypeError)
  }
})
