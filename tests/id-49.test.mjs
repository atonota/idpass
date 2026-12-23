import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, ProtectedPage} from '../headless.mjs'
import {claims} from './provider.mjs'

// Each example gets its own storage, so the two cases never share a return record.
function memoryStorage() {
  const items = new Map()
  return {
    getItem: key => items.has(key) ? items.get(key) : null,
    setItem: (key, value) => items.set(key, String(value)),
    removeItem: key => items.delete(key),
    get size() { return items.size },
  }
}

// Keycloak redirects away on login. The next page load finishes the callback in init().
function leavingProvider(seen) {
  return {...claims('test'), init: async () => false, login: async options => { seen.push(options) }}
}
function returningProvider(sub) {
  const provider = {...claims(sub), init: async () => { provider.authenticated = true; return true }}
  return provider
}

const {authServerUrl, realm, clientId} = claims('test')
const key = 'idpass:return:idpass:provider:' + JSON.stringify([authServerUrl, realm, clientId, 'http://localhost:5173/'])
const options = {location: {href: 'http://localhost:5173/#state=ok&code=callback'}, returnTo: 'http://localhost:5173/', screens: ['/profile']}

test('ID-49-A: kayıtlı profil sayfası girişten sonra yeniden açılır', async () => {
  const storage = memoryStorage(), seen = [], opened = []
  const before = new Idpass(leavingProvider(seen), {...options, storage, route: path => opened.push(path)})
  const page = new ProtectedPage(before, async () => 'profil', {path: '/profile'})
  assert.equal(await page.open(), null)
  assert.equal(seen[0].redirectUri, 'http://localhost:5173/')
  assert.equal(storage.size, 1)
  assert.deepEqual(opened, [])

  const after = new Idpass(returningProvider('user-49a'), {...options, storage, route: path => opened.push(path)})
  await after.start()
  assert.equal(after.state.authenticated, true)
  assert.deepEqual(opened, ['/profile'])
  assert.equal(storage.size, 0)

  const again = new Idpass(returningProvider('user-49a'), {...options, storage, route: path => opened.push(path)})
  await again.start()
  assert.deepEqual(opened, ['/profile'])
})

test('ID-49-B: dış alan adı içeren dönüş yalnız başlangıç ekranını açar', async () => {
  for (const returnPath of ['https://evil.example/profile', '//evil.example/profile', '/\\evil.example/profile', '/admin']) {
    const storage = memoryStorage(), opened = []
    const before = new Idpass(leavingProvider([]), {...options, storage})
    await before.login({returnPath})
    assert.ok(!storage.getItem(key).includes('evil'))

    const after = new Idpass(returningProvider('user-49b'), {...options, storage, route: path => opened.push(path)})
    await after.start()
    assert.equal(after.state.authenticated, true)
    assert.deepEqual(opened, ['/'], returnPath)
  }

  const storage = memoryStorage(), opened = []
  storage.setItem(key, JSON.stringify({transaction: 'x', target: '//evil.example/', expires: Date.now() + 60000}))
  const tampered = new Idpass(returningProvider('user-49b'), {...options, storage, route: path => opened.push(path)})
  await tampered.start()
  assert.deepEqual(opened, ['/'])
})

test('ID-49: dönüş kaydı başarısız girişte açılmaz ve süresi dolunca başlangıca döner', async () => {
  const storage = memoryStorage(), opened = []
  await new Idpass(leavingProvider([]), {...options, storage}).login({returnPath: '/profile'})
  const guest = new Idpass({...claims('test'), init: async () => false}, {...options, storage, route: path => opened.push(path)})
  await guest.start()
  assert.deepEqual(opened, [])
  assert.equal(storage.size, 0)

  storage.setItem(key, JSON.stringify({transaction: 'x', target: '/profile', expires: Date.now() - 1}))
  await new Idpass(returningProvider('user-49c'), {...options, storage, route: path => opened.push(path)}).start()
  assert.deepEqual(opened, ['/'])
})

test('Olağan sayfa açılışı önceki girişteki ekranı açmaz', async () => {
  const storage = memoryStorage(), opened = []
  await new Idpass(leavingProvider([]), {...options, storage}).login({returnPath: '/profile'})
  const app = new Idpass(returningProvider('member'), {...options, storage,
    location: {href: options.returnTo}, route: path => opened.push(path)})
  await app.start()
  assert.deepEqual(opened, [])
  assert.equal(storage.size, 0)
})
