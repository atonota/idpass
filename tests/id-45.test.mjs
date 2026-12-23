import test, {describe} from 'node:test'
import assert from 'node:assert/strict'

const returnTo = 'http://localhost:5173/'
const loginUrl = 'http://localhost:8080/realms/idpass-local/protocol/openid-connect/auth?client_id=idpass-local&redirect_uri=' + encodeURIComponent(returnTo)

// Each example gets its own globals, module copy and Keycloak stand-in.
function sandbox(globals) {
  const saved = new Map()
  for (const [key, value] of Object.entries(globals)) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key))
    Object.defineProperty(globalThis, key, {configurable: true, get: value})
  }
  return () => {
    for (const [key, descriptor] of saved) {
      if (descriptor) Object.defineProperty(globalThis, key, descriptor)
      else delete globalThis[key]
    }
  }
}

function keycloak(calls) {
  return {
    init: async config => { calls.push(['init', config.redirectUri]); return false },
    login: async () => calls.push(['login']),
    register: async () => calls.push(['register']),
    logout: async () => calls.push(['logout']),
    createLoginUrl: async () => loginUrl,
  }
}

describe('ID-45-A penceresiz deneme ortamı', () => {
  test('Paket belge nesnesi olmadan yüklenir', async () => {
    const touched = []
    const restore = sandbox(Object.fromEntries(['document', 'window', 'location', 'navigator', 'self']
      .map(key => [key, () => { touched.push(key) }])))
    try {
      const {Idpass} = await import('../headless.mjs?id-45-a')
      const calls = [], visited = []
      const app = new Idpass(keycloak(calls), {returnTo, navigate: url => visited.push(url)})
      await app.start()
      await app.login()
      await app.resetPassword()
      assert.deepEqual(touched, [])
      assert.equal(app.state.status, 'guest')
      assert.deepEqual(visited, [loginUrl.replace('/auth?', '/forgot-credentials?')])
    } finally {
      restore()
    }
  })
})

describe('ID-45-B eksik yönlendirme desteği', () => {
  test('Kullanıcı işleminde açıklanmış hata döner', async () => {
    const assigned = []
    const restore = sandbox({location: () => ({assign: url => assigned.push(url)})})
    try {
      const {Idpass} = await import('../headless.mjs?id-45-b')
      const calls = []
      const app = new Idpass(keycloak(calls), {returnTo})
      await app.start()
      await assert.rejects(app.resetPassword(), error =>
        error.code === 'IDPASS_NO_REDIRECT' && /navigate/.test(error.message))
      assert.deepEqual(assigned, [])
      assert.equal(app.state.status, 'guest')

      const bare = new Idpass({init: async () => false}, {returnTo})
      await assert.rejects(bare.login(), {code: 'IDPASS_NO_REDIRECT'})
      await assert.rejects(bare.register(), {code: 'IDPASS_NO_REDIRECT'})
      assert.equal(bare.state.status, 'idle')
    } finally {
      restore()
    }
  })

  test('Tarayıcı sağlayıcısı yönlendirmeyi üstlenir', async () => {
    const {BrowserNavigator} = await import('../browser.mjs')
    const assigned = []
    const provider = new BrowserNavigator({assign: url => assigned.push(url)})
    const {Idpass} = await import('../headless.mjs')
    const app = new Idpass(keycloak([]), {returnTo, navigate: provider.navigate})
    await app.resetPassword()
    assert.equal(assigned.length, 1)
    assert.throws(() => new BrowserNavigator(undefined), {code: 'IDPASS_NO_REDIRECT'})
  })
})
