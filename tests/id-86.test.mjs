import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {fromFrappe} from '../frappe.mjs'
import {claims} from './provider.mjs'

// Her örnek kendi Keycloak örneğini, istemcisini ve saklama alanını kurar. Örnekler durum paylaşmaz.
// Örnek Keycloak, Account REST API'nin kimlik bilgisi yanıtını ve geçiş anahtarıyla girişi temsil eder.
function sandbox(credentials) {
  const subject = 'user-86-' + Math.random().toString(36).slice(2)
  const store = new Map(credentials.map(([id, type]) => [id, type]))
  const requests = []
  const logins = []
  let token = 'token-' + Math.random().toString(36).slice(2)
  let authTime = Math.floor(Date.now() / 1000) - 3600

  const issue = () => {
    const base = claims(subject)
    base.tokenParsed.auth_time = authTime
    token = 'token-' + Math.random().toString(36).slice(2)
    return {...base, token, authenticated: true}
  }
  const provider = {
    ...issue(),
    init: async () => true,
    updateToken: async () => { Object.assign(provider, issue()); return true },
    // Keycloak yeni girişi zorunlu tutar: prompt=login ve max_age=0.
    login: async options => {
      logins.push(options)
      if (options?.prompt === 'login' && options?.maxAge === 0) authTime = Math.floor(Date.now() / 1000)
      Object.assign(provider, issue())
    },
    clearToken() { provider.authenticated = false; provider.tokenParsed = undefined; provider.token = undefined },
    // Geçiş anahtarıyla giriş yalnız Keycloak'ta kayıtlı anahtarla olur.
    signInWithPasskey: id => store.get(id) === 'webauthn-passwordless',
  }
  const fetch = async (url, {method, headers}) => {
    requests.push({method, url})
    if (headers.Authorization !== 'Bearer ' + provider.token) return {ok: false, status: 401}
    const prefix = 'http://localhost:8080/realms/idpass-local/account/credentials'
    if (!url.startsWith(prefix)) return {ok: false, status: 404}
    if (method === 'GET') {
      const types = ['password', 'otp', 'webauthn', 'webauthn-passwordless']
      return {ok: true, json: async () => types.map(type => ({
        type, removeable: type !== 'password',
        userCredentialMetadatas: [...store].filter(([, t]) => t === type).map(([id]) => ({credential: {id, type}})),
      }))}
    }
    return {ok: false, status: 405}
  }
  const memory = new Map()
  const storage = {
    getItem: key => memory.get(key) ?? null,
    setItem: (key, value) => memory.set(key, String(value)),
    removeItem: key => memory.delete(key),
  }
  const open = () => new Idpass(provider, {returnTo: 'http://localhost:5173/', fetch, storage})
  return {provider, store, requests, logins, memory, storage, fetch, open, setPasswordless: () => store.delete('password-1')}
}

test('ID-86-A ikinci doğrulama yolu olan hesapta silinen anahtar yeniden kullanılamaz', async () => {
  const box = sandbox([['password-1', 'password'], ['lost-1', 'webauthn-passwordless'], ['phone-2', 'webauthn-passwordless']])
  const app = box.open()
  await app.start()
  assert.equal(app.state.authenticated, true)

  // Eski oturumla silme olmaz. Önce yeni kimlik doğrulaması istenir.
  await app.removePasskey('lost-1')
  assert.deepEqual(box.logins, [{redirectUri: 'http://localhost:5173/', prompt: 'login', maxAge: 0}])
  assert.equal(box.requests.some(r => r.method === 'DELETE'), false)
  assert.equal(box.store.has('lost-1'), true)
  // Saklama alanında oturum anahtarı yoktur.
  for (const value of box.memory.values()) assert.equal(value.includes(box.provider.token), false)

  // Keycloak'tan dönüşte sayfa yeniden açılır.
  app.close()
  const back = box.open()
  assert.equal(await back.completePasskeyRemoval({confirm: async ({credentialId}) => credentialId === 'lost-1'}), 'pending')
  assert.deepEqual(box.logins[1], {redirectUri: 'http://localhost:5173/', action: 'delete_credential:lost-1'})
  assert.equal(box.store.has('lost-1'), true)
  // Kullanıcı Keycloak'ta silmeyi onaylar. Dönüşte sunucu listesini yeniden oku.
  back.close()
  box.store.delete('lost-1')
  const returned = box.open()
  assert.equal(await returned.completePasskeyRemoval(), 'removed')
  assert.equal(returned.state.authenticated, true)

  // Yalnız seçilen anahtar gider. Öteki anahtar ve parola kalır.
  assert.equal(box.requests.some(r => r.method === 'DELETE'), false)
  assert.deepEqual([...box.store.keys()].sort(), ['password-1', 'phone-2'])
  assert.equal(box.provider.signInWithPasskey('lost-1'), false)
  assert.equal(box.provider.signInWithPasskey('phone-2'), true)

  // Bekleyen istek bir kez tüketilir. Aynı dönüş ikinci kez silme yapmaz.
  assert.equal(await returned.completePasskeyRemoval(), 'none')
  assert.equal(box.memory.size, 0)
})

test('ID-86-A yeni giriş yapılmadan dönülürse anahtar silinmez', async () => {
  const box = sandbox([['password-1', 'password'], ['lost-1', 'webauthn-passwordless']])
  const app = box.open()
  await app.start()
  // Keycloak girişi yeniden sormadan dönmüş gibi davranır.
  box.provider.login = async () => {}
  await app.removePasskey('lost-1')
  app.close()
  const back = box.open()
  assert.equal(await back.completePasskeyRemoval(), 'kept')
  assert.equal(box.store.has('lost-1'), true)
  assert.equal(box.requests.some(r => r.method === 'DELETE'), false)
})

test('ID-86-B tek kalan yöntem silinmez ve kullanıcı erişimsiz kalmaz', async () => {
  const box = sandbox([['only-1', 'webauthn-passwordless'], ['otp-1', 'otp']])
  const app = fromFrappe(box.provider, {lang: 'tr'}, {returnTo: 'http://localhost:5173/', fetch: box.fetch, storage: box.storage})
  await app.start()

  // Doğrulama uygulaması tek başına giriş yolu sayılmaz. Silme yeni girişe bile gitmez.
  await assert.rejects(app.removePasskey('only-1'), {message: 'Son giriş yolu silinemez'})
  assert.equal(app.state.authenticated, true)
  assert.equal(box.logins.length, 0)
  assert.equal(box.memory.size, 0)
  assert.equal(box.requests.some(r => r.method === 'DELETE'), false)
  assert.equal(box.provider.signInWithPasskey('only-1'), true)
})

test('ID-86-B yeniden doğrulama sırasında öteki yol kalkarsa son anahtar korunur', async () => {
  const box = sandbox([['password-1', 'password'], ['only-1', 'webauthn-passwordless']])
  const app = box.open()
  await app.start()
  await app.removePasskey('only-1')
  assert.equal(box.logins.length, 1)

  // Kullanıcı bu arada başka cihazdan parolayı kaldırır.
  box.setPasswordless()
  app.close()
  const back = box.open()
  assert.equal(await back.completePasskeyRemoval({confirm: async () => true}), 'last')
  assert.equal(back.state.authenticated, true)
  assert.equal(box.requests.some(r => r.method === 'DELETE'), false)
  assert.equal(box.provider.signInWithPasskey('only-1'), true)
})

test('Yeni girişten sonra açık onay verilmezse eski talep silme yapmaz', async () => {
  const box = sandbox([['password-1', 'password'], ['lost-1', 'webauthn-passwordless']])
  const app = box.open()
  await app.start()
  await app.removePasskey('lost-1')
  app.close()
  const back = box.open()
  assert.equal(await back.completePasskeyRemoval(), 'kept')
  assert.equal(await back.completePasskeyRemoval({confirm: async () => true}), 'none')
  assert.equal(box.store.has('lost-1'), true)
})

test('ID-P298 Keycloak onayından vazgeçilirse anahtar korunur ve işlem tekrarlanmaz', async () => {
  const box = sandbox([['password-1', 'password'], ['lost-1', 'webauthn-passwordless']])
  const app = box.open()
  await app.start()
  await app.removePasskey('lost-1')
  app.close()
  const back = box.open()
  assert.equal(await back.completePasskeyRemoval({confirm: async () => true}), 'pending')
  back.close()
  const returned = box.open()
  assert.equal(await returned.completePasskeyRemoval({confirm: async () => assert.fail()}), 'kept')
  assert.equal(await returned.completePasskeyRemoval(), 'none')
  assert.equal(box.logins.length, 2)
  assert.equal(box.provider.signInWithPasskey('lost-1'), true)
  assert.equal(box.requests.some(r => r.method !== 'GET'), false)
})
