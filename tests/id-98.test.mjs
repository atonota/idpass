import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '../headless.mjs'
import {claims} from './provider.mjs'

const LINK = 'https://app.example.com/auth/return'
const OTHER = 'https://other.example.com/auth/return'
const links = {'com.example.app': LINK, 'com.example.other': OTHER}

// Each case gets its own provider and app so the two examples never share state.
function setup() {
  const opened = [], resumed = []
  const provider = {
    ...claims('user-98'),
    authenticated: false,
    init: async () => false,
    login: async () => { throw new Error('Gömülü görünüm kullanılmamalı') },
    createLoginUrl: async options => 'http://localhost:8080/realms/idpass-local/protocol/openid-connect/auth?' +
      new URLSearchParams({client_id: 'idpass-local', redirect_uri: options.redirectUri, state: 'state-98',
        response_mode: 'fragment', response_type: 'code', scope: 'openid',
        code_challenge: 'challenge', code_challenge_method: 'S256'}),
  }
  const app = new Idpass(provider, {returnTo: LINK, app: {
    id: 'com.example.app', links,
    openBrowser: url => { opened.push(url) },
    resume: url => { resumed.push(url) },
  }})
  return {provider, app, opened, resumed}
}

test('ID-98-A kayıtlı mobil uygulama doğru uygulamaya güvenli döner', async () => {
  const {provider, app, opened, resumed} = setup()
  await app.login()
  assert.equal(opened.length, 1)
  const auth = new URL(opened[0])
  assert.equal(auth.searchParams.get('redirect_uri'), LINK)
  assert.equal(auth.searchParams.get('code_challenge_method'), 'S256')

  await app.acceptReturn(LINK + '#state=state-98&code=abc')
  assert.deepEqual(resumed, [LINK + '#state=state-98&code=abc'])
  await assert.rejects(app.acceptReturn(LINK + '#state=state-98&code=abc'), {message: 'Yanlış uygulama dönüşü'})

  // The app's web layer reloads the callback and keycloak-js exchanges the code with PKCE.
  Object.assign(provider, {authenticated: true})
  const reloaded = new Idpass(provider, {returnTo: LINK})
  await reloaded.start()
  assert.equal(reloaded.state.authenticated, true)
  assert.deepEqual(reloaded.identity, {issuer: 'http://localhost:8080/realms/idpass-local', subject: 'user-98'})
})

test('ID-98-B beklenmeyen dönüş yolu yanlış uygulamada kabul edilmez', async () => {
  const {app, resumed} = setup()
  await assert.rejects(app.acceptReturn(LINK + '#state=state-98&code=abc'), {message: 'Yanlış uygulama dönüşü'})
  await app.login()
  for (const url of [
    OTHER + '#state=state-98&code=abc',
    'https://app.example.com/auth/other#state=state-98&code=abc',
    'https://app.example.com:8443/auth/return#state=state-98&code=abc',
    'https://evil@app.example.com/auth/return#state=state-98&code=abc',
    'com.example.app://auth/return#state=state-98&code=abc',
    LINK + '#state=baska&code=abc',
    LINK + '#state=state-98',
    LINK + '#state=state-98&code=abc&error=x',
    'geçersiz',
  ]) {
    await assert.rejects(app.acceptReturn(url), {message: 'Yanlış uygulama dönüşü'}, url)
  }
  assert.deepEqual(resumed, [])

  const opts = {openBrowser() {}, resume() {}}
  assert.throws(() => new Idpass({}, {returnTo: LINK, app: {...opts, id: 'com.example.app', links: {'com.example.app': 'com.example.app://auth'}}}), TypeError)
  assert.throws(() => new Idpass({}, {returnTo: LINK, app: {...opts, id: 'com.example.unknown', links}}), TypeError)
  assert.throws(() => new Idpass({}, {returnTo: LINK, app: {...opts, id: 'com.example.other', links}}), TypeError)
  assert.throws(() => new Idpass({}, {returnTo: LINK, app: {...opts, id: 'com.example.app', links: {'com.example.app': LINK, 'com.example.copy': LINK}}}), TypeError)
})
