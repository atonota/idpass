import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass} from '@atonota/idpass'
import {claims} from './provider.mjs'

// Each example builds its own local provider answer and its own adapter. No real social account is used.
function sandbox(answer) {
  const calls = {login: [], status: 0}
  const adapter = {...claims('user-108'), authenticated: false, init: async () => false,
    login: async options => { calls.login.push(options) }}
  const identityProviders = async () => { calls.status++; return typeof answer === 'function' ? answer() : answer }
  const auth = new Idpass(adapter, {returnTo: 'http://localhost:5173/', identityProviders})
  return {auth, calls}
}

test('ID-108-A bir açık bir kapalı sağlayıcı: yalnız açık seçenek görünür', async () => {
  const {auth, calls} = sandbox([
    {alias: 'google', displayName: 'Google', enabled: true},
    {alias: 'github', displayName: 'GitHub', enabled: false},
  ])
  await auth.start()
  const options = await auth.identityProviders()
  assert.deepEqual(options, [{label: 'Google', action: 'idp:google'}])
  await auth.loginWith(options[0].action)
  assert.deepEqual(calls.login, [{redirectUri: 'http://localhost:5173/', idpHint: 'google'}])
  assert.equal(calls.status, 2)
  auth.close()
})

test('ID-108-B eski yer imiyle giriş: kapalı sağlayıcı çağrılmaz', async () => {
  // The bookmark was saved while GitHub was open. The provider is closed now.
  let open = true
  const {auth, calls} = sandbox(() => [
    {alias: 'google', displayName: 'Google', enabled: true},
    {alias: 'github', displayName: 'GitHub', enabled: open},
  ])
  await auth.start()
  const saved = (await auth.identityProviders()).find(option => option.label === 'GitHub').action
  open = false
  const bookmark = new URL('http://localhost:5173/?idp=' + encodeURIComponent(saved))

  await assert.rejects(auth.loginWith(bookmark.searchParams.get('idp')), {message: 'Sağlayıcı kullanılamıyor'})
  assert.deepEqual(calls.login, [])
  assert.equal(calls.status, 2)
  assert.deepEqual(auth.state.status, 'guest')
  assert.equal(auth.state.authenticated, false)
  auth.close()
})

test('Aynı sağlayıcı yanıtta kapalı da görünürse açılmaz', async () => {
  for (const closed of [{enabled: false}, {enabled: true, hideOnLogin: true}, {enabled: 'true'}]) {
    const {auth, calls} = sandbox([
      {alias: 'google', displayName: 'Google', enabled: true},
      {alias: 'github', displayName: 'GitHub', enabled: true},
      {alias: 'github', displayName: 'GitHub', ...closed},
    ])
    await auth.start()
    assert.deepEqual(await auth.identityProviders(), [{label: 'Google', action: 'idp:google'}])
    await assert.rejects(auth.loginWith('idp:github'), {message: 'Sağlayıcı kullanılamıyor'})
    assert.deepEqual(calls.login, [])
    auth.close()
  }
})

test('Durum sorgusu başarısızsa hiçbir sağlayıcı çağrılmaz', async () => {
  const {auth, calls} = sandbox(() => { throw new Error('ağ yok') })
  await auth.start()
  await assert.rejects(auth.identityProviders())
  await assert.rejects(auth.loginWith('idp:google'))
  assert.deepEqual(calls.login, [])
  assert.equal(auth.state.status, 'guest')
  auth.close()
})

test('Dinamik sağlayıcı dönüşü yalnız seçilen adı kabul eder', async () => {
  for (const redirect of [true, false]) {
    for (const provider of [undefined, 'apple', 'google']) {
      const data = new Map()
      const storage = {setItem: (k,v) => data.set(k,v), getItem: k => data.get(k), removeItem: k => data.delete(k)}
      const options = {returnTo: 'http://localhost:5173/', providers: ['apple'], storage,
        identityProviders: async () => [{alias: 'google', displayName: 'Google', enabled: true}]}
      const client = {...claims('member'), authenticated: false, init: async () => false,
        login: async () => { client.authenticated = !redirect }}
      client.tokenParsed.identity_provider = provider
      let auth = new Idpass(client, options)
      await auth.loginWith('idp:google')
      if (redirect) {
        auth.close()
        const next = {init: async () => {
          Object.assign(next, claims('member'), {authenticated: true})
          next.tokenParsed.identity_provider = provider
          return true
        }}
        auth = new Idpass(next, {...options, location: {href: options.returnTo + '#code=a&state=b'}})
        await auth.start()
      }
      assert.equal(auth.state.authenticated, provider === 'google', JSON.stringify({redirect, provider}))
      auth.close()
    }
  }
})
