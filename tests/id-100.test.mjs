import test from 'node:test'
import assert from 'node:assert/strict'
import {Idpass, BrowserExtension} from '@atonota/idpass'

const ALLOWED_ID = 'abcdefghijklmnopabcdefghijklmnop'
const SECOND_ALLOWED_ID = 'pppppppppppppppppppppppppppppppp'
const DIFFERENT_ID = 'zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz'

// Creates an isolated id-100 test space so ID-100-A and ID-100-B share zero state.
function createId100Space(caseName) {
  const authServerUrl = 'http://localhost:8080'
  const realm = `id-100-${caseName}`
  const clientId = `idpass-ext-${caseName}`
  const issuer = `${authServerUrl}/realms/${realm}`
  const redirects = Object.freeze({
    [ALLOWED_ID]: `https://${ALLOWED_ID}.chromiumapp.org/auth/callback`,
    [SECOND_ALLOWED_ID]: `https://${SECOND_ALLOWED_ID}.chromiumapp.org/auth/callback`,
  })

  let nonce = 0
  function createAdapter(subject, {onLaunch} = {}) {
    const inits = []
    const launched = []
    const resumed = []
    let pendingVerifier = null
    let pendingState = null
    let pendingRedirectUri = null

    const provider = {
      authServerUrl,
      realm,
      clientId,
      authenticated: false,
      cleared: 0,
      async init(config) {
        inits.push(config)
        return false
      },
      async login() {
        throw new Error('Doğrudan sayfa yönlendirmesi eklentide kullanılmamalı')
      },
      async createLoginUrl(options) {
        pendingState = `state-${caseName}-${++nonce}`
        pendingVerifier = `pkce-verifier-${nonce}`
        pendingRedirectUri = options.redirectUri
        const params = new URLSearchParams({
          client_id: clientId,
          redirect_uri: options.redirectUri,
          state: pendingState,
          response_mode: 'fragment',
          response_type: 'code',
          scope: 'openid',
          code_challenge: `s256-${pendingVerifier}`,
          code_challenge_method: 'S256',
        })
        if (options.locale) params.set('ui_locales', options.locale)
        if (options.prompt) params.set('prompt', options.prompt)
        if (options.action === 'register') {
          return `${issuer}/protocol/openid-connect/registrations?${params}`
        }
        return `${issuer}/protocol/openid-connect/auth?${params}`
      },
      async acceptCallback(callbackUrl) {
        resumed.push(callbackUrl)
        const parsed = new URL(callbackUrl)
        const params = new URLSearchParams(parsed.hash ? parsed.hash.slice(1) : parsed.search.slice(1))
        const clean = new URL(parsed.href)
        clean.search = ''
        clean.hash = ''
        if (clean.href !== pendingRedirectUri ||
            params.get('state') !== pendingState ||
            !params.get('code') || !pendingVerifier) {
          throw new Error('PKCE kod takası reddedildi')
        }
        pendingState = null
        pendingVerifier = null
        const exp = Math.floor(Date.now() / 1000) + 300
        provider.authenticated = true
        provider.token = 'private-access-token'
        provider.idToken = 'private-id-token'
        provider.refreshToken = 'private-refresh-token'
        provider.tokenParsed = {
          iss: issuer,
          sub: subject,
          azp: clientId,
          exp,
          email_verified: true,
        }
        provider.idTokenParsed = {
          iss: issuer,
          sub: subject,
          aud: clientId,
          exp,
        }
      },
      async updateToken() {
        return provider.authenticated
      },
      async logout() {
        provider.clearToken()
      },
      clearToken() {
        provider.cleared++
        provider.authenticated = false
        provider.token = undefined
        provider.idToken = undefined
        provider.refreshToken = undefined
        provider.tokenParsed = undefined
        provider.idTokenParsed = undefined
      },
    }

    const launchWebAuthFlow = onLaunch ?? (async authUrl => {
      launched.push(authUrl)
      const parsed = new URL(authUrl)
      const redirectUri = parsed.searchParams.get('redirect_uri')
      const state = parsed.searchParams.get('state')
      return `${redirectUri}#state=${encodeURIComponent(state)}&code=auth-code-${nonce}`
    })

    return {provider, inits, launched, resumed, launchWebAuthFlow}
  }

  return {issuer, redirects, createAdapter}
}

test('ID-100-A izinli eklenti kimliği ile giriş sonucu aynı eklentiye ulaşır', async () => {
  const space = createId100Space('a')
  const {provider, inits, launched, resumed, launchWebAuthFlow} = space.createAdapter('user-100-a')

  const selectedPath = BrowserExtension.selectReturnTo(ALLOWED_ID, space.redirects)
  assert.equal(selectedPath, `https://${ALLOWED_ID}.chromiumapp.org/auth/callback`)

  const extension = new BrowserExtension({
    id: ALLOWED_ID,
    redirects: space.redirects,
    launchWebAuthFlow,
    resume: url => provider.acceptCallback(url),
  })
  assert.equal(extension.returnTo, selectedPath)

  const auth = new Idpass(provider, {extension, locale: 'tr-TR'})
  const states = []
  auth.subscribe(state => states.push(state))

  const initiatorSender = Object.freeze({
    id: ALLOWED_ID,
    origin: `chrome-extension://${ALLOWED_ID}`,
    frameId: 0,
  })
  const bystanderSender = Object.freeze({
    id: ALLOWED_ID,
    origin: `chrome-extension://${ALLOWED_ID}`,
    frameId: 99,
  })
  const plainOtherSender = Object.freeze({id: ALLOWED_ID})
  const deliveredToInitiator = []
  const deliveredToBystander = []

  // Begin sign-in from initiatorSender: only the same initiating context may claim the resulting session snapshot.
  const {requestId} = await extension.beginSignIn(initiatorSender)
  await assert.rejects(
    extension.takeResult(requestId, bystanderSender),
    {message: 'Sonuç yalnız isteği başlatana verilir'},
  )
  await assert.rejects(
    extension.takeResult(requestId, plainOtherSender),
    {message: 'Sonuç yalnız isteği başlatana verilir'},
  )
  assert.equal(deliveredToBystander.length, 0)

  // Deserialized runtime.onMessage sender from the exact same initiating extension frame receives the result.
  const sameFrameIpcSender = Object.freeze({
    id: ALLOWED_ID,
    origin: `chrome-extension://${ALLOWED_ID}`,
    frameId: 0,
  })
  const claimed = await extension.takeResult(requestId, sameFrameIpcSender)
  deliveredToInitiator.push(claimed)

  // Single-use: even the initiator cannot replay the same requestId twice.
  await assert.rejects(
    extension.takeResult(requestId, initiatorSender),
    {message: 'Sonuç yalnız isteği başlatana verilir'},
  )

  assert.equal(inits.length, 1)
  assert.deepEqual(inits[0], {
    flow: 'standard',
    pkceMethod: 'S256',
    redirectUri: selectedPath,
    checkLoginIframe: false,
  })
  assert.equal(launched.length, 1)
  const authUrl = new URL(launched[0])
  assert.equal(authUrl.searchParams.get('redirect_uri'), selectedPath)
  assert.equal(authUrl.searchParams.get('code_challenge_method'), 'S256')
  assert.equal(authUrl.searchParams.get('ui_locales'), 'tr')
  assert.equal(resumed.length, 1)

  assert.deepEqual(claimed, {
    extensionId: ALLOWED_ID,
    redirectUri: selectedPath,
    status: 'authenticated',
    authenticated: true,
    identity: {issuer: space.issuer, subject: 'user-100-a'},
  })
  assert.equal(deliveredToInitiator.length, 1)
  assert.deepEqual(auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(auth.identity, {issuer: space.issuer, subject: 'user-100-a'})

  // Secrets, tokens and authorization codes never enter the delivered result or view state.
  const serialized = JSON.stringify({claimed, states})
  assert.equal(serialized.includes('private-access-token'), false)
  assert.equal(serialized.includes('private-id-token'), false)
  assert.equal(serialized.includes('private-refresh-token'), false)
  assert.equal(serialized.includes('auth-code'), false)
  for (const state of states) {
    assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
  }

  // Direct password arguments are refused even on an extension-backed Idpass client.
  await assert.rejects(
    auth.login({username: 'deneme@example.test', password: 'secret'}),
    {message: 'Doğrudan parola girişi kapalı'},
  )

  auth.close()
})

test('ID-100-B farklı kimlikten istek durumunda oturum bilgisi paylaşılmaz', async () => {
  const space = createId100Space('b')

  // Unlisted extension ID cannot select a callback path or create an extension client.
  assert.throws(
    () => BrowserExtension.selectReturnTo(DIFFERENT_ID, space.redirects),
    {message: 'İzinsiz eklenti kimliği'},
  )
  assert.throws(
    () => new BrowserExtension({
      id: DIFFERENT_ID,
      redirects: space.redirects,
      launchWebAuthFlow: async () => '',
      resume: async () => {},
    }),
    {name: 'TypeError', message: 'İzinsiz eklenti kimliği'},
  )

  // Allowed extension signs in within its own isolated client.
  const allowedAdapter = space.createAdapter('user-100-b')
  const allowedExtension = new BrowserExtension({
    id: ALLOWED_ID,
    redirects: space.redirects,
    launchWebAuthFlow: allowedAdapter.launchWebAuthFlow,
    resume: url => allowedAdapter.provider.acceptCallback(url),
  })
  const allowedAuth = new Idpass(allowedAdapter.provider, {extension: allowedExtension})
  const allowedSender = Object.freeze({id: ALLOWED_ID})
  await allowedExtension.handleMessage({type: 'login'}, allowedSender)
  assert.equal(allowedAuth.state.authenticated, true)

  // Separate client for another extension starts unauthenticated and never shares session state.
  const secondAdapter = space.createAdapter('user-second')
  const secondExtension = new BrowserExtension({
    id: SECOND_ALLOWED_ID,
    redirects: space.redirects,
    launchWebAuthFlow: secondAdapter.launchWebAuthFlow,
    resume: url => secondAdapter.provider.acceptCallback(url),
  })
  const secondAuth = new Idpass(secondAdapter.provider, {extension: secondExtension})
  await secondAuth.start()
  assert.deepEqual(secondAuth.state, {status: 'guest', authenticated: false})
  assert.equal(secondAuth.identity, null)

  // Requests from unlisted, listed-but-different, prototype-key or malformed sender IDs share zero session info.
  for (const foreignSender of [
    {id: DIFFERENT_ID},
    {id: SECOND_ALLOWED_ID},
    {id: '__proto__'},
    {id: 'constructor'},
    {id: ALLOWED_ID.toUpperCase()},
    {id: ''},
    {},
    null,
    undefined,
  ]) {
    const leaked = []
    await assert.rejects(
      allowedExtension.session(foreignSender),
      {message: 'İzinsiz eklenti kimliği'},
    )
    await assert.rejects(
      allowedExtension.signIn(foreignSender, {deliver: data => leaked.push(data)}),
      {message: 'İzinsiz eklenti kimliği'},
    )
    await assert.rejects(
      allowedExtension.handleMessage({type: 'session'}, foreignSender),
      {message: 'İzinsiz eklenti kimliği'},
    )
    await assert.rejects(
      allowedExtension.handleMessage({type: 'login'}, foreignSender),
      {message: 'İzinsiz eklenti kimliği'},
    )
    await assert.rejects(
      allowedExtension.handleMessage({type: 'logout'}, foreignSender),
      {message: 'İzinsiz eklenti kimliği'},
    )
    await assert.rejects(
      allowedExtension.beginSignIn(foreignSender),
      {message: 'İzinsiz eklenti kimliği'},
    )
    assert.deepEqual(leaked, [])
  }

  // Allowed extension's active session was neither leaked nor disrupted, and second extension stays guest.
  assert.equal(allowedAdapter.launched.length, 1)
  assert.equal(allowedAuth.state.authenticated, true)
  assert.deepEqual(allowedAuth.identity, {issuer: space.issuer, subject: 'user-100-b'})
  assert.equal(secondAuth.state.authenticated, false)
  assert.equal(secondAuth.identity, null)

  // Pending two-step callback flow also rejects callbacks and result claims from a different extension ID.
  const openedUrls = []
  const splitAdapter = space.createAdapter('user-split')
  const splitExtension = new BrowserExtension({
    id: ALLOWED_ID,
    redirects: space.redirects,
    openAuth: async url => { openedUrls.push(url) },
    resume: url => splitAdapter.provider.acceptCallback(url),
  })
  const splitAuth = new Idpass(splitAdapter.provider, {extension: splitExtension})
  const pending = await splitExtension.beginSignIn(allowedSender)
  await new Promise(resolve => setImmediate(resolve))
  assert.equal(openedUrls.length, 1)
  const pendingState = new URL(openedUrls[0]).searchParams.get('state')

  await assert.rejects(
    splitExtension.complete(
      `${splitExtension.returnTo}#state=${pendingState}&code=stolen`,
      {id: DIFFERENT_ID},
    ),
    {message: 'İzinsiz eklenti kimliği'},
  )
  await assert.rejects(
    splitExtension.complete(
      `https://${SECOND_ALLOWED_ID}.chromiumapp.org/auth/callback#state=${pendingState}&code=stolen`,
      allowedSender,
    ),
    {message: 'Geçersiz eklenti dönüşü'},
  )
  await assert.rejects(
    splitExtension.takeResult(pending.requestId, {id: SECOND_ALLOWED_ID}),
    {message: 'İzinsiz eklenti kimliği'},
  )
  assert.equal(splitAuth.state.authenticated, false)
  assert.equal(splitAuth.identity, null)

  // Completing from the allowed extension delivers the result only to the original initiator.
  const ack = await splitExtension.complete(
    `${splitExtension.returnTo}#state=${pendingState}&code=valid-code`,
    allowedSender,
  )
  assert.deepEqual(ack, {accepted: true})
  const finalResult = await splitExtension.takeResult(pending.requestId, allowedSender)
  assert.equal(finalResult.authenticated, true)
  assert.deepEqual(finalResult.identity, {issuer: space.issuer, subject: 'user-split'})

  allowedAuth.close()
  secondAuth.close()
  splitAuth.close()
})

test('Kayıtsız veya hatalı eklenti dönüş yolları ve iptal edilen akışlar güvenli ele alınır', async () => {
  const space = createId100Space('edge')
  const noop = async () => {}

  // Mismatched chromiumapp subdomain, non-https http URL, duplicate callback URL, or query/hash in registered path fail.
  for (const badRedirects of [
    {[ALLOWED_ID]: `https://${SECOND_ALLOWED_ID}.chromiumapp.org/auth/callback`},
    {[ALLOWED_ID]: 'http://localhost:5173/callback'},
    {[ALLOWED_ID]: `chrome-extension://${SECOND_ALLOWED_ID}/callback.html`},
    {[ALLOWED_ID]: `https://${ALLOWED_ID}.chromiumapp.org/auth/callback?x=1`},
    {
      [ALLOWED_ID]: 'https://auth.example.com/ext/callback',
      [SECOND_ALLOWED_ID]: 'https://auth.example.com/ext/callback',
    },
  ]) {
    assert.throws(
      () => new BrowserExtension({id: ALLOWED_ID, redirects: badRedirects, launchWebAuthFlow: noop, resume: noop}),
      TypeError,
    )
  }

  // chrome-extension:// matching the extension's own ID works, while mismatched Idpass returnTo is rejected.
  const chromeSchemeAdapter = space.createAdapter('user-scheme', {
    onLaunch: async authUrl => {
      const parsed = new URL(authUrl)
      return `${parsed.searchParams.get('redirect_uri')}?state=${parsed.searchParams.get('state')}&error=access_denied`
    },
  })
  const schemeExt = new BrowserExtension({
    id: ALLOWED_ID,
    redirects: {[ALLOWED_ID]: `chrome-extension://${ALLOWED_ID}/auth/callback.html`},
    launchWebAuthFlow: chromeSchemeAdapter.launchWebAuthFlow,
    resume: url => chromeSchemeAdapter.provider.acceptCallback(url),
  })
  assert.throws(
    () => new Idpass(chromeSchemeAdapter.provider, {
      returnTo: 'https://other.example.com/callback',
      extension: schemeExt,
    }),
    TypeError,
  )

  // User cancelling at Keycloak (error=access_denied) settles cleanly to guest without calling resume.
  const schemeAuth = new Idpass(chromeSchemeAdapter.provider, {extension: schemeExt})
  const cancelledResult = await schemeExt.signIn({id: ALLOWED_ID})
  assert.equal(cancelledResult.status, 'guest')
  assert.equal(cancelledResult.authenticated, false)
  assert.equal(cancelledResult.identity, null)
  assert.equal(chromeSchemeAdapter.resumed.length, 0)
  schemeAuth.close()

  // Logout invalidates any unclaimed sign-in result so ended sessions cannot be read afterwards.
  const logoutAdapter = space.createAdapter('user-logout')
  const logoutExt = new BrowserExtension({
    id: ALLOWED_ID,
    redirects: space.redirects,
    launchWebAuthFlow: logoutAdapter.launchWebAuthFlow,
    resume: url => logoutAdapter.provider.acceptCallback(url),
  })
  const logoutAuth = new Idpass(logoutAdapter.provider, {extension: logoutExt})
  const logoutSender = Object.freeze({id: ALLOWED_ID})
  const {requestId} = await logoutExt.beginSignIn(logoutSender)
  await new Promise(resolve => setImmediate(resolve))
  await logoutAuth.logout()
  await assert.rejects(
    logoutExt.takeResult(requestId, logoutSender),
    {message: 'Sonuç yalnız isteği başlatana verilir'},
  )
  logoutAuth.close()
})
