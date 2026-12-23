import assert from 'node:assert/strict'
import test from 'node:test'
import {Idpass, ProfileSummary} from '@atonota/idpass'
import {fromFrappe} from '@atonota/idpass/frappe'

const returnTo = 'http://localhost:5173/'

// Dedicated, isolated in-memory Keycloak test space for ID-50.
// Each call constructs an independent realm/client adapter with no shared mutable state.
function createId50Space({
  realm = 'idpass-id-50',
  clientId = 'idpass-id-50-web',
  subject = 'user-50',
  emailVerified = true,
  accessClaims = {},
  idClaims = {},
  adapterExtras = {},
} = {}) {
  const authServerUrl = 'http://localhost:8080'
  const issuer = `${authServerUrl}/realms/${realm}`
  const redirects = []

  const issueTokens = () => {
    const exp = Math.floor(Date.now() / 1000) + 300
    adapter.authenticated = true
    adapter.token = `access-jwt-${subject}`
    adapter.idToken = `id-jwt-${subject}`
    adapter.refreshToken = `refresh-jwt-${subject}`
    adapter.sessionId = `kc-session-${subject}`
    adapter.tokenParsed = {
      iss: issuer,
      sub: subject,
      azp: clientId,
      exp,
      email_verified: emailVerified,
      session_state: `state-${subject}`,
      sid: `sid-${subject}`,
      ...accessClaims,
    }
    adapter.idTokenParsed = {
      iss: issuer,
      sub: subject,
      aud: clientId,
      azp: clientId,
      exp,
      ...idClaims,
    }
    Object.assign(adapter, adapterExtras)
  }

  const adapter = {
    authServerUrl,
    realm,
    clientId,
    authenticated: false,
    async init(config) {
      assert.equal(config.flow, 'standard')
      assert.equal(config.pkceMethod, 'S256')
      assert.equal(config.redirectUri, returnTo)
      return false
    },
    async login(options) {
      redirects.push({action: 'login', ...options})
      assert.equal('password' in options, false)
      issueTokens()
    },
    async updateToken() {
      issueTokens()
      return true
    },
    async logout(options) {
      redirects.push({action: 'logout', ...options})
      adapter.clearToken()
    },
    clearToken() {
      adapter.authenticated = false
      adapter.token = undefined
      adapter.idToken = undefined
      adapter.refreshToken = undefined
      adapter.sessionId = undefined
      adapter.tokenParsed = undefined
      adapter.idTokenParsed = undefined
    },
  }

  return {issuer, adapter, redirects}
}

// Isolated fixture A: "örnek ad ve resim"
function sampleNameAndPictureSpace() {
  return createId50Space({
    realm: 'id-50-ornek-ad-resim',
    subject: 'user-50-a',
    accessClaims: {
      preferred_username: 'ayse.yilmaz',
      email: 'ayse@example.test',
    },
    idClaims: {
      name: 'Ayşe Yılmaz',
      picture: 'https://cdn.example.test/profil/ayse-yilmaz.png',
      email: 'ayse@example.test',
    },
  })
}

// Isolated fixture B: "ek gizli belirteç"
function extraSecretTokenSpace() {
  const extraSecret = 'gizli-belirtec-id-50-x9k2m7'
  return {
    extraSecret,
    ...createId50Space({
      realm: 'id-50-ek-gizli-belirtec',
      subject: 'user-50-b',
      accessClaims: {
        secret_token: extraSecret,
        ek_gizli_belirtec: extraSecret,
        api_secret: ' ic-anahtar-42 ',
      },
      idClaims: {
        name: 'Mehmet Kaya',
        picture: 'https://cdn.example.test/profil/mehmet-kaya.png',
        secret_token: extraSecret,
        ek_gizli_belirtec: extraSecret,
        recovery_code: 'kurtarma-9988',
      },
      adapterExtras: {
        secretToken: extraSecret,
        extraBearerToken: `Bearer ${extraSecret}`,
      },
    }),
  }
}

test('ID-50-A “örnek ad ve resim” örneğiyle izinli profil özeti görünür ve oturum verisi ayrı kalır', async () => {
  const {issuer, adapter, redirects} = sampleNameAndPictureSpace()
  const auth = new Idpass(adapter, {
    returnTo,
    profile: {name: true, picture: true},
  })
  const summary = new ProfileSummary(auth, {name: true, picture: true})
  const nameOnly = new ProfileSummary(auth, {name: true})
  const pictureOnly = new ProfileSummary(auth, {picture: true})
  const unpermitted = new ProfileSummary(auth)

  const seenStates = []
  const seenProfiles = []
  auth.subscribe(state => seenStates.push(state))
  summary.subscribe(view => seenProfiles.push(view))

  assert.equal(auth.profile, null)
  assert.equal(summary.view, null)

  await auth.login()

  assert.deepEqual(redirects, [{action: 'login', redirectUri: returnTo}])
  assert.deepEqual(summary.view, {
    name: 'Ayşe Yılmaz',
    picture: 'https://cdn.example.test/profil/ayse-yilmaz.png',
  })
  assert.deepEqual(auth.profile, {
    name: 'Ayşe Yılmaz',
    picture: 'https://cdn.example.test/profil/ayse-yilmaz.png',
  })
  assert.equal(Object.isFrozen(summary.view), true)
  assert.deepEqual(nameOnly.view, {name: 'Ayşe Yılmaz'})
  assert.deepEqual(pictureOnly.view, {picture: 'https://cdn.example.test/profil/ayse-yilmaz.png'})
  assert.deepEqual(unpermitted.view, {})

  // Oturum durumu ve kalıcı kimlik görünüm nesnesinden ayrı tutulur.
  assert.deepEqual(auth.state, {status: 'authenticated', authenticated: true})
  assert.deepEqual(auth.identity, {issuer, subject: 'user-50-a'})
  for (const state of seenStates) {
    assert.deepEqual(Object.keys(state), ['status', 'authenticated'])
  }
  for (const forbidden of ['status', 'authenticated', 'issuer', 'subject', 'sub', 'iss', 'email', 'preferred_username', 'token', 'sessionId', 'sid', 'session_state']) {
    assert.equal(forbidden in summary.view, false, `${forbidden} profil özetine sızmamalı`)
  }
  assert.deepEqual(seenProfiles, [
    null,
    {name: 'Ayşe Yılmaz', picture: 'https://cdn.example.test/profil/ayse-yilmaz.png'},
  ])

  await auth.logout()
  assert.equal(summary.view, null)
  assert.equal(auth.profile, null)
  assert.deepEqual(seenProfiles.at(-1), null)
})

test('ID-50-B “ek gizli belirteç” durumunda gizli değer görünüm nesnesine eklenmez', async () => {
  const {extraSecret, adapter} = extraSecretTokenSpace()
  const auth = new Idpass(adapter, {
    returnTo,
    // İzin nesnesine gizli alan adı yazılsa bile yalnız izinli güvenli alanlar seçilebilir.
    profile: {
      name: true,
      picture: true,
      secret_token: true,
      ek_gizli_belirtec: true,
      token: true,
      refreshToken: true,
    },
  })
  const summary = new ProfileSummary(auth, ['name', 'picture', 'secret_token', 'ek_gizli_belirtec', 'token'])
  const seenStates = []
  const seenViews = []
  auth.subscribe(state => seenStates.push(state))
  summary.subscribe(view => seenViews.push(view))

  await auth.login()

  assert.deepEqual(summary.view, {
    name: 'Mehmet Kaya',
    picture: 'https://cdn.example.test/profil/mehmet-kaya.png',
  })
  assert.deepEqual(auth.profile, {
    name: 'Mehmet Kaya',
    picture: 'https://cdn.example.test/profil/mehmet-kaya.png',
  })
  assert.deepEqual(Object.keys(summary.view), ['name', 'picture'])

  const serialized = JSON.stringify({
    state: auth.state,
    profile: auth.profile,
    summary: summary.view,
    seenStates,
    seenViews,
  })
  for (const secret of [
    extraSecret,
    'ic-anahtar-42',
    'kurtarma-9988',
    'access-jwt-user-50-b',
    'id-jwt-user-50-b',
    'refresh-jwt-user-50-b',
    'kc-session-user-50-b',
    'state-user-50-b',
    'sid-user-50-b',
    'user-50-b',
  ]) {
    assert.equal(serialized.includes(secret), false, `"${secret}" görünüm nesnesine eklenmemeli`)
  }
})

test('İki deneme örneği birbirinden yalıtılır ve genel izin veya güvensiz resim kabul edilmez', async () => {
  const first = sampleNameAndPictureSpace()
  const second = extraSecretTokenSpace()

  const authA = new Idpass(first.adapter, {returnTo, profile: {name: true}})
  const authB = new Idpass(second.adapter, {returnTo, profile: {picture: true}})
  await authA.login()
  await authB.login()

  assert.deepEqual(authA.profile, {name: 'Ayşe Yılmaz'})
  assert.deepEqual(authB.profile, {picture: 'https://cdn.example.test/profil/mehmet-kaya.png'})

  assert.throws(() => new Idpass(first.adapter, {returnTo, profile: true}), /Geçersiz profil izni/)
  assert.throws(() => new ProfileSummary(authA, '*'), /Geçersiz profil izni/)
  assert.throws(() => new ProfileSummary({}, {name: true}), /Geçersiz kimlik istemcisi/)

  for (const unsafePicture of [
    'javascript:alert(1)',
    'data:text/html,<script>alert(1)</script>',
    'http://cdn.example.test/avatar.png',
    'https://user:gizli@cdn.example.test/avatar.png',
    'https://cdn.example.test/avatar.png#access_token=gizli',
    'https://cdn.example.test/avatar.png?secret_token=gizli',
  ]) {
    const space = createId50Space({
      realm: 'id-50-guvensiz-resim',
      idClaims: {given_name: 'Deniz', family_name: 'Demir', picture: unsafePicture},
    })
    const auth = new Idpass(space.adapter, {returnTo, profile: {name: true, picture: true}})
    await auth.login()
    assert.deepEqual(auth.profile, {name: 'Deniz Demir'})
  }
})

test('Doğrulanmamış oturum, süre sonu, kapanış ve Frappe önyüklemesi profil sızdırmaz', async () => {
  const unverified = createId50Space({
    emailVerified: false,
    idClaims: {name: 'Doğrulanmamış Kişi', picture: 'https://cdn.example.test/u.png'},
  })
  const unverifiedAuth = new Idpass(unverified.adapter, {returnTo, profile: {name: true, picture: true}})
  await unverifiedAuth.login()
  assert.equal(unverifiedAuth.state.status, 'unverified')
  assert.equal(unverifiedAuth.profile, null)

  const live = sampleNameAndPictureSpace()
  const boot = {
    lang: 'tr_TR',
    user: 'Administrator',
    full_name: 'Sahte Yönetici',
    user_image: 'https://evil.example.test/admin.png',
    api_secret: 'frappe-gizli',
  }
  const auth = fromFrappe(live.adapter, boot, {returnTo, profile: {name: true, picture: true}})
  const summary = new ProfileSummary(auth, {name: true, picture: true})
  assert.equal(auth.profile, null)

  await auth.login()
  assert.deepEqual(summary.view, {
    name: 'Ayşe Yılmaz',
    picture: 'https://cdn.example.test/profil/ayse-yilmaz.png',
  })
  const firstRef = summary.view
  await auth.refresh()
  assert.equal(summary.view, firstRef)

  live.adapter.updateToken = async () => {
    const exp = Math.floor(Date.now() / 1000) + 300
    live.adapter.idTokenParsed = {
      ...live.adapter.idTokenParsed,
      exp,
      name: 'Ayşe Kaya',
      picture: 'https://cdn.example.test/profil/ayse-yeni.png',
    }
    live.adapter.tokenParsed = {...live.adapter.tokenParsed, exp}
    return true
  }
  await auth.authorize()
  assert.deepEqual(summary.view, {
    name: 'Ayşe Kaya',
    picture: 'https://cdn.example.test/profil/ayse-yeni.png',
  })

  live.adapter.onTokenExpired()
  assert.equal(auth.state.status, 'expired')
  assert.equal(auth.profile, null)
  assert.equal(summary.view, null)

  await auth.login()
  assert.notEqual(summary.view, null)
  summary.close()
  assert.equal(summary.view, null)
  assert.throws(() => summary.subscribe(() => {}), /Profil özeti kapalı/)

  auth.close()
  assert.equal(auth.profile, null)
})
