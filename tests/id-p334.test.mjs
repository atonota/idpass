import assert from 'node:assert/strict'
import test from 'node:test'
import {EnterpriseRegistry, Idpass, OrganizationPolicy} from '@atonota/idpass'
import realm from '../keycloak.json' with {type: 'json'}

const authServerUrl = 'http://localhost:8080'
const returnTo = 'http://localhost:5173/'
const issuer = `${authServerUrl}/realms/${realm.realm}`
const clientId = realm.clients[0].clientId
const samlEntityId = 'https://deneme.id-p334.invalid/saml'

function createTrial(t, {organization, maxAge, withProviderList = false} = {}) {
  const env = {
    IDPASS_SAML_ORGANIZATION: 'deneme',
    IDPASS_SAML_IDP_ENTITY_ID: samlEntityId,
  }
  const realmCopy = structuredClone(realm)
  const samlTemplate = realmCopy.identityProviders.find(item => item.alias === 'kurum-saml')
  const samlMapper = realmCopy.identityProviderMappers.find(item => item.identityProviderAlias === 'kurum-saml')
  realmCopy.identityProviders.push({
    ...structuredClone(samlTemplate),
    alias: 'baska-saml',
    config: {...samlTemplate.config, idpEntityId: 'https://baska.id-p334.invalid/saml'},
  })
  realmCopy.identityProviderMappers.push({
    ...structuredClone(samlMapper),
    identityProviderAlias: 'baska-saml',
    config: {...samlMapper.config, 'attribute.value': 'baska-kurum'},
  })

  const resolve = value => typeof value === 'string'
    ? value.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)(?::([^}]*))?\}/g, (_, name, fallback) => env[name] ?? fallback ?? '')
    : value

  const enterprises = EnterpriseRegistry.fromRealm(realmCopy, env)
  const users = new Map()
  const requests = []
  const storageMap = new Map()
  const storage = {
    getItem: key => storageMap.get(key) ?? null,
    setItem: (key, value) => storageMap.set(key, String(value)),
    removeItem: key => storageMap.delete(key),
  }

  let nextReply = null
  let ssoClaims = null

  function brokerSaml(alias, assertion) {
    const provider = realmCopy.identityProviders.find(item => item.alias === alias && item.enabled && item.providerId === 'saml')
    if (!provider) throw new Error('SAML sağlayıcısı bulunamadı')
    if (assertion.signed !== true) throw new Error('SAML imzası geçersiz')
    if (assertion.issuer !== resolve(provider.config.idpEntityId)) throw new Error('SAML yanıtı başka sağlayıcıdan')
    if (assertion.nameIdFormat !== provider.config.nameIDPolicyFormat) throw new Error('Kalıcı NameID zorunlu')
    const linkKey = `${alias}:${assertion.nameId}`
    let user = users.get(linkKey)
    if (!user) {
      user = {
        sub: `employee-334-${users.size + 1}`,
        email: assertion.email,
        attributes: {},
      }
      users.set(linkKey, user)
    }
    for (const mapper of realmCopy.identityProviderMappers.filter(item => item.identityProviderAlias === alias)) {
      if (mapper.identityProviderMapper === 'hardcoded-attribute-idp-mapper') {
        user.attributes[mapper.config.attribute] = resolve(mapper.config['attribute.value'])
      }
    }
    return {
      sub: user.sub,
      email: user.email,
      identity_provider: alias,
      idp_tenant: assertion.forgedTokenTenant ?? user.attributes.idp_tenant,
    }
  }

  const makeClaims = fields => {
    const now = Math.floor(Date.now() / 1000)
    return {
      iss: issuer,
      azp: clientId,
      sub: 'employee-334',
      iat: now,
      auth_time: now,
      exp: now + 300,
      email_verified: true,
      ...fields,
    }
  }

  const makeAdapter = () => ({
    authServerUrl,
    realm: realmCopy.realm,
    clientId,
    authenticated: false,
    async init() {
      if (!ssoClaims) return false
      this.authenticated = true
      this.token = 'trial-sso-token'
      this.tokenParsed = {...ssoClaims}
      this.idTokenParsed = {...ssoClaims, aud: clientId}
      return true
    },
    async login(options = {}) {
      requests.push(options)
      const {idpHint} = options
      let issued
      if (typeof nextReply === 'function') {
        issued = nextReply(options)
      } else if (idpHint === 'kurum-saml' || idpHint === 'baska-saml') {
        const assertion = nextReply ?? {
          signed: true,
          issuer: idpHint === 'kurum-saml' ? samlEntityId : 'https://baska.id-p334.invalid/saml',
          nameId: 'persistent-ayse-334',
          nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
          email: 'ayse@deneme.id-p334.example',
        }
        issued = makeClaims(brokerSaml(idpHint, assertion))
      } else {
        issued = makeClaims({
          ...(idpHint ? {identity_provider: idpHint} : {}),
          idp_tenant: 'deneme',
          ...(nextReply ?? {}),
        })
      }
      nextReply = null
      this.authenticated = true
      this.token = 'trial-access-token'
      this.tokenParsed = {...issued}
      this.idTokenParsed = {...issued, aud: clientId}
    },
    clearToken() {
      this.authenticated = false
      this.token = undefined
      this.tokenParsed = undefined
      this.idTokenParsed = undefined
    },
  })

  const open = ({location, extraOptions = {}} = {}) => {
    const client = makeAdapter()
    const auth = new Idpass(client, {
      returnTo,
      enterprises,
      providers: ['microsoft', 'google'],
      organizations: {microsoft: ['deneme', 'diger-kurum']},
      ...(organization !== undefined ? {organization} : {}),
      ...(maxAge !== undefined ? {organizationPolicies: new OrganizationPolicy({deneme: {maxAge}})} : {}),
      ...(withProviderList ? {identityProviders: async () => structuredClone(realmCopy.identityProviders)} : {}),
      storage,
      ...(location ? {location} : {}),
      tabs: false,
      ...extraOptions,
    })
    t.after(() => auth.close())
    return {auth, client}
  }

  const primary = open()
  return {
    ...primary,
    open,
    enterprises,
    requests,
    users,
    setNextReply(reply) { nextReply = reply },
    setSsoClaims(claims) { ssoClaims = claims ? makeClaims(claims) : null },
  }
}

test('ID-P334-A çalışan kuruma atanmış SAML sağlayıcısıyla girer', async t => {
  const space = createTrial(t, {maxAge: 900, withProviderList: true})
  const {auth, enterprises, requests, users} = space

  assert.equal(enterprises.providerFor('deneme'), 'kurum-saml')
  // Gizli kurumsal SAML sağlayıcısı genel sosyal giriş listesine açılmaz, atanmış kurum girişiyle çalışır.
  const listed = await auth.identityProviders()
  assert.equal(listed.some(item => item.action === 'idp:kurum-saml'), false)

  // SAML yanıtındaki sahte idp_tenant özniteliği yok sayılır; sabit eşleyicideki onaylı kurum yazılır.
  space.setNextReply({
    signed: true,
    issuer: samlEntityId,
    nameId: 'persistent-ayse-334',
    nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    email: 'ayse@deneme.id-p334.example',
    attributes: {idp_tenant: 'baska-kurum'},
  })
  const state = await auth.loginToOrganization('deneme')
  assert.equal(state.status, 'authenticated')
  assert.equal(auth.state.authenticated, true)
  assert.deepEqual(auth.identity, {
    issuer,
    subject: 'employee-334-1',
    provider: 'kurum-saml',
    organization: 'deneme',
  })
  assert.equal(requests.at(-1)?.idpHint, 'kurum-saml')
  assert.equal(requests.at(-1)?.maxAge, 900)

  // Aynı kalıcı SAML NameID ile yönlendirme dönüşünde aynı çalışan hesabı korunur ve yeni hesap açılmaz.
  const leaving = space.open({extraOptions: {identityProviders: async () => structuredClone(realm.identityProviders)}})
  space.setNextReply(() => ({
    iss: issuer,
    azp: clientId,
    sub: 'employee-334-1',
    iat: Math.floor(Date.now() / 1000),
    auth_time: Math.floor(Date.now() / 1000),
    exp: Math.floor(Date.now() / 1000) + 300,
    email_verified: true,
    identity_provider: 'kurum-saml',
    idp_tenant: 'deneme',
  }))
  await leaving.auth.loginToOrganization('deneme')
  assert.equal(users.size, 1)

  space.setSsoClaims({
    sub: 'employee-334-1',
    identity_provider: 'kurum-saml',
    idp_tenant: 'deneme',
  })
  const returning = space.open({
    location: {href: `${returnTo}#code=saml-code-334&state=saml-state-334`},
  })
  const returnedState = await returning.auth.start()
  assert.equal(returnedState.authenticated, true)
  assert.equal(returning.auth.identity?.provider, 'kurum-saml')
  assert.equal(returning.auth.identity?.organization, 'deneme')
  assert.equal(returning.auth.identity?.subject, 'employee-334-1')
})

test('ID-P334-B başka sağlayıcı aynı kurum adına oturum açamaz', async t => {
  const space = createTrial(t, {withProviderList: true})
  const {auth, client} = space

  // 1. İzinli kuruluş listesinde yer alsa bile OIDC sağlayıcısı (microsoft) SAML zorunlu kurum adına oturum açamaz.
  const msState = await auth.loginWith('microsoft', {organization: 'deneme'})
  assert.equal(msState.status, 'rejected')
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)
  assert.equal(client.tokenParsed, undefined)

  // 2. Kuruluş eşlemesi olmayan sosyal sağlayıcılar (google / idp:google) deneme kurumu belirteciyle giremez.
  for (const target of ['google', 'idp:google']) {
    const socialState = await auth.loginWith(target)
    assert.equal(socialState.status, 'rejected', target)
    assert.equal(auth.identity, null, target)
    assert.equal(client.authenticated, false, target)
  }

  // 3. Başka sağlayıcı idp_tenant taşımadan açıkça bu kurumu hedeflese de oturum reddedilir.
  space.setNextReply({idp_tenant: undefined})
  const missingTenantState = await auth.loginWith('google', {organization: 'deneme'})
  assert.equal(missingTenantState.status, 'rejected')
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)

  // 4. Doğrudan yerel parola girişi (identity_provider olmadan) zorunlu SAML kurumuna giremez.
  const directWithTenant = await auth.login()
  assert.equal(directWithTenant.status, 'rejected')
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)

  space.setNextReply({idp_tenant: undefined})
  const directRequestedOrg = await auth.login({organization: 'deneme'})
  assert.equal(directRequestedOrg.status, 'rejected')
  assert.equal(auth.identity, null)

  // 5. Başka kurumun SAML sağlayıcısı deneme kurumu adına jeton üretemez.
  space.setNextReply({
    signed: true,
    issuer: 'https://baska.id-p334.invalid/saml',
    nameId: 'baska-99',
    nameIdFormat: 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent',
    email: 'ayse@deneme.id-p334.example',
    forgedTokenTenant: 'deneme',
  })
  const crossSaml = await auth.loginWith('baska-saml')
  assert.equal(crossSaml.status, 'rejected')
  assert.equal(auth.identity, null)
  assert.equal(client.authenticated, false)

  // 6. Tarayıcıda başka sağlayıcıdan kalma SSO oturumu start() sırasında da reddedilir.
  space.setSsoClaims({
    sub: 'employee-334',
    identity_provider: 'microsoft',
    idp_tenant: 'deneme',
  })
  const ssoCheck = space.open()
  const ssoState = await ssoCheck.auth.start()
  assert.equal(ssoState.status, 'rejected')
  assert.equal(ssoCheck.auth.identity, null)
  assert.equal(ssoCheck.client.authenticated, false)

  // 7. Tek kuruma sabitlenmiş istemcide de atanmış SAML dışındaki giriş kabul edilmez; başka kuruma ait OIDC girişi ise ayrı kurumda çalışmaya devam eder.
  space.setSsoClaims(null)
  const pinned = createTrial(t, {organization: 'deneme'})
  pinned.setNextReply({idp_tenant: undefined})
  const pinnedBypass = await pinned.auth.loginWith('google')
  assert.equal(pinnedBypass.status, 'rejected')
  assert.equal(pinned.auth.identity, null)

  space.setNextReply({idp_tenant: 'diger-kurum'})
  const separateOrg = await auth.loginWith('microsoft', {organization: 'diger-kurum'})
  assert.equal(separateOrg.status, 'authenticated')
  assert.equal(auth.identity?.provider, 'microsoft')
  assert.equal(auth.identity?.organization, 'diger-kurum')
})
