// ID-P360: headless.mjs is split by responsibility. The public entry stays the same.
// A checks the line limit, the exported names, the Idpass methods and the package file list.
// B signs in through the package entry with two separate companies and a role that is not approved.
// Keycloak is represented by an in-memory fake. No live system is touched.
import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync, readdirSync} from 'node:fs'
import {join} from 'node:path'
import {fileURLToPath} from 'node:url'
import * as headless from '@atonota/idpass'

const {Idpass, EnterpriseRegistry, GroupRoles} = headless
const ROOT = fileURLToPath(new URL('../', import.meta.url))
const MAX_LINES = 999
const PUBLIC_NAMES = [
  'AccountClosureNotifier', 'AccountSessions', 'AuthState', 'AuthView', 'BrowserExtension',
  'ConfigChangeSummary', 'DirectoryAccounts', 'Disclosure', 'DomainLogin', 'EnterpriseRegistry',
  'ErrorMessages', 'GroupRoles', 'IdentityConfigGateway', 'IdentityConfigManager', 'IdentityConfigPanel',
  'IdentityTokenVerifier', 'Idpass', 'KeycloakAccountGateway', 'KeycloakClosedAccountSessions',
  'KeycloakClosureDirectory', 'KeycloakSessions', 'KeycloakUsers', 'LoginHelp', 'LoginLimit',
  'LoginLoadTrial', 'LoginTimings', 'LogoutReceiver', 'MemoryConfigChangeLog', 'MessageLimit',
  'OrganizationClosures', 'OrganizationPolicy', 'ProfileSummary', 'ProtectedPage', 'RedirectUnavailable',
  'RefreshRate', 'RemoteSessions', 'RetryWait', 'RiskPolicy', 'SESSION_EVENT_VERSIONS', 'SecondFactorPolicy',
  'SensitiveActionGuard', 'SessionStoreGuard', 'SessionStoreUnavailable', 'SessionVerification',
  'ThemeCatalog', 'ThemeConfig', 'UserProfile', 'VerificationLevel', 'VerificationPolicy',
  'decodeSessionEvent', 'identityConfigHandler',
]
const IDPASS_MEMBERS = [
  'acceptReturn', 'account', 'actions', 'addPasskey', 'allowedProfileFields', 'approvedRoles', 'authorize',
  'cancelLogin', 'changeAuthenticator', 'changeEmail', 'changePassword', 'checkEmail', 'close', 'codeDirection',
  'completeAuthenticatorChange', 'completePasskeyRemoval', 'configureAuthenticator', 'constructor', 'direction',
  'directory', 'disclosure', 'editableProfileFields', 'email', 'endSession', 'freezeAccount', 'identity',
  'identityProviders', 'isCurrent', 'isVerifiedFor', 'lastAction', 'listPasskeys', 'loadProfile', 'login',
  'loginHelp', 'loginSuggestion', 'loginToOrganization', 'loginWith', 'logout', 'logoutAll', 'maxAge', 'notice',
  'openSessions', 'organizationPolicy', 'passkey', 'passkeyResult', 'passwordChange', 'profile', 'receive',
  'receiveLogout', 'recheckSession', 'recoveryCodes', 'refresh', 'regenerateRecoveryCodes', 'register',
  'registerPasskey', 'removePasskey', 'resendVerification', 'resetPassword', 'risk', 'roles', 'sessions',
  'sharedData', 'start', 'state', 'subscribe', 'switchAccount', 'ticket', 'updateProfile', 'userProfile',
  'verificationLevel', 'verificationWait', 'verifyIdentity', 'view',
]

const lineCount = file => {
  const text = readFileSync(join(ROOT, file), 'utf8')
  return text.split('\n').length - (text.endsWith('\n') ? 1 : 0)
}

test('ID-P360-A headless.mjs ve parçaları 999 satırı aşmaz, dışa açık adlar aynı kalır', () => {
  const parts = readdirSync(ROOT).filter(name => /^headless(?:-[a-z-]+)?\.mjs$/.test(name)).sort()
  assert.ok(parts.length > 1, 'headless.mjs sorumluluklarına göre bölünmedi')
  for (const part of parts) {
    assert.ok(lineCount(part) <= MAX_LINES, `${part} ${lineCount(part)} satır`)
    // The client never reads the page. Redirects come from the adapter or from `navigate`.
    assert.doesNotMatch(readFileSync(join(ROOT, part), 'utf8'), /document\.|querySelector|at-c-login/, part)
  }
  assert.deepEqual(Object.keys(headless).sort(), PUBLIC_NAMES)
  const members = Reflect.ownKeys(Idpass.prototype).filter(key => typeof key === 'string').sort()
  assert.deepEqual(members, IDPASS_MEMBERS)
  for (const name of IDPASS_MEMBERS) {
    assert.equal(Object.getOwnPropertyDescriptor(Idpass.prototype, name).enumerable, false, name)
  }
  // Every part ships in the package, otherwise the installed entry cannot load it.
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  assert.equal(pkg.exports['.'], './headless.mjs')
  for (const part of parts) assert.ok(pkg.files.includes(part), `${part} pakette yok`)
})

// Stands in for Keycloak. Each company signs in through its own provider. A hardcoded mapper of that
// provider writes idp_tenant. A live Keycloak session answers again without asking the provider.
function fakeKeycloak(people) {
  const authServerUrl = 'http://localhost:8080'
  const realm = 'size_id_03'
  const issuer = `${authServerUrl}/realms/${realm}`
  const tenants = {'sirket-a-sso': 'sirket-a', 'sirket-b-sso': 'sirket-b'}
  let session = null
  const client = {
    authServerUrl, realm, clientId: 'idpass-local', authenticated: false,
    init: async () => false,
    async login({idpHint} = {}) {
      session ??= {person: people[idpHint], provider: idpHint}
      const {person, provider} = session
      client.authenticated = true
      client.token = 'access-secret-' + person.id
      client.tokenParsed = {
        iss: issuer, sub: person.id, azp: client.clientId, exp: Math.floor(Date.now() / 1000) + 300,
        identity_provider: provider, idp_tenant: tenants[provider], email: person.id + '@deneme.example',
        email_verified: true, idpass_groups: person.groups, idpass_roles: person.roles,
      }
    },
    async logout() { session = null; client.clearToken() },
    clearToken() { client.authenticated = false; client.token = client.tokenParsed = undefined },
  }
  return {client, issuer}
}

test('ID-P360-B iki şirket ve onaysız rol: paket girişinden kimlik ve rol ayrı kalır', async () => {
  const people = {
    'sirket-a-sso': {id: 'yonetici-a', groups: ['/sirket-a/yoneticiler'], roles: ['yonetim']},
    // Keycloak adds an admin role, but the user's group is not approved for it.
    'sirket-b-sso': {id: 'uye-b', groups: ['/sirket-b/uyeler'], roles: ['yonetim']},
  }
  const options = {
    returnTo: 'http://localhost:5173/',
    enterprises: new EnterpriseRegistry({'sirket-a': 'sirket-a-sso', 'sirket-b': 'sirket-b-sso'}),
    groupRoles: new GroupRoles({'/sirket-a/yoneticiler': ['yonetim']}),
  }

  const a = fakeKeycloak(people)
  const auth = new Idpass(a.client, options)
  await auth.start()
  const state = await auth.loginToOrganization('sirket-a')
  assert.equal(state.status, 'authenticated')
  assert.deepEqual(auth.identity, {issuer: a.issuer, subject: 'yonetici-a', provider: 'sirket-a-sso', organization: 'sirket-a'})
  assert.deepEqual(auth.approvedRoles, ['yonetim'])
  assert.deepEqual(auth.actions, ['authorize', 'refresh', 'logout'])

  // The company A session must not open company B. Its token is dropped and nothing is shared.
  await assert.rejects(auth.loginToOrganization('sirket-b'), /Kurumsal giriş doğrulanamadı/)
  assert.equal(auth.identity, null)
  assert.equal(auth.state.authenticated, false)
  assert.equal(auth.approvedRoles, null)
  await assert.rejects(auth.loginToOrganization('sirket-c'), /Kuruluş kayıtlı değil/)
  // Former private fields stay unreachable from the instance.
  assert.deepEqual(Reflect.ownKeys(auth), [])
  assert.equal(JSON.stringify(auth.state).includes('access-secret'), false)
  auth.close()
  assert.equal(auth.state.status, 'closed')

  // A company B member with a role outside the approved group gets no role.
  const b = fakeKeycloak(people)
  const member = new Idpass(b.client, options)
  await member.start()
  await member.loginToOrganization('sirket-b')
  assert.equal(member.identity.organization, 'sirket-b')
  assert.deepEqual(member.approvedRoles, [])
  assert.deepEqual(await member.roles(), [])
  member.close()
})
