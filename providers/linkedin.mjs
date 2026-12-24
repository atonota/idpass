// LinkedIn sign-in through Keycloak identity brokering.
// The browser goes to Keycloak and Keycloak hands off to LinkedIn. No credential passes through here.
// The client secret stays in the Keycloak vault. It never enters this package.

export const LINKEDIN = 'linkedin'

// Keycloak's built-in LinkedIn provider uses OpenID Connect under this type name.
const TYPE = 'linkedin-openid-connect'

// The Keycloak identity provider record for LinkedIn.
// trustEmail stays false: a LinkedIn address is not proof of ownership here.
// The shared first broker login flow only creates a new account when the address is unique.
// It never links an existing account by email.
export function linkedinProvider({enabled = true, clientId = '${IDPASS_LINKEDIN_CLIENT_ID}'} = {}) {
  if (typeof enabled !== 'boolean') throw new TypeError('Geçersiz sağlayıcı durumu')
  if (typeof clientId !== 'string' || !clientId) throw new TypeError('Geçersiz istemci kimliği')
  return Object.freeze({
    alias: LINKEDIN,
    displayName: 'LinkedIn',
    providerId: TYPE,
    enabled,
    trustEmail: false,
    storeToken: false,
    linkOnly: false,
    hideOnLogin: false,
    firstBrokerLoginFlowAlias: 'idpass first broker login',
    config: Object.freeze({
      clientId,
      clientSecret: '${vault.idpass_linkedin_client_secret}',
      syncMode: 'IMPORT',
      defaultScope: 'openid profile email',
    }),
  })
}

// The record in keycloak.json, the realm import of the setup. tests/id-p266.test.mjs keeps the two equal.
// Keycloak fills the placeholders at --import-realm. The provider stays off until IDPASS_LINKEDIN_ENABLED=true.
// The client id comes from IDPASS_LINKEDIN_CLIENT_ID. The secret comes from the vault at sign-in time.
export function linkedinSetup() {
  return Object.freeze({...linkedinProvider(), enabled: '${IDPASS_LINKEDIN_ENABLED:false}'})
}

// A switched-on record without a client id is not offered. Keycloak keeps an unfilled placeholder as written.
function configured(record) {
  const id = record.config?.clientId
  return typeof id === 'string' && id.trim() !== '' && !id.includes('${')
}

// Reads the LinkedIn record from Keycloak and returns it in the shape of the identityProviders option.
// reader is KeycloakAdmin from '@atonota/idpass/alerts' or any object with identityProvider(alias).
// A record of another provider type under this alias is not offered.
export async function linkedinRecords(reader) {
  if (typeof reader?.identityProvider !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  const record = await reader.identityProvider(LINKEDIN)
  if (record?.linkOnly === true || record?.alias !== LINKEDIN || record.providerId !== TYPE) return []
  if (!configured(record)) return []
  return [{alias: LINKEDIN, displayName: 'LinkedIn', enabled: record.enabled === true, hideOnLogin: record.hideOnLogin === true}]
}

// Starts LinkedIn sign-in with the existing loginWith option.
// Idpass refuses the call when the record is disabled or missing. Then no request leaves.
export function loginWithLinkedin(auth) {
  return auth.loginWith('idp:' + LINKEDIN)
}
