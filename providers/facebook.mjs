// Facebook sign-in through Keycloak identity brokering.
// The browser goes to Keycloak and Keycloak hands off to Facebook. No credential passes through here.
// The client secret stays in the Keycloak vault. It never enters this package.

export const FACEBOOK = 'facebook'

// The Keycloak identity provider record for Facebook.
// trustEmail stays false: a Facebook address is not proof of ownership.
// The shared first broker login flow only creates a new account when the address is unique.
// It never links an existing account by email.
export function facebookProvider({enabled = true, clientId = '${IDPASS_FACEBOOK_CLIENT_ID}'} = {}) {
  if (typeof enabled !== 'boolean') throw new TypeError('Geçersiz sağlayıcı durumu')
  if (typeof clientId !== 'string' || !clientId) throw new TypeError('Geçersiz istemci kimliği')
  return Object.freeze({
    alias: FACEBOOK,
    displayName: 'Facebook',
    providerId: 'facebook',
    enabled,
    trustEmail: false,
    storeToken: false,
    linkOnly: false,
    hideOnLogin: false,
    firstBrokerLoginFlowAlias: 'idpass first broker login',
    config: Object.freeze({
      clientId,
      clientSecret: '${vault.idpass_facebook_client_secret}',
      syncMode: 'IMPORT',
      defaultScope: 'email public_profile',
    }),
  })
}

// The record in keycloak.json, the realm import of the setup. tests/id-p266.test.mjs keeps the two equal.
// Keycloak fills the placeholders at --import-realm. The provider stays off until IDPASS_FACEBOOK_ENABLED=true.
// The client id comes from IDPASS_FACEBOOK_CLIENT_ID. The secret comes from the vault at sign-in time.
export function facebookSetup() {
  return Object.freeze({...facebookProvider(), enabled: '${IDPASS_FACEBOOK_ENABLED:false}'})
}

// A switched-on record without a client id is not offered. Keycloak keeps an unfilled placeholder as written.
function configured(record) {
  const id = record.config?.clientId
  return typeof id === 'string' && id.trim() !== '' && !id.includes('${')
}

// Reads the Facebook record from Keycloak and returns it in the shape of the identityProviders option.
// reader is KeycloakAdmin from '@atonota/idpass/alerts' or any object with identityProvider(alias).
// A record of another provider type under this alias is not offered.
export async function facebookRecords(reader) {
  if (typeof reader?.identityProvider !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  const record = await reader.identityProvider(FACEBOOK)
  if (record?.linkOnly === true || record?.alias !== FACEBOOK || record.providerId !== 'facebook') return []
  if (!configured(record)) return []
  return [{alias: FACEBOOK, displayName: 'Facebook', enabled: record.enabled === true, hideOnLogin: record.hideOnLogin === true}]
}

// Starts Facebook sign-in with the existing loginWith option.
// Idpass refuses the call when the record is disabled or missing. Then no request leaves.
export function loginWithFacebook(auth) {
  return auth.loginWith('idp:' + FACEBOOK)
}
