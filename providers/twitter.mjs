// X (Twitter) sign-in through Keycloak identity brokering.
// The browser goes to Keycloak and Keycloak hands off to X. No credential passes through here.
// The client secret stays in the Keycloak vault. It never enters this package.

export const TWITTER = 'twitter'

// The Keycloak identity provider record for X (Twitter).
// trustEmail stays false: X often sends no address, and a sent address is not proof of ownership.
// X's own first broker login flow asks for the address only when X shares none.
// The address then waits for Keycloak's separate email verification.
// The flow only creates a new account when the address is unique. It never links an existing account by email.
export function twitterProvider({enabled = true, clientId = '${IDPASS_TWITTER_CLIENT_ID}'} = {}) {
  if (typeof enabled !== 'boolean') throw new TypeError('Geçersiz sağlayıcı durumu')
  if (typeof clientId !== 'string' || !clientId) throw new TypeError('Geçersiz istemci kimliği')
  return Object.freeze({
    alias: TWITTER,
    displayName: 'X (Twitter)',
    providerId: 'twitter',
    enabled,
    trustEmail: false,
    storeToken: false,
    linkOnly: false,
    hideOnLogin: false,
    firstBrokerLoginFlowAlias: 'idpass twitter first broker login',
    config: Object.freeze({
      clientId,
      clientSecret: '${vault.idpass_twitter_client_secret}',
      syncMode: 'IMPORT',
    }),
  })
}

// The record in keycloak.json, the realm import of the setup. tests/id-p266.test.mjs keeps the two equal.
// Keycloak fills the placeholders at --import-realm. The provider stays off until IDPASS_TWITTER_ENABLED=true.
// The client id comes from IDPASS_TWITTER_CLIENT_ID. The secret comes from the vault at sign-in time.
export function twitterSetup() {
  return Object.freeze({...twitterProvider(), enabled: '${IDPASS_TWITTER_ENABLED:false}'})
}

// A switched-on record without a client id is not offered. Keycloak keeps an unfilled placeholder as written.
function configured(record) {
  const id = record.config?.clientId
  return typeof id === 'string' && id.trim() !== '' && !id.includes('${')
}

// Reads the X (Twitter) record from Keycloak and returns it in the shape of the identityProviders option.
// reader is KeycloakAdmin from '@atonota/idpass/alerts' or any object with identityProvider(alias).
// A record of another provider type under this alias is not offered.
export async function twitterRecords(reader) {
  if (typeof reader?.identityProvider !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  const record = await reader.identityProvider(TWITTER)
  if (record?.linkOnly === true || record?.alias !== TWITTER || record.providerId !== 'twitter') return []
  if (!configured(record)) return []
  return [{alias: TWITTER, displayName: 'X (Twitter)', enabled: record.enabled === true, hideOnLogin: record.hideOnLogin === true}]
}

// Starts X (Twitter) sign-in with the existing loginWith option.
// Idpass refuses the call when the record is disabled or missing. Then no request leaves.
export function loginWithTwitter(auth) {
  return auth.loginWith('idp:' + TWITTER)
}
