// X (Twitter) sign-in through Keycloak identity brokering.
// The browser goes to Keycloak and Keycloak hands off to X. No credential passes through here.
// The client secret stays in the Keycloak vault. It never enters this package.

export const TWITTER = 'twitter'

// The Keycloak identity provider record for X (Twitter).
// trustEmail stays false: X often sends no address, and a sent address is not proof of ownership.
// The shared first broker login flow only creates a new account when the address is unique.
// It never links an existing account by email.
export function twitterProvider({enabled = true} = {}) {
  if (typeof enabled !== 'boolean') throw new TypeError('Geçersiz sağlayıcı durumu')
  return Object.freeze({
    alias: TWITTER,
    displayName: 'X (Twitter)',
    providerId: 'twitter',
    enabled,
    trustEmail: false,
    storeToken: false,
    linkOnly: false,
    hideOnLogin: false,
    firstBrokerLoginFlowAlias: 'idpass first broker login',
    config: Object.freeze({
      clientId: '${IDPASS_TWITTER_CLIENT_ID:idpass-local-twitter}',
      clientSecret: '${vault.idpass_twitter_client_secret}',
      syncMode: 'IMPORT',
    }),
  })
}

// Reads the X (Twitter) record from Keycloak and returns it in the shape of the identityProviders option.
// reader is KeycloakAdmin from '@atonota/idpass/alerts' or any object with identityProvider(alias).
// A record of another provider type under this alias is not offered.
export async function twitterRecords(reader) {
  if (typeof reader?.identityProvider !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  const record = await reader.identityProvider(TWITTER)
  if (record?.linkOnly === true || record?.alias !== TWITTER || record.providerId !== 'twitter') return []
  return [{alias: TWITTER, displayName: 'X (Twitter)', enabled: record.enabled === true, hideOnLogin: record.hideOnLogin === true}]
}

// Starts X (Twitter) sign-in with the existing loginWith option.
// Idpass refuses the call when the record is disabled or missing. Then no request leaves.
export function loginWithTwitter(auth) {
  return auth.loginWith('idp:' + TWITTER)
}
