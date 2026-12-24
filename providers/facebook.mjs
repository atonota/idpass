// Facebook sign-in through Keycloak identity brokering.
// The browser goes to Keycloak and Keycloak hands off to Facebook. No credential passes through here.
// The client secret stays in the Keycloak vault. It never enters this package.

export const FACEBOOK = 'facebook'

// The Keycloak identity provider record for Facebook.
// trustEmail stays false: a Facebook address is not proof of ownership.
// The shared first broker login flow only creates a new account when the address is unique.
// It never links an existing account by email.
export function facebookProvider({enabled = true} = {}) {
  if (typeof enabled !== 'boolean') throw new TypeError('Geçersiz sağlayıcı durumu')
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
      clientId: '${IDPASS_FACEBOOK_CLIENT_ID:idpass-local-facebook}',
      clientSecret: '${vault.idpass_facebook_client_secret}',
      syncMode: 'IMPORT',
      defaultScope: 'email public_profile',
    }),
  })
}

// Reads the Facebook record from Keycloak and returns it in the shape of the identityProviders option.
// reader is KeycloakAdmin from '@atonota/idpass/alerts' or any object with identityProvider(alias).
// A record of another provider type under this alias is not offered.
export async function facebookRecords(reader) {
  if (typeof reader?.identityProvider !== 'function') throw new TypeError('Eksik Keycloak bağlantısı')
  const record = await reader.identityProvider(FACEBOOK)
  if (record?.linkOnly === true || record?.alias !== FACEBOOK || record.providerId !== 'facebook') return []
  return [{alias: FACEBOOK, displayName: 'Facebook', enabled: record.enabled === true, hideOnLogin: record.hideOnLogin === true}]
}

// Starts Facebook sign-in with the existing loginWith option.
// Idpass refuses the call when the record is disabled or missing. Then no request leaves.
export function loginWithFacebook(auth) {
  return auth.loginWith('idp:' + FACEBOOK)
}
