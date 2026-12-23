export function claims(sub, verified = true) {
  const authServerUrl = 'http://localhost:8080'
  const realm = 'idpass-local'
  const clientId = 'idpass-local'
  const tokenParsed = {
    sub, iss: authServerUrl + '/realms/' + realm, azp: clientId,
    exp: Math.floor(Date.now()/1000) + 300, email_verified: verified,
  }
  return {authServerUrl, realm, clientId, tokenParsed}
}
