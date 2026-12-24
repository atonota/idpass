// Server-side Keycloak client representation. Supply the verified tenant host
// and its persistent secret salt from the provisioning service. Never send this
// representation to browsers. Keycloak derives the sector from the redirect host
// and generates sub itself. Rotating the salt changes existing user identities.
const mapper = 'oidc-sha256-pairwise-sub-mapper'

export function withPairwiseSubject(client, host, salt) {
  if (client?.protocol !== 'openid-connect' || typeof host !== 'string' ||
      !Array.isArray(client.redirectUris) || !client.redirectUris.length ||
      typeof salt !== 'string' || !/^[A-Za-z0-9_-]{43,128}$/.test(salt)) {
    throw new TypeError('Eksik şirket veya istemci ayarı')
  }
  for (const value of client.redirectUris) {
    const url = new URL(value)
    if (url.protocol !== 'https:' || url.hostname !== host || url.username || url.password ||
        url.href !== value || value.includes('*') || value.includes('#')) {
      throw new TypeError('Dönüş adresi şirket alanıyla eşleşmedi')
    }
  }
  const mappers = client.protocolMappers ?? []
  const matches = mappers.filter(item => item.protocolMapper === mapper)
  if (matches.length) {
    const config = matches[0].config
    if (matches.length !== 1 || config?.sectorIdentifierUri || config?.pairwiseSubAlgorithmSalt !== salt) {
      throw new Error('Var olan kimlik eşlemesi değiştirilemez')
    }
    return client
  }
  return {...client, protocolMappers: [...mappers, {
    name:'idpass pairwise subject', protocol:client.protocol, protocolMapper:mapper,
    config:{pairwiseSubAlgorithmSalt:salt}
  }]}
}
