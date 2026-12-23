// The adapter supplies the server address. Never send a bearer token to an insecure remote endpoint.
export function accountOrigin(client) {
  const raw = client?.authServerUrl
  if (typeof raw !== 'string' || !raw || /[?#\\]/.test(raw) || ['.', '..'].includes(client.realm)) {
    throw new Error('Geçersiz hesap adresi')
  }
  const url = new URL(raw)
  if (url.username || url.password ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname)))) {
    throw new Error('Geçersiz hesap adresi')
  }
  return url.href.replace(/\/+$/, '')
}
