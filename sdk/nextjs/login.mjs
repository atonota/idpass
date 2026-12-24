import {AppRegistration} from '../../registration.mjs'

// Next.js sign-in with idpass through Auth.js (next-auth 5).
// Auth.js runs the code flow on the server. It keeps state, the S256 PKCE verifier
// and the nonce in its own cookies and checks them on the return.
// Auth.js trusts the token endpoint for the ID token signature, so the signature,
// audience, expiry and issuer are checked again here with IdentityTokenVerifier.
// The session holds only the issuer and the person's id. No token reaches the browser.
const PROVIDER = 'keycloak'
const CALLBACK = `/callback/${PROVIDER}`
const CHECKS = Object.freeze(['pkce', 'state', 'nonce'])

const filled = value => typeof value === 'string' && value !== ''

// Auth.js returns to {basePath}/callback/keycloak. The registered address must be that path.
function basePathOf(redirectUri) {
  const {pathname} = new URL(redirectUri)
  const base = pathname.endsWith(CALLBACK) ? pathname.slice(0, -CALLBACK.length) : ''
  if (!/^(\/[A-Za-z0-9._~-]+)+$/.test(base)) throw new TypeError('Dönüş adresi Auth.js dönüş yolu olmalı')
  return base
}

// app: {url, realm, clientId, redirectUri}. Keycloak: the provider from next-auth/providers/keycloak.
// verifier: an IdentityTokenVerifier for the same realm and client.
// clientSecret: the server-side client secret, for example from process.env. It never leaves the server.
export function idpassAuthConfig({app, Keycloak, verifier, clientSecret} = {}) {
  if (typeof Keycloak !== 'function') throw new TypeError('Auth.js Keycloak sağlayıcısı zorunlu')
  const config = new AppRegistration(app).config
  const issuer = `${config.url}/realms/${encodeURIComponent(config.realm)}`
  if (typeof verifier?.verify !== 'function' || verifier.clientId !== config.clientId || verifier.issuer !== issuer) {
    throw new TypeError('Geçersiz kimlik doğrulayıcı')
  }
  if (!filled(clientSecret)) throw new TypeError('Sunucu istemci anahtarı zorunlu')
  const basePath = basePathOf(config.redirectUri)
  // Auth.js builds its callback from this trusted server setting.
  const canonical = process.env.AUTH_URL || process.env.NEXTAUTH_URL
  if (!canonical) throw new TypeError('AUTH_URL adresini tanımlayın')
  const server = new URL(canonical)
  if (server.username || server.password || server.search || server.hash ||
      (server.pathname !== '/' && server.pathname.replace(/[/]$/, '') !== basePath) ||
      server.origin + basePath + CALLBACK !== config.redirectUri) {
    throw new TypeError('AUTH_URL ve kayıtlı dönüş adresi uyuşmuyor')
  }

  // Throws unless the account comes from this idpass realm and its ID token passes every check.
  const identityOf = async account => {
    if (account?.provider !== PROVIDER || account.type !== 'oidc' || !filled(account.id_token)) {
      throw new Error('Geçersiz kimlik yanıtı')
    }
    const identity = await verifier.verify(account.id_token)
    if (account.providerAccountId !== identity.subject) throw new Error('Geçersiz kimlik yanıtı')
    return identity
  }
  const stored = token => Boolean(token) && filled(token.sub) &&
    token.idpass?.issuer === issuer && token.idpass?.subject === token.sub

  return {
    basePath,
    session: {strategy: 'jwt'},
    providers: [Keycloak({clientId: config.clientId, clientSecret, issuer, checks: [...CHECKS]})],
    callbacks: {
      async signIn({account}) {
        try {
          await identityOf(account)
          return true
        } catch {
          return false
        }
      },
      // Tokens from Keycloak are dropped here. Only the person's id stays in the session.
      async jwt({token, account}) {
        if (account) {
          const {subject} = await identityOf(account)
          return {sub: subject, idpass: {issuer, subject}}
        }
        return stored(token) ? token : null
      },
      session({session, token}) {
        return {expires: session.expires, user: {issuer: token.idpass.issuer, subject: token.idpass.subject}}
      },
    },
  }
}

// Server-side setup for auth.js in the Next.js app:
// export const {handlers, auth, signIn} = createNextLogin({NextAuth, Keycloak, app, verifier, clientSecret})
export function createNextLogin({NextAuth, ...options} = {}) {
  if (typeof NextAuth !== 'function') throw new TypeError('Auth.js zorunlu')
  return NextAuth(idpassAuthConfig(options))
}
