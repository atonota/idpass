type Identity = Readonly<{issuer: string, subject: string}>

export class IdentityTokenVerifier {
  constructor(options: {
    issuer: string
    clientId: string
    library: Pick<typeof import('jose'), 'jwtVerify' | 'createLocalJWKSet'>
    fetch?: typeof globalThis.fetch
    now?: () => number
    cooldownMs?: number
    algorithms?: string[]
  })
  readonly issuer: string
  readonly clientId: string
  readonly certsUrl: string
  readonly keyIds: readonly string[]
  verify(idToken: string, options?: {nonce?: string}): Promise<Identity>
  verifyAccessToken(token: string): Promise<Identity>
}
