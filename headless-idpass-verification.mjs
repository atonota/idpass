import {SessionStoreUnavailable} from './headless-errors.mjs'
import {hidden, inner} from './headless-idpass-state.mjs'
import {ORGANIZATION_ID, VerificationLevel, hasCredentialField, parseOrganizationKey} from './headless-policy.mjs'
import {sanitizeName, sanitizePicture} from './headless-profile-rules.mjs'
import {isPlainObject} from './headless-theme.mjs'

// Idpass: verified identity, token claims, organization policy and step-up verification.
export class IdpassVerification {
  // Reads the verification requirement declared for a sensitive operation.
  verificationLevel(operation) {
    if (arguments.length > 1 || hasCredentialField(operation)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    return inner(this).verificationPolicy.levelFor(operation)
  }

  // Reports whether the live session already meets the operation's or organization's verification level without redirecting.
  isVerifiedFor(target) {
    if (arguments.length > 1 || hasCredentialField(target)) {
      throw new TypeError('Doğrudan parola girişi kapalı')
    }
    const {level, policyOnly, organization} = hidden.resolveVerificationTarget.call(this, target)
    if (organization !== undefined && inner(this).identity?.organization !== organization) return false
    if (!this.state.authenticated || !inner(this).identity || inner(this).reauth || inner(this).staleAuth || inner(this).signedOut) return false
    const risk = hidden.verified.call(this) ? hidden.readRisk.call(this) : inner(this).lastRisk
    if (level === null) {
      if (risk !== 'high') return true
      const claims = hidden.verificationClaims.call(this)
      return claims !== null && inner(this).riskPolicy.high.satisfies(claims, inner(this).now() / 1000)
    }
    const claims = hidden.verificationClaims.call(this)
    const effective = policyOnly && risk === 'low' ? level : hidden.riskLevel.call(this, level)
    return claims !== null && effective.satisfies(claims, inner(this).now() / 1000)
  }

  // Risk of the live session as Keycloak reported it in the verified token: 'high', 'low' or null without a session.
  get risk() {
    if (!hidden.verified.call(this)) return null
    return hidden.readRisk.call(this)
  }

  // Refreshes proof of identity at Keycloak before a sensitive action whenever current proof is stale or insufficient.
  verifyIdentity(target, ...extra) {
    if (inner(this).closed) return Promise.reject(new Error('İstemci kapalı'))
    if (extra.length > 0 || hasCredentialField(target)) {
      return Promise.reject(new TypeError('Doğrudan parola girişi kapalı'))
    }
    if (inner(this).pending) return Promise.reject(new Error('Başka işlem sürüyor'))
    let resolved
    try {
      resolved = hidden.resolveVerificationTarget.call(this, target)
    } catch (error) {
      return Promise.reject(error)
    }

    return this.start().then(async () => {
      if (inner(this).closed) throw new Error('İstemci kapalı')
      if (inner(this).pending) throw new Error('Başka işlem sürüyor')
      const priorStatus = this.state.status
      const expectedIdentity = inner(this).identity ??
        (priorStatus === 'unavailable' ? inner(this).unknownSession : null) ??
        (priorStatus === 'expired' ? inner(this).lastIdentity : null)
      if (!expectedIdentity || inner(this).signedOut || ['guest', 'unverified', 'rejected'].includes(priorStatus)) {
        throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
      }

      if (target === undefined) resolved = hidden.resolveVerificationTarget.call(this, undefined)
      const {level, policyOnly, organization} = resolved
      if (organization !== undefined && expectedIdentity.organization !== organization) {
        throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
      }
      const currentRisk = hidden.verified.call(this) ? hidden.readRisk.call(this) : inner(this).lastRisk
      const effectiveLevel = level ?? (currentRisk === 'high' ? inner(this).riskPolicy.high : null)

      if (effectiveLevel === null) {
        await this.authorize()
        if (!this.state.authenticated ||
            inner(this).identity?.issuer !== expectedIdentity.issuer ||
            inner(this).identity?.subject !== expectedIdentity.subject ||
            inner(this).identity?.organization !== expectedIdentity.organization ||
            !this.isVerifiedFor(target)) {
          throw Object.assign(new Error('Giriş gerekli'), {code: 'AUTH_REQUIRED'})
        }
        return this.state
      }

      if (priorStatus === 'unavailable' || this.isVerifiedFor(target)) {
        try {
          await this.authorize()
        } catch (error) {
          if (error instanceof SessionStoreUnavailable || this.state.status === 'unavailable') throw error
          // Session became stale on Keycloak; fall through to interactive step-up verification.
        }
        if (this.state.authenticated &&
            inner(this).identity?.issuer === expectedIdentity.issuer &&
            inner(this).identity?.subject === expectedIdentity.subject &&
            inner(this).identity?.organization === expectedIdentity.organization &&
            this.isVerifiedFor(target)) {
          return this.state
        }
      }

      const missing = hidden.redirect.call(this, 'login')
      if (missing) return missing

      let cancelled = false
      const priorToken = inner(this).client.token
      const priorAccess = inner(this).client.tokenParsed
      const priorId = inner(this).client.idTokenParsed
      const providerHint = expectedIdentity.provider ?? inner(this).lastProvider ?? undefined

      if (providerHint && inner(this).identityProviders && !(await hidden.availableProvider.call(this, providerHint))) {
        throw new Error('Sağlayıcı kullanılamıyor')
      }
      await hidden.run.call(this, 'reauthenticate', async () => {
        const riskLevel = policyOnly && (hidden.verified.call(this) ? hidden.readRisk.call(this) : inner(this).lastRisk) === 'low'
          ? effectiveLevel
          : hidden.riskLevel.call(this, effectiveLevel)
        const options = policyOnly && riskLevel.acr.length === 0 && !inner(this).reauth
          ? inner(this).organizationPolicy.loginOptions(hidden.baseOptions.call(this), {
              organization: organization ?? hidden.currentOrganization.call(this),
              forceLogin: false,
            })
          : riskLevel.loginOptions(hidden.baseOptions.call(this))
        if (options.maxAge === undefined && riskLevel.maxAge !== undefined) {
          options.maxAge = riskLevel.maxAge
        }
        if (providerHint) {
          options.idpHint = providerHint
          inner(this).expectedProvider = providerHint
        }
        if (inner(this).extension) {
          await hidden.openExtension.call(this, 'login', options)
          return
        }
        if (inner(this).desktop) {
          await hidden.openDesktop.call(this, 'login', options)
          return
        }
        if (inner(this).app) {
          await hidden.openMobile.call(this, 'login', options)
          return
        }
        try {
          await inner(this).client.login(options)
        } catch {
          cancelled = true
          return
        }
        const issued = inner(this).client.authenticated === true &&
          (inner(this).client.token !== priorToken ||
           inner(this).client.tokenParsed !== priorAccess ||
           inner(this).client.idTokenParsed !== priorId)
        if (!issued) {
          cancelled = true
          return
        }
        inner(this).reauth = false
        inner(this).staleAuth = false
      })

      if (inner(this).app && inner(this).appState) return this.state

      if (cancelled) {
        if (priorStatus === 'expired' && !this.state.authenticated) {
          inner(this).lastIdentity = expectedIdentity
          hidden.expire.call(this)
        }
        throw Object.assign(new Error('Ek doğrulama iptal edildi'), {code: 'REAUTH_CANCELLED'})
      }
      if (!this.state.authenticated || !inner(this).identity) {
        throw Object.assign(new Error('Ek doğrulama tamamlanmadı'), {code: 'REAUTH_FAILED'})
      }
      if (inner(this).identity.issuer !== expectedIdentity.issuer || inner(this).identity.subject !== expectedIdentity.subject ||
          inner(this).identity.organization !== expectedIdentity.organization) {
        throw Object.assign(new Error('Kimlik doğrulama farklı bir hesapla tamamlandı'), {code: 'IDENTITY_MISMATCH'})
      }
      if (!this.isVerifiedFor(target)) {
        throw Object.assign(new Error('Doğrulama düzeyi yetersiz'), {code: 'INSUFFICIENT_VERIFICATION'})
      }
      inner(this).signedOut = false
      return this.state
    })
  }
}

export class IdpassVerificationSteps {
  captureDisclosure() {
    const {tokenParsed: access, idTokenParsed: id} = inner(this).client
    const data = {...access, ...id}
    const source = id?.email !== undefined ? id : access
    const mismatch = id?.email !== undefined && access.email !== undefined && id.email !== access.email
    data.email_verified = !mismatch && source.email_verified === true && access.email_verified !== false
    inner(this).email = data.email_verified && typeof data.email === 'string' ? data.email : null
    return inner(this).disclosure.share(data)
  }

  // keycloak-js parses the tokens. Accept them only for this realm and this client.
  verified() {
    const client = inner(this).client
    if (!client.authenticated) return null
    const access = client.tokenParsed, id = client.idTokenParsed
    const base = typeof client.authServerUrl === 'string' ? client.authServerUrl.replace(/\/+$/, '') : ''
    if (!base || typeof client.realm !== 'string' || !client.realm ||
        typeof client.clientId !== 'string' || !client.clientId) return null
    const issuer = base + '/realms/' + encodeURIComponent(client.realm)
    const now = inner(this).now() / 1000
    const fresh = token => token && typeof token === 'object' && token.iss === issuer &&
      typeof token.sub === 'string' && token.sub !== '' && Number.isFinite(token.exp) && token.exp > now
    if (!fresh(access) || access.azp !== client.clientId) return null
    if (access.sid !== undefined && (typeof access.sid !== 'string' || access.sid === '')) return null
    if (id !== undefined) {
      if (!fresh(id)) return null
      if (id.sid !== undefined && (typeof id.sid !== 'string' || id.sid === '')) return null
      if (access.sid !== undefined && id.sid !== undefined && access.sid !== id.sid) return null
      const audience = Array.isArray(id.aud) ? id.aud : [id.aud]
      if (id.sub !== access.sub || !audience.includes(client.clientId) ||
          ((audience.length > 1 || id.azp !== undefined) && id.azp !== client.clientId)) return null
      if (id.identity_provider !== undefined && id.identity_provider !== access.identity_provider) return null
      if (id.idp_tenant !== undefined && id.idp_tenant !== access.idp_tenant) return null
    }
    // Keycloak adds identity_provider after a brokered login. It must name a provider this app lists.
    const provider = access.identity_provider
    if (inner(this).expectedProvider !== undefined && provider !== inner(this).expectedProvider) return null
    if (inner(this).expectedOrganization !== undefined) {
      const tokenTenant = access.idp_tenant
      if (tokenTenant !== undefined && tokenTenant !== inner(this).expectedOrganization) return null
    }
    // An organization registered for enterprise SAML accepts only its assigned provider.
    for (const org of [access.idp_tenant, inner(this).expectedOrganization, inner(this).organization]) {
      const assigned = inner(this).enterprises.providerFor(org)
      if (assigned !== undefined && (provider !== assigned || access.idp_tenant !== org)) return null
    }
    if (provider === undefined) return Object.freeze({issuer, subject: access.sub})
    if (typeof provider !== 'string' || (!inner(this).providers.has(provider) && provider !== inner(this).brokeredProvider)) return null
    // idp_tenant comes from the Keycloak user record. Keycloak copies it from the provider at each login.
    // A registered enterprise provider may only sign in its own organization.
    const fixed = inner(this).enterprises.organizationOf(provider)
    if (fixed !== undefined) {
      if (access.idp_tenant !== fixed) return null
      return Object.freeze({issuer, subject: access.sub, provider, organization: fixed})
    }
    const allowed = inner(this).organizations.get(provider)
    if (!allowed) return Object.freeze({issuer, subject: access.sub, provider})
    const organization = access.idp_tenant
    if (typeof organization !== 'string' || !allowed.has(organization)) return null
    if (inner(this).expectedOrganization !== undefined && organization !== inner(this).expectedOrganization) return null
    return Object.freeze({issuer, subject: access.sub, provider, organization})
  }

  tokenOrganization(identity) {
    if (identity?.organization) return identity.organization
    const rawTenant = inner(this).client.tokenParsed?.idp_tenant ?? inner(this).client.idTokenParsed?.idp_tenant
    if (typeof rawTenant === 'string') {
      const trimmed = rawTenant.trim()
      if (trimmed && trimmed !== 'default' && ORGANIZATION_ID.test(trimmed)) return trimmed
    }
    return inner(this).expectedOrganization ?? inner(this).organization
  }

  currentOrganization() {
    const verified = inner(this).identity ?? hidden.verified.call(this)
    if (verified) return hidden.tokenOrganization.call(this, verified)
    return inner(this).expectedOrganization ?? inner(this).lastOrganization ?? inner(this).organization
  }

  policyMaxAge({organization, provider} = {}) {
    if (organization !== undefined) return inner(this).organizationPolicy.maxAgeFor(organization)
    const activeOrg = hidden.currentOrganization.call(this)
    if (activeOrg !== null) {
      const orgAge = inner(this).organizationPolicy.maxAgeFor(activeOrg)
      if (orgAge !== undefined) return orgAge
    }
    const providerKey = provider ?? inner(this).expectedProvider ?? inner(this).lastProvider ?? undefined
    if (providerKey !== undefined) {
      const fixed = inner(this).enterprises.organizationOf(providerKey)
      if (fixed !== undefined) {
        const fixedAge = inner(this).organizationPolicy.maxAgeFor(fixed)
        if (fixedAge !== undefined) return fixedAge
      }
      const allowed = inner(this).organizations.get(providerKey)
      if (allowed) {
        const providerAge = inner(this).organizationPolicy.maxAgeForOrganizations(allowed)
        if (providerAge !== undefined) return providerAge
      }
    }
    if (inner(this).organizations.size > 0) {
      const allAllowed = new Set([...inner(this).organizations.values()].flatMap(set => [...set]))
      const inferred = inner(this).organizationPolicy.maxAgeForOrganizations(allAllowed)
      if (inferred !== undefined) return inferred
    }
    return inner(this).organizationPolicy.defaultMaxAge
  }

  extractProfileClaims() {
    const id = inner(this).client.idTokenParsed
    const access = inner(this).client.tokenParsed
    const own = (source, key) => (source && typeof source === 'object' && Object.hasOwn(source, key) ? source[key] : undefined)
    const clean = (key, sanitize) => sanitize(own(id, key)) ?? sanitize(own(access, key))
    const first = clean('given_name', sanitizeName)
    const last = clean('family_name', sanitizeName)
    const joined = first && last ? `${first} ${last}` : (first ?? last)
    const name = clean('name', sanitizeName) ?? joined
    const picture = clean('picture', sanitizePicture)
    const claims = {}
    if (name !== undefined) claims.name = name
    if (picture !== undefined) claims.picture = picture
    return Object.freeze(claims)
  }

  // Login and app permission are separate checks. An admin token, or a token of an organization
  // whose policy asks for a second factor, counts only after Keycloak reports both the password
  // and the authenticator app code (RFC 8176 amr). Linking the app runs as a required action and
  // does not add "otp", so that sign-in is refused and the next one must enter the password and a fresh code.
  secondFactorMet(access) {
    return inner(this).secondFactor.met(access)
  }

  verificationClaims() {
    if (!hidden.verified.call(this)) return null
    const access = inner(this).client.tokenParsed
    const id = inner(this).client.idTokenParsed

    const accessAuthTime = access?.auth_time
    const idAuthTime = id?.auth_time
    let authTime
    if (accessAuthTime !== undefined && idAuthTime !== undefined) {
      authTime = accessAuthTime === idAuthTime && Number.isFinite(accessAuthTime) ? accessAuthTime : undefined
    } else {
      const candidate = idAuthTime !== undefined ? idAuthTime : accessAuthTime
      authTime = Number.isFinite(candidate) ? candidate : undefined
    }

    const accessAcr = access?.acr
    const idAcr = id?.acr
    let acr
    if (accessAcr !== undefined && idAcr !== undefined) {
      acr = accessAcr === idAcr && typeof accessAcr === 'string' ? accessAcr : undefined
    } else {
      const candidate = idAcr !== undefined ? idAcr : accessAcr
      acr = typeof candidate === 'string' ? candidate : undefined
    }

    const accessAmr = Array.isArray(access?.amr) ? access.amr.filter(item => typeof item === 'string') : undefined
    const idAmr = Array.isArray(id?.amr) ? id.amr.filter(item => typeof item === 'string') : undefined
    const amr = accessAmr !== undefined && idAmr !== undefined
      ? accessAmr.filter(item => idAmr.includes(item))
      : (accessAmr ?? idAmr ?? [])

    return Object.freeze({auth_time: authTime, acr, amr: Object.freeze(amr)})
  }

  resolveVerificationTarget(target) {
    if (target === undefined) {
      const maxAge = hidden.policyMaxAge.call(this)
      return {level: maxAge === undefined ? null : new VerificationLevel({maxAge}), policyOnly: true}
    }
    if (isPlainObject(target) && Object.keys(target).length === 1 && Object.hasOwn(target, 'organization')) {
      const org = parseOrganizationKey(target.organization)
      const maxAge = hidden.policyMaxAge.call(this, {organization: org})
      return {level: maxAge === undefined ? null : new VerificationLevel({maxAge}), policyOnly: true, organization: org}
    }
    const base = target instanceof VerificationLevel
      ? target
      : (isPlainObject(target) ? VerificationLevel.from(target) : this.verificationLevel(target))
    const orgMaxAge = hidden.policyMaxAge.call(this)
    const level = orgMaxAge !== undefined && (base.maxAge === undefined || orgMaxAge < base.maxAge)
      ? new VerificationLevel({
          maxAge: orgMaxAge,
          ...(base.acr.length > 0 ? {acr: [...base.acr]} : {}),
          ...(base.amr.length > 0 ? {amr: [...base.amr]} : {}),
        })
      : base
    return {level, policyOnly: false}
  }

  readRisk() {
    // A live claim can raise the requirement. Only a verified session update can lower it.
    if (inner(this).lastRisk === 'high') return 'high'
    return inner(this).riskPolicy.riskOf(inner(this).client.tokenParsed, inner(this).client.idTokenParsed)
  }

  // The level the live session must meet. A high risk session needs the stricter level.
  // Without a verified token (an expired session) the last verified risk decides what Keycloak is asked for.
  riskLevel(level) {
    const risk = hidden.verified.call(this) ? hidden.readRisk.call(this) : inner(this).lastRisk
    return inner(this).riskPolicy.levelFor(level, risk)
  }
}
