// Proves that a customer controls a custom sign-in domain before idpass serves it.
// The proof is a one-time TXT value at _idpass-challenge.<domain>.
// A domain is bound to one organization at most. A domain without a proof has no owner and gets no traffic.
import {randomBytes} from 'node:crypto'
import {resolveTxt as systemResolveTxt} from 'node:dns/promises'

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/
const SEGMENT = /^[A-Za-z0-9._~-]+$/
const TOKEN = /^[A-Za-z0-9_-]{32,128}$/
const PREFIX = '_idpass-challenge.'
const VALUE = 'idpass-domain-verification='
// These DNS answers mean "there is no such record". Every other failure is a DNS failure.
const MISSING = new Set(['ENODATA', 'ENOTFOUND'])
const MAX_MS = Date.parse('9999-12-31T23:59:59.999Z')

function segment(value, message) {
  if (typeof value !== 'string' || !SEGMENT.test(value) || value === '.' || value === '..') throw new TypeError(message)
  return value
}

// Lower case ASCII host name with at least two labels. One trailing dot is allowed.
export function normalizeDomain(value) {
  if (typeof value !== 'string') throw new TypeError('Geçersiz alan adı')
  const domain = value.toLowerCase().replace(/\.$/, '')
  const labels = domain.split('.')
  if (domain.length > 253 || labels.length < 2 || !labels.every(label => LABEL.test(label)) ||
      /^\d+$/.test(labels.at(-1))) {
    throw new TypeError('Geçersiz alan adı')
  }
  return domain
}

// Older records have only one challenge. Keep other pending proofs until ownership changes.
// owner is the organization that proved control, or null.
function proofs(record) {
  if (!record) return []
  return [record.challenge, ...(record.otherChallenges ?? [])].filter(item => item !== null)
}

function checked(record, domain) {
  if (record === null) return null
  const bad = () => new Error('Geçersiz alan kaydı')
  if (!record || typeof record !== 'object' || record.domain !== domain ||
      !Number.isSafeInteger(record.version) || record.version < 1) {
    throw bad()
  }
  if (record.owner !== null && (typeof record.owner !== 'string' || !SEGMENT.test(record.owner))) throw bad()
  if (record.otherChallenges !== undefined && !Array.isArray(record.otherChallenges)) throw bad()
  for (const challenge of proofs(record)) {
    if (!challenge || typeof challenge !== 'object' ||
      typeof challenge.organization !== 'string' || !SEGMENT.test(challenge.organization) ||
      typeof challenge.token !== 'string' || !TOKEN.test(challenge.token) ||
      !Number.isSafeInteger(challenge.expiresAt)) throw bad()
  }
  return record
}

// Server side owner check of custom sign-in domains.
//
// authorize({token, organization}) resolves to true only when the signed-in caller may manage that organization.
// brandingActive(organization) resolves to true only while the organization has an active brand package.
// store is the server's atomic domain store:
//   read(domain)                       the record of the domain or null
//   write(domain, next, version)       stores next only if the stored version is still version
//                                      (null for "no record"). Resolves to true when it stored next.
// resolveTxt(name) answers like node:dns/promises resolveTxt. Tests pass their own.
// issueCertificate(domain) asks the certificate authority for a new certificate of the domain.
export class CustomDomains {
  #store
  #authorize
  #brandingActive
  #resolveTxt
  #newToken
  #issueCertificate
  #ttl
  #now

  constructor({
    store,
    authorize,
    brandingActive,
    resolveTxt = systemResolveTxt,
    newToken = () => randomBytes(32).toString('base64url'),
    issueCertificate = null,
    challengeTtlMs = 7 * 86_400_000,
    now = () => Date.now(),
  } = {}) {
    if (!store || typeof store.read !== 'function' || typeof store.write !== 'function') throw new TypeError('Geçersiz alan deposu')
    if (typeof authorize !== 'function') throw new TypeError('Geçersiz yetki denetimi')
    if (typeof brandingActive !== 'function') throw new TypeError('Geçersiz marka paketi denetimi')
    if (typeof resolveTxt !== 'function') throw new TypeError('Geçersiz DNS sorgusu')
    if (typeof newToken !== 'function') throw new TypeError('Geçersiz değer üretici')
    if (issueCertificate !== null && typeof issueCertificate !== 'function') throw new TypeError('Geçersiz sertifika üretici')
    if (!Number.isSafeInteger(challengeTtlMs) || challengeTtlMs <= 0) throw new TypeError('Geçersiz doğrulama süresi')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#store = store
    this.#authorize = authorize
    this.#brandingActive = brandingActive
    this.#resolveTxt = resolveTxt
    this.#newToken = newToken
    this.#issueCertificate = issueCertificate
    this.#ttl = challengeTtlMs
    this.#now = now
  }

  #clock() {
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now < 0 || now + this.#ttl > MAX_MS) throw new Error('Geçersiz saat')
    return now
  }

  async #caller(input) {
    if (!input || typeof input !== 'object' || typeof input.token !== 'string' || input.token === '') {
      throw new TypeError('Geçersiz oturum')
    }
    const organization = segment(input.organization, 'Geçersiz kurum')
    const domain = normalizeDomain(input.domain)
    let allowed
    try {
      allowed = await this.#authorize({token: input.token, organization})
    } catch {
      allowed = false
    }
    if (allowed !== true) throw new Error('Bu kurum için yetkiniz yok')
    return {organization, domain}
  }

  async #active(organization) {
    try {
      return (await this.#brandingActive(organization)) === true
    } catch {
      throw new Error('Marka paketi denetlenemedi')
    }
  }

  async #read(domain) {
    let record
    try {
      record = await this.#store.read(domain)
    } catch {
      throw new Error('Alan kaydı okunamadı')
    }
    return checked(record, domain)
  }

  async #write(domain, next, version) {
    let stored
    try {
      stored = await this.#store.write(domain, Object.freeze(next), version)
    } catch {
      throw new Error('Alan kaydı yazılamadı')
    }
    // Someone else changed the record after we read it. A proof for an old record proves nothing.
    if (stored !== true) throw new Error('Alan kaydı değişti')
  }

  async #lookup(domain) {
    let answer
    try {
      answer = await this.#resolveTxt(PREFIX + domain)
    } catch (error) {
      if (MISSING.has(error?.code)) return []
      throw new Error('DNS yanıt vermedi')
    }
    if (!Array.isArray(answer) || !answer.every(parts => Array.isArray(parts) && parts.every(part => typeof part === 'string'))) {
      throw new Error('DNS yanıt vermedi')
    }
    // A long TXT value arrives in parts. The parts form one value.
    return answer.map(parts => parts.join(''))
  }

  // Opens a new proof for the caller's organization. input is {token, organization, domain}.
  // A new value replaces the same organization's old one. A value left over from an earlier attempt or owner proves nothing.
  async start(input) {
    const {organization, domain} = await this.#caller(input)
    if (!await this.#active(organization)) throw new Error('Marka paketi etkin değil')
    const record = await this.#read(domain)
    if (record?.owner === organization) return Object.freeze({status: 'verified', domain, organization})
    const token = this.#newToken()
    if (typeof token !== 'string' || !TOKEN.test(token)) throw new Error('Doğrulama değeri üretilemedi')
    const now = this.#clock()
    const expiresAt = now + this.#ttl
    const others = proofs(record).filter(item => item.organization !== organization && item.expiresAt > now)
    await this.#write(domain, {
      domain,
      version: (record?.version ?? 0) + 1,
      owner: record?.owner ?? null,
      challenge: Object.freeze({organization, token, expiresAt}),
      ...(others.length ? {otherChallenges: others} : {}),
    }, record?.version ?? null)
    return Object.freeze({
      status: 'pending',
      domain,
      record: Object.freeze({type: 'TXT', name: PREFIX + domain, value: VALUE + token}),
      expiresAt: new Date(expiresAt).toISOString(),
    })
  }

  // Checks the open proof of the caller's organization. input is {token, organization, domain}.
  // Only the exact value of this domain and this proof binds the domain. The value is then used up.
  async verify(input) {
    const {organization, domain} = await this.#caller(input)
    const verified = Object.freeze({status: 'verified', domain, organization})
    const pending = reason => Object.freeze({status: 'pending', domain, reason})
    const record = await this.#read(domain)
    if (record?.owner === organization) return verified
    const challenge = proofs(record).find(item => item.organization === organization)
    if (!challenge) return pending('no-challenge')
    if (this.#clock() >= challenge.expiresAt) return pending('expired')
    if (!await this.#active(organization)) return pending('branding-inactive')
    const values = await this.#lookup(domain)
    if (values.length === 0) return pending('record-missing')
    if (!values.includes(VALUE + challenge.token)) return pending('record-mismatch')
    // The DNS query may outlive the proof. Check again before the conditional write.
    if (this.#clock() >= challenge.expiresAt) return pending('expired')
    // One owner field holds one customer. A previous owner loses the domain here.
    await this.#write(domain, {domain, version: record.version + 1, owner: organization, challenge: null}, record.version)
    return verified
  }

  // Renews the certificate of a bound domain. input is {domain, organization}.
  // organization is the owner the current certificate was issued for.
  // A domain that lost this owner, or whose brand package ended, gets no new certificate.
  async renewCertificate(input) {
    if (typeof this.#issueCertificate !== 'function') throw new Error('Sertifika üretici tanımlı değil')
    if (!input || typeof input !== 'object') throw new TypeError('Geçersiz istek')
    const organization = segment(input.organization, 'Geçersiz kurum')
    const domain = normalizeDomain(input.domain)
    const refused = reason => Object.freeze({status: 'refused', domain, reason})
    const record = await this.#read(domain)
    if (record?.owner !== organization) return refused('owner-changed')
    if (!await this.#active(organization)) return refused('branding-inactive')
    let certificate
    try {
      certificate = await this.#issueCertificate(domain)
    } catch {
      throw new Error('Sertifika verilemedi')
    }
    return Object.freeze({status: 'renewed', domain, organization, certificate})
  }

  // The organization that serves sign-in on this domain, or null.
  // A domain without a proof or without an active brand package serves nobody.
  async owner(domain) {
    const name = normalizeDomain(domain)
    const record = await this.#read(name)
    if (!record?.owner) return null
    if (!await this.#active(record.owner)) return null
    return record.owner
  }
}
