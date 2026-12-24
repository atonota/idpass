// Checks one candidate release before it is published. Runs as a server job, never in the browser.
//
// Three independent scanners look at the candidate:
// - dependencies: the dependencies of the candidate package (for example npm audit),
// - image: the packages inside the server image (for example an image scanner),
// - access: the access rules of the running image (for example a public admin console).
// Each scanner resolves to {scanner, version, digest, findings} or {scanner, version, digest, violations}.
// A finding is {id, severity, component, fixedIn}. A violation is {rule}.
//
// The release stops when any of these is true:
// - a finding is critical, or its severity cannot be read,
// - the access scanner reports a violation,
// - a scanner fails, or its result belongs to another version or another digest.
// A result that was not seen is never counted as a pass.
//
// records.save(record) keeps the result with the version. A release without a saved record is not approved.
// Error texts of scanners and stores never reach the record. They may carry tokens or addresses.

const VERSION = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/
const DIGEST = /^sha256:[a-f0-9]{64}$/
const NAME = /^[A-Za-z0-9@][A-Za-z0-9@._:/+-]{0,127}$/
const SEVERITIES = new Set(['low', 'medium', 'high', 'critical'])
const MAX_ITEMS = 10_000

const text = value => typeof value === 'string' && NAME.test(value) ? value : null

function cleanCandidate(raw) {
  const {version, environment} = raw ?? {}
  const pkg = raw?.package?.digest
  const image = raw?.image?.digest
  if (typeof version !== 'string' || !VERSION.test(version) || !text(environment) ||
      typeof pkg !== 'string' || !DIGEST.test(pkg) || typeof image !== 'string' || !DIGEST.test(image)) {
    throw new TypeError('Geçersiz aday sürüm')
  }
  return Object.freeze({
    version, environment,
    package: Object.freeze({name: text(raw.package.name), digest: pkg}),
    image: Object.freeze({name: text(raw.image.name), digest: image}),
  })
}

export class ReleaseAudit {
  #steps
  #records
  #now

  constructor({dependencies, image, access, records, now = () => Date.now()} = {}) {
    for (const item of [dependencies, image, access]) {
      if (typeof item?.scan !== 'function') throw new TypeError('Eksik tarayıcı bağlantısı')
    }
    if (typeof records?.save !== 'function') throw new TypeError('Eksik kayıt bağlantısı')
    if (typeof now !== 'function') throw new TypeError('Geçersiz saat')
    this.#steps = [
      {step: 'dependencies', scanner: dependencies, artifact: 'package', expected: 'no_critical'},
      {step: 'image', scanner: image, artifact: 'image', expected: 'no_critical'},
      {step: 'access', scanner: access, artifact: 'image', expected: 'no_violation'},
    ]
    this.#records = records
    this.#now = now
  }

  // Resolves to the saved record. record.status is 'approved' or 'stopped'.
  async check(rawCandidate) {
    const candidate = cleanCandidate(rawCandidate)
    const now = this.#now()
    if (!Number.isSafeInteger(now) || now < 0) throw new Error('Geçersiz saat')
    const reasons = []
    const fixes = []
    const steps = []
    for (const {step, scanner, artifact, expected} of this.#steps) {
      steps.push(Object.freeze(await this.#run(step, scanner, candidate[artifact].digest, expected, candidate, reasons, fixes)))
    }
    const record = Object.freeze({
      version: candidate.version,
      environment: candidate.environment,
      package: candidate.package.digest,
      image: candidate.image.digest,
      checkedAt: new Date(now).toISOString(),
      steps: Object.freeze(steps),
      fixes: Object.freeze(fixes),
      reasons: Object.freeze(reasons),
      status: reasons.length ? 'stopped' : 'approved',
    })
    let saved
    try {
      saved = await this.#records.save(record)
    } catch {
      saved = false
    }
    if (saved !== true) throw new Error('Sonuç kaydedilemedi')
    return record
  }

  async #run(step, scanner, digest, expected, candidate, reasons, fixes) {
    let result
    try {
      result = await scanner.scan(candidate)
    } catch {
      result = null
    }
    const name = text(result?.scanner)
    const list = step === 'access' ? result?.violations : result?.findings
    if (!name || !Array.isArray(list) || list.length > MAX_ITEMS) {
      reasons.push(`Tarama sonucu alınamadı: ${step}`)
      return {step, scanner: name, expected, observed: 'failed'}
    }
    if (result.version !== candidate.version || result.digest !== digest) {
      reasons.push(`Tarama başka sürüme ait: ${step}`)
      return {step, scanner: name, expected, observed: 'failed'}
    }
    if (step === 'access') {
      for (const violation of list) reasons.push(`Erişim ihlali: ${text(violation?.rule) ?? 'bilinmeyen kural'}`)
      return {step, scanner: name, expected, observed: list.length ? 'violations' : 'clean'}
    }
    for (const finding of list) {
      const id = text(finding?.id) ?? 'bilinmeyen'
      const severity = typeof finding?.severity === 'string' ? finding.severity.toLowerCase() : ''
      if (!SEVERITIES.has(severity)) {
        reasons.push(`Önem derecesi okunamadı: ${step} ${id}`)
        continue
      }
      if (severity === 'critical') reasons.push(`Kritik açık: ${step} ${id}`)
      fixes.push(Object.freeze({step, id, severity, component: text(finding.component), fixedIn: text(finding.fixedIn)}))
    }
    return {step, scanner: name, expected, observed: list.length ? 'findings' : 'clean'}
  }
}
