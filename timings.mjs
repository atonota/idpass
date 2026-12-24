// Time from the start of a sign-in to the return into the application.
// Each entry keeps only the outcome and the duration. No account, token or address is stored.
export const LOGIN_OUTCOMES = Object.freeze(['success', 'failure', 'timeout'])

export class LoginTimings {
  #target
  #entries = []

  // target: milliseconds a sign-in may take and still meet the goal.
  constructor({target} = {}) {
    if (!Number.isFinite(target) || target <= 0) throw new TypeError('Geçersiz hedef süre')
    this.#target = target
  }

  get target() { return this.#target }

  get entries() { return this.#entries.map(entry => ({...entry})) }

  record(outcome, ms) {
    if (!LOGIN_OUTCOMES.includes(outcome)) throw new TypeError('Geçersiz giriş sonucu')
    if (!Number.isFinite(ms) || ms < 0) throw new TypeError('Geçersiz süre')
    this.#entries.push(Object.freeze({outcome, ms}))
  }

  // Only successful sign-ins can meet the goal. A timeout or failure never counts as success.
  report() {
    const count = outcome => this.#entries.filter(entry => entry.outcome === outcome).length
    const successes = this.#entries.filter(entry => entry.outcome === 'success')
    const withinTarget = successes.filter(entry => entry.ms <= this.#target).length
    const total = this.#entries.length
    return Object.freeze({
      target: this.#target,
      total,
      success: successes.length,
      failure: count('failure'),
      timeout: count('timeout'),
      withinTarget,
      targetRate: total === 0 ? 0 : withinTarget / total,
      slowestSuccess: successes.reduce((max, entry) => Math.max(max, entry.ms), 0),
    })
  }
}

// Nearest-rank percentile. Every recorded attempt takes part, slow and failed ones too.
function percentile(sorted, rate) {
  if (sorted.length === 0) return 0
  return sorted[Math.min(sorted.length, Math.max(1, Math.ceil(rate * sorted.length))) - 1]
}

const PRODUCTION = /\b(prod|production)\b|üretim|canlı|\blive\b/i
const positive = value => Number.isFinite(value) && value > 0

// Applies the promised sign-in load to a trial set and checks it against approved limits.
// traffic: {perSecond, seconds}. Starts are open-loop, so a slow server does not lower the load.
// limits: {p95Ms, maxErrorRate, minPerSecond}. All three are required.
// attempt(index, timings) supplies the per-attempt recorder to Idpass. Idpass records each result.
// An attempt that leaves no record counts as missing and as an error. Nothing is left out.
export class LoginLoadTrial {
  #version
  #environment
  #traffic
  #limits
  #timings
  #clock

  constructor({version, environment, traffic, limits, timings, clock} = {}) {
    if (typeof version !== 'string' || !version.trim()) throw new TypeError('Geçersiz sürüm')
    if (typeof environment !== 'string' || !environment.trim()) throw new TypeError('Geçersiz ortam')
    if (PRODUCTION.test(environment)) throw new Error('Yük denemesi yalnız deneme ortamında çalışır')
    if (!positive(traffic?.perSecond) || !positive(traffic?.seconds)) throw new TypeError('Geçersiz trafik')
    const total = Math.round(traffic.perSecond * traffic.seconds)
    if (!Number.isSafeInteger(total) || total < 1) throw new TypeError('Geçersiz trafik')
    if (!positive(limits?.p95Ms) || !positive(limits?.minPerSecond) ||
        !Number.isFinite(limits?.maxErrorRate) || limits.maxErrorRate < 0 || limits.maxErrorRate > 1) {
      throw new TypeError('Geçersiz onaylı sınır')
    }
    if (!(timings instanceof LoginTimings)) throw new TypeError('Geçersiz süre kaydı')
    this.#version = version
    this.#environment = environment
    this.#traffic = Object.freeze({perSecond: traffic.perSecond, seconds: traffic.seconds, total})
    this.#limits = Object.freeze({p95Ms: limits.p95Ms, maxErrorRate: limits.maxErrorRate, minPerSecond: limits.minPerSecond})
    this.#timings = timings
    this.#clock = {
      now: clock?.now ?? (() => Date.now()),
      setTimeout: clock?.setTimeout ?? ((fn, ms) => globalThis.setTimeout(fn, ms)),
    }
  }

  // Resolves with the evidence only after every attempt ended. The verdict comes from the measurements.
  async run(attempt) {
    if (typeof attempt !== 'function') throw new TypeError('Geçersiz giriş denemesi')
    const {perSecond, seconds, total} = this.#traffic
    const gap = 1000 / perSecond
    const starts = []
    const first = this.#clock.now()
    const runs = Array.from({length: total}, (_, index) => new Promise(resolve => {
      this.#clock.setTimeout(() => {
        starts.push(this.#clock.now())
        const entry = new LoginTimings({target: this.#timings.target})
        const finish = rejected => {
          const rows = entry.entries
          if (rows.length !== 1) return resolve(null)
          const [row] = rows
          if (rejected && row.outcome === 'success') row.outcome = 'failure'
          this.#timings.record(row.outcome, row.ms)
          resolve(row)
        }
        Promise.resolve().then(() => attempt(index, entry)).then(() => finish(false), () => finish(true))
      }, Math.round(index * gap))
    }))
    const entries = (await Promise.all(runs)).filter(Boolean)
    const count = outcome => entries.filter(entry => entry.outcome === outcome).length
    const missing = Math.max(0, total - entries.length)
    const success = count('success'), failure = count('failure'), timeout = count('timeout')
    const sorted = entries.map(entry => entry.ms).sort((a, b) => a - b)
    // Starts per second over the start window. One gap is added for the last start's own second.
    const window = (starts.at(-1) - first) + gap
    const observed = Object.freeze({
      total, success, failure, timeout, missing,
      errorRate: (failure + timeout + missing) / total,
      perSecond: starts.length / (window / 1000),
      p50Ms: percentile(sorted, 0.5),
      p95Ms: percentile(sorted, 0.95),
      p99Ms: percentile(sorted, 0.99),
      maxMs: sorted.at(-1) ?? 0,
    })
    const reasons = []
    if (missing > 0) reasons.push('missing')
    if (observed.p95Ms > this.#limits.p95Ms) reasons.push('p95')
    if (observed.errorRate > this.#limits.maxErrorRate) reasons.push('error-rate')
    if (observed.perSecond < this.#limits.minPerSecond) reasons.push('rate')
    return Object.freeze({
      version: this.#version,
      environment: this.#environment,
      steps: Object.freeze([
        `Saniyede ${perSecond} giriş, ${seconds} saniye boyunca başlatıldı. Toplam ${total} giriş denendi.`,
        'Her giriş Idpass.login() ile yapıldı. Süre ve sonuç her giriş için kaydedildi.',
        'Yavaş, reddedilen ve zaman aşımına uğrayan girişler hesaba katıldı.',
        'Ölçümler onaylı sınırlarla karşılaştırıldı.',
      ]),
      expected: Object.freeze({...this.#limits, perSecond, seconds, total}),
      observed,
      passed: reasons.length === 0,
      reasons: Object.freeze(reasons),
    })
  }
}
