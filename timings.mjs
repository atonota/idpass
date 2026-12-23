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
