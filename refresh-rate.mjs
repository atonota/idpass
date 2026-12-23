// Measures how often session refreshes fail within a time range.
// Each entry keeps only the outcome and the time. No account, token or address is stored.
export const REFRESH_OUTCOMES = Object.freeze(['success', 'failure'])

export class RefreshRate {
  #retention
  #now
  #entries = []

  // retention: milliseconds an entry is kept. Drop older entries on reads and writes.
  constructor({retention = 24 * 60 * 60 * 1000} = {}, {now} = {}) {
    if (!Number.isFinite(retention) || retention <= 0) throw new TypeError('Geçersiz saklama süresi')
    this.#retention = retention
    this.#now = typeof now === 'function' ? now : () => Date.now()
  }

  get retention() { return this.#retention }

  #prune() {
    const oldest = this.#now() - this.#retention
    this.#entries = this.#entries.filter(entry => entry.at >= oldest)
    return oldest
  }

  record(outcome, at = this.#now()) {
    if (!REFRESH_OUTCOMES.includes(outcome)) throw new TypeError('Geçersiz yenileme sonucu')
    if (!Number.isFinite(at)) throw new TypeError('Geçersiz zaman')
    if (at < this.#prune()) return
    this.#entries.push(Object.freeze({outcome, at}))
  }

  // Counts refreshes in the half-open range [from, to). Successes and failures are counted separately.
  // A range without any refresh has no rate. It never reports a made-up 100% success.
  report({from, to = this.#now()} = {}) {
    if (!Number.isFinite(from) || !Number.isFinite(to) || from >= to) throw new TypeError('Geçersiz ölçüm aralığı')
    this.#prune()
    const inRange = this.#entries.filter(entry => entry.at >= from && entry.at < to)
    const success = inRange.filter(entry => entry.outcome === 'success').length
    const failure = inRange.length - success
    const total = inRange.length
    return Object.freeze({
      from,
      to,
      total,
      success,
      failure,
      measured: total > 0,
      failureRate: total === 0 ? null : failure / total,
      successRate: total === 0 ? null : success / total,
    })
  }
}
