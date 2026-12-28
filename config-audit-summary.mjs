// Safe before/after change summaries and the in-memory change record store.
import {ALIAS, CONTROL, IDENTIFIER, MAX_ENTRIES, ORGANIZATION_ID, REDACTED, SAFE_PROVIDER_CONFIG_RULES, SAFE_PROVIDER_TOP_RULES, SAFE_REALM_RULES, SECRET_MARKER, SECRET_PROVIDER_CONFIG_KEYS, STRUCTURAL_REALM_KEYS, isPlainObject, validActor} from './config-audit-rules.mjs'

export function hasPresentValue(value) {
  if (value === undefined || value === null) return false
  if (typeof value === 'string') return value !== ''
  if (Array.isArray(value)) return value.length > 0
  return true
}

export function deepEqual(a, b) {
  if (Object.is(a, b)) return true
  if (typeof a !== typeof b || a === null || b === null || typeof a !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a)) {
    return a.length === b.length && a.every((item, index) => deepEqual(item, b[index]))
  }
  const keysA = Object.keys(a)
  const keysB = Object.keys(b)
  if (keysA.length !== keysB.length) return false
  return keysA.every(key => Object.hasOwn(b, key) && deepEqual(a[key], b[key]))
}

export function summarizeWithRule(setting, beforeValue, afterValue, rule) {
  if (!rule) {
    return Object.freeze({
      setting,
      redacted: true,
      previous: hasPresentValue(beforeValue) ? REDACTED : null,
      next: hasPresentValue(afterValue) ? REDACTED : null,
    })
  }
  const prevSafe = beforeValue === undefined || beforeValue === null ? null : rule.safe(beforeValue)
  const nextSafe = afterValue === undefined || afterValue === null ? null : rule.safe(afterValue)
  if (prevSafe === undefined || nextSafe === undefined) {
    return Object.freeze({
      setting,
      redacted: true,
      previous: hasPresentValue(beforeValue) ? REDACTED : null,
      next: hasPresentValue(afterValue) ? REDACTED : null,
    })
  }
  return Object.freeze({
    setting,
    redacted: false,
    previous: prevSafe,
    next: nextSafe,
  })
}

// Safely summarizes previous and new identity settings without ever exposing secret values.
export class ConfigChangeSummary {
  static forRealm(before, after) {
    if (!isPlainObject(before) || !isPlainObject(after)) {
      throw new TypeError('Geçersiz kimlik alanı yapılandırması')
    }
    const changes = []
    const keys = new Set([...Object.keys(before), ...Object.keys(after)])
    for (const key of [...keys].sort()) {
      if (key === 'identityProviders') {
        if (!deepEqual(before.identityProviders, after.identityProviders)) {
          changes.push(...ConfigChangeSummary.#providerListChanges(before.identityProviders, after.identityProviders))
        }
        continue
      }
      if (STRUCTURAL_REALM_KEYS.has(key)) continue
      const prevVal = before[key]
      const nextVal = after[key]
      if (deepEqual(prevVal, nextVal)) continue
      if (isPlainObject(prevVal) || isPlainObject(nextVal)) {
        const left = isPlainObject(prevVal) ? prevVal : {}
        const right = isPlainObject(nextVal) ? nextVal : {}
        const subKeys = new Set([...Object.keys(left), ...Object.keys(right)])
        for (const sub of [...subKeys].sort()) {
          if (deepEqual(left[sub], right[sub])) continue
          changes.push(summarizeWithRule(`${key}.${sub}`, left[sub], right[sub], null))
        }
        continue
      }
      changes.push(summarizeWithRule(key, prevVal, nextVal, SAFE_REALM_RULES.get(key) ?? null))
    }
    return Object.freeze(changes)
  }

  static #providerListChanges(beforeList, afterList) {
    const beforeMap = new Map((Array.isArray(beforeList) ? beforeList : [])
      .filter(item => typeof item?.alias === 'string')
      .map(item => [item.alias, item]))
    const afterMap = new Map((Array.isArray(afterList) ? afterList : [])
      .filter(item => typeof item?.alias === 'string')
      .map(item => [item.alias, item]))
    const aliases = new Set([...beforeMap.keys(), ...afterMap.keys()])
    const changes = []
    for (const alias of [...aliases].sort()) {
      const prevProvider = beforeMap.get(alias) ?? {alias, config: {}}
      const nextProvider = afterMap.get(alias) ?? {alias, config: {}}
      for (const item of ConfigChangeSummary.forProvider(prevProvider, nextProvider)) {
        changes.push(Object.freeze({
          ...item,
          setting: `identityProviders.${alias}.${item.setting}`,
        }))
      }
    }
    return changes
  }

  static forProvider(before, after) {
    if (!isPlainObject(before) || !isPlainObject(after)) {
      throw new TypeError('Geçersiz sağlayıcı yapılandırması')
    }
    const changes = []
    const topKeys = new Set([...Object.keys(before), ...Object.keys(after)])
    for (const key of [...topKeys].sort()) {
      if (key === 'alias' || key === 'providerId' || key === 'internalId') continue
      if (key === 'config') continue
      if (deepEqual(before[key], after[key])) continue
      changes.push(summarizeWithRule(key, before[key], after[key], SAFE_PROVIDER_TOP_RULES.get(key) ?? null))
    }
    const beforeConfig = isPlainObject(before.config) ? before.config : {}
    const afterConfig = isPlainObject(after.config) ? after.config : {}
    const configKeys = new Set([...Object.keys(beforeConfig), ...Object.keys(afterConfig)])
    for (const key of [...configKeys].sort()) {
      if (deepEqual(beforeConfig[key], afterConfig[key])) continue
      const rule = SECRET_PROVIDER_CONFIG_KEYS.has(key) ? null : (SAFE_PROVIDER_CONFIG_RULES.get(key) ?? null)
      changes.push(summarizeWithRule(`config.${key}`, beforeConfig[key], afterConfig[key], rule))
    }
    return Object.freeze(changes)
  }
}

export function validateChangeItem(item) {
  if (!isPlainObject(item) || typeof item.setting !== 'string' || !item.setting ||
      item.setting.length > 200 || CONTROL.test(item.setting) || typeof item.redacted !== 'boolean') {
    throw new TypeError('Geçersiz yapılandırma özeti')
  }
  if (item.redacted) {
    if (!((item.previous === REDACTED || item.previous === null) &&
          (item.next === REDACTED || item.next === null))) {
      throw new TypeError('Gizli ayar özeti ham değer taşıyamaz')
    }
    return Object.freeze({
      setting: item.setting,
      redacted: true,
      previous: item.previous,
      next: item.next,
    })
  }
  for (const side of [item.previous, item.next]) {
    if (!(side === null || typeof side === 'boolean' || Number.isFinite(side) ||
          (typeof side === 'string' && !CONTROL.test(side) && !SECRET_MARKER.test(side)))) {
      throw new TypeError('Geçersiz yapılandırma özeti')
    }
  }
  return Object.freeze({
    setting: item.setting,
    redacted: false,
    previous: item.previous,
    next: item.next,
  })
}

export function validateTarget(target) {
  if (!isPlainObject(target) || typeof target.realm !== 'string' || !target.realm || CONTROL.test(target.realm)) {
    throw new TypeError('Geçersiz yapılandırma hedefi')
  }
  if (target.kind === 'realm') {
    return Object.freeze({kind: 'realm', realm: target.realm})
  }
  if (target.kind === 'identity-provider') {
    if (typeof target.alias !== 'string' || !ALIAS.test(target.alias)) {
      throw new TypeError('Geçersiz sağlayıcı adı')
    }
    const normalized = {kind: 'identity-provider', realm: target.realm, alias: target.alias}
    if (target.organization !== undefined) {
      if (typeof target.organization !== 'string' || !ORGANIZATION_ID.test(target.organization)) {
        throw new TypeError('Geçersiz kurum kimliği')
      }
      normalized.organization = target.organization
    }
    return Object.freeze(normalized)
  }
  throw new TypeError('Geçersiz yapılandırma hedefi')
}

// In-memory store for configuration change audit records. Give a durable store with the same
// append(entry) and list(filter) methods in production.
export class MemoryConfigChangeLog {
  #entries = []
  #ids = new Set()

  has(id) { return this.#ids.has(id) }

  append(entry) {
    if (!isPlainObject(entry) || typeof entry.id !== 'string' || !IDENTIFIER.test(entry.id)) {
      throw new TypeError('Geçersiz değişiklik kaydı')
    }
    if (this.#ids.has(entry.id)) throw new TypeError('Tekrarlanan değişiklik kaydı')
    if (typeof entry.time !== 'string' || !Number.isFinite(Date.parse(entry.time))) {
      throw new TypeError('Geçersiz değişiklik zamanı')
    }
    if (typeof entry.when !== 'string' || !entry.when || CONTROL.test(entry.when)) {
      throw new TypeError('Geçersiz değişiklik zamanı')
    }
    const actor = validActor(entry.actor)
    const target = validateTarget(entry.target)
    if (!Array.isArray(entry.changes) || entry.changes.length === 0) {
      throw new TypeError('Boş değişiklik kaydı')
    }
    const changes = Object.freeze(entry.changes.map(validateChangeItem))
    const stored = Object.freeze({
      id: entry.id,
      time: new Date(Date.parse(entry.time)).toISOString(),
      when: entry.when,
      actor,
      target,
      changes,
    })
    this.#ids.add(stored.id)
    this.#entries.push({seq: this.#entries.length, ms: Date.parse(stored.time), record: stored})
    return stored
  }

  providerChanges({issuer, organization, from, to}) {
    return this.#entries
      .filter(({ms, record}) => ms >= from && ms < to && record.actor.issuer === issuer &&
        record.target.kind === 'identity-provider' && record.target.organization === organization)
      .sort((a, b) => (b.ms - a.ms) || (b.seq - a.seq))
      .map(({record}) => record)
  }

  list({limit = 50, kind, alias, organization, setting, subject, issuer} = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > MAX_ENTRIES) {
      throw new TypeError('Geçersiz kayıt sınırı')
    }
    return [...this.#entries]
      .filter(({record}) => {
        if (kind !== undefined && record.target.kind !== kind) return false
        if (alias !== undefined && record.target.alias !== alias) return false
        if (organization !== undefined && record.target.organization !== organization) return false
        if (subject !== undefined && record.actor.subject !== subject) return false
        if (issuer !== undefined && record.actor.issuer !== issuer) return false
        if (setting !== undefined && !record.changes.some(change => change.setting === setting)) return false
        return true
      })
      .sort((a, b) => (b.ms - a.ms) || (b.seq - a.seq))
      .slice(0, limit)
      .map(({record}) => record)
  }
}
