// Approved organization group and role pairs. Keycloak assigns the role through the group.
// The app receives a role only when the token names both the group and the role of an approved pair.
// The role is identity information only. Data permissions inside the app stay with the app.
export const GROUP_CLAIM = 'idpass_groups'
export const ROLE_CLAIM = 'idpass_roles'

const GROUP_PATH = /^(\/[^/\u0000-\u001f\u007f]{1,255}){1,16}$/
const ROLE_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/

const strings = value => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []

export class GroupRoles {
  #pairs

  // pairs: {'/deneme-kurumu/okuyucular': ['okuma']}. Each key is a Keycloak group path.
  constructor(pairs = {}) {
    if (!pairs || typeof pairs !== 'object' || Array.isArray(pairs)) throw new TypeError('Geçersiz grup rolü eşlemesi')
    const entries = Object.entries(pairs)
    if (entries.some(([group, roles]) => !GROUP_PATH.test(group) || !Array.isArray(roles) || roles.length === 0 ||
        roles.some(role => typeof role !== 'string' || !ROLE_NAME.test(role)))) {
      throw new TypeError('Geçersiz grup rolü eşlemesi')
    }
    this.#pairs = new Map(entries.map(([group, roles]) => [group, Object.freeze([...new Set(roles)])]))
  }

  // Reads the approved pairs from a Keycloak realm export, for example keycloak.json.
  static fromRealm(realm, clientId) {
    if (typeof clientId !== 'string' || clientId === '') throw new TypeError('Geçersiz istemci')
    const pairs = {}
    const walk = (groups, parent) => {
      for (const group of Array.isArray(groups) ? groups : []) {
        if (typeof group?.name !== 'string') continue
        const path = typeof group.path === 'string' ? group.path : parent + '/' + group.name
        const roles = strings(group.clientRoles?.[clientId])
        if (roles.length > 0) pairs[path] = roles
        walk(group.subGroups, path)
      }
    }
    walk(realm?.groups, '')
    return new GroupRoles(pairs)
  }

  get pairs() {
    return Object.freeze(Object.fromEntries(this.#pairs))
  }

  // access: the parsed access token. Returns the sorted roles of the approved pairs the user holds.
  resolve(access) {
    const groups = new Set(strings(access?.[GROUP_CLAIM]))
    const granted = new Set(strings(access?.[ROLE_CLAIM]))
    const roles = new Set()
    for (const [group, list] of this.#pairs) {
      if (!groups.has(group)) continue
      for (const role of list) if (granted.has(role)) roles.add(role)
    }
    return Object.freeze([...roles].sort())
  }
}
