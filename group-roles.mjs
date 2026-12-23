// Approved organization group-role pairs and live directory membership filtering for group roles.
// Pair mode forwards a role only when the token names both the approved group path and its role.
// Membership mode checks group-granted realm roles against the directory source of record on sign-in,
// while roles not granted by any configured group pass through as direct roles.
// Roles are identity information only; data permissions inside the app stay with the app.
export const GROUP_CLAIM = 'idpass_groups'
export const ROLE_CLAIM = 'idpass_roles'

const GROUP_PATH = /^(\/[^/\u0000-\u001f\u007f]{1,255}){1,16}$/
const ROLE_NAME = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/

const strings = value => Array.isArray(value) ? value.filter(item => typeof item === 'string') : []

function isMembershipConfig(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value) &&
    (Object.hasOwn(value, 'groups') || Object.hasOwn(value, 'membership'))
}

export class GroupRoles {
  #pairs = new Map()
  #grants = new Map()
  #membership = null

  // Accepts either approved pairs ({'/deneme-kurumu/okuyucular': ['okuma']})
  // or a live membership filter ({groups: {'<group name>': ['<realm role>', ...]}, membership}).
  constructor(config = {}) {
    if (isMembershipConfig(config)) {
      const {groups, membership} = config
      if (!groups || typeof groups !== 'object' || Array.isArray(groups)) throw new TypeError('Geçersiz grup listesi')
      if (!membership || typeof membership.groups !== 'function') throw new TypeError('Geçersiz üyelik kaynağı')
      const grants = new Map()
      for (const [group, roles] of Object.entries(groups)) {
        if (group === '' || !Array.isArray(roles) || roles.length === 0 ||
            roles.some(role => typeof role !== 'string' || role === '')) {
          throw new TypeError('Geçersiz grup rolü')
        }
        for (const role of roles) {
          if (!grants.has(role)) grants.set(role, new Set())
          grants.get(role).add(group)
        }
      }
      this.#grants = grants
      this.#membership = membership
      return
    }

    if (!config || typeof config !== 'object' || Array.isArray(config)) {
      throw new TypeError('Geçersiz grup rolü eşlemesi')
    }
    const entries = Object.entries(config)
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

  get usesMembership() {
    return this.#membership !== null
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

  // Asks the membership source on every call, so a removal counts from the next sign-in on.
  // If the source cannot answer, group roles are left out. Direct roles still pass.
  async filter(identity, roles) {
    const list = Array.isArray(roles) ? roles.filter(role => typeof role === 'string' && role !== '') : []
    if (!this.#membership) return Object.freeze([...new Set(list)])
    let current = new Set()
    if (list.some(role => this.#grants.has(role))) {
      try {
        const groups = await this.#membership.groups(Object.freeze({issuer: identity.issuer, subject: identity.subject}))
        current = new Set(Array.isArray(groups) ? groups.filter(group => typeof group === 'string') : [])
      } catch {
        current = new Set()
      }
    }
    const kept = list.filter(role => {
      const groups = this.#grants.get(role)
      return !groups || [...groups].some(group => current.has(group))
    })
    return Object.freeze([...new Set(kept)])
  }
}
