// Filters the roles a sign-in forwards to the app by where each role comes from.
// Keycloak puts every effective role in the token. A role granted through a group stays there
// until the directory sync reaches Keycloak. The membership source is the system of record,
// so a group role counts only while the source still lists the person in that group.
// Roles that no configured group grants are direct roles. They pass unchanged.
export class GroupRoles {
  #grants
  #membership

  // groups: {'<group name>': ['<realm role>', ...]}. membership: {groups(identity) -> Promise<string[]>}.
  constructor({groups, membership} = {}) {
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
  }

  // Asks the membership source on every call, so a removal counts from the next sign-in on.
  // If the source cannot answer, group roles are left out. Direct roles still pass.
  async filter(identity, roles) {
    const list = Array.isArray(roles) ? roles.filter(role => typeof role === 'string' && role !== '') : []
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
