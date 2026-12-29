import {randomBytes} from 'node:crypto'
import {KEYCLOAK_IMAGE} from './cluster.mjs'
import {TrialResources} from './trial-resources.mjs'
import {NAME, SHARED_NETWORKS, UpgradeNode, base64url, imageVersion} from './upgrade-node.mjs'

// Isolated local Docker two-node Keycloak cluster for ID-129 rolling upgrade trials.
// Each trial space gets its own internal network, database, cluster name and localhost-only ports.
export class LocalUpgradeCluster {
  #runtime
  #resources
  #fetch
  #secrets
  #sleep
  #nodes

  constructor(runtime, {
    space = 'id-129',
    image = `idpass-keycloak:${KEYCLOAK_IMAGE.split(':')[1]}`,
    network,
    database,
    names,
    clusterName,
    ports = [18291, 18292],
    healthPorts = [19291, 19292],
    publicPort = 18290,
    realm = 'idpass-local',
    fetch = globalThis.fetch,
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  } = {}) {
    if (typeof space !== 'string' || !NAME.test(space)) throw new Error(`Geçersiz deneme alanı: ${space}`)
    const resolvedNetwork = network ?? `idpass-${space}-net`
    const resolvedDatabase = database ?? `idpass-${space}-db`
    const resolvedNames = names ?? [`idpass-${space}-a`, `idpass-${space}-b`]
    const resolvedCluster = clusterName ?? `idpass-${space}`

    for (const value of [resolvedNetwork, resolvedDatabase, resolvedCluster, ...resolvedNames]) {
      if (typeof value !== 'string' || !NAME.test(value)) throw new Error(`Geçersiz deneme adı: ${value}`)
    }
    if (SHARED_NETWORKS.has(resolvedNetwork)) throw new Error('Deneme kendi ağını kullanır')
    if (resolvedNames.length !== 2 || new Set([...resolvedNames, resolvedDatabase]).size !== 3) {
      throw new Error('Deneme iki ayrı sunucu kullanır')
    }
    const allPorts = [...ports, ...healthPorts, publicPort]
    if (ports.length !== 2 || healthPorts.length !== 2 ||
        allPorts.some(port => !Number.isInteger(port) || port < 1024 || port > 65535) ||
        new Set(allPorts).size !== 5) {
      throw new Error('Geçersiz deneme kapısı')
    }
    const version = imageVersion(image)
    this.#runtime = runtime
    this.#resources = new TrialResources(runtime)
    this.#fetch = fetch
    this.#sleep = sleep
    this.#secrets = {db: randomBytes(24).toString('hex'), admin: randomBytes(24).toString('hex')}
    this.space = space
    this.image = image
    this.version = version
    this.network = resolvedNetwork
    this.database = resolvedDatabase
    this.clusterName = resolvedCluster
    this.realm = realm
    this.origin = `http://localhost:${publicPort}`
    this.#nodes = resolvedNames.map((name, i) => new UpgradeNode({
      name,
      url: `http://127.0.0.1:${ports[i]}`,
      health: `http://127.0.0.1:${healthPorts[i]}/health/ready`,
      version,
    }))
  }

  get nodes() { return Object.freeze([...this.#nodes]) }

  nodeArgs(node, image = this.image) {
    imageVersion(image)
    return [
      'run', '-d', '--pull=never', '--name', node.name, '--hostname', node.name, '--network', this.network,
      '-p', `127.0.0.1:${new URL(node.url).port}:8080`,
      '-p', `127.0.0.1:${new URL(node.health).port}:9000`,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      '-e', 'KC_CACHE=ispn', '-e', 'KC_CACHE_STACK=jdbc-ping',
      '-e', `KC_CACHE_EMBEDDED_CLUSTER_NAME=${this.clusterName}`,
      '-e', 'KC_HEALTH_ENABLED=true',
      '-e', 'KC_HTTP_ENABLED=true', '-e', `KC_HOSTNAME=${this.origin}`,
      '-e', 'KC_BOOTSTRAP_ADMIN_USERNAME=trial-admin', '-e', 'KC_BOOTSTRAP_ADMIN_PASSWORD',
      image, 'start', '--import-realm', '--features=update-email,recovery-codes',
    ]
  }

  plan() {
    const db = [
      'run', '-d', '--pull=never', '--name', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD',
      'postgres:16-alpine',
    ]
    return [['network', 'create', '--internal', this.network], db, ...this.#nodes.map(node => this.nodeArgs(node))]
  }

  #env() {
    return {
      POSTGRES_PASSWORD: this.#secrets.db,
      KC_DB_PASSWORD: this.#secrets.db,
      KC_BOOTSTRAP_ADMIN_PASSWORD: this.#secrets.admin,
    }
  }

  async #waitReady(node, timeoutMs, {strict = true} = {}) {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      try {
        const health = await this.#fetch(node.health, {redirect: 'error', headers: {Accept: 'application/json'}})
        let body = null
        if (health.ok) body = await health.json()
        else await health.body?.cancel?.()
        if (body?.status === 'UP') {
          const oidc = await this.#fetch(
            `${node.url}/realms/${encodeURIComponent(this.realm)}/.well-known/openid-configuration`,
            {redirect: 'error'},
          )
          await oidc.body?.cancel?.()
          if (oidc.ok) return true
        }
      } catch {}
      await this.#sleep(2000)
    }
    if (strict) throw new Error(`${node.name} hazır olmadı`)
    return false
  }

  async start({timeoutMs = 240_000} = {}) {
    const [network, db, first, second] = this.plan()
    const env = this.#env()
    await this.#resources.create(network)
    await this.#resources.create(db, {env})
    await this.#resources.create(first, {env})
    await this.#waitReady(this.#nodes[0], timeoutMs)
    await this.#resources.create(second, {env})
    await this.#waitReady(this.#nodes[1], timeoutMs)
  }

  async createUser(node = this.#nodes[0]) {
    const tokenResponse = await this.#fetch(`${node.url}/realms/master/protocol/openid-connect/token`, {
      redirect: 'error',
      method: 'POST',
      headers: {'content-type': 'application/x-www-form-urlencoded'},
      body: new URLSearchParams({
        grant_type: 'password',
        client_id: 'admin-cli',
        username: 'trial-admin',
        password: this.#secrets.admin,
      }).toString(),
    })
    if (!tokenResponse.ok) throw new Error('Yönetici girişi olmadı')
    const {access_token: admin} = await tokenResponse.json()
    const username = `upgrade-${randomBytes(4).toString('hex')}@example.test`
    const password = randomBytes(18).toString('base64url') + 'aA1!'
    const created = await this.#fetch(`${node.url}/admin/realms/${encodeURIComponent(this.realm)}/users`, {
      redirect: 'error',
      method: 'POST',
      headers: {authorization: `Bearer ${admin}`, 'content-type': 'application/json'},
      body: JSON.stringify({
        username,
        email: username,
        emailVerified: true,
        enabled: true,
        firstName: 'Deneme',
        lastName: 'Kullanici',
        requiredActions: [],
        credentials: [{type: 'password', value: password, temporary: false}],
      }),
    })
    if (created.status !== 201) throw new Error(`Deneme kullanıcısı açılmadı, kod ${created.status}`)
    return {username, password}
  }

  async stop(name) {
    if (!this.#nodes.some(node => node.name === name)) throw new Error('Bilinmeyen sunucu')
    await this.#runtime.exec(['stop', '-t', '10', this.#resources.container(name)])
  }

  // Replaces only the named node's container with targetImage. Does not touch the database or peer node.
  async upgrade(name, targetImage, {timeoutMs = 120_000} = {}) {
    const index = this.#nodes.findIndex(node => node.name === name)
    if (index === -1) throw new Error('Bilinmeyen sunucu')
    const nextVersion = imageVersion(targetImage)
    const current = this.#nodes[index]
    await this.#resources.removeContainer(name)
    await this.#resources.create(this.nodeArgs(current, targetImage), {env: this.#env()})
    const updated = new UpgradeNode({
      name: current.name,
      url: current.url,
      health: current.health,
      version: nextVersion,
    })
    this.#nodes[index] = updated
    await this.#waitReady(updated, timeoutMs, {strict: false})
    return updated
  }

  async remove() {
    await this.#resources.remove()
  }
}
