import {execFile} from 'node:child_process'
import {randomBytes} from 'node:crypto'
import {pathToFileURL} from 'node:url'

// Same Keycloak release as the Dockerfile base image. tests/id-17.test.mjs keeps the two in step.
export const KEYCLOAK_IMAGE = 'quay.io/keycloak/keycloak:26.8.2'
const POSTGRES_IMAGE = 'postgres:16-alpine'
const SHARED_NETWORKS = new Set(['bridge', 'host', 'none', 'default'])
const NAME = /^[a-z0-9][a-z0-9_.-]{0,62}$/

// One node's view of the embedded Infinispan cluster, read from its own Keycloak log.
export class ClusterView {
  constructor({node, version, cluster, self, members}) {
    this.node = node
    this.version = version
    this.cluster = cluster
    this.self = self
    this.members = Object.freeze([...members].sort())
    Object.freeze(this)
  }

  // Keycloak 26 logs ISPN000079 (own address), ISPN000094/ISPN000093 (cluster view) and its version line.
  static fromLog(node, text) {
    const log = String(text ?? '')
    const version = last(log, /Keycloak (\d+\.\d+\.\d+)\S* on JVM/g)?.[1]
    const local = last(log, /ISPN000079: Channel [`'"]?([^`'"\s]+)[`'"]? local address is [`'"]?([^`'",\s]+)/g)
    const view = last(log, /ISPN00009[34]: Received new(?:, MERGED)? cluster view for channel ([^:\s]+): \[[^\]]*\] \(\d+\) \[([^\]]*)\]/g)
    if (!version || !local || !view || view[1] !== local[1]) return null
    // JGroups may append the protocol version, for example `kc-a-1(v=16.0.15)`.
    const members = view[2].split(',').map(member => member.trim().replace(/\(.*\)$/, '')).filter(Boolean)
    return new ClusterView({node, version, cluster: view[1], self: local[2], members})
  }
}

function last(text, pattern) {
  let found = null
  for (const match of text.matchAll(pattern)) found = match
  return found
}

// Decides whether every node belongs to one and the same cluster.
export class ClusterCheck {
  static compare(views, {nodes = views.length, version} = {}) {
    const fail = reason => Object.freeze({ok: false, reason})
    if (!Array.isArray(views) || views.length < 2 || views.length !== nodes) return fail('node-count')
    if (views.some(view => !(view instanceof ClusterView))) return fail('view-missing')
    const [first] = views
    if (views.some(view => view.version !== first.version)) return fail('version-mismatch')
    if (version && first.version !== version) return fail('version-mismatch')
    if (views.some(view => view.cluster !== first.cluster)) return fail('cluster-name-mismatch')
    const selves = new Set(views.map(view => view.self))
    if (selves.size !== views.length) return fail('duplicate-node')
    const expected = [...selves].sort()
    const same = view => view.members.length === expected.length && view.members.every((m, i) => m === expected[i])
    if (!views.every(same)) return fail('members-mismatch')
    return Object.freeze({ok: true, cluster: first.cluster, version: first.version, members: Object.freeze(expected)})
  }
}

// Runs Docker commands for the trial. Secrets travel in the child environment, never in arguments.
export class DockerRuntime {
  constructor({env = process.env} = {}) {
    const host = env.DOCKER_HOST
    if (host && !host.startsWith('unix://')) throw new Error('cluster trial runs only on the local Docker daemon')
    this.env = env
  }

  exec(args, {env = {}} = {}) {
    return new Promise((resolve, reject) => {
      execFile('docker', args, {env: {...this.env, ...env}, maxBuffer: 16 * 1024 * 1024}, (error, stdout, stderr) => {
        if (error) reject(new Error(`docker ${args[0]} failed with code ${error.code}`))
        else resolve({stdout, stderr})
      })
    })
  }
}

// Starts same-version Keycloak nodes on a dedicated local network and checks their cluster membership.
export class LocalClusterTrial {
  #runtime
  #secret

  constructor(runtime, {
    image = KEYCLOAK_IMAGE,
    network = 'idpass-cluster-trial',
    nodes = ['idpass-kc-a', 'idpass-kc-b'],
    clusterNames,
    database = 'idpass-cluster-db',
    sleep = ms => new Promise(resolve => setTimeout(resolve, ms)),
  } = {}) {
    for (const name of [network, database, ...nodes]) {
      if (!NAME.test(name)) throw new Error(`invalid trial name: ${name}`)
    }
    if (SHARED_NETWORKS.has(network)) throw new Error('cluster trial needs its own network')
    if (nodes.length < 2 || new Set([...nodes, database]).size !== nodes.length + 1) throw new Error('cluster trial needs two or more distinct nodes')
    const names = clusterNames ?? nodes.map(() => 'idpass-trial')
    if (names.length !== nodes.length || names.some(name => !NAME.test(name))) throw new Error('one cluster name per node')
    this.#runtime = runtime
    this.#secret = randomBytes(24).toString('hex')
    this.image = image
    this.version = image.match(/:(\d+\.\d+\.\d+)$/)?.[1]
    this.network = network
    this.database = database
    this.nodes = Object.freeze([...nodes])
    this.clusterNames = Object.freeze([...names])
    this.sleep = sleep
  }

  // Docker arguments in launch order. Every node uses the same image, so the same release.
  plan() {
    const db = ['run', '-d', '--name', this.database, '--network', this.network,
      '-e', 'POSTGRES_DB=keycloak', '-e', 'POSTGRES_USER=keycloak', '-e', 'POSTGRES_PASSWORD', POSTGRES_IMAGE]
    const node = (name, i) => ['run', '-d', '--name', name, '--hostname', name, '--network', this.network,
      '-e', 'KC_DB=postgres', '-e', `KC_DB_URL=jdbc:postgresql://${this.database}:5432/keycloak`,
      '-e', 'KC_DB_USERNAME=keycloak', '-e', 'KC_DB_PASSWORD',
      '-e', 'KC_CACHE=ispn', '-e', 'KC_CACHE_STACK=jdbc-ping',
      '-e', `KC_CACHE_EMBEDDED_CLUSTER_NAME=${this.clusterNames[i]}`,
      '-e', 'KC_HTTP_ENABLED=true', '-e', 'KC_HOSTNAME_STRICT=false',
      this.image, 'start']
    return [['network', 'create', this.network], db, ...this.nodes.map(node)]
  }

  async start() {
    const env = {POSTGRES_PASSWORD: this.#secret, KC_DB_PASSWORD: this.#secret}
    for (const args of this.plan()) await this.#runtime.exec(args, {env})
  }

  async views() {
    return Promise.all(this.nodes.map(async node => {
      const {stdout = '', stderr = ''} = await this.#runtime.exec(['logs', node])
      return ClusterView.fromLog(node, `${stdout}\n${stderr}`)
    }))
  }

  async verify() {
    return ClusterCheck.compare(await this.views(), {nodes: this.nodes.length, version: this.version})
  }

  // Polls until every node reports a full view, then compares the views.
  async waitAndVerify({timeoutMs = 180_000, intervalMs = 3_000} = {}) {
    const deadline = Date.now() + timeoutMs
    let result = await this.verify()
    while (!result.ok && Date.now() < deadline) {
      await this.sleep(intervalMs)
      result = await this.verify()
    }
    return result
  }

  // Removes only what this trial created.
  async stop() {
    await this.#runtime.exec(['rm', '-f', '-v', ...this.nodes, this.database]).catch(() => {})
    await this.#runtime.exec(['network', 'rm', this.network]).catch(() => {})
  }
}

// node cluster.mjs [--separate]: runs the local two-node trial and prints the comparison.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const separate = process.argv.includes('--separate')
  const trial = new LocalClusterTrial(new DockerRuntime(), separate ? {clusterNames: ['idpass-trial-a', 'idpass-trial-b']} : {})
  try {
    await trial.stop()
    await trial.start()
    const result = await trial.waitAndVerify({timeoutMs: separate ? 90_000 : 180_000})
    console.log(JSON.stringify(result))
    process.exitCode = result.ok === !separate ? 0 : 1
  } finally {
    await trial.stop()
  }
}
