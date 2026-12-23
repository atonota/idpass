import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {ClusterView, DockerRuntime, KEYCLOAK_IMAGE, LocalClusterTrial} from '@atonota/idpass/cluster'

// Stands in for the local Docker daemon. Each container gets Keycloak 26.8.2 log lines shaped
// like the ones a real two-node trial printed. Nodes join only peers with the same cluster name.
class LocalDocker {
  calls = []
  envs = []
  containers = new Map()
  networks = new Set()
  #ids = new Map()
  #seq = 40000

  async exec(args, {env = {}} = {}) {
    const id = (this.#ids.size + 1).toString(16).padStart(64, '0')
    if (args[0] === 'create') this.#ids.set(id, args[args.indexOf('--name') + 1])
    if (args[0] === 'network' && args[1] === 'create') this.#ids.set(id, args[2])
    args = args.map(value => this.#ids.get(value) ?? value)
    this.calls.push(args)
    this.envs.push(env)
    const [command] = args
    if (command === 'network' && args[1] === 'create') this.networks.add(args[2])
    if (command === 'network' && args[1] === 'rm') this.networks.delete(args[2])
    if (command === 'rm') for (const name of args.slice(3)) this.containers.delete(name)
    if (command === 'create') this.#run(args)
    if (command === 'logs') return {stdout: '', stderr: this.#logs(args[1])}
    return {stdout: id, stderr: ''}
  }

  #run(args) {
    const name = args[args.indexOf('--name') + 1]
    const network = args[args.indexOf('--network') + 1]
    assert.ok(this.networks.has(network), 'network must exist before containers start')
    const envs = args.filter((_, i) => args[i - 1] === '-e')
    const cluster = envs.find(e => e.startsWith('KC_CACHE_EMBEDDED_CLUSTER_NAME='))?.split('=')[1]
    const image = args.at(-1) === 'start' ? args.at(-2) : args.at(-1)
    this.containers.set(name, {network, cluster, image, address: `${name}-${++this.#seq}`, keycloak: Boolean(cluster)})
  }

  #logs(name) {
    const me = this.containers.get(name)
    const version = me.image.split(':')[1]
    const peers = [...this.containers.values()]
      .filter(c => c.keycloak && c.network === me.network && c.cluster === me.cluster)
      .map(c => `${c.address}(v=16.0.15)`)
    return [
      `INFO  [org.infinispan.CLUSTER] (main) ISPN000078: Starting JGroups channel \`${me.cluster}\` with stack \`jdbc-ping\``,
      `INFO  [org.infinispan.CLUSTER] (main) ISPN000094: Received new cluster view for channel ${me.cluster}: [${me.address}(v=16.0.15)|0] (1) [${me.address}(v=16.0.15)]`,
      `INFO  [org.infinispan.CLUSTER] (main) ISPN000079: Channel \`${me.cluster}\` local address is \`${me.address}\`, physical addresses are \`[172.27.0.3:7800]\``,
      `INFO  [org.infinispan.CLUSTER] (jgroups-7) ISPN000094: Received new cluster view for channel ${me.cluster}: [${peers[0]}|1] (${peers.length}) [${peers.join(', ')}]`,
      `INFO  [io.quarkus] (main) Keycloak ${version} on JVM (powered by Quarkus 3.27.2) started in 12.040s.`,
    ].join('\n')
  }
}

const noWait = async () => {}

test('cluster trial uses the Dockerfile Keycloak release and keeps secrets out of arguments', async () => {
  const dockerfile = await readFile(new URL('../Dockerfile', import.meta.url), 'utf8')
  assert.match(dockerfile, new RegExp(`^FROM ${KEYCLOAK_IMAGE.replaceAll('.', '\\.')} AS base$`, 'm'))
  const docker = new LocalDocker()
  const trial = new LocalClusterTrial(docker, {sleep: noWait})
  await trial.start()
  const [password] = Object.values(docker.envs[1])
  assert.ok(password.length >= 32)
  assert.ok(docker.calls.flat().every(arg => !arg.includes(password)))
  assert.throws(() => new LocalClusterTrial(docker, {network: 'bridge'}), /own network/)
  assert.throws(() => new DockerRuntime({env: {DOCKER_HOST: 'tcp://idpass.example:2376'}}), /local Docker/)
})

test('ID-17-A: two same-version nodes on one trial cluster see the same two members', async () => {
  const docker = new LocalDocker()
  const trial = new LocalClusterTrial(docker, {sleep: noWait})
  await trial.start()

  const [network] = docker.calls
  assert.deepEqual(network, ['network', 'create', 'idpass-cluster-trial'])
  const images = docker.calls.filter(args => args.at(-1) === 'start').map(args => args.at(-2))
  assert.deepEqual(images, [KEYCLOAK_IMAGE, KEYCLOAK_IMAGE])

  const views = await trial.views()
  assert.ok(views.every(view => view instanceof ClusterView))
  assert.deepEqual(views[0].members, views[1].members)
  assert.equal(views[0].members.length, 2)

  const result = await trial.waitAndVerify({timeoutMs: 0})
  assert.equal(result.ok, true)
  assert.equal(result.version, '26.8.2')
  assert.equal(result.cluster, 'idpass-trial')
  assert.deepEqual(result.members, [...views.map(view => view.self)].sort())

  await trial.stop()
  assert.equal(docker.containers.size, 0)
  assert.equal(docker.networks.size, 0)
})

test('ID-17-B: two independent clusters with different names are not a success', async () => {
  const docker = new LocalDocker()
  const trial = new LocalClusterTrial(docker, {clusterNames: ['idpass-trial-a', 'idpass-trial-b'], sleep: noWait})
  await trial.start()

  const views = await trial.views()
  assert.deepEqual(views.map(view => view.members.length), [1, 1])
  assert.notEqual(views[0].cluster, views[1].cluster)

  const result = await trial.waitAndVerify({timeoutMs: 0})
  assert.equal(result.ok, false)
  assert.equal(result.reason, 'cluster-name-mismatch')
  await trial.stop()
})

test('a node with another release or another cluster name fails the comparison', async () => {
  const docker = new LocalDocker()
  const trial = new LocalClusterTrial(docker, {sleep: noWait})
  await trial.start()
  docker.containers.get('idpass-kc-b').image = 'quay.io/keycloak/keycloak:26.8.1'
  assert.equal((await trial.verify()).reason, 'version-mismatch')
  docker.containers.delete('idpass-kc-b')
  docker.containers.set('idpass-kc-b', {network: 'idpass-cluster-trial', cluster: 'other', image: KEYCLOAK_IMAGE, address: 'idpass-kc-b-1', keycloak: true})
  assert.equal(ClusterView.fromLog('x', 'no cluster yet'), null)
  assert.equal((await trial.verify()).reason, 'cluster-name-mismatch')
})

test('Aynı adlı kaynak varsa deneme onu silmez', async () => {
  const calls = []
  const id = 'a'.repeat(64)
  const trial = new LocalClusterTrial({async exec(args) {
    calls.push(args)
    if (args[0] === 'create') throw new Error('name conflict')
    return {stdout: id}
  }})
  await trial.stop()
  assert.deepEqual(calls, [])
  await assert.rejects(trial.start(), /name conflict/)
  await trial.stop()
  assert.deepEqual(calls.slice(2), [['network', 'rm', id]])
})

test('Başlatma hatasında yalnız oluşturulan kaynaklar silinir', async () => {
  const calls = []
  const network = 'a'.repeat(64), container = 'b'.repeat(64)
  const trial = new LocalClusterTrial({async exec(args) {
    calls.push(args)
    if (args[0] === 'start') throw new Error('port conflict')
    return {stdout: args[0] === 'create' ? container : network}
  }})
  await assert.rejects(trial.start(), /port conflict/)
  await trial.stop()
  assert.deepEqual(calls.slice(-2), [['rm', '-f', '-v', container], ['network', 'rm', network]])
})
